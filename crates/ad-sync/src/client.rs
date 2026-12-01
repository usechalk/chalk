//! LDAP client for the directory the sync provisions: Active Directory or
//! OpenLDAP. Every request is built from the server's
//! [`DirectoryFlavor`](crate::flavor::DirectoryFlavor) table.

use std::collections::HashSet;

use async_trait::async_trait;
use chalk_model::config::{AdConnectionConfig, AdSyncConfig, DirectoryKind};
use chalk_model::error::{ChalkError, Result};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, LdapError, Mod, Scope, SearchEntry};
use tracing::{debug, info};

use crate::flavor::{password_salt, Attrs, DirectoryFlavor, LockSupport, LOCKOUT_POLICY_FILTER};
use crate::models::AdUserAttrs;
use crate::ou::{ou_chain, rdn_value, split_rdn};

/// LDAP `noSuchObject` result code per RFC 4511 §4.1.9.
const LDAP_RC_NO_SUCH_OBJECT: u32 = 32;
/// LDAP `entryAlreadyExists` (RFC 4511 §4.1.9). AD also answers a duplicate
/// sAMAccountName with it.
const LDAP_RC_ENTRY_ALREADY_EXISTS: u32 = 68;
/// Where the subschema lives when the root DSE does not say (RFC 4512 §4.4).
const DEFAULT_SUBSCHEMA_DN: &str = "cn=Subschema";

/// What a create attempt came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateOutcome {
    Created,
    /// The DN or the login name is already held, possibly by an account
    /// Chalk does not manage: allocate the next name and try again.
    NameTaken,
}

/// The directory operations the sync engine performs, every one addressed
/// by DN. [`AdClient`] is the LDAP implementation; tests use an in-memory
/// directory, which is what lets the engine's plans be exercised end to end.
#[async_trait]
pub trait Directory: Send + Sync {
    /// The configured base DN everything lives under.
    fn base_dn(&self) -> &str;
    /// The server's schema, as the sync uses it.
    fn flavor(&self) -> &'static DirectoryFlavor;
    /// Confirm the server can take the flavour's lock changes, before a run
    /// changes anything. An error names what to fix.
    async fn verify_schema(&self) -> Result<()>;
    /// Make sure the OU exists, creating it and any missing parent OUs
    /// below the base DN, outermost first.
    async fn ensure_ou_exists(&self, ou_dn: &str) -> Result<()>;
    /// Add an enabled account. A login name held anywhere in the directory
    /// is [`CreateOutcome::NameTaken`], as is a DN that exists.
    async fn create_user(&self, user: &AdUserAttrs, password: &str) -> Result<CreateOutcome>;
    /// Replace attribute values; an empty value list removes the attribute.
    async fn modify_user(&self, dn: &str, mods: Attrs) -> Result<()>;
    async fn enable_user(&self, dn: &str) -> Result<()>;
    async fn disable_user(&self, dn: &str) -> Result<()>;
    /// Move the entry under `new_parent_dn`, keeping its RDN.
    async fn move_user(&self, dn: &str, new_parent_dn: &str) -> Result<()>;
    async fn delete_user(&self, dn: &str) -> Result<()>;
    async fn group_exists(&self, dn: &str) -> Result<bool>;
    /// Create a group; one whose schema needs a member is given its first.
    async fn create_group(&self, dn: &str, name: &str, first_member: Option<&str>) -> Result<()>;
    async fn add_user_to_group(&self, group_dn: &str, user_dn: &str) -> Result<()>;
    async fn remove_user_from_group(&self, group_dn: &str, user_dn: &str) -> Result<()>;
    async fn list_group_members(&self, group_dn: &str) -> Result<Vec<String>>;
}

/// LDAP client for Active Directory or OpenLDAP.
pub struct AdClient {
    server: String,
    bind_dn: String,
    bind_password: String,
    base_dn: String,
    tls_verify: bool,
    flavor: &'static DirectoryFlavor,
}

impl AdClient {
    /// A client for the connection, speaking Active Directory; call
    /// [`with_schema`](Self::with_schema) to switch.
    pub fn new(config: &AdConnectionConfig) -> Self {
        Self {
            server: config.server.clone(),
            bind_dn: config.bind_dn.clone(),
            bind_password: config.bind_password.clone(),
            base_dn: config.base_dn.clone(),
            tls_verify: config.tls_verify,
            flavor: DirectoryFlavor::of(DirectoryKind::ActiveDirectory),
        }
    }

    /// The client an `[ad_sync]` section describes: its connection and its
    /// `directory`.
    pub fn for_sync(config: &AdSyncConfig) -> Self {
        Self::new(&config.connection).with_schema(config.directory())
    }

    /// Builder-style override for the directory server.
    pub fn with_schema(mut self, kind: DirectoryKind) -> Self {
        self.flavor = DirectoryFlavor::of(kind);
        self
    }

    async fn connect(&self) -> Result<Ldap> {
        let settings = LdapConnSettings::new().set_no_tls_verify(!self.tls_verify);
        let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &self.server)
            .await
            .map_err(|e| ChalkError::AdSync(format!("LDAP connect failed: {e}")))?;

        ldap3::drive!(conn);

        ldap.simple_bind(&self.bind_dn, &self.bind_password)
            .await
            .map_err(|e| ChalkError::AdSync(format!("LDAP bind failed: {e}")))?
            .success()
            .map_err(|e| ChalkError::AdSync(format!("LDAP bind rejected: {e}")))?;

        debug!(server = %self.server, "LDAP bind successful");
        Ok(ldap)
    }

    /// Test the LDAP connection by binding and unbinding.
    pub async fn test_connection(&self) -> Result<()> {
        let mut ldap = self.connect().await?;
        ldap.unbind()
            .await
            .map_err(|e| ChalkError::AdSync(format!("LDAP unbind failed: {e}")))?;
        info!("AD connection test successful");
        Ok(())
    }

    /// Search for users matching the given LDAP filter.
    pub async fn search_users(&self, filter: &str) -> Result<Vec<AdUserAttrs>> {
        let flavor = self.flavor;
        let mut ldap = self.connect().await?;
        let (results, _) = ldap
            .search(
                &self.base_dn,
                Scope::Subtree,
                filter,
                search_attributes(flavor),
            )
            .await
            .map_err(|e| ChalkError::AdSync(format!("LDAP search failed: {e}")))?
            .success()
            .map_err(|e| ChalkError::AdSync(format!("LDAP search error: {e}")))?;

        let users = results
            .into_iter()
            .map(|entry| {
                let se = SearchEntry::construct(entry);
                let dn = se.dn.clone();
                AdUserAttrs {
                    sam_account_name: first_attr(&se, flavor.login_attr),
                    upn: flavor.upn_attr.and_then(|a| optional_attr(&se, a)),
                    display_name: first_attr(&se, "displayName"),
                    given_name: first_attr(&se, "givenName"),
                    surname: first_attr(&se, "sn"),
                    email: optional_attr(&se, "mail"),
                    ou: extract_ou_from_dn(&dn),
                    enabled: !flavor.is_locked(optional_attr(&se, flavor.lock.attr).as_deref()),
                    dn,
                }
            })
            .collect();

        ldap.unbind().await.ok();
        Ok(users)
    }

    /// Whether an account anywhere under the base DN holds `login`.
    async fn login_held(&self, ldap: &mut Ldap, login: &str) -> Result<bool> {
        let (found, _) = ldap
            .search(
                &self.base_dn,
                Scope::Subtree,
                &self.flavor.login_filter(login),
                vec!["1.1"],
            )
            .await
            .map_err(|e| ChalkError::AdSync(format!("LDAP login search failed: {e}")))?
            .success()
            .map_err(|e| ChalkError::AdSync(format!("LDAP login search error: {e}")))?;
        Ok(!found.is_empty())
    }

    /// What the server shows about locking accounts: the root DSE's
    /// subschema DN, supported controls and naming contexts; the
    /// subschema's attribute types; and the password policies with lockout
    /// in each naming context.
    async fn read_lock_support(&self, ldap: &mut Ldap) -> Result<LockSupport> {
        let root = search_entries(
            ldap,
            "",
            Scope::Base,
            "(objectClass=*)",
            vec!["subschemaSubentry", "supportedControl", "namingContexts"],
            "root DSE",
        )
        .await?
        .into_iter()
        .next();
        let root_values = |attr: &str| {
            root.as_ref()
                .and_then(|r| r.attrs.get(attr).cloned())
                .unwrap_or_default()
        };
        let subschema = root_values("subschemaSubentry")
            .into_iter()
            .next()
            .unwrap_or_else(|| DEFAULT_SUBSCHEMA_DN.to_string());
        let attribute_types = search_entries(
            ldap,
            &subschema,
            Scope::Base,
            "(objectClass=subschema)",
            vec!["attributeTypes"],
            "schema",
        )
        .await?
        .into_iter()
        .flat_map(|e| e.attrs.get("attributeTypes").cloned().unwrap_or_default())
        .collect();
        let mut lockout_policies = 0;
        for context in root_values("namingContexts") {
            lockout_policies += search_entries(
                ldap,
                &context,
                Scope::Subtree,
                LOCKOUT_POLICY_FILTER,
                vec!["1.1"],
                "password policy",
            )
            .await?
            .len();
        }
        Ok(LockSupport {
            attribute_types,
            supported_controls: root_values("supportedControl"),
            lockout_policies,
        })
    }
}

/// Run a search to completion and return its entries.
async fn search_entries(
    ldap: &mut Ldap,
    base: &str,
    scope: Scope,
    filter: &str,
    attrs: Vec<&str>,
    what: &str,
) -> Result<Vec<SearchEntry>> {
    let (entries, _) = ldap
        .search(base, scope, filter, attrs)
        .await
        .map_err(|e| ChalkError::AdSync(format!("LDAP {what} read failed: {e}")))?
        .success()
        .map_err(|e| ChalkError::AdSync(format!("LDAP {what} read error: {e}")))?;
    Ok(entries.into_iter().map(SearchEntry::construct).collect())
}

/// The attributes a user search asks for. On AD this is the list the
/// client always sent.
fn search_attributes(flavor: &DirectoryFlavor) -> Vec<&'static str> {
    let mut attrs = vec!["dn", flavor.login_attr];
    attrs.extend(flavor.upn_attr);
    attrs.extend([
        "displayName",
        "givenName",
        "sn",
        "mail",
        flavor.lock.attr,
        "distinguishedName",
    ]);
    attrs
}

/// Attribute pairs as ldap3's add takes them.
fn add_entries(attrs: &Attrs) -> Vec<(&str, HashSet<&str>)> {
    attrs
        .iter()
        .map(|(name, values)| {
            (
                name.as_str(),
                values.iter().map(String::as_str).collect::<HashSet<_>>(),
            )
        })
        .collect()
}

#[async_trait]
impl Directory for AdClient {
    fn base_dn(&self) -> &str {
        &self.base_dn
    }

    fn flavor(&self) -> &'static DirectoryFlavor {
        self.flavor
    }

    /// On OpenLDAP, read the schema for the ppolicy lock attribute, the
    /// root DSE for the ppolicy module, and the directory for a lockout
    /// policy. AD's lock is built in: nothing is sent.
    async fn verify_schema(&self) -> Result<()> {
        if !self.flavor.verifies_lock_schema {
            return Ok(());
        }
        let mut ldap = self.connect().await?;
        let seen = self.read_lock_support(&mut ldap).await;
        ldap.unbind().await.ok();
        match self.flavor.lock_schema_problem(&seen?) {
            None => Ok(()),
            Some(problem) => Err(ChalkError::AdSync(problem)),
        }
    }

    /// Create a new user from the flavour's add. Where the server does not
    /// refuse a duplicate login itself (OpenLDAP), it is searched for first.
    async fn create_user(&self, user: &AdUserAttrs, password: &str) -> Result<CreateOutcome> {
        let attrs = self
            .flavor
            .user_add_attributes(user, password, &password_salt());
        let mut ldap = self.connect().await?;
        if self.flavor.searches_login_first
            && self.login_held(&mut ldap, &user.sam_account_name).await?
        {
            ldap.unbind().await.ok();
            return Ok(CreateOutcome::NameTaken);
        }
        let added: Vec<(&[u8], HashSet<&[u8]>)> = attrs
            .iter()
            .map(|(name, values)| {
                (
                    name.as_bytes(),
                    values.iter().map(Vec::as_slice).collect::<HashSet<_>>(),
                )
            })
            .collect();
        let result = ldap
            .add(&user.dn, added)
            .await
            .map_err(|e| ChalkError::AdSync(format!("LDAP add user failed: {e}")))?;
        if result.rc == LDAP_RC_ENTRY_ALREADY_EXISTS {
            ldap.unbind().await.ok();
            return Ok(CreateOutcome::NameTaken);
        }
        result
            .success()
            .map_err(|e| ChalkError::AdSync(format!("LDAP add user rejected: {e}")))?;

        info!(dn = %user.dn, login = %user.sam_account_name, "directory user created");
        ldap.unbind().await.ok();
        Ok(CreateOutcome::Created)
    }

    /// Modify attributes on an existing user.
    async fn modify_user(&self, dn: &str, mods: Attrs) -> Result<()> {
        let mut ldap = self.connect().await?;

        let ldap_mods: Vec<Mod<String>> = mods
            .into_iter()
            .map(|(attr, vals)| Mod::Replace(attr, vals.into_iter().collect::<HashSet<String>>()))
            .collect();

        ldap.modify(dn, ldap_mods)
            .await
            .map_err(|e| ChalkError::AdSync(format!("LDAP modify failed: {e}")))?
            .success()
            .map_err(|e| ChalkError::AdSync(format!("LDAP modify rejected: {e}")))?;

        debug!(dn = %dn, "directory user modified");
        ldap.unbind().await.ok();
        Ok(())
    }

    /// Re-enable a user: AD's userAccountControl back to 512, OpenLDAP's
    /// pwdAccountLockedTime removed.
    async fn enable_user(&self, dn: &str) -> Result<()> {
        self.modify_user(dn, self.flavor.unlock_mods()).await?;
        info!(dn = %dn, "directory user enabled");
        Ok(())
    }

    /// Disable a user: AD's userAccountControl 514, OpenLDAP's
    /// pwdAccountLockedTime 000001010000Z (a lock only an admin lifts).
    async fn disable_user(&self, dn: &str) -> Result<()> {
        self.modify_user(dn, self.flavor.lock_mods()).await?;
        info!(dn = %dn, "directory user disabled");
        Ok(())
    }

    /// Move a user to a different OU by performing an LDAP modifyDN.
    async fn move_user(&self, old_dn: &str, new_parent_dn: &str) -> Result<()> {
        // The RDN is everything up to the first UNESCAPED comma: a plain
        // split(',') cut `CN=Doe\, John` down to `CN=Doe\`.
        let (rdn, _) = split_rdn(old_dn);
        if rdn.is_empty() {
            return Err(ChalkError::AdSync(format!("invalid DN: {old_dn}")));
        }
        let mut ldap = self.connect().await?;

        ldap.modifydn(old_dn, rdn, true, Some(new_parent_dn))
            .await
            .map_err(|e| ChalkError::AdSync(format!("LDAP modifyDN failed: {e}")))?
            .success()
            .map_err(|e| ChalkError::AdSync(format!("LDAP modifyDN rejected: {e}")))?;

        info!(old_dn = %old_dn, new_parent = %new_parent_dn, "directory user moved");
        ldap.unbind().await.ok();
        Ok(())
    }

    /// Delete a user.
    async fn delete_user(&self, dn: &str) -> Result<()> {
        let mut ldap = self.connect().await?;
        ldap.delete(dn)
            .await
            .map_err(|e| ChalkError::AdSync(format!("LDAP delete failed: {e}")))?
            .success()
            .map_err(|e| ChalkError::AdSync(format!("LDAP delete rejected: {e}")))?;

        info!(dn = %dn, "directory user deleted");
        ldap.unbind().await.ok();
        Ok(())
    }

    /// Check whether a group of the flavour's class exists at the given DN.
    ///
    /// A missing group is `false`: it used to be an error, because a base
    /// search on a DN that does not exist answers noSuchObject, so Chalk
    /// could never create a group (on AD or OpenLDAP); the end-to-end run
    /// against OpenLDAP found it.
    async fn group_exists(&self, dn: &str) -> Result<bool> {
        let mut ldap = self.connect().await?;
        let found = entry_exists(&mut ldap, dn, &self.flavor.group_filter(), "group").await;
        ldap.unbind().await.ok();
        found
    }

    /// Create a group: AD's global security group, or a groupOfNames with
    /// its first member.
    async fn create_group(&self, dn: &str, name: &str, first_member: Option<&str>) -> Result<()> {
        let attrs = self.flavor.group_add_attributes(name, first_member);
        let mut ldap = self.connect().await?;
        ldap.add(dn, add_entries(&attrs))
            .await
            .map_err(|e| ChalkError::AdSync(format!("LDAP create group failed: {e}")))?
            .success()
            .map_err(|e| ChalkError::AdSync(format!("LDAP create group rejected: {e}")))?;
        info!(dn = %dn, name = %name, "directory group created");
        ldap.unbind().await.ok();
        Ok(())
    }

    /// Add a user to a group by modifying the group's member attribute.
    async fn add_user_to_group(&self, group_dn: &str, user_dn: &str) -> Result<()> {
        let mut ldap = self.connect().await?;
        let mods = vec![Mod::Add(
            self.flavor.member_attr.to_string(),
            HashSet::from([user_dn.to_string()]),
        )];
        ldap.modify(group_dn, mods)
            .await
            .map_err(|e| ChalkError::AdSync(format!("LDAP add to group failed: {e}")))?
            .success()
            .map_err(|e| ChalkError::AdSync(format!("LDAP add to group rejected: {e}")))?;
        debug!(group = %group_dn, user = %user_dn, "user added to group");
        ldap.unbind().await.ok();
        Ok(())
    }

    /// Remove a user from a group by modifying the group's member attribute.
    async fn remove_user_from_group(&self, group_dn: &str, user_dn: &str) -> Result<()> {
        let mut ldap = self.connect().await?;
        let mods = vec![Mod::Delete(
            self.flavor.member_attr.to_string(),
            HashSet::from([user_dn.to_string()]),
        )];
        ldap.modify(group_dn, mods)
            .await
            .map_err(|e| ChalkError::AdSync(format!("LDAP remove from group failed: {e}")))?
            .success()
            .map_err(|e| ChalkError::AdSync(format!("LDAP remove from group rejected: {e}")))?;
        debug!(group = %group_dn, user = %user_dn, "user removed from group");
        ldap.unbind().await.ok();
        Ok(())
    }

    /// List all member DNs of a group.
    async fn list_group_members(&self, group_dn: &str) -> Result<Vec<String>> {
        let member_attr = self.flavor.member_attr;
        let mut ldap = self.connect().await?;
        let (results, _) = ldap
            .search(
                group_dn,
                Scope::Base,
                &self.flavor.group_filter(),
                vec![member_attr],
            )
            .await
            .map_err(|e| ChalkError::AdSync(format!("LDAP list group members failed: {e}")))?
            .success()
            .map_err(|e| ChalkError::AdSync(format!("LDAP list group members error: {e}")))?;

        let members: Vec<String> = results
            .into_iter()
            .flat_map(|entry| {
                let se = SearchEntry::construct(entry);
                se.attrs.get(member_attr).cloned().unwrap_or_default()
            })
            .collect();

        ldap.unbind().await.ok();
        Ok(members)
    }

    /// Ensure an OU exists, creating it if necessary.
    ///
    /// A `Scope::Base` search on the OU's own DN returns `noSuchObject`
    /// (rc=32) when the OU isn't present; we catch that specifically and
    /// fall through to the create path. Any other LDAP error still
    /// propagates so we don't mask real failures.
    ///
    /// Every missing OU from just below the base DN down to `ou_dn` is
    /// created, outermost first: creating `OU=09,OU=Lincoln HS,...` while
    /// `OU=Lincoln HS` did not exist yet failed with noSuchObject, which on
    /// a first sync with a nested template failed every user.
    async fn ensure_ou_exists(&self, ou_dn: &str) -> Result<()> {
        let mut ldap = self.connect().await?;
        for dn in ou_chain(ou_dn, &self.base_dn) {
            ensure_one_ou(&mut ldap, &dn).await?;
        }
        ldap.unbind().await.ok();
        Ok(())
    }
}

/// Whether an entry matching `filter` is at `dn`, by a base search.
async fn entry_exists(ldap: &mut Ldap, dn: &str, filter: &str, what: &str) -> Result<bool> {
    let outcome = ldap
        .search(dn, Scope::Base, filter, vec!["dn"])
        .await
        .map_err(|e| ChalkError::AdSync(format!("LDAP search {what} failed: {e}")))?
        .success()
        .map(|(entries, _)| entries.len());
    presence(outcome, what)
}

/// Read a base search's outcome as presence. noSuchObject (rc=32) is how
/// both servers answer for a DN that does not exist, so it is `false`, not
/// an error; so is a search that matched nothing (an entry without the
/// filter's objectClass). Anything else is a real failure.
fn presence(outcome: std::result::Result<usize, LdapError>, what: &str) -> Result<bool> {
    match outcome {
        Ok(found) => Ok(found > 0),
        Err(LdapError::LdapResult { result }) if result.rc == LDAP_RC_NO_SUCH_OBJECT => Ok(false),
        Err(e) => Err(ChalkError::AdSync(format!("LDAP search {what} error: {e}"))),
    }
}

/// Check for one OU and create it when absent, on an open connection. An
/// entry there without the organizationalUnit class fails the add with
/// entryAlreadyExists, which is surfaced as an error.
async fn ensure_one_ou(ldap: &mut Ldap, ou_dn: &str) -> Result<()> {
    if entry_exists(ldap, ou_dn, "(objectClass=organizationalUnit)", "OU").await? {
        return Ok(());
    }
    debug!(ou_dn = %ou_dn, "OU does not exist; creating");

    // The `ou` attribute must equal the RDN's value, unescaped:
    // `OU=Lincoln\, HS` holds `ou: Lincoln, HS` (the escaped form made
    // the add fail with a naming violation).
    let ou_name = rdn_value(split_rdn(ou_dn).0);

    let attrs: Vec<(&str, HashSet<&str>)> = vec![
        ("objectClass", HashSet::from(["top", "organizationalUnit"])),
        ("ou", HashSet::from([ou_name.as_str()])),
    ];

    ldap.add(ou_dn, attrs)
        .await
        .map_err(|e| ChalkError::AdSync(format!("LDAP create OU failed: {e}")))?
        .success()
        .map_err(|e| ChalkError::AdSync(format!("LDAP create OU rejected: {e}")))?;

    info!(ou_dn = %ou_dn, "directory OU created");
    Ok(())
}

/// Extract the first value of an attribute, returning empty string if missing.
fn first_attr(entry: &SearchEntry, attr: &str) -> String {
    entry
        .attrs
        .get(attr)
        .and_then(|v| v.first())
        .cloned()
        .unwrap_or_default()
}

/// Extract the first value of an attribute as Option.
fn optional_attr(entry: &SearchEntry, attr: &str) -> Option<String> {
    entry.attrs.get(attr).and_then(|v| v.first()).cloned()
}

/// Extract the OU portion from a DN.
/// E.g. `CN=John Doe,OU=Students,DC=example,DC=com` -> `OU=Students,DC=example,DC=com`
fn extract_ou_from_dn(dn: &str) -> String {
    split_rdn(dn).1.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flavor::{ACTIVE_DIRECTORY, OPENLDAP};

    #[test]
    fn extract_ou_from_user_dn() {
        let ou = extract_ou_from_dn("CN=John Doe,OU=Students,DC=example,DC=com");
        assert_eq!(ou, "OU=Students,DC=example,DC=com");
    }

    #[test]
    fn extract_ou_from_deep_dn() {
        let ou = extract_ou_from_dn("CN=Jane,OU=09,OU=Lincoln HS,OU=Students,DC=example,DC=com");
        assert_eq!(ou, "OU=09,OU=Lincoln HS,OU=Students,DC=example,DC=com");
    }

    #[test]
    fn extract_ou_from_simple_dn() {
        let ou = extract_ou_from_dn("CN=Admin,DC=example,DC=com");
        assert_eq!(ou, "DC=example,DC=com");
    }

    #[test]
    fn extract_ou_from_dn_with_an_escaped_comma() {
        assert_eq!(
            extract_ou_from_dn("CN=Doe\\, John,OU=Students,DC=x"),
            "OU=Students,DC=x"
        );
    }

    fn connection() -> AdConnectionConfig {
        AdConnectionConfig {
            server: "ldaps://dc01.example.com:636".to_string(),
            bind_dn: "CN=svc,DC=example,DC=com".to_string(),
            bind_password: "secret".to_string(),
            base_dn: "DC=example,DC=com".to_string(),
            tls_verify: true,
            tls_ca_cert: None,
            user_filter: None,
        }
    }

    #[test]
    fn client_new_from_config() {
        let client = AdClient::new(&connection());
        assert_eq!(client.server, "ldaps://dc01.example.com:636");
        assert_eq!(client.base_dn, "DC=example,DC=com");
        assert!(client.tls_verify);
        assert_eq!(
            client.flavor(),
            &ACTIVE_DIRECTORY,
            "AD unless told otherwise"
        );
        assert_eq!(
            client.with_schema(DirectoryKind::OpenLdap).flavor(),
            &OPENLDAP
        );
    }

    /// `for_sync` reads `[ad_sync] directory`, so a caller cannot build a
    /// client for one server from a config naming the other.
    #[test]
    fn a_client_for_a_sync_config_speaks_its_directory() {
        let mut cfg = AdSyncConfig {
            connection: connection(),
            ..AdSyncConfig::default()
        };
        assert_eq!(AdClient::for_sync(&cfg).flavor(), &ACTIVE_DIRECTORY);
        cfg.directory = Some(DirectoryKind::OpenLdap);
        assert_eq!(AdClient::for_sync(&cfg).flavor(), &OPENLDAP);
        assert_eq!(AdClient::for_sync(&cfg).base_dn(), "DC=example,DC=com");
    }

    /// AD has nothing to verify, so the check sends nothing: it succeeds
    /// even with no server to connect to.
    #[tokio::test]
    async fn the_active_directory_schema_check_sends_nothing() {
        let mut conn = connection();
        conn.server = "ldap://127.0.0.1:1".into();
        AdClient::new(&conn).verify_schema().await.unwrap();
        let err = AdClient::new(&conn)
            .with_schema(DirectoryKind::OpenLdap)
            .verify_schema()
            .await
            .unwrap_err();
        assert!(err.to_string().contains("connect"), "{err}");
    }

    /// The user search asks AD for the attributes it always asked for.
    #[test]
    fn the_active_directory_user_search_is_unchanged() {
        assert_eq!(
            search_attributes(&ACTIVE_DIRECTORY),
            vec![
                "dn",
                "sAMAccountName",
                "userPrincipalName",
                "displayName",
                "givenName",
                "sn",
                "mail",
                "userAccountControl",
                "distinguishedName",
            ]
        );
        let ldap = search_attributes(&OPENLDAP);
        assert!(ldap.contains(&"uid") && ldap.contains(&"pwdAccountLockedTime"));
        assert!(!ldap.contains(&"sAMAccountName"));
    }

    fn ldap_failure(rc: u32) -> LdapError {
        LdapError::LdapResult {
            result: ldap3::LdapResult {
                rc,
                matched: "ou=Groups,dc=test,dc=local".into(),
                text: String::new(),
                refs: vec![],
                ctrls: vec![],
            },
        }
    }

    /// Regression: a group that did not exist was an error (noSuchObject),
    /// not `false`, so no group was ever created.
    #[test]
    fn a_missing_entry_is_absent_not_an_error() {
        assert!(presence(Ok(1), "group").unwrap());
        assert!(!presence(Ok(0), "group").unwrap());
        assert!(!presence(Err(ldap_failure(LDAP_RC_NO_SUCH_OBJECT)), "group").unwrap());
        let err = presence(Err(ldap_failure(50)), "group").unwrap_err();
        assert!(err.to_string().contains("rc=50"), "{err}");
    }

    #[test]
    fn group_adds_carry_every_value() {
        let attrs = ACTIVE_DIRECTORY.group_add_attributes("Staff", None);
        let entries = add_entries(&attrs);
        assert_eq!(entries[0].0, "objectClass");
        assert_eq!(entries[0].1, HashSet::from(["top", "group"]));
        assert_eq!(entries.len(), 4);
    }
}
