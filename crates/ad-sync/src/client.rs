//! LDAP client wrapper for Active Directory operations.

use std::collections::HashSet;

use async_trait::async_trait;
use chalk_core::config::{AdConnectionConfig, AdSchemaFlavor};
use chalk_core::error::{ChalkError, Result};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, LdapError, Mod, Scope, SearchEntry};
use tracing::{debug, info};

use crate::models::AdUserAttrs;
use crate::ou::{ou_chain, rdn_value, split_rdn};

/// Normal active account flag.
const UAC_NORMAL_ACCOUNT: u32 = 512;
/// Disabled account flag.
const UAC_DISABLED_ACCOUNT: u32 = 514;
/// LDAP `noSuchObject` result code per RFC 4511 §4.1.9.
const LDAP_RC_NO_SUCH_OBJECT: u32 = 32;
/// LDAP `entryAlreadyExists` (RFC 4511 §4.1.9). AD also answers a duplicate
/// sAMAccountName with it.
const LDAP_RC_ENTRY_ALREADY_EXISTS: u32 = 68;

/// What a create attempt came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateOutcome {
    Created,
    /// The DN or the sAMAccountName is already held, possibly by an account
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
    /// Make sure the OU exists, creating it and any missing parent OUs
    /// below the base DN, outermost first.
    async fn ensure_ou_exists(&self, ou_dn: &str) -> Result<()>;
    async fn create_user(&self, user: &AdUserAttrs, password: &str) -> Result<CreateOutcome>;
    /// Replace attribute values; an empty value list removes the attribute.
    async fn modify_user(&self, dn: &str, mods: Vec<(String, Vec<String>)>) -> Result<()>;
    async fn enable_user(&self, dn: &str) -> Result<()>;
    async fn disable_user(&self, dn: &str) -> Result<()>;
    /// Move the entry under `new_parent_dn`, keeping its RDN.
    async fn move_user(&self, dn: &str, new_parent_dn: &str) -> Result<()>;
    async fn delete_user(&self, dn: &str) -> Result<()>;
    async fn group_exists(&self, dn: &str) -> Result<bool>;
    async fn create_group(&self, dn: &str, name: &str) -> Result<()>;
    async fn add_user_to_group(&self, group_dn: &str, user_dn: &str) -> Result<()>;
    async fn remove_user_from_group(&self, group_dn: &str, user_dn: &str) -> Result<()>;
    async fn list_group_members(&self, group_dn: &str) -> Result<Vec<String>>;
}

/// LDAP client for Active Directory operations.
pub struct AdClient {
    server: String,
    bind_dn: String,
    bind_password: String,
    base_dn: String,
    tls_verify: bool,
    schema: AdSchemaFlavor,
}

impl AdClient {
    /// Create a new AD client from connection configuration. Uses the
    /// Active Directory schema flavor; call `with_schema` to switch.
    pub fn new(config: &AdConnectionConfig) -> Self {
        Self {
            server: config.server.clone(),
            bind_dn: config.bind_dn.clone(),
            bind_password: config.bind_password.clone(),
            base_dn: config.base_dn.clone(),
            tls_verify: config.tls_verify,
            schema: AdSchemaFlavor::ActiveDirectory,
        }
    }

    /// Builder-style override for the directory schema flavor.
    pub fn with_schema(mut self, schema: AdSchemaFlavor) -> Self {
        self.schema = schema;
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
        let mut ldap = self.connect().await?;
        let (results, _) = ldap
            .search(
                &self.base_dn,
                Scope::Subtree,
                filter,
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
                ],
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
                let sam = first_attr(&se, "sAMAccountName");
                let upn = optional_attr(&se, "userPrincipalName");
                let display = first_attr(&se, "displayName");
                let given = first_attr(&se, "givenName");
                let sn = first_attr(&se, "sn");
                let email = optional_attr(&se, "mail");
                let uac: u32 = first_attr(&se, "userAccountControl")
                    .parse()
                    .unwrap_or(UAC_NORMAL_ACCOUNT);
                let ou = extract_ou_from_dn(&dn);

                AdUserAttrs {
                    dn,
                    sam_account_name: sam,
                    upn,
                    display_name: display,
                    given_name: given,
                    surname: sn,
                    email,
                    ou,
                    user_account_control: uac,
                }
            })
            .collect();

        ldap.unbind().await.ok();
        Ok(users)
    }

    /// Set userAccountControl on an account (AD only).
    async fn set_account_control(&self, dn: &str, uac: u32) -> Result<()> {
        self.modify_user(
            dn,
            vec![("userAccountControl".to_string(), vec![uac.to_string()])],
        )
        .await
    }
}

#[async_trait]
impl Directory for AdClient {
    fn base_dn(&self) -> &str {
        &self.base_dn
    }

    /// Create a new user. Emits Active-Directory-shaped attributes by
    /// default; with `schema = OpenLdap` emits the universal
    /// `inetOrgPerson` shape instead and skips AD-only attrs
    /// (`sAMAccountName`, `userAccountControl`, `unicodePwd`).
    async fn create_user(&self, user: &AdUserAttrs, password: &str) -> Result<CreateOutcome> {
        let attrs = user_add_attributes(self.schema, user, password);
        let mut ldap = self.connect().await?;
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

        info!(dn = %user.dn, sam = %user.sam_account_name, "AD user created");
        ldap.unbind().await.ok();
        Ok(CreateOutcome::Created)
    }

    /// Modify attributes on an existing user.
    async fn modify_user(&self, dn: &str, mods: Vec<(String, Vec<String>)>) -> Result<()> {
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

        debug!(dn = %dn, "AD user modified");
        ldap.unbind().await.ok();
        Ok(())
    }

    /// Re-enable a user by setting userAccountControl back to normal.
    async fn enable_user(&self, dn: &str) -> Result<()> {
        self.set_account_control(dn, UAC_NORMAL_ACCOUNT).await?;
        info!(dn = %dn, "AD user enabled");
        Ok(())
    }

    /// Disable a user by setting userAccountControl to disabled.
    async fn disable_user(&self, dn: &str) -> Result<()> {
        self.set_account_control(dn, UAC_DISABLED_ACCOUNT).await?;
        info!(dn = %dn, "AD user disabled");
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

        info!(old_dn = %old_dn, new_parent = %new_parent_dn, "AD user moved");
        ldap.unbind().await.ok();
        Ok(())
    }

    /// Delete a user from AD.
    async fn delete_user(&self, dn: &str) -> Result<()> {
        let mut ldap = self.connect().await?;
        ldap.delete(dn)
            .await
            .map_err(|e| ChalkError::AdSync(format!("LDAP delete failed: {e}")))?
            .success()
            .map_err(|e| ChalkError::AdSync(format!("LDAP delete rejected: {e}")))?;

        info!(dn = %dn, "AD user deleted");
        ldap.unbind().await.ok();
        Ok(())
    }

    /// Check whether a group exists at the given DN.
    async fn group_exists(&self, dn: &str) -> Result<bool> {
        let mut ldap = self.connect().await?;
        let search_result = ldap
            .search(dn, Scope::Base, "(objectClass=group)", vec!["dn"])
            .await
            .map_err(|e| ChalkError::AdSync(format!("LDAP search group failed: {e}")))?;
        let (results, _) = search_result
            .success()
            .map_err(|e| ChalkError::AdSync(format!("LDAP search group error: {e}")))?;
        ldap.unbind().await.ok();
        Ok(!results.is_empty())
    }

    /// Create a new security group in AD.
    async fn create_group(&self, dn: &str, name: &str) -> Result<()> {
        let mut ldap = self.connect().await?;
        let attrs: Vec<(&str, HashSet<&str>)> = vec![
            ("objectClass", HashSet::from(["top", "group"])),
            ("cn", HashSet::from([name])),
            ("sAMAccountName", HashSet::from([name])),
            // groupType: Global security group
            ("groupType", HashSet::from(["-2147483646"])),
        ];
        ldap.add(dn, attrs)
            .await
            .map_err(|e| ChalkError::AdSync(format!("LDAP create group failed: {e}")))?
            .success()
            .map_err(|e| ChalkError::AdSync(format!("LDAP create group rejected: {e}")))?;
        info!(dn = %dn, name = %name, "AD group created");
        ldap.unbind().await.ok();
        Ok(())
    }

    /// Add a user to a group by modifying the group's `member` attribute.
    async fn add_user_to_group(&self, group_dn: &str, user_dn: &str) -> Result<()> {
        let mut ldap = self.connect().await?;
        let mods = vec![Mod::Add(
            "member".to_string(),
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

    /// Remove a user from a group by modifying the group's `member` attribute.
    async fn remove_user_from_group(&self, group_dn: &str, user_dn: &str) -> Result<()> {
        let mut ldap = self.connect().await?;
        let mods = vec![Mod::Delete(
            "member".to_string(),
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
        let mut ldap = self.connect().await?;
        let (results, _) = ldap
            .search(group_dn, Scope::Base, "(objectClass=group)", vec!["member"])
            .await
            .map_err(|e| ChalkError::AdSync(format!("LDAP list group members failed: {e}")))?
            .success()
            .map_err(|e| ChalkError::AdSync(format!("LDAP list group members error: {e}")))?;

        let members: Vec<String> = results
            .into_iter()
            .flat_map(|entry| {
                let se = SearchEntry::construct(entry);
                se.attrs.get("member").cloned().unwrap_or_default()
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

/// Check for one OU and create it when absent, on an open connection.
async fn ensure_one_ou(ldap: &mut Ldap, ou_dn: &str) -> Result<()> {
    let search_outcome = ldap
        .search(
            ou_dn,
            Scope::Base,
            "(objectClass=organizationalUnit)",
            vec!["dn"],
        )
        .await
        .map_err(|e| ChalkError::AdSync(format!("LDAP search OU failed: {e}")))?
        .success();

    match search_outcome {
        Ok((results, _)) if !results.is_empty() => {
            return Ok(());
        }
        Ok(_) => {
            // Search succeeded but matched nothing (rare with Scope::Base —
            // usually noSuchObject — but possible if the entry exists
            // without the organizationalUnit objectClass). Fall through
            // to create; an existing entry will fail the add with
            // entryAlreadyExists, which we surface as an error.
        }
        Err(LdapError::LdapResult { result }) if result.rc == LDAP_RC_NO_SUCH_OBJECT => {
            debug!(ou_dn = %ou_dn, "OU does not exist; creating");
        }
        Err(e) => {
            return Err(ChalkError::AdSync(format!("LDAP search OU error: {e}")));
        }
    }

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

    info!(ou_dn = %ou_dn, "AD OU created");
    Ok(())
}

/// The attributes of an LDAP add for a new user, as raw bytes. Emits
/// Active-Directory-shaped attributes by default; with `schema = OpenLdap`
/// emits the universal `inetOrgPerson` shape instead and skips AD-only
/// attrs (`sAMAccountName`, `userAccountControl`, `unicodePwd`).
///
/// Bytes, not strings, because `unicodePwd` is UTF-16LE: it used to go
/// through `String::from_utf8_lossy`, which kept ASCII intact but replaced
/// the bytes of any non-ASCII character with U+FFFD, so an account created
/// from a pattern like `{firstName}…` for "José" got a password nobody knew.
fn user_add_attributes(
    schema: AdSchemaFlavor,
    user: &AdUserAttrs,
    password: &str,
) -> Vec<(&'static str, Vec<Vec<u8>>)> {
    let text = |v: &str| vec![v.as_bytes().to_vec()];
    let mut attrs: Vec<(&'static str, Vec<Vec<u8>>)> = match schema {
        AdSchemaFlavor::ActiveDirectory => vec![
            (
                "objectClass",
                ["top", "person", "organizationalPerson", "user"]
                    .iter()
                    .map(|c| c.as_bytes().to_vec())
                    .collect(),
            ),
            ("sAMAccountName", text(&user.sam_account_name)),
            ("displayName", text(&user.display_name)),
            ("givenName", text(&user.given_name)),
            ("sn", text(&user.surname)),
            (
                "userAccountControl",
                text(&user.user_account_control.to_string()),
            ),
            // AD requires the password in a specific UTF-16LE-quoted
            // format. unicodePwd is only valid on the AD path.
            ("unicodePwd", vec![encode_ad_password(password)]),
        ],
        AdSchemaFlavor::OpenLdap => vec![
            // OpenLDAP rejects AD's `user` objectClass. inetOrgPerson is
            // the universal RFC 2798 shape every stock install ships with.
            // `cn` is required by `person`; we surface displayName as cn.
            // The DN's RDN is already `uid=...` for the OpenLDAP path (see
            // ou::user_dn_for).
            (
                "objectClass",
                ["top", "person", "organizationalPerson", "inetOrgPerson"]
                    .iter()
                    .map(|c| c.as_bytes().to_vec())
                    .collect(),
            ),
            ("uid", text(&user.sam_account_name)),
            ("cn", text(&user.display_name)),
            ("givenName", text(&user.given_name)),
            ("sn", text(&user.surname)),
            // userPassword as cleartext lets the server hash via its
            // password-policy overlay. {SHA}-prefixed values also work.
            ("userPassword", text(password)),
        ],
    };

    // userPrincipalName is AD-specific (Microsoft Kerberos UPN); not in the
    // stock OpenLDAP schema. mail is RFC-defined and works on both.
    if let Some(ref upn) = user.upn {
        if matches!(schema, AdSchemaFlavor::ActiveDirectory) {
            attrs.push(("userPrincipalName", text(upn)));
        }
    }
    if let Some(ref email) = user.email {
        attrs.push(("mail", text(email)));
    }
    attrs
}

/// Encode a password in the format AD expects for unicodePwd: UTF-16LE of `"password"`.
fn encode_ad_password(password: &str) -> Vec<u8> {
    let quoted = format!("\"{}\"", password);
    quoted
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect()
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

    #[test]
    fn encode_password_format() {
        let encoded = encode_ad_password("Password1!");
        // Should be UTF-16LE of "\"Password1!\""
        let expected: Vec<u8> = "\"Password1!\""
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        assert_eq!(encoded, expected);
    }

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

    fn attrs_for(name: &str) -> AdUserAttrs {
        AdUserAttrs {
            dn: format!("CN={name},OU=Students,DC=x"),
            sam_account_name: "jnunez".into(),
            upn: Some("jnunez@x".into()),
            display_name: name.into(),
            given_name: "José".into(),
            surname: "Núñez".into(),
            email: None,
            ou: "OU=Students,DC=x".into(),
            user_account_control: UAC_NORMAL_ACCOUNT,
        }
    }

    /// Regression: unicodePwd went through `String::from_utf8_lossy`, which
    /// mangled the UTF-16LE bytes of every non-ASCII character.
    #[test]
    fn a_non_ascii_password_reaches_ad_byte_exact() {
        let attrs = user_add_attributes(
            AdSchemaFlavor::ActiveDirectory,
            &attrs_for("José Núñez"),
            "Núñez2010!",
        );
        let (_, pwd) = attrs.iter().find(|(n, _)| *n == "unicodePwd").unwrap();
        assert_eq!(pwd, &vec![encode_ad_password("Núñez2010!")]);
        let decoded: Vec<u16> = pwd[0]
            .chunks(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect();
        assert_eq!(String::from_utf16(&decoded).unwrap(), "\"Núñez2010!\"");
        let (_, sn) = attrs.iter().find(|(n, _)| *n == "sn").unwrap();
        assert_eq!(sn, &vec!["Núñez".as_bytes().to_vec()]);
    }

    #[test]
    fn openldap_adds_carry_no_ad_only_attributes() {
        let attrs = user_add_attributes(AdSchemaFlavor::OpenLdap, &attrs_for("Jo"), "pw");
        let names: Vec<&str> = attrs.iter().map(|(n, _)| *n).collect();
        for ad_only in [
            "sAMAccountName",
            "userAccountControl",
            "unicodePwd",
            "userPrincipalName",
        ] {
            assert!(!names.contains(&ad_only), "{ad_only}");
        }
        assert!(names.contains(&"uid") && names.contains(&"userPassword"));
    }

    #[test]
    fn client_new_from_config() {
        let config = AdConnectionConfig {
            server: "ldaps://dc01.example.com:636".to_string(),
            bind_dn: "CN=svc,DC=example,DC=com".to_string(),
            bind_password: "secret".to_string(),
            base_dn: "DC=example,DC=com".to_string(),
            tls_verify: true,
            tls_ca_cert: None,
            user_filter: None,
        };
        let client = AdClient::new(&config);
        assert_eq!(client.server, "ldaps://dc01.example.com:636");
        assert_eq!(client.base_dn, "DC=example,DC=com");
        assert!(client.tls_verify);
    }

    #[test]
    fn uac_constants() {
        assert_eq!(UAC_NORMAL_ACCOUNT, 512);
        assert_eq!(UAC_DISABLED_ACCOUNT, 514);
    }
}
