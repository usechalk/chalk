//! What differs between the directory servers the sync provisions.
//!
//! Active Directory and a stock OpenLDAP disagree on every name an account
//! touches: the object classes, the login attribute, how a password is sent,
//! how an account is locked, and what a group is. Each server's answers are
//! one [`DirectoryFlavor`] table. The LDAP client builds every request from
//! it and the engine reads it and nothing else, so the engine has no
//! per-server branches and the Active Directory requests are byte for byte
//! the ones it always sent (pinned by the tests below).
//! formal/tla/AdAccountLifecycle.tla and AdUsernameAllocation.tla hold the
//! same tables, and the conformance tests compare them.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chalk_model::config::DirectoryKind;
use chalk_model::models::user::User;
use sha1::{Digest, Sha1};

use crate::models::AdUserAttrs;
use crate::ou::escape_dn_value;

/// AD's `userAccountControl` ACCOUNTDISABLE bit.
const UAC_ACCOUNT_DISABLE: u32 = 0x2;
/// The `{SSHA}` salt length, as `slappasswd` uses.
pub const SSHA_SALT_LEN: usize = 8;
/// The password policy request control (draft-behera-ldap-password-policy),
/// which OpenLDAP advertises in the root DSE once the ppolicy module is
/// loaded.
pub const PPOLICY_CONTROL_OID: &str = "1.3.6.1.4.1.42.2.27.8.5.1";
/// Object classes whose schema makes `member` mandatory (RFC 4519).
pub const CLASSES_REQUIRING_MEMBER: [&str; 1] = ["groupOfNames"];
/// A password policy that enforces `pwdAccountLockedTime`: without
/// `pwdLockout: TRUE` OpenLDAP (2.4 and 2.6 alike) stores the lock and
/// still lets the account sign in.
pub const LOCKOUT_POLICY_FILTER: &str = "(&(objectClass=pwdPolicy)(pwdLockout=TRUE))";

/// What a server shows about its ability to lock accounts: its schema's
/// `attributeTypes`, its root DSE's `supportedControl`, and how many
/// password policies with lockout on it lets the bind account see.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockSupport {
    pub attribute_types: Vec<String>,
    pub supported_controls: Vec<String>,
    pub lockout_policies: usize,
}

/// How a server takes a new account's password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordEncoding {
    /// AD's `unicodePwd`: the quoted password as UTF-16LE. AD hashes it
    /// itself and never returns it.
    UnicodePwd,
    /// RFC 2307 `{SSHA}`: base64 of SHA-1(password + salt) then the salt,
    /// OpenLDAP's default scheme. The directory never sees the plaintext.
    Ssha,
}

/// How an account is locked: one attribute and its values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockScheme {
    pub attr: &'static str,
    pub locked: &'static str,
    /// `None`: unlocking removes the attribute.
    pub unlocked: Option<&'static str>,
}

/// One directory server's schema, as the sync uses it.
#[derive(Debug, PartialEq, Eq)]
pub struct DirectoryFlavor {
    pub kind: DirectoryKind,
    /// A new user's `objectClass` values, in the order they are sent.
    pub user_classes: &'static [&'static str],
    /// The login name, unique in the directory.
    pub login_attr: &'static str,
    /// The attribute of a user's RDN.
    pub rdn_attr: &'static str,
    /// The attributes that carry the display name, in the order they are sent.
    pub display_attrs: &'static [&'static str],
    /// The Kerberos principal name attribute, where the server has one.
    pub upn_attr: Option<&'static str>,
    pub password_attr: &'static str,
    pub password: PasswordEncoding,
    pub lock: LockScheme,
    /// A live run first reads the server's schema for the lock attribute,
    /// and fails before changing anything if it is not there.
    pub verifies_lock_schema: bool,
    /// A new group's `objectClass` values.
    pub group_classes: &'static [&'static str],
    /// A new group also carries its name in this attribute.
    pub group_login_attr: Option<&'static str>,
    /// A new group's `groupType` (AD: a global security group).
    pub group_type: Option<&'static str>,
    /// The group attribute holding member DNs.
    pub member_attr: &'static str,
    /// The server itself refuses a login name held anywhere in it.
    pub server_refuses_taken_login: bool,
    /// The client searches for a login name before adding an account with it.
    pub searches_login_first: bool,
}

pub const ACTIVE_DIRECTORY: DirectoryFlavor = DirectoryFlavor {
    kind: DirectoryKind::ActiveDirectory,
    user_classes: &["top", "person", "organizationalPerson", "user"],
    login_attr: "sAMAccountName",
    rdn_attr: "CN",
    display_attrs: &["displayName"],
    upn_attr: Some("userPrincipalName"),
    password_attr: "unicodePwd",
    password: PasswordEncoding::UnicodePwd,
    lock: LockScheme {
        attr: "userAccountControl",
        locked: "514",
        unlocked: Some("512"),
    },
    verifies_lock_schema: false,
    group_classes: &["top", "group"],
    group_login_attr: Some("sAMAccountName"),
    group_type: Some("-2147483646"),
    member_attr: "member",
    server_refuses_taken_login: true,
    searches_login_first: false,
};

pub const OPENLDAP: DirectoryFlavor = DirectoryFlavor {
    kind: DirectoryKind::OpenLdap,
    user_classes: &["top", "person", "organizationalPerson", "inetOrgPerson"],
    login_attr: "uid",
    rdn_attr: "uid",
    // `cn` is mandatory for `person`; with a uid RDN it is free to follow
    // the name.
    display_attrs: &["displayName", "cn"],
    upn_attr: None,
    password_attr: "userPassword",
    password: PasswordEncoding::Ssha,
    // The ppolicy overlay's permanent lock: only an administrator clears it.
    lock: LockScheme {
        attr: "pwdAccountLockedTime",
        locked: "000001010000Z",
        unlocked: None,
    },
    verifies_lock_schema: true,
    group_classes: &["top", "groupOfNames"],
    group_login_attr: None,
    group_type: None,
    member_attr: "member",
    // OpenLDAP has no uid uniqueness without the `unique` overlay.
    server_refuses_taken_login: false,
    searches_login_first: true,
};

/// Attribute name -> values, as an LDAP add or modify carries them.
pub type Attrs = Vec<(String, Vec<String>)>;

impl DirectoryFlavor {
    pub fn of(kind: DirectoryKind) -> &'static DirectoryFlavor {
        match kind {
            DirectoryKind::ActiveDirectory => &ACTIVE_DIRECTORY,
            DirectoryKind::OpenLdap => &OPENLDAP,
        }
    }

    /// Whether the RDN is the login name, which makes a DN unique whenever
    /// the login is.
    pub fn rdn_is_login(&self) -> bool {
        self.rdn_attr == self.login_attr
    }

    /// A user's DN in `ou_dn`: `CN=<display name>` on AD, `uid=<login>` on
    /// OpenLDAP. The value is DN-escaped.
    pub fn user_dn(&self, login: &str, display_name: &str, ou_dn: &str) -> String {
        let value = if self.rdn_is_login() {
            login
        } else {
            display_name
        };
        format!("{}={},{ou_dn}", self.rdn_attr, escape_dn_value(value))
    }

    /// The DN for a display name already taken: `CN=<display> (<login>)`,
    /// unique because the login is. Only meaningful when the RDN is not the
    /// login.
    pub fn disambiguated_dn(&self, login: &str, display_name: &str, ou_dn: &str) -> String {
        format!(
            "{}={},{ou_dn}",
            self.rdn_attr,
            escape_dn_value(&format!("{display_name} ({login})"))
        )
    }

    /// The password value an add carries.
    pub fn encode_password(&self, password: &str, salt: &[u8]) -> Vec<u8> {
        match self.password {
            PasswordEncoding::UnicodePwd => encode_unicode_pwd(password),
            PasswordEncoding::Ssha => ssha(password, salt).into_bytes(),
        }
    }

    /// The attributes of the LDAP add for a new user, as raw bytes (AD's
    /// `unicodePwd` is UTF-16LE). `salt` is used by salted encodings only.
    ///
    /// Bytes, not strings: `unicodePwd` used to go through
    /// `String::from_utf8_lossy`, which replaced the bytes of any non-ASCII
    /// character with U+FFFD, so "José" got a password nobody knew.
    pub fn user_add_attributes(
        &self,
        user: &AdUserAttrs,
        password: &str,
        salt: &[u8],
    ) -> Vec<(&'static str, Vec<Vec<u8>>)> {
        let text = |v: &str| vec![v.as_bytes().to_vec()];
        let mut attrs: Vec<(&'static str, Vec<Vec<u8>>)> = vec![
            (
                "objectClass",
                self.user_classes
                    .iter()
                    .map(|c| c.as_bytes().to_vec())
                    .collect(),
            ),
            (self.login_attr, text(&user.sam_account_name)),
        ];
        for attr in self.display_attrs {
            attrs.push((attr, text(&user.display_name)));
        }
        attrs.push(("givenName", text(&user.given_name)));
        attrs.push(("sn", text(&user.surname)));
        if let Some(value) = self.lock_value(user.enabled) {
            attrs.push((self.lock.attr, text(value)));
        }
        attrs.push((
            self.password_attr,
            vec![self.encode_password(password, salt)],
        ));
        if let (Some(attr), Some(upn)) = (self.upn_attr, user.upn.as_deref()) {
            attrs.push((attr, text(upn)));
        }
        if let Some(email) = user.email.as_deref() {
            attrs.push(("mail", text(email)));
        }
        attrs
    }

    /// The lock attribute's value for an enabled or a disabled account
    /// (`None`: the attribute is absent).
    fn lock_value(&self, enabled: bool) -> Option<&'static str> {
        if enabled {
            self.lock.unlocked
        } else {
            Some(self.lock.locked)
        }
    }

    fn lock_mod(&self, enabled: bool) -> Attrs {
        vec![(
            self.lock.attr.to_string(),
            self.lock_value(enabled)
                .map(str::to_string)
                .into_iter()
                .collect(),
        )]
    }

    /// The replace that disables (locks) an account.
    pub fn lock_mods(&self) -> Attrs {
        self.lock_mod(false)
    }

    /// The replace that enables (unlocks) an account. On OpenLDAP it
    /// replaces `pwdAccountLockedTime` with nothing, which removes it and is
    /// a no-op when it is already gone, so a retry cannot fail on it.
    pub fn unlock_mods(&self) -> Attrs {
        self.lock_mod(true)
    }

    /// Whether the lock attribute's value (`None`: absent) locks the
    /// account. Any `pwdAccountLockedTime` locks; AD reads the disable bit.
    pub fn is_locked(&self, value: Option<&str>) -> bool {
        match self.kind {
            DirectoryKind::ActiveDirectory => value
                .and_then(|v| v.trim().parse::<u32>().ok())
                .is_some_and(|uac| uac & UAC_ACCOUNT_DISABLE != 0),
            DirectoryKind::OpenLdap => value.is_some(),
        }
    }

    /// The roster-owned attributes a Modify step replaces. A roster user
    /// whose email was removed has `mail` cleared (an empty replace) instead
    /// of keeping the stale address forever.
    pub fn attribute_mods(&self, user: &User) -> Attrs {
        let display = format!("{} {}", user.given_name, user.family_name);
        let mut mods: Attrs = self
            .display_attrs
            .iter()
            .map(|attr| (attr.to_string(), vec![display.clone()]))
            .collect();
        mods.push(("givenName".to_string(), vec![user.given_name.clone()]));
        mods.push(("sn".to_string(), vec![user.family_name.clone()]));
        mods.push(("mail".to_string(), user.email.iter().cloned().collect()));
        mods
    }

    /// Whether a group of this flavour must always hold a member.
    pub fn group_requires_member(&self) -> bool {
        self.group_classes
            .iter()
            .any(|c| CLASSES_REQUIRING_MEMBER.contains(c))
    }

    /// The search filter that finds a group of this flavour.
    pub fn group_filter(&self) -> String {
        let class = self.group_classes.last().copied().unwrap_or("group");
        format!("(objectClass={class})")
    }

    /// The attributes of the LDAP add for a new group. A group that must
    /// hold a member is created with its first one.
    pub fn group_add_attributes(&self, name: &str, first_member: Option<&str>) -> Attrs {
        let one = |v: &str| vec![v.to_string()];
        let mut attrs: Attrs = vec![
            (
                "objectClass".to_string(),
                self.group_classes.iter().map(|c| c.to_string()).collect(),
            ),
            ("cn".to_string(), one(name)),
        ];
        if let Some(attr) = self.group_login_attr {
            attrs.push((attr.to_string(), one(name)));
        }
        if let Some(group_type) = self.group_type {
            attrs.push(("groupType".to_string(), one(group_type)));
        }
        if let Some(member) = first_member {
            attrs.push((self.member_attr.to_string(), one(member)));
        }
        attrs
    }

    /// The filter that finds an account holding `login`.
    pub fn login_filter(&self, login: &str) -> String {
        format!("({}={})", self.login_attr, escape_filter_value(login))
    }

    /// Why this server cannot lock accounts the way the flavour does, or
    /// `None` when it can: the lock attribute must be in its schema, the
    /// ppolicy module running, and a policy with lockout visible.
    pub fn lock_schema_problem(&self, seen: &LockSupport) -> Option<String> {
        if !self.verifies_lock_schema {
            return None;
        }
        if !schema_defines(&seen.attribute_types, self.lock.attr) {
            return Some(format!(
                "the server's schema has no {} attribute, so Chalk could not disable \
                 departed accounts: load the OpenLDAP ppolicy overlay (see docs/ad-sync.md). \
                 Nothing was changed",
                self.lock.attr
            ));
        }
        if !seen
            .supported_controls
            .iter()
            .any(|c| c == PPOLICY_CONTROL_OID)
        {
            return Some(format!(
                "the server knows {} but does not run the ppolicy module, so a lock would \
                 not stop a sign-in: load the ppolicy module and overlay (see docs/ad-sync.md). \
                 Nothing was changed",
                self.lock.attr
            ));
        }
        if seen.lockout_policies == 0 {
            return Some(format!(
                "no password policy with pwdLockout: TRUE is visible to the bind account, and \
                 without one OpenLDAP stores {} but still lets the account sign in: add one as \
                 the ppolicy default (olcPPolicyDefault) and let the bind account read it (see \
                 docs/ad-sync.md). Nothing was changed",
                self.lock.attr
            ));
        }
        None
    }
}

/// Encode a password the way AD expects `unicodePwd`: UTF-16LE of `"password"`.
pub fn encode_unicode_pwd(password: &str) -> Vec<u8> {
    format!("\"{password}\"")
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect()
}

/// `{SSHA}` of `password` with `salt`, as `slappasswd -h {SSHA}` makes it.
pub fn ssha(password: &str, salt: &[u8]) -> String {
    let mut hasher = Sha1::new();
    hasher.update(password.as_bytes());
    hasher.update(salt);
    let mut raw = hasher.finalize().to_vec();
    raw.extend_from_slice(salt);
    format!("{{SSHA}}{}", BASE64.encode(raw))
}

/// Whether `stored` is the `{SSHA}` of `password`.
pub fn ssha_matches(stored: &str, password: &str) -> bool {
    let Some(raw) = stored
        .strip_prefix("{SSHA}")
        .and_then(|b64| BASE64.decode(b64).ok())
    else {
        return false;
    };
    const DIGEST_LEN: usize = 20;
    if raw.len() <= DIGEST_LEN {
        return false;
    }
    ssha(password, &raw[DIGEST_LEN..]) == stored
}

/// A fresh salt for [`DirectoryFlavor::encode_password`].
pub fn password_salt() -> [u8; SSHA_SALT_LEN] {
    rand::random()
}

/// Escape a value for an LDAP search filter (RFC 4515).
pub fn escape_filter_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\\' => out.push_str("\\5c"),
            '\0' => out.push_str("\\00"),
            c => out.push(c),
        }
    }
    out
}

/// Whether a subschema's `attributeTypes` define `name` (RFC 4512: the
/// NAME is one quoted name or a parenthesised list of them; names compare
/// case-insensitively).
pub fn schema_defines(attribute_types: &[String], name: &str) -> bool {
    attribute_types.iter().any(|definition| {
        let Some((_, after)) = definition.split_once("NAME") else {
            return false;
        };
        let names = match after.trim_start().strip_prefix('(') {
            Some(list) => list.split(')').next().unwrap_or(""),
            None => after.split_whitespace().next().unwrap_or(""),
        };
        names
            .split_whitespace()
            .map(|n| n.trim_matches('\''))
            .any(|n| n.eq_ignore_ascii_case(name))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chalk_model::models::common::{RoleType, Status};
    use chrono::Utc;

    fn attrs_for(display: &str, enabled: bool) -> AdUserAttrs {
        AdUserAttrs {
            dn: format!("CN={display},OU=Students,DC=x"),
            sam_account_name: "jnunez".into(),
            upn: Some("jnunez@x".into()),
            display_name: display.into(),
            given_name: "José".into(),
            surname: "Núñez".into(),
            email: Some("jnunez@x.org".into()),
            ou: "OU=Students,DC=x".into(),
            enabled,
        }
    }

    fn roster_user(email: Option<&str>) -> User {
        User {
            sourced_id: "u1".into(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            username: "ann.lee".into(),
            user_ids: vec![],
            enabled_user: true,
            given_name: "Ann".into(),
            family_name: "Lee".into(),
            middle_name: None,
            role: RoleType::Student,
            identifier: None,
            email: email.map(str::to_string),
            sms: None,
            phone: None,
            agents: vec![],
            orgs: vec![],
            grades: vec![],
        }
    }

    fn text(v: &str) -> Vec<Vec<u8>> {
        vec![v.as_bytes().to_vec()]
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    // --- Active Directory: the requests it always sent ---------------------

    /// The add for a new AD user is exactly the one the client sent before
    /// the flavours existed, attribute for attribute and byte for byte.
    #[test]
    fn the_active_directory_user_add_is_unchanged() {
        let attrs =
            ACTIVE_DIRECTORY.user_add_attributes(&attrs_for("José Núñez", true), "Pw1!", &[9; 8]);
        let expected: Vec<(&str, Vec<Vec<u8>>)> = vec![
            (
                "objectClass",
                vec![
                    b"top".to_vec(),
                    b"person".to_vec(),
                    b"organizationalPerson".to_vec(),
                    b"user".to_vec(),
                ],
            ),
            ("sAMAccountName", text("jnunez")),
            ("displayName", text("José Núñez")),
            ("givenName", text("José")),
            ("sn", text("Núñez")),
            ("userAccountControl", text("512")),
            ("unicodePwd", vec![encode_unicode_pwd("Pw1!")]),
            ("userPrincipalName", text("jnunez@x")),
            ("mail", text("jnunez@x.org")),
        ];
        assert_eq!(attrs, expected);
    }

    /// Enable, disable, the Modify list, groups and DNs on AD: the same
    /// values `set_account_control`, `attribute_mods` and `create_group`
    /// used to hard-code.
    #[test]
    fn the_active_directory_modifies_groups_and_dns_are_unchanged() {
        let ad = &ACTIVE_DIRECTORY;
        assert_eq!(
            ad.lock_mods(),
            vec![("userAccountControl".to_string(), strings(&["514"]))]
        );
        assert_eq!(
            ad.unlock_mods(),
            vec![("userAccountControl".to_string(), strings(&["512"]))]
        );
        assert_eq!(
            ad.attribute_mods(&roster_user(Some("a@x"))),
            vec![
                ("displayName".to_string(), strings(&["Ann Lee"])),
                ("givenName".to_string(), strings(&["Ann"])),
                ("sn".to_string(), strings(&["Lee"])),
                ("mail".to_string(), strings(&["a@x"])),
            ]
        );
        assert_eq!(
            ad.group_add_attributes("Students", None),
            vec![
                ("objectClass".to_string(), strings(&["top", "group"])),
                ("cn".to_string(), strings(&["Students"])),
                ("sAMAccountName".to_string(), strings(&["Students"])),
                ("groupType".to_string(), strings(&["-2147483646"])),
            ]
        );
        assert_eq!(ad.group_filter(), "(objectClass=group)");
        assert!(!ad.group_requires_member());
        assert!(!ad.verifies_lock_schema);
        assert!(!ad.searches_login_first);
        assert_eq!(
            ad.user_dn("jsmith", "Doe, John Jr.", "OU=S,DC=x"),
            "CN=Doe\\, John Jr.,OU=S,DC=x"
        );
        assert_eq!(
            ad.user_dn("jsmith", "Jane Smith", "OU=09,OU=Lincoln HS,DC=x"),
            "CN=Jane Smith,OU=09,OU=Lincoln HS,DC=x"
        );
        assert_eq!(
            ad.disambiguated_dn("mgarcia2", "Maria Garcia", "OU=S,DC=x"),
            "CN=Maria Garcia (mgarcia2),OU=S,DC=x"
        );
        assert_eq!(
            ad.lock_schema_problem(&LockSupport::default()),
            None,
            "nothing to check"
        );
    }

    /// Regression: unicodePwd went through `String::from_utf8_lossy`, which
    /// mangled the UTF-16LE bytes of every non-ASCII character.
    #[test]
    fn a_non_ascii_password_reaches_ad_byte_exact() {
        let attrs =
            ACTIVE_DIRECTORY.user_add_attributes(&attrs_for("José Núñez", true), "Núñez2010!", &[]);
        let (_, pwd) = attrs.iter().find(|(n, _)| *n == "unicodePwd").unwrap();
        let decoded: Vec<u16> = pwd[0]
            .chunks(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect();
        assert_eq!(String::from_utf16(&decoded).unwrap(), "\"Núñez2010!\"");
    }

    #[test]
    fn ad_reads_the_disable_bit() {
        let ad = &ACTIVE_DIRECTORY;
        assert!(!ad.is_locked(Some("512")));
        assert!(ad.is_locked(Some("514")));
        assert!(ad.is_locked(Some("66050")), "514 | DONT_EXPIRE_PASSWORD");
        assert!(!ad.is_locked(Some("66048")));
        assert!(!ad.is_locked(None));
    }

    // --- OpenLDAP -----------------------------------------------------------

    #[test]
    fn an_openldap_user_is_an_inet_org_person_named_by_uid() {
        let attrs = OPENLDAP.user_add_attributes(&attrs_for("Jo Ray", true), "pw", &[1; 8]);
        let names: Vec<&str> = attrs.iter().map(|(n, _)| *n).collect();
        assert_eq!(
            names,
            vec![
                "objectClass",
                "uid",
                "displayName",
                "cn",
                "givenName",
                "sn",
                "userPassword",
                "mail"
            ]
        );
        for ad_only in [
            "sAMAccountName",
            "userAccountControl",
            "unicodePwd",
            "userPrincipalName",
            "pwdAccountLockedTime",
        ] {
            assert!(!names.contains(&ad_only), "{ad_only}");
        }
        assert_eq!(
            attrs[0].1,
            vec![
                b"top".to_vec(),
                b"person".to_vec(),
                b"organizationalPerson".to_vec(),
                b"inetOrgPerson".to_vec()
            ]
        );
        assert_eq!(
            OPENLDAP.user_dn("sam.hill", "Hill, Sam", "ou=S,dc=x"),
            "uid=sam.hill,ou=S,dc=x"
        );
        assert!(OPENLDAP.rdn_is_login() && !ACTIVE_DIRECTORY.rdn_is_login());
    }

    /// Never plaintext: the add carries `{SSHA}` of the password, which
    /// verifies against it, and a fresh salt each time.
    #[test]
    fn an_openldap_password_is_salted_sha_never_plaintext() {
        let salt = password_salt();
        let attrs = OPENLDAP.user_add_attributes(&attrs_for("Jo", true), "Lee2011!", &salt);
        let (_, pwd) = attrs.iter().find(|(n, _)| *n == "userPassword").unwrap();
        let stored = String::from_utf8(pwd[0].clone()).unwrap();
        assert!(stored.starts_with("{SSHA}"), "{stored}");
        assert!(!stored.contains("Lee2011!"));
        assert!(ssha_matches(&stored, "Lee2011!"));
        assert!(!ssha_matches(&stored, "Lee2011"));
        assert_ne!(
            ssha("Lee2011!", &password_salt()),
            ssha("Lee2011!", &password_salt()),
            "salted"
        );
        assert!(
            !ssha_matches("Lee2011!", "Lee2011!"),
            "plaintext is not a hash"
        );
        assert!(!ssha_matches("{SSHA}AAAA", "x"), "too short to hold a salt");
    }

    /// A known vector: what `slappasswd -h {SSHA} -s secret` produces for
    /// the salt "salt" (SHA-1("secretsalt") || "salt", base64).
    #[test]
    fn ssha_matches_openldaps_encoding() {
        assert_eq!(
            ssha("secret", b"salt"),
            "{SSHA}gVK8WC9YyFT1gMsQHTGCgT3sSv5zYWx0"
        );
        assert!(ssha_matches(
            "{SSHA}gVK8WC9YyFT1gMsQHTGCgT3sSv5zYWx0",
            "secret"
        ));
    }

    /// ppolicy's permanent lock to disable, the attribute removed to enable.
    #[test]
    fn openldap_locks_with_pwd_account_locked_time() {
        assert_eq!(
            OPENLDAP.lock_mods(),
            vec![(
                "pwdAccountLockedTime".to_string(),
                strings(&["000001010000Z"])
            )]
        );
        assert_eq!(
            OPENLDAP.unlock_mods(),
            vec![("pwdAccountLockedTime".to_string(), vec![])]
        );
        assert!(OPENLDAP.is_locked(Some("000001010000Z")));
        assert!(OPENLDAP.is_locked(Some("20261201120000Z")), "a lockout too");
        assert!(!OPENLDAP.is_locked(None));
    }

    #[test]
    fn an_openldap_group_is_a_group_of_names_created_with_its_first_member() {
        assert!(OPENLDAP.group_requires_member());
        assert_eq!(OPENLDAP.group_filter(), "(objectClass=groupOfNames)");
        assert_eq!(
            OPENLDAP.group_add_attributes("Students", Some("uid=alee,ou=S,dc=x")),
            vec![
                ("objectClass".to_string(), strings(&["top", "groupOfNames"])),
                ("cn".to_string(), strings(&["Students"])),
                ("member".to_string(), strings(&["uid=alee,ou=S,dc=x"])),
            ]
        );
        assert_eq!(
            OPENLDAP.attribute_mods(&roster_user(None)),
            vec![
                ("displayName".to_string(), strings(&["Ann Lee"])),
                ("cn".to_string(), strings(&["Ann Lee"])),
                ("givenName".to_string(), strings(&["Ann"])),
                ("sn".to_string(), strings(&["Lee"])),
                ("mail".to_string(), vec![]),
            ]
        );
    }

    #[test]
    fn the_login_search_escapes_its_value() {
        assert_eq!(OPENLDAP.login_filter("alee"), "(uid=alee)");
        assert_eq!(OPENLDAP.login_filter("a*(b)\\"), "(uid=a\\2a\\28b\\29\\5c)");
    }

    /// The up-front check: the lock attribute must be in the schema, the
    /// ppolicy module running, and a lockout policy visible. Each missing
    /// piece is named.
    #[test]
    fn the_lock_schema_check_needs_the_attribute_the_module_and_a_lockout_policy() {
        let ready = LockSupport {
            attribute_types: vec![
                "( 2.5.4.3 NAME ( 'cn' 'commonName' ) SUP name )".to_string(),
                "( 1.3.6.1.4.1.42.2.27.8.1.17 NAME 'pwdAccountLockedTime' DESC 'x' \
                 EQUALITY generalizedTimeMatch USAGE directoryOperation )"
                    .to_string(),
            ],
            supported_controls: vec![PPOLICY_CONTROL_OID.to_string()],
            lockout_policies: 1,
        };
        assert_eq!(OPENLDAP.lock_schema_problem(&ready), None);

        let no_attribute = LockSupport {
            attribute_types: vec!["( 2.5.4.3 NAME 'cn' )".to_string()],
            ..ready.clone()
        };
        let missing = OPENLDAP.lock_schema_problem(&no_attribute).unwrap();
        assert!(missing.contains("ppolicy") && missing.contains("pwdAccountLockedTime"));

        let no_module = LockSupport {
            supported_controls: vec![],
            ..ready.clone()
        };
        let not_running = OPENLDAP.lock_schema_problem(&no_module).unwrap();
        assert!(not_running.contains("module"), "{not_running}");

        let no_policy = LockSupport {
            lockout_policies: 0,
            ..ready
        };
        let unenforced = OPENLDAP.lock_schema_problem(&no_policy).unwrap();
        assert!(unenforced.contains("pwdLockout: TRUE"), "{unenforced}");
        assert!(LOCKOUT_POLICY_FILTER.contains("(pwdLockout=TRUE)"));
    }

    #[test]
    fn schema_names_are_read_in_both_forms_and_any_case() {
        let defs = vec![
            "( 1.1 NAME 'pwdAccountLockedTime' )".to_string(),
            "( 1.2 NAME ( 'a' 'bLong' ) )".to_string(),
        ];
        assert!(schema_defines(&defs, "pwdaccountlockedtime"));
        assert!(schema_defines(&defs, "blong"));
        assert!(schema_defines(&defs, "a"));
        assert!(!schema_defines(&defs, "pwdAccountLocked"));
        assert!(!schema_defines(&["( 1.3 SUP top )".to_string()], "top"));
    }

    // --- Conformance --------------------------------------------------------

    /// The per-flavour tables agree with AdAccountLifecycle (schema, lock,
    /// groups) and AdUsernameAllocation (naming).
    #[test]
    fn conforms_to_tla_directory_flavours() {
        use chalk_formal::Value;
        let tuple = |items: &[&str]| Value::Tuple(items.iter().map(|&i| i.into()).collect());
        let all = DirectoryKind::ALL;
        let name = |k: &DirectoryKind| k.as_str();
        let f = |k: &DirectoryKind| DirectoryFlavor::of(*k);

        let spec = chalk_formal::Spec::load("AdAccountLifecycle");
        spec.assert_strings("Directories", all.map(|k| k.as_str()));
        spec.assert_mapping("UserClasses", all, name, |k| tuple(f(k).user_classes));
        spec.assert_mapping("PasswordAttr", all, name, |k| f(k).password_attr);
        spec.assert_mapping("LockAttr", all, name, |k| f(k).lock.attr);
        spec.assert_mapping("LockedValue", all, name, |k| f(k).lock.locked);
        spec.assert_mapping("UnlockedValue", all, name, |k| {
            f(k).lock.unlocked.unwrap_or("")
        });
        spec.assert_mapping("VerifiesLockSchema", all, name, |k| {
            f(k).verifies_lock_schema
        });
        spec.assert_mapping("GroupClasses", all, name, |k| tuple(f(k).group_classes));
        spec.assert_mapping("MemberAttr", all, name, |k| f(k).member_attr);
        spec.assert_strings("ClassesRequiringMember", CLASSES_REQUIRING_MEMBER);

        let names = chalk_formal::Spec::load("AdUsernameAllocation");
        names.assert_mapping("LoginAttr", all, name, |k| f(k).login_attr);
        names.assert_mapping("RdnAttr", all, name, |k| f(k).rdn_attr);
        names.assert_mapping("ServerRefusesTakenLogin", all, name, |k| {
            f(k).server_refuses_taken_login
        });
        names.assert_mapping("SearchesLoginFirst", all, name, |k| {
            f(k).searches_login_first
        });
        for k in all {
            assert_eq!(f(&k).kind, k);
        }
    }
}
