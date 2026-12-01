//! Per-person console accounts and the resolved session actor (migration 027).
//!
//! The console used to authenticate one shared district password, so every
//! action was attributed to the constant string `"console:admin"` and no one
//! could tell which technician did what. A [`ConsoleUser`] is a real person
//! with a login, a role, and a name that reaches the audit log and ticket
//! threads.
//!
//! This namespace is deliberately **separate from the SIS roster** (`users`):
//! IT technicians are frequently not in the SIS, so console identity cannot
//! depend on it. Resolves ARCHITECTURE §12's technician-identity question.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::str_enum::str_enum;

str_enum! {
    /// What a console account may do. Ordered least-to-most privileged by the
    /// [`ConsoleRole::rank`] helper, not by declaration order.
    pub enum ConsoleRole {
        /// Full access, including managing other console accounts.
        Admin => "admin",
        /// Works tickets and devices; cannot manage console accounts.
        #[default]
        Technician => "technician",
        /// Sees everything, changes nothing.
        ReadOnly => "read_only",
    }
    with_default
}

impl ConsoleRole {
    /// Higher rank = more privilege. Used so a check reads "at least
    /// technician" rather than enumerating roles.
    pub fn rank(&self) -> u8 {
        match self {
            ConsoleRole::ReadOnly => 0,
            ConsoleRole::Technician => 1,
            ConsoleRole::Admin => 2,
        }
    }

    /// May this role change state (create/edit/delete anything)? `read_only`
    /// is the only role that cannot.
    pub fn can_write(&self) -> bool {
        self.rank() >= ConsoleRole::Technician.rank()
    }

    /// May this role manage other console accounts? Admins only.
    pub fn can_manage_console_users(&self) -> bool {
        matches!(self, ConsoleRole::Admin)
    }

    /// Decode a stored role, failing closed: a value this build cannot read
    /// is the least privileged role, never the most. Shared by both database
    /// drivers and by session decoding so the rule exists once.
    pub fn from_stored(s: &str) -> Self {
        ConsoleRole::parse(s).unwrap_or(ConsoleRole::ReadOnly)
    }
}

str_enum! {
    /// Whether an account may sign in at all.
    pub enum ConsoleUserStatus {
        #[default]
        Active => "active",
        Disabled => "disabled",
    }
    with_default
}

impl ConsoleUserStatus {
    /// Decode a stored status, failing closed: an unreadable value cannot
    /// sign in. (Both drivers used to read it as `Active`.)
    pub fn from_stored(s: &str) -> Self {
        ConsoleUserStatus::parse(s).unwrap_or(ConsoleUserStatus::Disabled)
    }

    /// The status a toggle moves to. The only two transitions there are.
    pub fn toggled(self) -> Self {
        match self {
            ConsoleUserStatus::Active => ConsoleUserStatus::Disabled,
            ConsoleUserStatus::Disabled => ConsoleUserStatus::Active,
        }
    }

    /// May an account in this status sign in and keep using a session?
    pub fn may_sign_in(self) -> bool {
        matches!(self, ConsoleUserStatus::Active)
    }
}

/// The stored form of a console-account email: trimmed and lowercased (the
/// unique index is a plain one, so every lookup and insert must fold case
/// the same way), or an error when it is not plausibly an address.
pub fn normalize_console_email(raw: &str) -> Result<String, String> {
    let email = raw.trim().to_ascii_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err("Enter a valid email address.".to_string());
    }
    Ok(email)
}

/// Shortest password a console account may be given, in characters. One
/// rule for the console form and the `chalk console-users add` bootstrap,
/// which used to accept any non-empty password.
pub const MIN_CONSOLE_PASSWORD_CHARS: usize = 8;

/// Validate a new console-account password against [`MIN_CONSOLE_PASSWORD_CHARS`].
/// Counted in characters, not bytes, so a multi-byte password is not
/// credited with length it does not have.
pub fn validate_console_password(password: &str) -> Result<(), String> {
    if password.chars().count() < MIN_CONSOLE_PASSWORD_CHARS {
        return Err(format!(
            "The password must be at least {MIN_CONSOLE_PASSWORD_CHARS} characters."
        ));
    }
    Ok(())
}

str_enum! {
    /// Where an account's two-factor enrollment stands. Derived from the
    /// stored fields by [`TotpState::of`], never stored itself.
    pub enum TotpState {
        /// No secret: sign-in takes a password alone.
        Off => "off",
        /// A secret was minted but no code has proven it yet: not enforced,
        /// so a half-finished setup cannot lock anyone out.
        Pending => "pending",
        /// Proven by a code: every sign-in demands a second factor.
        On => "on",
    }
}

impl TotpState {
    pub fn of(user: &ConsoleUser) -> Self {
        match (&user.totp_secret, user.totp_confirmed) {
            (None, _) => TotpState::Off,
            (Some(_), false) => TotpState::Pending,
            (Some(_), true) => TotpState::On,
        }
    }

    /// The moves the security page makes: start (or restart) enrollment,
    /// confirm it with a code, turn it off with a code. Notably absent:
    /// `On -> Pending`. Restarting a confirmed enrollment is turning 2FA
    /// off without a code (formal/tla/ConsoleSession.tla `Transitions`).
    pub fn can_become(self, to: TotpState) -> bool {
        use TotpState::{Off, On, Pending};
        matches!(
            (self, to),
            (Off, Pending) | (Pending, Pending) | (Pending, On) | (On, Off) | (Pending, Off)
        )
    }

    /// Does sign-in demand a second factor in this state?
    pub fn gates_login(self) -> bool {
        matches!(self, TotpState::On)
    }
}

/// A person who signs in to the console.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleUser {
    pub id: String,
    /// Stored already lowercased; callers fold case before lookup and insert.
    pub email: String,
    pub display_name: String,
    /// `None` means the account cannot sign in with a password (e.g. a
    /// magic-link-only technician) — not an empty password.
    pub password_hash: Option<String>,
    pub role: ConsoleRole,
    pub status: ConsoleUserStatus,
    /// Base32 TOTP secret. Present from enrollment start; only enforced once
    /// [`totp_confirmed`](Self::totp_confirmed) is set by a correct code.
    pub totp_secret: Option<String>,
    pub totp_confirmed: bool,
    /// JSON array of SHA-256 hex digests of unused one-time recovery codes.
    pub totp_recovery: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl ConsoleUser {
    pub fn is_active(&self) -> bool {
        self.status.may_sign_in()
    }
}

/// `Actor::id` prefix of a roster Administrator signed in by magic link.
pub const ROSTER_ACTOR_PREFIX: &str = "roster:";

/// The identity attached to a live session, resolved for attribution.
///
/// Every console-originated audit event and ticket comment reads its actor from
/// here. A shared-password login has no `ConsoleUser`, so it resolves to
/// [`Actor::shared_admin`] — the honest "we do not know who, but they held the
/// district password" fallback, which keeps self-host working unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    /// Stable machine id for the audit `actor` column, e.g.
    /// `"console_user:<id>"`, `"roster:<sourced_id>"`, or `"console:admin"`.
    pub id: String,
    /// Human name shown in threads and the log.
    pub label: String,
    pub role: ConsoleRole,
}

impl Actor {
    /// The anonymous shared-password administrator. Unchanged behavior for a
    /// self-host that never creates console users.
    pub fn shared_admin() -> Self {
        Self {
            id: "console:admin".to_string(),
            label: "Administrator".to_string(),
            role: ConsoleRole::Admin,
        }
    }

    /// The actor for a signed-in console user.
    pub fn from_console_user(user: &ConsoleUser) -> Self {
        Self {
            id: format!("console_user:{}", user.id),
            label: user.display_name.clone(),
            role: user.role,
        }
    }

    /// The actor for a roster Administrator signed in by magic link.
    ///
    /// The roster id is stamped on the session so every request re-checks
    /// that the SIS still lists them as an active Administrator. Magic-link
    /// sessions used to carry no identity at all (the anonymous shared
    /// administrator), so an administrator removed or demoted in the SIS kept
    /// console access until their 24-hour session ran out.
    pub fn from_roster_admin(sourced_id: &str, label: &str) -> Self {
        Self {
            id: format!("{ROSTER_ACTOR_PREFIX}{sourced_id}"),
            label: label.to_string(),
            role: ConsoleRole::Admin,
        }
    }

    /// The roster sourcedId when this actor signed in by magic link.
    pub fn roster_user_id(&self) -> Option<&str> {
        self.id.strip_prefix(ROSTER_ACTOR_PREFIX)
    }

    /// The bare console_user id when this actor is a real signed-in technician,
    /// or `None` for the shared-password administrator (who has no account to
    /// claim a ticket under). Lets "Claim" self-assign to the person acting.
    pub fn console_user_id(&self) -> Option<&str> {
        self.id.strip_prefix("console_user:")
    }

    /// The string written to an append-only audit `actor` column.
    ///
    /// The shared administrator keeps its historic `"console:admin"` id so old
    /// and new rows agree and the display layer's existing mapping still fires.
    /// A real person is recorded by name, which is what a district reading "who
    /// changed this" actually wants — and, being append-only, it correctly
    /// preserves the name as it was at the time of the action.
    pub fn audit_actor(&self) -> String {
        if self.id == "console:admin" {
            "console:admin".to_string()
        } else {
            self.label.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ConsoleUserLifecycle's literal facts are the code's.
    #[test]
    fn conforms_to_tla_console_user_lifecycle() {
        let spec = chalk_formal::Spec::load("ConsoleUserLifecycle");
        spec.assert_strings("Roles", ConsoleRole::ALL.iter().map(|r| r.as_str()));
        spec.assert_mapping(
            "RoleRank",
            ConsoleRole::ALL.iter().copied(),
            |r| r.as_str(),
            |r| i64::from(r.rank()),
        );
        spec.assert_predicate(
            "WriteRoles",
            ConsoleRole::ALL.iter().copied(),
            |r| r.as_str(),
            |r| r.can_write(),
        );
        spec.assert_predicate(
            "ManageRoles",
            ConsoleRole::ALL.iter().copied(),
            |r| r.as_str(),
            |r| r.can_manage_console_users(),
        );
        spec.assert_strings(
            "Statuses",
            ConsoleUserStatus::ALL.iter().map(|s| s.as_str()),
        );
        spec.assert_relation(
            "StatusTransitions",
            ConsoleUserStatus::ALL.iter().copied(),
            |s| s.as_str(),
            |from, to| from.toggled() == *to,
        );
        spec.assert_predicate(
            "SignInStatuses",
            ConsoleUserStatus::ALL.iter().copied(),
            |s| s.as_str(),
            |s| s.may_sign_in(),
        );
        spec.assert_value("FallbackRole", ConsoleRole::from_stored("root").as_str());
        spec.assert_value(
            "FallbackStatus",
            ConsoleUserStatus::from_stored("suspended").as_str(),
        );
        spec.assert_int("MinPasswordChars", MIN_CONSOLE_PASSWORD_CHARS as i64);
    }

    /// Regression: both drivers decoded an unknown status as `Active` and an
    /// unknown role as `Technician`, so a hand-edited or future value could
    /// sign in. They fail closed now.
    #[test]
    fn unreadable_stored_values_fail_closed() {
        assert_eq!(
            ConsoleUserStatus::from_stored("suspended"),
            ConsoleUserStatus::Disabled
        );
        assert_eq!(
            ConsoleUserStatus::from_stored("active"),
            ConsoleUserStatus::Active
        );
        assert_eq!(ConsoleRole::from_stored("superuser"), ConsoleRole::ReadOnly);
        assert_eq!(ConsoleRole::from_stored("admin"), ConsoleRole::Admin);
    }

    /// Regression: the CLI bootstrap accepted any non-empty password, and the
    /// console counted bytes, crediting multi-byte passwords with length
    /// they do not have.
    #[test]
    fn the_password_rule_counts_characters() {
        assert!(validate_console_password("1234567").is_err());
        assert!(validate_console_password("12345678").is_ok());
        // Seven characters, fourteen bytes.
        assert!(validate_console_password("ééééééé").is_err());
    }

    #[test]
    fn emails_are_folded_and_checked_once() {
        assert_eq!(
            normalize_console_email("  Tech@District.ORG ").unwrap(),
            "tech@district.org"
        );
        assert!(normalize_console_email("").is_err());
        assert!(normalize_console_email("not-an-address").is_err());
    }

    #[test]
    fn totp_state_is_derived_from_the_fields() {
        let mut u = ConsoleUser {
            id: "u".into(),
            email: "u@d.test".into(),
            display_name: "U".into(),
            password_hash: None,
            role: ConsoleRole::Technician,
            status: ConsoleUserStatus::Active,
            totp_secret: None,
            totp_confirmed: false,
            totp_recovery: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        assert_eq!(TotpState::of(&u), TotpState::Off);
        // Confirmed without a secret cannot gate: there is nothing to verify.
        u.totp_confirmed = true;
        assert_eq!(TotpState::of(&u), TotpState::Off);
        u.totp_secret = Some("ABC".into());
        assert_eq!(TotpState::of(&u), TotpState::On);
        u.totp_confirmed = false;
        assert_eq!(TotpState::of(&u), TotpState::Pending);
        assert!(!TotpState::On.can_become(TotpState::Pending));
    }

    #[test]
    fn role_privilege_is_ordered_by_rank_not_declaration() {
        assert!(ConsoleRole::Admin.rank() > ConsoleRole::Technician.rank());
        assert!(ConsoleRole::Technician.rank() > ConsoleRole::ReadOnly.rank());
    }

    #[test]
    fn read_only_cannot_write_others_can() {
        assert!(!ConsoleRole::ReadOnly.can_write());
        assert!(ConsoleRole::Technician.can_write());
        assert!(ConsoleRole::Admin.can_write());
    }

    #[test]
    fn only_a_real_technician_can_claim() {
        let user = ConsoleUser {
            id: "u-ana".into(),
            email: "ana@d.test".into(),
            display_name: "Ana".into(),
            password_hash: None,
            role: ConsoleRole::Technician,
            status: ConsoleUserStatus::Active,
            totp_secret: None,
            totp_confirmed: false,
            totp_recovery: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        assert_eq!(
            Actor::from_console_user(&user).console_user_id(),
            Some("u-ana")
        );
        assert_eq!(Actor::shared_admin().console_user_id(), None);
    }

    #[test]
    fn only_admin_manages_console_users() {
        assert!(ConsoleRole::Admin.can_manage_console_users());
        assert!(!ConsoleRole::Technician.can_manage_console_users());
        assert!(!ConsoleRole::ReadOnly.can_manage_console_users());
    }

    #[test]
    fn the_shared_admin_actor_is_the_documented_fallback() {
        let a = Actor::shared_admin();
        assert_eq!(a.id, "console:admin");
        assert_eq!(a.role, ConsoleRole::Admin);
    }

    #[test]
    fn a_console_user_actor_is_namespaced_and_named() {
        let user = ConsoleUser {
            id: "u-1".into(),
            email: "ravi@district.org".into(),
            display_name: "Ravi Patel".into(),
            password_hash: None,
            role: ConsoleRole::Technician,
            status: ConsoleUserStatus::Active,
            totp_secret: None,
            totp_confirmed: false,
            totp_recovery: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let a = Actor::from_console_user(&user);
        assert_eq!(a.id, "console_user:u-1");
        assert_eq!(a.label, "Ravi Patel");
        assert_eq!(a.role, ConsoleRole::Technician);
    }
}
