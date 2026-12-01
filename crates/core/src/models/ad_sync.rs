//! Active Directory sync models for user provisioning tracking.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// How long a sync run may stay `running` before the next claim treats it as
/// abandoned (its process died, or its final write failed) and marks it
/// failed. Shared by the AD and Entra syncs; a real run of even a large
/// district takes minutes, so a run this old is not coming back.
pub const DIRECTORY_SYNC_STALE_AFTER_HOURS: i64 = 6;

/// The `error_details` a claim writes on a run it marks failed as abandoned.
pub const ABANDONED_RUN_DETAILS: &str =
    "abandoned: the run stopped reporting (its process exited or its final write failed)";

/// Which directory server the AD sync provisions: `[ad_sync] directory`.
///
/// Active Directory is the default, so a config without the key behaves
/// exactly as before it existed. OpenLDAP has none of AD's account schema
/// (`user`, `sAMAccountName`, `userAccountControl`, `unicodePwd`, `group`),
/// so it gets its own; `chalk_ad_sync::flavor::DirectoryFlavor` holds both.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DirectoryKind {
    #[default]
    #[serde(rename = "active_directory")]
    ActiveDirectory,
    /// A stock OpenLDAP with the ppolicy and refint overlays. `open_ldap` is
    /// how the older `[ad_sync.options] schema` key spelled it.
    #[serde(rename = "openldap", alias = "open_ldap")]
    OpenLdap,
}

impl DirectoryKind {
    pub const ALL: [DirectoryKind; 2] = [DirectoryKind::ActiveDirectory, DirectoryKind::OpenLdap];

    /// The config value, which is also the spec's name for the flavour.
    pub fn as_str(&self) -> &'static str {
        match self {
            DirectoryKind::ActiveDirectory => "active_directory",
            DirectoryKind::OpenLdap => "openldap",
        }
    }
}

/// Status of a user's AD sync state.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AdSyncStatus {
    Pending,
    Synced,
    Error,
    Disabled,
}

impl AdSyncStatus {
    pub const ALL: [AdSyncStatus; 4] = [
        AdSyncStatus::Pending,
        AdSyncStatus::Synced,
        AdSyncStatus::Error,
        AdSyncStatus::Disabled,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            AdSyncStatus::Pending => "pending",
            AdSyncStatus::Synced => "synced",
            AdSyncStatus::Error => "error",
            AdSyncStatus::Disabled => "disabled",
        }
    }

    /// Parse a stored status. An unknown value means nothing has been
    /// proven done, so it reads as `Pending`.
    pub fn parse(s: &str) -> Self {
        match s {
            "synced" => AdSyncStatus::Synced,
            "error" => AdSyncStatus::Error,
            "disabled" => AdSyncStatus::Disabled,
            _ => AdSyncStatus::Pending,
        }
    }

    /// The statuses the AD engine itself writes. `Pending` and `Error` exist
    /// for parity with the Entra sync; an AD user whose plan failed keeps its
    /// previous state (and old field hash), which is what makes the next run
    /// retry it.
    pub fn is_written_by_ad_engine(&self) -> bool {
        matches!(self, AdSyncStatus::Synced | AdSyncStatus::Disabled)
    }
}

/// Per-user AD sync state tracking.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AdSyncUserState {
    pub user_sourced_id: String,
    pub ad_dn: String,
    pub ad_sam_account_name: String,
    pub ad_upn: Option<String>,
    pub ad_ou: String,
    pub field_hash: String,
    pub sync_status: AdSyncStatus,
    pub initial_password: Option<String>,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Status of an AD Sync run.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AdSyncRunStatus {
    Running,
    Completed,
    Failed,
}

impl AdSyncRunStatus {
    pub const ALL: [AdSyncRunStatus; 3] = [
        AdSyncRunStatus::Running,
        AdSyncRunStatus::Completed,
        AdSyncRunStatus::Failed,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            AdSyncRunStatus::Running => "running",
            AdSyncRunStatus::Completed => "completed",
            AdSyncRunStatus::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "completed" => AdSyncRunStatus::Completed,
            "failed" => AdSyncRunStatus::Failed,
            _ => AdSyncRunStatus::Running,
        }
    }

    /// A run only ever finishes, once: `running` becomes `completed` or
    /// `failed`, and a finished run never changes again.
    pub fn can_transition_to(&self, to: AdSyncRunStatus) -> bool {
        matches!(
            (self, to),
            (
                AdSyncRunStatus::Running,
                AdSyncRunStatus::Completed | AdSyncRunStatus::Failed
            )
        )
    }

    pub fn is_terminal(&self) -> bool {
        !matches!(self, AdSyncRunStatus::Running)
    }
}

/// An AD Sync run record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AdSyncRun {
    pub id: String,
    pub started_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub status: AdSyncRunStatus,
    pub users_created: i64,
    pub users_updated: i64,
    pub users_disabled: i64,
    pub users_skipped: i64,
    pub groups_created: i64,
    pub groups_updated: i64,
    pub errors: i64,
    pub error_details: Option<String>,
    pub dry_run: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn ad_sync_status_serialization() {
        assert_eq!(
            serde_json::to_string(&AdSyncStatus::Pending).unwrap(),
            "\"pending\""
        );
        assert_eq!(
            serde_json::to_string(&AdSyncStatus::Synced).unwrap(),
            "\"synced\""
        );
        assert_eq!(
            serde_json::to_string(&AdSyncStatus::Error).unwrap(),
            "\"error\""
        );
        assert_eq!(
            serde_json::to_string(&AdSyncStatus::Disabled).unwrap(),
            "\"disabled\""
        );
    }

    #[test]
    fn ad_sync_run_status_serialization() {
        assert_eq!(
            serde_json::to_string(&AdSyncRunStatus::Running).unwrap(),
            "\"running\""
        );
        assert_eq!(
            serde_json::to_string(&AdSyncRunStatus::Completed).unwrap(),
            "\"completed\""
        );
        assert_eq!(
            serde_json::to_string(&AdSyncRunStatus::Failed).unwrap(),
            "\"failed\""
        );
    }

    #[test]
    fn ad_sync_user_state_round_trip() {
        let state = AdSyncUserState {
            user_sourced_id: "user-001".to_string(),
            ad_dn: "CN=John Doe,OU=Students,DC=example,DC=com".to_string(),
            ad_sam_account_name: "jdoe".to_string(),
            ad_upn: Some("jdoe@example.com".to_string()),
            ad_ou: "OU=Students,DC=example,DC=com".to_string(),
            field_hash: "abc123def456".to_string(),
            sync_status: AdSyncStatus::Synced,
            initial_password: None,
            last_synced_at: Some(Utc.with_ymd_and_hms(2025, 6, 1, 12, 0, 0).unwrap()),
            created_at: Utc.with_ymd_and_hms(2025, 5, 1, 12, 0, 0).unwrap(),
            updated_at: Utc.with_ymd_and_hms(2025, 6, 1, 12, 0, 0).unwrap(),
        };
        let json = serde_json::to_string(&state).unwrap();
        let back: AdSyncUserState = serde_json::from_str(&json).unwrap();
        assert_eq!(back, state);
    }

    #[test]
    fn ad_sync_run_round_trip() {
        let run = AdSyncRun {
            id: "run-001".to_string(),
            started_at: Utc.with_ymd_and_hms(2025, 6, 1, 2, 0, 0).unwrap(),
            completed_at: Some(Utc.with_ymd_and_hms(2025, 6, 1, 2, 5, 0).unwrap()),
            status: AdSyncRunStatus::Completed,
            users_created: 50,
            users_updated: 10,
            users_disabled: 3,
            users_skipped: 5,
            groups_created: 2,
            groups_updated: 1,
            errors: 0,
            error_details: None,
            dry_run: false,
        };
        let json = serde_json::to_string(&run).unwrap();
        let back: AdSyncRun = serde_json::from_str(&json).unwrap();
        assert_eq!(back, run);
    }

    #[test]
    fn statuses_round_trip_and_unknowns_default_safely() {
        for s in AdSyncStatus::ALL {
            assert_eq!(AdSyncStatus::parse(s.as_str()), s);
            assert_eq!(
                serde_json::to_string(&s).unwrap(),
                format!("\"{}\"", s.as_str()),
                "the DB string and the JSON string are the same word"
            );
        }
        assert_eq!(AdSyncStatus::parse("garbage"), AdSyncStatus::Pending);
        for s in AdSyncRunStatus::ALL {
            assert_eq!(AdSyncRunStatus::parse(s.as_str()), s);
        }
        assert_eq!(AdSyncRunStatus::parse("garbage"), AdSyncRunStatus::Running);
    }

    /// The config value is the spec's name; `open_ldap` (the older
    /// `options.schema` spelling) still reads, and anything else is refused.
    #[test]
    fn directory_kinds_round_trip_and_accept_the_old_spelling() {
        for k in DirectoryKind::ALL {
            let json = serde_json::to_string(&k).unwrap();
            assert_eq!(json, format!("\"{}\"", k.as_str()));
            assert_eq!(serde_json::from_str::<DirectoryKind>(&json).unwrap(), k);
        }
        assert_eq!(
            serde_json::from_str::<DirectoryKind>("\"open_ldap\"").unwrap(),
            DirectoryKind::OpenLdap
        );
        assert!(serde_json::from_str::<DirectoryKind>("\"ldap\"").is_err());
        assert_eq!(DirectoryKind::default(), DirectoryKind::ActiveDirectory);
    }

    #[test]
    fn a_finished_run_never_changes() {
        for from in AdSyncRunStatus::ALL {
            for to in AdSyncRunStatus::ALL {
                if from.is_terminal() {
                    assert!(!from.can_transition_to(to), "{from:?} -> {to:?}");
                }
            }
            assert!(!from.can_transition_to(AdSyncRunStatus::Running));
        }
    }

    /// The run-row machine and the per-user statuses agree with the specs
    /// that model them (DirectorySyncRun, AdAccountLifecycle).
    #[test]
    fn conforms_to_tla_directory_sync_run_and_ad_account_lifecycle() {
        let run = chalk_formal::Spec::load("DirectorySyncRun");
        run.assert_strings("RunStatuses", AdSyncRunStatus::ALL.map(|s| s.as_str()));
        run.assert_predicate(
            "TerminalRunStatuses",
            AdSyncRunStatus::ALL,
            |s| s.as_str(),
            |s| s.is_terminal(),
        );
        run.assert_relation(
            "RunTransitions",
            AdSyncRunStatus::ALL,
            |s| s.as_str(),
            |a, b| a.can_transition_to(*b),
        );
        run.assert_int("StaleAfterHours", DIRECTORY_SYNC_STALE_AFTER_HOURS);

        let lifecycle = chalk_formal::Spec::load("AdAccountLifecycle");
        lifecycle.assert_strings("Directories", DirectoryKind::ALL.map(|k| k.as_str()));
        lifecycle.assert_strings("UserStatuses", AdSyncStatus::ALL.map(|s| s.as_str()));
        lifecycle.assert_predicate(
            "WrittenStatuses",
            AdSyncStatus::ALL,
            |s| s.as_str(),
            |s| s.is_written_by_ad_engine(),
        );
    }

    #[test]
    fn ad_sync_run_with_errors() {
        let run = AdSyncRun {
            id: "run-002".to_string(),
            started_at: Utc.with_ymd_and_hms(2025, 6, 1, 2, 0, 0).unwrap(),
            completed_at: Some(Utc.with_ymd_and_hms(2025, 6, 1, 2, 1, 0).unwrap()),
            status: AdSyncRunStatus::Failed,
            users_created: 5,
            users_updated: 0,
            users_disabled: 0,
            users_skipped: 0,
            groups_created: 0,
            groups_updated: 0,
            errors: 2,
            error_details: Some("LDAP connection timeout".to_string()),
            dry_run: false,
        };
        assert_eq!(run.status, AdSyncRunStatus::Failed);
        assert!(run.error_details.is_some());
    }
}
