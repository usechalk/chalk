//! Google Workspace user-sync records: per-user state, run rows, and the
//! `adopt_existing` setting. `formal/tla/GoogleUserSync.tla` models the
//! per-user statuses and adoption modes; `GoogleSyncRunGuard.tla` the runs.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Status of a user's Google Workspace sync state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GoogleSyncStatus {
    Pending,
    Synced,
    Error,
    Suspended,
    /// The address Chalk planned for this user is held in Google by an
    /// account it may not adopt. Chalk holds no account for the user;
    /// `status_reason` says why, and the next run tries again.
    Conflict,
}

impl GoogleSyncStatus {
    pub const ALL: [GoogleSyncStatus; 5] = [
        Self::Pending,
        Self::Synced,
        Self::Error,
        Self::Suspended,
        Self::Conflict,
    ];

    /// The stored (and serialized) form.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Synced => "synced",
            Self::Error => "error",
            Self::Suspended => "suspended",
            Self::Conflict => "conflict",
        }
    }

    /// The form shown to an operator.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Synced => "Synced",
            Self::Error => "Error",
            Self::Suspended => "Suspended",
            Self::Conflict => "Conflict",
        }
    }

    /// Read a stored value. An unrecognised string reads as `Pending`, the
    /// state that makes the next sync re-examine the user rather than trust
    /// a value it cannot interpret.
    pub fn from_db(s: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|v| v.as_str() == s)
            .unwrap_or(Self::Pending)
    }
}

/// Per-user Google Workspace sync state tracking.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GoogleSyncUserState {
    pub user_sourced_id: String,
    pub google_id: Option<String>,
    /// The account's address, or for a conflict the address Chalk planned
    /// (kept so the retry uses the same one and no one else is given it).
    pub google_email: Option<String>,
    pub google_ou: Option<String>,
    pub field_hash: String,
    pub sync_status: GoogleSyncStatus,
    /// Why the status is what it is, for an operator: set for a conflict,
    /// `None` otherwise.
    #[serde(default)]
    pub status_reason: Option<String>,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// `[google_sync] adopt_existing`: which Google accounts that already hold
/// a planned address a sync may take over instead of recording a conflict.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AdoptExisting {
    /// Only an account carrying Chalk's identity marker for this roster
    /// user: one Chalk created itself whose local record was lost.
    #[default]
    Marker,
    /// Also an account whose primary address is the planned one and that
    /// carries no marker (made before Chalk); Chalk then writes its marker.
    Email,
}

impl AdoptExisting {
    pub const ALL: [AdoptExisting; 2] = [Self::Marker, Self::Email];

    /// The configured (and serialized) form.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Marker => "marker",
            Self::Email => "email",
        }
    }
}

/// A Google Workspace sync run record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GoogleSyncRun {
    pub id: i64,
    pub started_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub status: GoogleSyncRunStatus,
    pub users_created: i64,
    pub users_updated: i64,
    pub users_suspended: i64,
    pub ous_created: i64,
    pub dry_run: bool,
    pub error_message: Option<String>,
}

/// Status of a Google Sync run.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GoogleSyncRunStatus {
    Running,
    Completed,
    Failed,
}

impl GoogleSyncRunStatus {
    pub const ALL: [GoogleSyncRunStatus; 3] = [Self::Running, Self::Completed, Self::Failed];

    /// The stored (and serialized) form.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }

    /// Read a stored value; an unrecognised string reads as `Running`.
    pub fn from_db(s: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|v| v.as_str() == s)
            .unwrap_or(Self::Running)
    }

    /// A run only ever leaves `Running`, once, for a terminal status.
    pub fn can_transition_to(&self, to: &GoogleSyncRunStatus) -> bool {
        matches!(
            (self, to),
            (Self::Running, Self::Completed) | (Self::Running, Self::Failed)
        )
    }

    /// True once the run has finished, successfully or not.
    pub fn is_terminal(&self) -> bool {
        !matches!(self, Self::Running)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn google_sync_status_serialization() {
        assert_eq!(
            serde_json::to_string(&GoogleSyncStatus::Pending).unwrap(),
            "\"pending\""
        );
        assert_eq!(
            serde_json::to_string(&GoogleSyncStatus::Synced).unwrap(),
            "\"synced\""
        );
        assert_eq!(
            serde_json::to_string(&GoogleSyncStatus::Error).unwrap(),
            "\"error\""
        );
        assert_eq!(
            serde_json::to_string(&GoogleSyncStatus::Suspended).unwrap(),
            "\"suspended\""
        );
    }

    #[test]
    fn google_sync_run_status_serialization() {
        assert_eq!(
            serde_json::to_string(&GoogleSyncRunStatus::Running).unwrap(),
            "\"running\""
        );
        assert_eq!(
            serde_json::to_string(&GoogleSyncRunStatus::Completed).unwrap(),
            "\"completed\""
        );
        assert_eq!(
            serde_json::to_string(&GoogleSyncRunStatus::Failed).unwrap(),
            "\"failed\""
        );
    }

    #[test]
    fn as_str_matches_serde_and_round_trips_through_from_db() {
        for s in GoogleSyncStatus::ALL {
            assert_eq!(
                serde_json::to_string(&s).unwrap(),
                format!("\"{}\"", s.as_str())
            );
            assert_eq!(GoogleSyncStatus::from_db(s.as_str()), s);
        }
        for s in GoogleSyncRunStatus::ALL {
            assert_eq!(
                serde_json::to_string(&s).unwrap(),
                format!("\"{}\"", s.as_str())
            );
            assert_eq!(GoogleSyncRunStatus::from_db(s.as_str()), s);
        }
        assert_eq!(
            GoogleSyncStatus::from_db("bogus"),
            GoogleSyncStatus::Pending
        );
        assert_eq!(
            GoogleSyncRunStatus::from_db("bogus"),
            GoogleSyncRunStatus::Running
        );
    }

    #[test]
    fn a_finished_run_never_changes_status_again() {
        for from in GoogleSyncRunStatus::ALL {
            for to in GoogleSyncRunStatus::ALL {
                if from.is_terminal() {
                    assert!(!from.can_transition_to(&to), "{from:?} -> {to:?}");
                }
            }
        }
    }

    #[test]
    fn google_sync_user_state_round_trip() {
        let state = GoogleSyncUserState {
            user_sourced_id: "user-001".to_string(),
            google_id: Some("112233".to_string()),
            google_email: Some("jdoe@school.edu".to_string()),
            google_ou: Some("/Students/HS/09".to_string()),
            field_hash: "abc123".to_string(),
            sync_status: GoogleSyncStatus::Synced,
            status_reason: None,
            last_synced_at: Some(Utc.with_ymd_and_hms(2025, 6, 1, 12, 0, 0).unwrap()),
            created_at: Utc.with_ymd_and_hms(2025, 5, 1, 12, 0, 0).unwrap(),
            updated_at: Utc.with_ymd_and_hms(2025, 6, 1, 12, 0, 0).unwrap(),
        };
        let json = serde_json::to_string(&state).unwrap();
        let back: GoogleSyncUserState = serde_json::from_str(&json).unwrap();
        assert_eq!(back, state);
    }

    #[test]
    fn google_sync_run_round_trip() {
        let run = GoogleSyncRun {
            id: 1,
            started_at: Utc.with_ymd_and_hms(2025, 6, 1, 2, 0, 0).unwrap(),
            completed_at: Some(Utc.with_ymd_and_hms(2025, 6, 1, 2, 5, 0).unwrap()),
            status: GoogleSyncRunStatus::Completed,
            users_created: 50,
            users_updated: 10,
            users_suspended: 3,
            ous_created: 5,
            dry_run: false,
            error_message: None,
        };
        let json = serde_json::to_string(&run).unwrap();
        let back: GoogleSyncRun = serde_json::from_str(&json).unwrap();
        assert_eq!(back, run);
    }

    #[test]
    fn google_sync_run_dry_run() {
        let run = GoogleSyncRun {
            id: 2,
            started_at: Utc.with_ymd_and_hms(2025, 6, 1, 2, 0, 0).unwrap(),
            completed_at: Some(Utc.with_ymd_and_hms(2025, 6, 1, 2, 1, 0).unwrap()),
            status: GoogleSyncRunStatus::Completed,
            users_created: 0,
            users_updated: 0,
            users_suspended: 0,
            ous_created: 0,
            dry_run: true,
            error_message: None,
        };
        assert!(run.dry_run);
    }

    #[test]
    fn conforms_to_tla_google_sync_run_guard() {
        let spec = chalk_formal::Spec::load("GoogleSyncRunGuard");
        let all = GoogleSyncRunStatus::ALL;
        spec.assert_strings("RunStatuses", all.iter().map(GoogleSyncRunStatus::as_str));
        spec.assert_predicate(
            "TerminalStatuses",
            all.clone(),
            |s| s.as_str(),
            GoogleSyncRunStatus::is_terminal,
        );
        spec.assert_relation(
            "RunTransitions",
            all,
            |s| s.as_str(),
            |from, to| from.can_transition_to(to),
        );
    }

    #[test]
    fn a_conflict_round_trips_with_its_reason() {
        let mut state: GoogleSyncUserState = serde_json::from_value(serde_json::json!({
            "user_sourced_id": "u1",
            "google_id": null,
            "google_email": "jdoe@school.edu",
            "google_ou": null,
            "field_hash": "h",
            "sync_status": "conflict",
            "last_synced_at": null,
            "created_at": "2025-06-01T12:00:00Z",
            "updated_at": "2025-06-01T12:00:00Z"
        }))
        .unwrap();
        // A record written before the reason existed reads as having none.
        assert_eq!(state.status_reason, None);
        assert_eq!(state.sync_status, GoogleSyncStatus::Conflict);
        state.status_reason = Some("held by another account".into());
        let back: GoogleSyncUserState =
            serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
        assert_eq!(back, state);
    }

    #[test]
    fn every_status_has_a_distinct_label() {
        let labels: std::collections::HashSet<_> = GoogleSyncStatus::ALL
            .iter()
            .map(GoogleSyncStatus::label)
            .collect();
        assert_eq!(labels.len(), GoogleSyncStatus::ALL.len());
        assert_eq!(GoogleSyncStatus::Conflict.label(), "Conflict");
    }

    #[test]
    fn adopt_existing_defaults_to_marker_and_reads_its_names() {
        assert_eq!(AdoptExisting::default(), AdoptExisting::Marker);
        for mode in AdoptExisting::ALL {
            assert_eq!(
                serde_json::to_string(&mode).unwrap(),
                format!("\"{}\"", mode.as_str())
            );
        }
        assert!(serde_json::from_str::<AdoptExisting>("\"emial\"").is_err());
    }

    #[test]
    fn conforms_to_tla_google_user_sync_statuses() {
        let spec = chalk_formal::Spec::load("GoogleUserSync");
        spec.assert_strings(
            "SyncStatuses",
            GoogleSyncStatus::ALL.iter().map(GoogleSyncStatus::as_str),
        );
        spec.assert_strings("AdoptModes", AdoptExisting::ALL.map(AdoptExisting::as_str));
        spec.assert_value("DefaultAdoptMode", AdoptExisting::default().as_str());
    }
}
