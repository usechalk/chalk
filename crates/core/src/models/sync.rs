use std::collections::HashSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::common::RoleType;
use crate::webhooks::models::EntityType;

/// Status of a sync run.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum SyncStatus {
    Pending,
    Running,
    Completed,
    Failed,
}

impl SyncStatus {
    pub const ALL: [SyncStatus; 4] = [
        SyncStatus::Pending,
        SyncStatus::Running,
        SyncStatus::Completed,
        SyncStatus::Failed,
    ];

    /// The stored (and serde) spelling.
    pub fn as_str(&self) -> &'static str {
        match self {
            SyncStatus::Pending => "pending",
            SyncStatus::Running => "running",
            SyncStatus::Completed => "completed",
            SyncStatus::Failed => "failed",
        }
    }

    /// A run that will not change again.
    pub fn is_terminal(&self) -> bool {
        matches!(self, SyncStatus::Completed | SyncStatus::Failed)
    }

    /// The engine opens a row `running` and settles it exactly once; a
    /// settled run is never re-settled (a completed run must not become
    /// failed because reading it back failed). Nothing writes `pending`.
    /// `formal/tla/SisSyncRun.tla` holds the same table.
    pub fn can_transition_to(&self, to: &SyncStatus) -> bool {
        matches!(
            (self, to),
            (SyncStatus::Running, SyncStatus::Completed)
                | (SyncStatus::Running, SyncStatus::Failed)
        )
    }
}

/// A record of a single sync operation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SyncRun {
    pub id: i64,
    pub provider: String,
    pub status: SyncStatus,
    pub started_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    pub users_synced: i64,
    pub orgs_synced: i64,
    pub courses_synced: i64,
    pub classes_synced: i64,
    pub enrollments_synced: i64,
    /// Set on a run that completed but held something back: the
    /// mass-deletion guard refused to mark a collection's absent records
    /// (see [`AbsenceSweep::warning`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// How much of one collection a fetched snapshot holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectionScope {
    /// Every record the source has: a full REST fetch (every page of every
    /// collection, or the fetch fails), or a CSV file whose manifest
    /// declares it `bulk`. A record it does not list has left the source.
    Bulk,
    /// Some records: a `delta` or `absent` CSV file, a bundle with no
    /// manifest, a migration export. Absent records mean nothing.
    Partial,
}

impl CollectionScope {
    pub const ALL: [CollectionScope; 2] = [Self::Bulk, Self::Partial];

    /// The name `RosterAbsenceSweep.tla` uses.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bulk => "bulk",
            Self::Partial => "partial",
        }
    }

    /// Whether records missing from a snapshot of this scope are marked
    /// `tobedeleted`.
    pub fn marks_absences(self) -> bool {
        matches!(self, Self::Bulk)
    }
}

/// `[sis] max_deletion_fraction`'s default: one complete snapshot may mark at
/// most a fifth of a collection's active records `tobedeleted`.
/// `formal/tla/RosterAbsenceSweep.tla` holds it in percent.
pub const DEFAULT_MAX_DELETION_FRACTION: f64 = 0.2;

/// Whether a record no source has claimed (written before Chalk recorded
/// sources) is swept by a source's complete snapshot. It is: without this a
/// roster that predates source tracking would keep its departed records
/// active forever, which is the bug absence marking exists to fix.
pub const SWEEPS_UNCLAIMED: bool = true;

/// The mass-deletion guard: `true` when marking `absent` records would mark
/// more than `max_fraction` of the collection's active records, which are
/// the `kept_active` ones the snapshot lists as active plus the `absent`
/// ones. Counting them that way gives the same answer before the snapshot
/// is persisted (the dry run) and after (the run).
///
/// Exactly at the limit is allowed; `1.0` (or more) never refuses and `0.0`
/// refuses any absence. Compared in parts per million so the boundary does
/// not depend on float rounding.
pub fn deletion_refused(absent: u64, kept_active: u64, max_fraction: f64) -> bool {
    const SCALE: u128 = 1_000_000;
    let limit = (max_fraction.clamp(0.0, 1.0) * SCALE as f64).round() as u128;
    let absent = u128::from(absent);
    absent * SCALE > limit * (absent + u128::from(kept_active))
}

/// What a complete snapshot asks of one collection's absent records
/// (`SyncRepository::mark_absent_records`).
#[derive(Debug, Clone)]
pub struct AbsenceRequest<'a> {
    pub collection: EntityType,
    /// The run's source: only records it claimed, or that no source has
    /// claimed ([`SWEEPS_UNCLAIMED`]), are swept.
    pub source: &'a str,
    /// Every sourcedId the snapshot lists for the collection, including the
    /// records a normalizer withheld from persisting.
    pub listed: &'a HashSet<String>,
    /// How many of the listed records the snapshot has `active`.
    pub kept_active: u64,
    pub max_deletion_fraction: f64,
    /// `false` plans without writing anything: the dry run.
    pub apply: bool,
    /// The `dateLastModified` a marked record gets.
    pub now: DateTime<Utc>,
}

/// One collection's absence sweep: how many of its active records (from the
/// run's source) a complete snapshot no longer lists, and what became of
/// them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AbsenceSweep {
    pub collection: EntityType,
    /// Active records of the collection from this source: the ones the
    /// snapshot keeps active plus the ones it no longer lists.
    pub active: u64,
    /// The active records the snapshot no longer lists.
    pub absent: u64,
    /// The guard refused: nothing was (or, in a dry run, would be) marked.
    pub refused: bool,
    /// Records marked `tobedeleted`: zero in a dry run and when refused.
    pub marked: u64,
}

impl AbsenceSweep {
    /// The guard's verdict on `absent` records against `kept_active` ones,
    /// before anything is written.
    pub fn plan(collection: EntityType, absent: u64, kept_active: u64, max_fraction: f64) -> Self {
        Self {
            collection,
            active: absent + kept_active,
            absent,
            refused: deletion_refused(absent, kept_active, max_fraction),
            marked: 0,
        }
    }

    /// How many records the run marks (or, planned, would mark).
    pub fn would_mark(&self) -> u64 {
        if self.refused {
            0
        } else {
            self.absent
        }
    }

    /// One line of a dry run's report: what a sync would do to this
    /// collection.
    pub fn preview_line(&self, max_fraction: f64) -> String {
        let head = format!(
            "{:<18} {} of {} active missing from the snapshot",
            self.collection.as_str(),
            self.absent,
            self.active
        );
        if self.refused {
            format!(
                "{head}: REFUSED by the mass-deletion guard ({:.1}% > {:.1}% \
                 max_deletion_fraction), nothing would be marked",
                percent(self.absent, self.active),
                max_fraction * 100.0
            )
        } else if self.absent > 0 {
            format!("{head}: would mark {} tobedeleted", self.absent)
        } else {
            head
        }
    }

    /// The warning a refused sweep puts on the run and in the log.
    pub fn warning(&self, max_fraction: f64) -> Option<String> {
        self.refused.then(|| {
            format!(
                "mass-deletion guard: {absent} of {active} active {collection} records \
                 ({share:.1}%) are missing from this snapshot, more than the {limit:.1}% \
                 [sis] max_deletion_fraction allows, so none were marked tobedeleted. \
                 Check the source; if these departures are real, raise \
                 max_deletion_fraction for one run (1.0 = no limit).",
                absent = self.absent,
                active = self.active,
                collection = self.collection.as_str(),
                share = percent(self.absent, self.active),
                limit = max_fraction * 100.0,
            )
        })
    }
}

fn percent(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 * 100.0 / whole as f64
    }
}

/// Every refused sweep's warning, one per line, or `None` when the guard
/// held nothing back.
pub fn sweep_warning(sweeps: &[AbsenceSweep], max_fraction: f64) -> Option<String> {
    let lines: Vec<String> = sweeps
        .iter()
        .filter_map(|s| s.warning(max_fraction))
        .collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

/// Filter for querying users.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct UserFilter {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<RoleType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_sourced_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grade: Option<String>,
    /// Case-insensitive substring over given name, family name, email and
    /// username. Pushed into SQL by both backends.
    ///
    /// A field rather than a new `UserRepository` method on purpose:
    /// `UserRepository` is a member of the `ChalkRepository` supertrait, and a
    /// new method there would force a stub into the ~800-line hand-written
    /// `MockRepo` that exists to test user provisioning and will never search a
    /// roster. Widening the filter reaches both real backends and leaves that
    /// mock untouched.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
    /// Cap on rows returned. The resolve picker wants the top handful of
    /// matches, not a 20,000-row district; `list_users` loads junction data per
    /// user, so an uncapped search is also an N+1 over the whole roster.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
}

impl UserFilter {
    /// A type-ahead lookup for the unmatched queue's resolve picker.
    pub fn search(term: impl Into<String>, limit: i64) -> Self {
        Self {
            search: Some(term.into()),
            limit: Some(limit),
            ..Self::default()
        }
    }
}

/// Aggregated user counts by role.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct UserCounts {
    pub total: i64,
    pub students: i64,
    pub teachers: i64,
    pub administrators: i64,
    pub other: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn sync_status_serialization() {
        assert_eq!(
            serde_json::to_string(&SyncStatus::Pending).unwrap(),
            "\"pending\""
        );
        assert_eq!(
            serde_json::to_string(&SyncStatus::Running).unwrap(),
            "\"running\""
        );
        assert_eq!(
            serde_json::to_string(&SyncStatus::Completed).unwrap(),
            "\"completed\""
        );
        assert_eq!(
            serde_json::to_string(&SyncStatus::Failed).unwrap(),
            "\"failed\""
        );
    }

    #[test]
    fn sync_status_names_are_the_serde_names_and_terminal_is_final() {
        for s in SyncStatus::ALL {
            assert_eq!(
                serde_json::to_string(&s).unwrap(),
                format!("\"{}\"", s.as_str())
            );
            if s.is_terminal() {
                for to in SyncStatus::ALL {
                    assert!(!s.can_transition_to(&to), "{s:?} -> {to:?}");
                }
            }
        }
    }

    #[test]
    fn sync_status_round_trip() {
        let values = [
            SyncStatus::Pending,
            SyncStatus::Running,
            SyncStatus::Completed,
            SyncStatus::Failed,
        ];
        for v in &values {
            let json = serde_json::to_string(v).unwrap();
            let back: SyncStatus = serde_json::from_str(&json).unwrap();
            assert_eq!(&back, v);
        }
    }

    fn sample_sync_run() -> SyncRun {
        SyncRun {
            id: 1,
            provider: "clever".to_string(),
            status: SyncStatus::Completed,
            started_at: Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap(),
            completed_at: Some(Utc.with_ymd_and_hms(2025, 1, 15, 12, 5, 0).unwrap()),
            error_message: None,
            users_synced: 150,
            orgs_synced: 3,
            courses_synced: 25,
            classes_synced: 40,
            enrollments_synced: 500,
            warning: None,
        }
    }

    #[test]
    fn sync_run_round_trip() {
        let run = sample_sync_run();
        let json = serde_json::to_string(&run).unwrap();
        let back: SyncRun = serde_json::from_str(&json).unwrap();
        assert_eq!(back, run);
    }

    #[test]
    fn sync_run_camel_case_fields() {
        let run = sample_sync_run();
        let json = serde_json::to_string(&run).unwrap();
        assert!(json.contains("\"startedAt\""));
        assert!(json.contains("\"completedAt\""));
        assert!(json.contains("\"usersSynced\""));
        assert!(json.contains("\"orgsSynced\""));
        assert!(json.contains("\"coursesSynced\""));
        assert!(json.contains("\"classesSynced\""));
        assert!(json.contains("\"enrollmentsSynced\""));
        assert!(json.contains("\"errorMessage\"") || !json.contains("errorMessage"));
    }

    #[test]
    fn sync_run_failed_with_error() {
        let run = SyncRun {
            id: 2,
            provider: "classlink".to_string(),
            status: SyncStatus::Failed,
            started_at: Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap(),
            completed_at: None,
            error_message: Some("Connection timeout".to_string()),
            users_synced: 0,
            orgs_synced: 0,
            courses_synced: 0,
            classes_synced: 0,
            enrollments_synced: 0,
            warning: None,
        };
        let json = serde_json::to_string(&run).unwrap();
        let back: SyncRun = serde_json::from_str(&json).unwrap();
        assert_eq!(back.error_message, Some("Connection timeout".to_string()));
        assert_eq!(back.completed_at, None);
    }

    /// More than the fraction is refused; exactly the fraction is not.
    #[test]
    fn the_guard_allows_the_limit_and_refuses_just_above_it() {
        assert!(!deletion_refused(2, 8, 0.2));
        assert!(deletion_refused(3, 7, 0.2));
        assert!(!deletion_refused(200, 800, 0.2));
        assert!(deletion_refused(201, 799, 0.2));
        // 0.3 * 10 is 3.0000000000000004 in floats: still exactly the limit.
        assert!(!deletion_refused(3, 7, 0.3));
        assert!(deletion_refused(4, 6, 0.3));
    }

    #[test]
    fn a_fraction_of_one_never_refuses_and_zero_refuses_any_absence() {
        assert!(!deletion_refused(1_000, 0, 1.0));
        assert!(deletion_refused(1, 1_000_000, 0.0));
        assert!(!deletion_refused(0, 0, 0.0));
        assert!(!deletion_refused(0, 0, DEFAULT_MAX_DELETION_FRACTION));
    }

    #[test]
    fn a_plan_counts_the_kept_and_the_absent_as_active() {
        let plan = AbsenceSweep::plan(EntityType::User, 3, 7, 0.2);
        assert_eq!((plan.active, plan.absent, plan.marked), (10, 3, 0));
        assert!(plan.refused);
        assert_eq!(plan.would_mark(), 0);
        let allowed = AbsenceSweep::plan(EntityType::User, 2, 8, 0.2);
        assert_eq!(allowed.would_mark(), 2);
        assert_eq!(allowed.warning(0.2), None);
    }

    #[test]
    fn a_refused_sweep_warns_with_its_numbers_and_the_remedy() {
        let refused = AbsenceSweep::plan(EntityType::Enrollment, 3, 7, 0.2);
        let warning = refused.warning(0.2).unwrap();
        assert!(
            warning.contains("3 of 10 active enrollment records"),
            "{warning}"
        );
        assert!(warning.contains("30.0%"), "{warning}");
        assert!(warning.contains("20.0%"), "{warning}");
        assert!(warning.contains("max_deletion_fraction"), "{warning}");

        let ok = AbsenceSweep::plan(EntityType::User, 0, 7, 0.2);
        assert_eq!(sweep_warning(std::slice::from_ref(&ok), 0.2), None);
        let both = sweep_warning(&[refused.clone(), ok, refused], 0.2).unwrap();
        assert_eq!(both.lines().count(), 2);
    }

    #[test]
    fn a_preview_line_says_what_would_happen() {
        let allowed = AbsenceSweep::plan(EntityType::User, 2, 8, 0.2).preview_line(0.2);
        assert!(allowed.starts_with("user "), "{allowed}");
        assert!(allowed.contains("2 of 10 active"), "{allowed}");
        assert!(allowed.ends_with("would mark 2 tobedeleted"), "{allowed}");
        let refused = AbsenceSweep::plan(EntityType::User, 3, 7, 0.2).preview_line(0.2);
        assert!(refused.contains("REFUSED"), "{refused}");
        assert!(refused.contains("nothing would be marked"), "{refused}");
        let none = AbsenceSweep::plan(EntityType::Org, 0, 4, 0.2).preview_line(0.2);
        assert!(
            none.ends_with("0 of 4 active missing from the snapshot"),
            "{none}"
        );
    }

    #[test]
    fn collection_scope_names_and_marking() {
        assert_eq!(CollectionScope::Bulk.as_str(), "bulk");
        assert_eq!(CollectionScope::Partial.as_str(), "partial");
        assert!(CollectionScope::Bulk.marks_absences());
        assert!(!CollectionScope::Partial.marks_absences());
    }

    /// The warning is optional on the wire: older payloads without it read
    /// back, and a run without one does not write the key.
    #[test]
    fn sync_run_warning_is_optional() {
        let run = sample_sync_run();
        assert!(!serde_json::to_string(&run).unwrap().contains("warning"));
        let warned = SyncRun {
            warning: Some("guard".into()),
            ..run
        };
        let json = serde_json::to_string(&warned).unwrap();
        assert!(json.contains("\"warning\":\"guard\""));
        let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
        value.as_object_mut().unwrap().remove("warning");
        let back: SyncRun = serde_json::from_value(value).unwrap();
        assert_eq!(back.warning, None);
    }

    #[test]
    fn user_filter_default() {
        let filter = UserFilter::default();
        assert_eq!(filter.role, None);
        assert_eq!(filter.org_sourced_id, None);
        assert_eq!(filter.grade, None);
    }

    #[test]
    fn user_filter_round_trip() {
        let filter = UserFilter {
            role: Some(RoleType::Student),
            org_sourced_id: Some("org-001".to_string()),
            grade: Some("09".to_string()),
            search: Some("smith".to_string()),
            limit: Some(20),
        };
        let json = serde_json::to_string(&filter).unwrap();
        let back: UserFilter = serde_json::from_str(&json).unwrap();
        assert_eq!(back, filter);
    }

    #[test]
    fn user_filter_optional_fields_omitted() {
        let filter = UserFilter::default();
        let json = serde_json::to_string(&filter).unwrap();
        assert_eq!(json, "{}");
    }

    #[test]
    fn user_counts_round_trip() {
        let counts = UserCounts {
            total: 150,
            students: 120,
            teachers: 20,
            administrators: 5,
            other: 5,
        };
        let json = serde_json::to_string(&counts).unwrap();
        let back: UserCounts = serde_json::from_str(&json).unwrap();
        assert_eq!(back, counts);
    }
}
