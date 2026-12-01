//! Commit-phase tests.
//!
//! The guarantee being tested is that nothing is applied which the operator did
//! not approve, and that what *is* applied leaves the device, its history and
//! the item's status agreeing with each other.

use super::*;

use crate::change_plan::{plan_change, PlannedChange};
use crate::remote_write::{RemoteOutcome, RemoteResult, RemoteWriter};
use chalk_db::db::sqlite::SqliteRepository;
use chalk_db::db::DatabasePool;
use chalk_model::models::asset::{Asset, AssetEventFilter, AssetEventType, AssetFilter, AssetSort};
use chalk_model::models::change_set::ChangeSetStatus;
use chalk_model::models::common::{OrgType, RoleType, Status};
use chalk_model::models::device_action::{ChangeStatusAction, DeprovisionReason};
use chalk_model::models::org::Org;
use chalk_model::models::user::User;
use chalk_model::repository::{
    AssetEventRepository, AssetRepository, OrgRepository, UserRepository,
};
use chrono::{TimeZone, Utc};

struct Fx {
    assets: Arc<dyn AssetRepository>,
    sets: Arc<dyn ChangeSetRepository>,
    repo: Arc<SqliteRepository>,
}

async fn fixture() -> Fx {
    let pool = DatabasePool::new_sqlite_memory().await.unwrap();
    let repo = match pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
        DatabasePool::Postgres(_) => unreachable!("tests use sqlite memory"),
    };
    repo.upsert_org(&Org {
        sourced_id: "org-1".into(),
        status: Status::Active,
        date_last_modified: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        metadata: None,
        name: "Springfield High".into(),
        org_type: OrgType::School,
        identifier: None,
        parent: None,
        children: vec![],
    })
    .await
    .unwrap();
    for sid in ["u-1", "u-2"] {
        repo.upsert_user(&User {
            sourced_id: sid.into(),
            status: Status::Active,
            date_last_modified: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
            metadata: None,
            username: sid.into(),
            user_ids: vec![],
            enabled_user: true,
            given_name: "Given".into(),
            family_name: "Family".into(),
            middle_name: None,
            role: RoleType::Student,
            identifier: None,
            email: Some(format!("{sid}@example.edu")),
            sms: None,
            phone: None,
            agents: vec![],
            orgs: vec![],
            grades: vec![],
        })
        .await
        .unwrap();
    }
    Fx {
        assets: repo.clone(),
        sets: repo.clone(),
        repo,
    }
}

async fn device(f: &Fx, id: &str, status: AssetStatus, assigned: Option<&str>) {
    let mut a = Asset::new(id);
    a.asset_tag = Some(format!("CB-{id}"));
    a.status = status;
    a.assigned_user_sourced_id = assigned.map(str::to_string);
    f.repo.create_asset(&a).await.unwrap();
}

fn all() -> AssetFilter {
    AssetFilter {
        sort: AssetSort::AssetTag,
        ..Default::default()
    }
}

async fn plan_status(f: &Fx, status: AssetStatus) -> (String, String, i64) {
    let plan = plan_change(
        &f.assets,
        &f.sets,
        &all(),
        &PlannedChange::SetStatus { status },
        &[],
        "admin",
    )
    .await
    .unwrap();
    let set = f
        .sets
        .get_change_set(&plan.change_set_id)
        .await
        .unwrap()
        .unwrap();
    (set.id, set.plan_hash, set.expected_item_count)
}

// ---------------------------------------------------------------------------
// The happy path
// ---------------------------------------------------------------------------

/// The device changes, its history records the change, and the item is marked
/// applied — all three, or the commit is not doing its job.
#[tokio::test]
async fn committing_changes_the_device_and_records_why() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;
    let (id, hash, count) = plan_status(&f, AssetStatus::Repair).await;

    let outcome = commit_change_set(&f.sets, &id, &hash, count, "admin")
        .await
        .unwrap()
        .expect("the plan is fresh, so the commit is allowed");
    assert_eq!(outcome.applied, 1);
    assert_eq!(outcome.failed, 0);

    assert_eq!(
        f.assets.get_asset("a").await.unwrap().unwrap().status,
        AssetStatus::Repair
    );

    let events = f
        .repo
        .list_events(&AssetEventFilter::for_asset("a"), PageRequest::new(10, 0))
        .await
        .unwrap();
    assert_eq!(events.total, 1);
    let e = &events.items[0];
    assert_eq!(e.event_type, AssetEventType::StatusChanged);
    let payload = e.payload.as_ref().unwrap();
    assert_eq!(payload["old"], "active");
    assert_eq!(payload["new"], "repair");
    assert_eq!(payload["via"], "bulk_edit");
    assert_eq!(
        payload["changeSetId"], id,
        "the history points back at the change set that did it"
    );

    let set = f.sets.get_change_set(&id).await.unwrap().unwrap();
    assert_eq!(set.status, ChangeSetStatus::Committed);
    assert!(set.committed_at.is_some());
}

/// An assignment made by hand outranks the matcher and must survive the next
/// sync, which refuses to touch `manual` rows.
#[tokio::test]
async fn a_bulk_assignment_marks_the_device_manual() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;

    let plan = plan_change(
        &f.assets,
        &f.sets,
        &all(),
        &PlannedChange::Assign {
            user_sourced_id: "u-1".into(),
        },
        &[],
        "admin",
    )
    .await
    .unwrap();
    let set = f
        .sets
        .get_change_set(&plan.change_set_id)
        .await
        .unwrap()
        .unwrap();
    commit_change_set(
        &f.sets,
        &set.id,
        &set.plan_hash,
        set.expected_item_count,
        "admin",
    )
    .await
    .unwrap()
    .unwrap();

    let asset = f.assets.get_asset("a").await.unwrap().unwrap();
    assert_eq!(asset.assigned_user_sourced_id.as_deref(), Some("u-1"));
    assert_eq!(
        asset.match_state,
        MatchState::Manual,
        "a human decision must not be undone by tonight's sync"
    );
}

// ---------------------------------------------------------------------------
// The staleness guard — the reason this phase exists
// ---------------------------------------------------------------------------

/// A device edited between preview and commit invalidates the plan. Applying
/// anyway would write a diff nobody looked at.
#[tokio::test]
async fn a_plan_whose_devices_moved_is_refused() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;
    device(&f, "b", AssetStatus::Active, None).await;
    let (id, hash, count) = plan_status(&f, AssetStatus::Repair).await;
    assert_eq!(count, 2);

    // Someone commits with a stale expectation — the preview said two rows,
    // and the caller claims one.
    let refusal = commit_change_set(&f.sets, &id, &hash, 1, "admin")
        .await
        .unwrap()
        .expect_err("an item count that disagrees with the plan must be refused");
    assert!(matches!(refusal, CommitRefusal::Stale { .. }));

    // Nothing was applied.
    for dev in ["a", "b"] {
        assert_eq!(
            f.assets.get_asset(dev).await.unwrap().unwrap().status,
            AssetStatus::Active,
            "{dev} was written despite a refused commit"
        );
    }
    assert_eq!(
        f.sets.get_change_set(&id).await.unwrap().unwrap().status,
        ChangeSetStatus::Planned,
        "a refused commit must leave the set re-committable"
    );
}

/// A hash that does not match is refused for the same reason.
#[tokio::test]
async fn a_plan_with_a_different_hash_is_refused() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;
    let (id, _hash, count) = plan_status(&f, AssetStatus::Repair).await;

    let refusal = commit_change_set(&f.sets, &id, "not-the-hash", count, "admin")
        .await
        .unwrap()
        .expect_err("a mismatched plan hash must be refused");
    assert!(matches!(refusal, CommitRefusal::Stale { .. }));
    assert_eq!(
        f.assets.get_asset("a").await.unwrap().unwrap().status,
        AssetStatus::Active
    );
}

/// The claim is conditional, so committing twice applies once. Otherwise a
/// double-clicked button would write everything twice.
#[tokio::test]
async fn committing_twice_applies_once() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;
    let (id, hash, count) = plan_status(&f, AssetStatus::Repair).await;

    let first = commit_change_set(&f.sets, &id, &hash, count, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.applied, 1);

    let second = commit_change_set(&f.sets, &id, &hash, count, "admin")
        .await
        .unwrap()
        .expect_err("a committed set cannot be committed again");
    assert!(matches!(second, CommitRefusal::AlreadySettled { .. }));

    let events = f
        .repo
        .list_events(&AssetEventFilter::for_asset("a"), PageRequest::new(10, 0))
        .await
        .unwrap();
    assert_eq!(events.total, 1, "the change was recorded exactly once");
}

#[tokio::test]
async fn committing_a_missing_change_set_is_refused() {
    let f = fixture().await;
    let refusal = commit_change_set(&f.sets, "no-such-set", "h", 0, "admin")
        .await
        .unwrap()
        .expect_err("there is nothing to commit");
    assert_eq!(refusal, CommitRefusal::NotFound);
}

// ---------------------------------------------------------------------------
// Struck-out and deferred items
// ---------------------------------------------------------------------------

/// A row the operator struck out is not applied.
#[tokio::test]
async fn items_struck_out_at_preview_are_not_applied() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;
    device(&f, "b", AssetStatus::Active, None).await;
    let (id, hash, count) = plan_status(&f, AssetStatus::Repair).await;

    // Strike one out, exactly as the preview does.
    let items = f
        .sets
        .list_items(&id, None, PageRequest::new(50, 0))
        .await
        .unwrap();
    let struck = items
        .items
        .iter()
        .find(|i| i.asset_id.as_deref() == Some("b"))
        .unwrap();
    f.sets
        .mark_item_outcome(struck.id, ChangeSetItemStatus::Skipped, None)
        .await
        .unwrap();

    let outcome = commit_change_set(&f.sets, &id, &hash, count, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(outcome.applied, 1);
    assert_eq!(outcome.skipped, 1);

    assert_eq!(
        f.assets.get_asset("a").await.unwrap().unwrap().status,
        AssetStatus::Repair
    );
    assert_eq!(
        f.assets.get_asset("b").await.unwrap().unwrap().status,
        AssetStatus::Active,
        "a struck-out device must be untouched"
    );
}

/// Without a configured writer, a Google item comes back **failed with a
/// reason**, not left pending forever.
///
/// This changed when write-back landed, and deliberately. "Still waiting on a
/// capability" was honest while there was no capability at all; now the
/// capability exists and the honest answer is "this deployment has not set it
/// up". A pending item nobody can explain is the worse of the two.
#[tokio::test]
async fn without_a_writer_google_items_fail_with_a_reason_rather_than_hanging() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;
    google_move_set(&f, "cs-1", &[("a", "g-a")]).await;

    let outcome = commit_change_set(&f.sets, "cs-1", "h", 1, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(outcome.failed, 1);
    assert_eq!(outcome.applied, 0);

    let item = &items(&f, "cs-1").await[0];
    assert_eq!(item.status, ChangeSetItemStatus::Failed);
    assert!(
        item.error
            .as_deref()
            .unwrap_or_default()
            .contains("not configured"),
        "the operator has to be told why: {:?}",
        item.error
    );
}

// ---------------------------------------------------------------------------
// The remote pass
// ---------------------------------------------------------------------------

/// A writer that answers however a test needs, and records what it was asked.
struct FakeWriter {
    /// device id -> the answer for it. Absent means Google said nothing.
    answers: std::collections::HashMap<String, RemoteResult>,
    calls: std::sync::Mutex<Vec<(String, Vec<String>)>>,
}

impl FakeWriter {
    fn new() -> Self {
        Self {
            answers: std::collections::HashMap::new(),
            calls: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn answering(mut self, device: &str, result: RemoteResult) -> Self {
        self.answers.insert(device.to_string(), result);
        self
    }

    fn record(&self, target: &str, ids: &[String]) -> Vec<RemoteOutcome> {
        self.calls
            .lock()
            .unwrap()
            .push((target.to_string(), ids.to_vec()));
        ids.iter()
            .filter_map(|id| {
                self.answers.get(id).map(|r| RemoteOutcome {
                    device_id: id.clone(),
                    result: r.clone(),
                })
            })
            .collect()
    }

    fn calls(&self) -> Vec<(String, Vec<String>)> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl RemoteWriter for FakeWriter {
    async fn move_to_ou(&self, org_unit_path: &str, device_ids: &[String]) -> Vec<RemoteOutcome> {
        self.record(org_unit_path, device_ids)
    }

    async fn change_status(
        &self,
        action: ChangeStatusAction,
        device_ids: &[String],
    ) -> Vec<RemoteOutcome> {
        self.record(&action.as_item_value(), device_ids)
    }

    async fn write_field(
        &self,
        field: &str,
        value: &str,
        device_ids: &[String],
    ) -> Vec<RemoteOutcome> {
        self.record(&format!("{field}={value}"), device_ids)
    }
}

/// An annotation change set: per-device values across two fields.
async fn annotation_set(f: &Fx, id: &str) {
    let items = vec![
        NewChangeSetItem {
            asset_id: Some("a".into()),
            target_ref: Some("CB-a".into()),
            google_device_id: Some("g-a".into()),
            op: ChangeSetOp::UpdateField,
            field: Some("annotated_user".into()),
            old_value: None,
            new_value: Some("u-1@example.edu".into()),
            remote_target: RemoteTarget::Google,
        },
        NewChangeSetItem {
            asset_id: Some("a".into()),
            target_ref: Some("CB-a".into()),
            google_device_id: Some("g-a".into()),
            op: ChangeSetOp::UpdateField,
            field: Some("annotated_asset_id".into()),
            old_value: None,
            new_value: Some("CB-a".into()),
            remote_target: RemoteTarget::Google,
        },
        NewChangeSetItem {
            asset_id: Some("b".into()),
            target_ref: Some("CB-b".into()),
            google_device_id: Some("g-b".into()),
            op: ChangeSetOp::UpdateField,
            field: Some("annotated_user".into()),
            old_value: Some("old@example.edu".into()),
            // The clear: unassigned in Chalk empties Google's annotation.
            new_value: Some("".into()),
            remote_target: RemoteTarget::Google,
        },
    ];
    let set = ChangeSet::planned(
        id,
        ChangeSetKind::GoogleWriteback,
        "admin",
        "h",
        items.len() as i64,
    );
    f.sets.create_change_set(&set, &items).await.unwrap();
}

/// Annotated items dispatch per (field, value) — never merging two columns —
/// and an applied write mirrors into Chalk's own annotated columns.
#[tokio::test]
async fn a_annotation_items_dispatch_per_field_and_mirror_locally() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;
    device(&f, "b", AssetStatus::Active, None).await;
    annotation_set(&f, "cs-1").await;

    let writer = Arc::new(
        FakeWriter::new()
            .answering("g-a", RemoteResult::Applied)
            .answering("g-b", RemoteResult::Applied),
    );
    let outcome = commit_with(&f, writer.clone(), "cs-1", 3).await;
    assert_eq!(outcome.applied, 3);

    let calls = writer.calls();
    assert_eq!(calls.len(), 3, "three distinct (field, value) writes");
    assert!(calls
        .iter()
        .any(|(t, ids)| t == "annotated_user=u-1@example.edu" && ids == &vec!["g-a".to_string()]));
    assert!(calls
        .iter()
        .any(|(t, ids)| t == "annotated_asset_id=CB-a" && ids == &vec!["g-a".to_string()]));
    assert!(calls
        .iter()
        .any(|(t, ids)| t == "annotated_user=" && ids == &vec!["g-b".to_string()]));

    let a = f.assets.get_asset("a").await.unwrap().unwrap();
    assert_eq!(a.annotated_user.as_deref(), Some("u-1@example.edu"));
    assert_eq!(a.annotated_asset_id.as_deref(), Some("CB-a"));
    let b = f.assets.get_asset("b").await.unwrap().unwrap();
    assert_eq!(b.annotated_user, None, "the clear mirrors as a clear");
}

/// A change set of OU moves, one item per (asset, google device id).
async fn google_move_set(f: &Fx, id: &str, devices: &[(&str, &str)]) {
    let items: Vec<NewChangeSetItem> = devices
        .iter()
        .map(|(asset, gid)| NewChangeSetItem {
            asset_id: Some((*asset).into()),
            target_ref: Some(format!("CB-{asset}")),
            google_device_id: (!gid.is_empty()).then(|| (*gid).to_string()),
            op: ChangeSetOp::MoveOu,
            field: Some("org_unit_path".into()),
            old_value: Some("/Students".into()),
            new_value: Some("/Students/HS".into()),
            remote_target: RemoteTarget::Google,
        })
        .collect();
    let set = ChangeSet::planned(
        id,
        ChangeSetKind::GoogleWriteback,
        "admin",
        "h",
        items.len() as i64,
    );
    f.sets.create_change_set(&set, &items).await.unwrap();
}

async fn items(f: &Fx, id: &str) -> Vec<chalk_model::models::change_set::ChangeSetItem> {
    f.sets
        .list_items(id, None, PageRequest::new(50, 0))
        .await
        .unwrap()
        .items
}

async fn commit_with(
    f: &Fx,
    writer: Arc<dyn RemoteWriter>,
    id: &str,
    expected: i64,
) -> CommitOutcome {
    commit_change_set_with(&f.sets, &writer, id, "h", expected, "admin")
        .await
        .unwrap()
        .unwrap()
}

/// An applied remote write also updates Chalk's own copy and writes history,
/// so the inventory does not disagree with the tenant until the next sync.
#[tokio::test]
async fn an_applied_remote_write_mirrors_locally_and_is_audited() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;
    google_move_set(&f, "cs-1", &[("a", "g-a")]).await;

    let writer = Arc::new(FakeWriter::new().answering("g-a", RemoteResult::Applied));
    let outcome = commit_with(&f, writer, "cs-1", 1).await;
    assert_eq!(outcome.applied, 1);

    let asset = f.assets.get_asset("a").await.unwrap().unwrap();
    assert_eq!(
        asset.org_unit_path.as_deref(),
        Some("/Students/HS"),
        "Chalk mirrors what Google now holds"
    );

    let events = f
        .repo
        .list_events(
            &AssetEventFilter {
                asset_id: Some("a".into()),
                ..Default::default()
            },
            PageRequest::new(10, 0),
        )
        .await
        .unwrap();
    let payload = events.items[0].payload.as_ref().unwrap();
    assert_eq!(events.items[0].event_type, AssetEventType::MovedOu);
    assert_eq!(payload["target"], "google");
}

/// Five hundred devices going to the same OU are one call, not five hundred.
/// Grouping is the whole reason the remote pass is separate from the local one.
#[tokio::test]
async fn devices_bound_for_the_same_place_go_out_in_one_call() {
    let f = fixture().await;
    let mut devices = Vec::new();
    for i in 0..5 {
        let id = format!("d{i}");
        device(&f, &id, AssetStatus::Active, None).await;
        devices.push((id, format!("g-{i}")));
    }
    let refs: Vec<(&str, &str)> = devices
        .iter()
        .map(|(a, g)| (a.as_str(), g.as_str()))
        .collect();
    google_move_set(&f, "cs-1", &refs).await;

    let mut writer = FakeWriter::new();
    for (_, g) in &devices {
        writer = writer.answering(g, RemoteResult::Applied);
    }
    let writer = Arc::new(writer);
    let outcome = commit_with(&f, writer.clone(), "cs-1", 5).await;

    assert_eq!(outcome.applied, 5);
    let calls = writer.calls();
    assert_eq!(calls.len(), 1, "one grouped call, not one per device");
    assert_eq!(calls[0].0, "/Students/HS");
    assert_eq!(calls[0].1.len(), 5);
}

/// A refusal and an unknown outcome land as different item states. This is the
/// distinction the whole third state exists for: the UI can say "may have
/// applied — verify" instead of telling an operator it definitely did not.
#[tokio::test]
async fn a_refusal_and_a_timeout_are_recorded_differently() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;
    device(&f, "b", AssetStatus::Active, None).await;
    google_move_set(&f, "cs-1", &[("a", "g-a"), ("b", "g-b")]).await;

    let writer = Arc::new(
        FakeWriter::new()
            .answering(
                "g-a",
                RemoteResult::Failed {
                    message: "forbidden".into(),
                },
            )
            .answering(
                "g-b",
                RemoteResult::Indeterminate {
                    detail: "chunk timed out".into(),
                },
            ),
    );
    let outcome = commit_with(&f, writer, "cs-1", 2).await;
    assert_eq!(outcome.failed, 1);
    assert_eq!(outcome.indeterminate, 1);
    assert_eq!(outcome.applied, 0);

    let by_device: std::collections::HashMap<_, _> = items(&f, "cs-1")
        .await
        .into_iter()
        .map(|i| (i.google_device_id.clone().unwrap(), i))
        .collect();
    assert_eq!(by_device["g-a"].status, ChangeSetItemStatus::Failed);
    assert_eq!(by_device["g-b"].status, ChangeSetItemStatus::Indeterminate);
    assert!(by_device["g-b"]
        .error
        .as_deref()
        .unwrap()
        .contains("timed out"));

    // Neither device was mirrored locally — only a confirmed write is.
    for id in ["a", "b"] {
        assert_eq!(
            f.assets.get_asset(id).await.unwrap().unwrap().org_unit_path,
            None
        );
    }
}

/// Silence is never consent for a write. A device Google did not mention is
/// indeterminate, not applied.
#[tokio::test]
async fn a_device_google_said_nothing_about_is_not_assumed_applied() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;
    google_move_set(&f, "cs-1", &[("a", "g-a")]).await;

    // The fake answers for nobody.
    let outcome = commit_with(&f, Arc::new(FakeWriter::new()), "cs-1", 1).await;
    assert_eq!(outcome.indeterminate, 1);
    assert_eq!(outcome.applied, 0);
    assert_eq!(
        f.assets
            .get_asset("a")
            .await
            .unwrap()
            .unwrap()
            .org_unit_path,
        None
    );
}

/// A device Chalk created itself has no Google device id, so Google has no way
/// to address it. Reported rather than silently dropped, and never sent.
#[tokio::test]
async fn an_item_with_no_google_device_id_is_failed_and_never_sent() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;
    google_move_set(&f, "cs-1", &[("a", "")]).await;

    let writer = Arc::new(FakeWriter::new());
    let outcome = commit_with(&f, writer.clone(), "cs-1", 1).await;

    assert_eq!(outcome.failed, 1);
    assert!(writer.calls().is_empty(), "nothing may be sent for it");
    assert!(items(&f, "cs-1").await[0]
        .error
        .as_deref()
        .unwrap()
        .contains("never synced"));
}

/// Two different target OUs are two calls. Grouping must key on what will be
/// sent, or devices bound for one OU end up in another's request.
#[tokio::test]
async fn devices_bound_for_different_org_units_are_not_merged() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;
    device(&f, "b", AssetStatus::Active, None).await;

    let set = ChangeSet::planned("cs-1", ChangeSetKind::GoogleWriteback, "admin", "h", 2);
    f.sets
        .create_change_set(
            &set,
            &[
                NewChangeSetItem {
                    asset_id: Some("a".into()),
                    target_ref: Some("CB-a".into()),
                    google_device_id: Some("g-a".into()),
                    op: ChangeSetOp::MoveOu,
                    field: Some("org_unit_path".into()),
                    old_value: None,
                    new_value: Some("/Students/HS".into()),
                    remote_target: RemoteTarget::Google,
                },
                NewChangeSetItem {
                    asset_id: Some("b".into()),
                    target_ref: Some("CB-b".into()),
                    google_device_id: Some("g-b".into()),
                    op: ChangeSetOp::MoveOu,
                    field: Some("org_unit_path".into()),
                    old_value: None,
                    new_value: Some("/Staff".into()),
                    remote_target: RemoteTarget::Google,
                },
            ],
        )
        .await
        .unwrap();

    let writer = Arc::new(
        FakeWriter::new()
            .answering("g-a", RemoteResult::Applied)
            .answering("g-b", RemoteResult::Applied),
    );
    commit_with(&f, writer.clone(), "cs-1", 2).await;

    let mut calls = writer.calls();
    calls.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(calls.len(), 2, "one call per destination");
    assert_eq!(calls[0].0, "/Staff");
    assert_eq!(calls[0].1, vec!["g-b"]);
    assert_eq!(calls[1].0, "/Students/HS");
    assert_eq!(calls[1].1, vec!["g-a"]);
}

/// A deprovision carries its reason all the way to the writer, and mirrors
/// locally as retired.
#[tokio::test]
async fn a_deprovision_reaches_the_writer_with_its_reason() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;

    let action = ChangeStatusAction::Deprovision(DeprovisionReason::RetiringDevice);
    let set = ChangeSet::planned("cs-1", ChangeSetKind::GoogleWriteback, "admin", "h", 1);
    f.sets
        .create_change_set(
            &set,
            &[NewChangeSetItem {
                asset_id: Some("a".into()),
                target_ref: Some("CB-a".into()),
                google_device_id: Some("g-a".into()),
                op: ChangeSetOp::ChangeStatus,
                field: Some("google_status".into()),
                old_value: Some("active".into()),
                new_value: Some(action.as_item_value()),
                remote_target: RemoteTarget::Google,
            }],
        )
        .await
        .unwrap();

    let writer = Arc::new(FakeWriter::new().answering("g-a", RemoteResult::Applied));
    let outcome = commit_with(&f, writer.clone(), "cs-1", 1).await;
    assert_eq!(outcome.applied, 1);
    assert_eq!(
        writer.calls()[0].0,
        "deprovision:retiring_device",
        "the reason Google requires must survive the round trip"
    );
    assert_eq!(
        f.assets.get_asset("a").await.unwrap().unwrap().status,
        AssetStatus::Retired
    );
}

/// A hand-edited action that is not a real action fails the items rather than
/// sending something Google will reject — and nothing is sent at all.
#[tokio::test]
async fn an_unreadable_action_fails_without_calling_google() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;

    let set = ChangeSet::planned("cs-1", ChangeSetKind::GoogleWriteback, "admin", "h", 1);
    f.sets
        .create_change_set(
            &set,
            &[NewChangeSetItem {
                asset_id: Some("a".into()),
                target_ref: Some("CB-a".into()),
                google_device_id: Some("g-a".into()),
                op: ChangeSetOp::ChangeStatus,
                field: Some("google_status".into()),
                old_value: None,
                new_value: Some("deprovision:whenever_i_feel_like_it".into()),
                remote_target: RemoteTarget::Google,
            }],
        )
        .await
        .unwrap();

    let writer = Arc::new(FakeWriter::new());
    let outcome = commit_with(&f, writer.clone(), "cs-1", 1).await;
    assert_eq!(outcome.failed, 1);
    assert!(writer.calls().is_empty(), "nothing may be sent");
    assert_eq!(
        f.assets.get_asset("a").await.unwrap().unwrap().status,
        AssetStatus::Active
    );
}

/// Local items still apply even when the remote pass has work to do, and they
/// apply first — a failure talking to Google must not strand edits that were
/// already safe to make.
#[tokio::test]
async fn local_items_apply_alongside_remote_ones() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;
    device(&f, "b", AssetStatus::Active, None).await;

    let set = ChangeSet::planned("cs-1", ChangeSetKind::GoogleWriteback, "admin", "h", 2);
    f.sets
        .create_change_set(
            &set,
            &[
                NewChangeSetItem {
                    asset_id: Some("a".into()),
                    target_ref: Some("CB-a".into()),
                    google_device_id: Some("g-a".into()),
                    op: ChangeSetOp::MoveOu,
                    field: Some("org_unit_path".into()),
                    old_value: None,
                    new_value: Some("/Students/HS".into()),
                    remote_target: RemoteTarget::Google,
                },
                NewChangeSetItem {
                    asset_id: Some("b".into()),
                    target_ref: Some("CB-b".into()),
                    google_device_id: None,
                    op: ChangeSetOp::ChangeStatus,
                    field: Some("status".into()),
                    old_value: Some("active".into()),
                    new_value: Some("repair".into()),
                    remote_target: RemoteTarget::Local,
                },
            ],
        )
        .await
        .unwrap();

    // Google refuses; the local edit must still have landed.
    let writer = Arc::new(FakeWriter::new().answering(
        "g-a",
        RemoteResult::Failed {
            message: "forbidden".into(),
        },
    ));
    let outcome = commit_with(&f, writer, "cs-1", 2).await;
    assert_eq!(outcome.applied, 1, "the local one");
    assert_eq!(outcome.failed, 1, "the remote one");
    assert_eq!(
        f.assets.get_asset("b").await.unwrap().unwrap().status,
        AssetStatus::Repair
    );
}

/// One unwritable device must not abandon the rest. The failure is recorded
/// against its own item.
#[tokio::test]
async fn one_bad_item_does_not_abandon_the_others() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;

    let set = ChangeSet::planned("cs-2", ChangeSetKind::BulkEdit, "admin", "h", 2);
    f.sets
        .create_change_set(
            &set,
            &[
                // A status the enum does not have — stands in for a row
                // hand-edited in the database.
                NewChangeSetItem {
                    asset_id: Some("a".into()),
                    target_ref: Some("CB-a".into()),
                    google_device_id: None,
                    op: ChangeSetOp::ChangeStatus,
                    field: Some("status".into()),
                    old_value: Some("active".into()),
                    new_value: Some("exploded".into()),
                    remote_target: RemoteTarget::Local,
                },
                NewChangeSetItem {
                    asset_id: Some("a".into()),
                    target_ref: Some("CB-a".into()),
                    google_device_id: None,
                    op: ChangeSetOp::ChangeStatus,
                    field: Some("status".into()),
                    old_value: Some("active".into()),
                    new_value: Some("repair".into()),
                    remote_target: RemoteTarget::Local,
                },
            ],
        )
        .await
        .unwrap();

    let outcome = commit_change_set(&f.sets, "cs-2", "h", 2, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(outcome.failed, 1);
    assert_eq!(outcome.applied, 1, "the good item still applied");

    assert_eq!(
        f.assets.get_asset("a").await.unwrap().unwrap().status,
        AssetStatus::Repair
    );

    let items = f
        .sets
        .list_items("cs-2", None, PageRequest::new(10, 0))
        .await
        .unwrap();
    let failed = items
        .items
        .iter()
        .find(|i| i.status == ChangeSetItemStatus::Failed)
        .expect("the bad item is marked failed");
    assert!(
        failed.error.is_some(),
        "a failed item must say why, or nobody can fix it"
    );
}

use chalk_model::models::change_set::{ChangeSet, ChangeSetKind, NewChangeSetItem};

// ---------------------------------------------------------------------------
// The TLA+ model (formal/tla/ChangeSetLifecycle.tla) and its regressions
// ---------------------------------------------------------------------------

#[test]
fn conforms_to_tla_change_set_lifecycle() {
    use chalk_model::models::change_set::ChangeSetDisplayStatus;
    let spec = chalk_formal::Spec::load("ChangeSetLifecycle");
    spec.assert_strings(
        "SetStatuses",
        ChangeSetStatus::ALL.iter().map(|s| s.as_str()),
    );
    spec.assert_relation(
        "SetTransitions",
        ChangeSetStatus::ALL.iter().copied(),
        |s| s.as_str(),
        |from, to| from.can_transition_to(*to),
    );
    spec.assert_strings(
        "ItemStatuses",
        ChangeSetItemStatus::ALL.iter().map(|s| s.as_str()),
    );
    spec.assert_predicate(
        "RetryableItemStatuses",
        ChangeSetItemStatus::ALL.iter().copied(),
        |s| s.as_str(),
        |s| s.is_retryable(),
    );
    spec.assert_predicate(
        "SettledItemStatuses",
        ChangeSetItemStatus::ALL.iter().copied(),
        |s| s.as_str(),
        |s| s.is_terminal(),
    );
    spec.assert_mapping(
        "OutcomeStatus",
        ["applied", "failed", "indeterminate", "silent"],
        |name| *name,
        |name| {
            let answer = match *name {
                "applied" => Some(RemoteResult::Applied),
                "failed" => Some(RemoteResult::Failed {
                    message: "refused".into(),
                }),
                "indeterminate" => Some(RemoteResult::Indeterminate {
                    detail: "timed out".into(),
                }),
                _ => None,
            };
            outcome_status(answer.as_ref()).as_str()
        },
    );
    spec.assert_strings(
        "DisplayStatuses",
        ChangeSetDisplayStatus::ALL.iter().map(|s| s.as_str()),
    );
    spec.assert_strings(
        "DriftCheckedColumns",
        chalk_model::models::change_set::DRIFT_CHECKED_COLUMNS
            .iter()
            .copied(),
    );
}

/// The regression: a device deleted after planning (asset_id goes NULL) used
/// to leave its item `pending` under a `committed` set — read as partial
/// forever, counted as "skipped" in the outcome. It is failed with a reason.
#[tokio::test]
async fn a_device_deleted_after_planning_fails_its_item_with_a_reason() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;
    device(&f, "b", AssetStatus::Active, None).await;
    let (id, hash, count) = plan_status(&f, AssetStatus::Repair).await;
    // ON DELETE SET NULL, as the schema does when the asset row goes.
    sqlx::query("UPDATE change_set_items SET asset_id = NULL WHERE target_ref = 'CB-b'")
        .execute(f.repo.pool())
        .await
        .unwrap();

    let outcome = commit_change_set(&f.sets, &id, &hash, count, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(outcome.applied, 1);
    assert_eq!(outcome.failed, 1);
    assert_eq!(outcome.skipped, 0, "skipped means a person said no");

    let progress = f.sets.item_status_counts(&id).await.unwrap();
    assert_eq!(progress.pending, 0, "a finished commit decided every item");
    let gone = items(&f, &id)
        .await
        .into_iter()
        .find(|i| i.target_ref.as_deref() == Some("CB-b"))
        .unwrap();
    assert_eq!(gone.status, ChangeSetItemStatus::Failed);
    assert!(gone.error.unwrap().contains("deleted"));
}

/// One payload type for the console, the CLI and the worker.
#[test]
fn the_commit_job_payload_round_trips() {
    let set = ChangeSet::planned("cs-1", ChangeSetKind::BulkEdit, "admin", "h", 3);
    let payload = CommitJobPayload::for_set(&set);
    let job = payload.job();
    assert_eq!(job.kind, JobKind::ChangeSetCommit);
    assert_eq!(job.payload["changeSetId"], "cs-1");
    assert_eq!(job.payload["planHash"], "h");
    assert_eq!(job.payload["expectedItemCount"], 3);

    let stored = Job {
        id: "j".into(),
        kind: job.kind,
        status: JobStatus::Queued,
        payload: job.payload,
        run_after: None,
        attempt: 0,
        max_attempts: 1,
        started_at: None,
        finished_at: None,
        last_error: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    assert_eq!(CommitJobPayload::from_job(&stored).unwrap(), payload);
    let broken = Job {
        payload: serde_json::json!({"changeSetId": "cs-1"}),
        ..stored
    };
    assert!(CommitJobPayload::from_job(&broken).is_err());
}

/// A committed set with a failure, ready to be re-armed.
async fn failed_commit(f: &Fx, id: &str) -> Arc<dyn JobRepository> {
    device(f, "a", AssetStatus::Active, None).await;
    google_move_set(f, id, &[("a", "g-a")]).await;
    commit_with(f, Arc::new(UnavailableWriter::new("no write-back")), id, 1).await;
    f.repo.clone()
}

#[tokio::test]
async fn a_finished_commit_is_re_armed_and_a_commit_job_queued() {
    let f = fixture().await;
    let jobs = failed_commit(&f, "cs-1").await;

    let done = rearm_for_retry(&f.sets, &jobs, "cs-1")
        .await
        .unwrap()
        .expect("a committed set with a failure re-arms");
    assert_eq!(done.items, 1);
    let set = f.sets.get_change_set("cs-1").await.unwrap().unwrap();
    assert_eq!(set.status, ChangeSetStatus::Planned);

    let job = jobs.get_job(&done.job_id).await.unwrap().unwrap();
    let payload = CommitJobPayload::from_job(&job).unwrap();
    assert_eq!(payload, CommitJobPayload::for_set(&set));

    // A re-armed set may have partly landed, so it can no longer be
    // discarded as if nothing happened.
    assert!(!f.sets.discard_change_set("cs-1").await.unwrap());
}

/// The regressions: re-arm had no guard. A discarded set came back to life
/// and was committed; a set whose commit was still running went back to
/// `planned` under it, so a second worker could apply the same items.
#[tokio::test]
async fn re_arming_refuses_a_discarded_set_and_a_live_commit() {
    let f = fixture().await;
    let jobs: Arc<dyn JobRepository> = f.repo.clone();

    device(&f, "a", AssetStatus::Active, None).await;
    device(&f, "b", AssetStatus::Active, None).await;

    // Discarded: nothing to come back from.
    google_move_set(&f, "cs-d", &[("a", "g-a")]).await;
    assert!(f.sets.discard_change_set("cs-d").await.unwrap());
    assert!(matches!(
        rearm_for_retry(&f.sets, &jobs, "cs-d").await.unwrap(),
        Err(RearmRefusal::NotRearmable { .. })
    ));
    assert_eq!(
        f.sets.get_change_set("cs-d").await.unwrap().unwrap().status,
        ChangeSetStatus::Discarded
    );

    // Committing, freshly claimed: the commit may still be running.
    google_move_set(&f, "cs-c", &[("b", "g-b")]).await;
    assert!(f
        .sets
        .claim_for_commit("cs-c", "h", 1)
        .await
        .unwrap()
        .is_claimed());
    assert!(matches!(
        rearm_for_retry(&f.sets, &jobs, "cs-c").await.unwrap(),
        Err(RearmRefusal::NotRearmable {
            shown: chalk_model::models::change_set::ChangeSetDisplayStatus::Committing
        })
    ));

    // Interrupted by the clock, but its commit job is still running: refused.
    sqlx::query("UPDATE change_sets SET claimed_at = ?1 WHERE id = 'cs-c'")
        .bind((Utc::now() - chrono::Duration::hours(2)).to_rfc3339())
        .execute(f.repo.pool())
        .await
        .unwrap();
    let job = jobs
        .enqueue(
            &CommitJobPayload::for_set(&f.sets.get_change_set("cs-c").await.unwrap().unwrap())
                .job(),
        )
        .await
        .unwrap();
    assert!(jobs.claim(&job.id, Utc::now()).await.unwrap());
    assert_eq!(
        rearm_for_retry(&f.sets, &jobs, "cs-c").await.unwrap(),
        Err(RearmRefusal::CommitStillRunning {
            job_id: job.id.clone()
        })
    );

    // Once that job is over (swept or failed), the stuck set re-arms.
    jobs.finish(&job.id, JobStatus::Failed, Some("worker died"))
        .await
        .unwrap();
    let done = rearm_for_retry(&f.sets, &jobs, "cs-c")
        .await
        .unwrap()
        .expect("interrupted, and no commit job running");
    assert_eq!(done.items, 1);
}

/// The regression: `retry-failed` counted a never-committed plan's pending
/// items as retryable and queued a commit for it — committing from the CLI a
/// plan nobody approved in the preview. A planned set is refused, untouched.
#[tokio::test]
async fn re_arming_refuses_a_plan_that_was_never_committed() {
    let f = fixture().await;
    let jobs: Arc<dyn JobRepository> = f.repo.clone();
    device(&f, "a", AssetStatus::Active, None).await;
    let (id, _, _) = plan_status(&f, AssetStatus::Repair).await;

    assert!(matches!(
        rearm_for_retry(&f.sets, &jobs, &id).await.unwrap(),
        Err(RearmRefusal::NotRearmable {
            shown: chalk_model::models::change_set::ChangeSetDisplayStatus::Planned
        })
    ));
    let queued = jobs
        .list_jobs(&JobFilter::default(), PageRequest::new(10, 0))
        .await
        .unwrap();
    assert_eq!(queued.total, 0, "no commit job was queued");
    assert_eq!(
        f.sets.get_change_set(&id).await.unwrap().unwrap().status,
        ChangeSetStatus::Planned
    );
}

#[tokio::test]
async fn re_arming_with_nothing_to_retry_changes_nothing() {
    let f = fixture().await;
    let jobs: Arc<dyn JobRepository> = f.repo.clone();
    device(&f, "a", AssetStatus::Active, None).await;
    let (id, hash, count) = plan_status(&f, AssetStatus::Repair).await;
    commit_change_set(&f.sets, &id, &hash, count, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        rearm_for_retry(&f.sets, &jobs, &id).await.unwrap(),
        Err(RearmRefusal::NothingToRetry)
    );
    assert_eq!(
        rearm_for_retry(&f.sets, &jobs, "nope").await.unwrap(),
        Err(RearmRefusal::NotFound)
    );
}

/// The regression: the console's exclude marked an item by bare id, so a
/// form naming an applied item of ANOTHER, committed set overwrote it to
/// `skipped` — erasing the audit truth of a write that happened.
#[tokio::test]
async fn excluding_is_scoped_to_the_set_and_to_pending_items() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;
    let (done_id, hash, count) = plan_status(&f, AssetStatus::Repair).await;
    commit_change_set(&f.sets, &done_id, &hash, count, "admin")
        .await
        .unwrap()
        .unwrap();
    let applied = items(&f, &done_id).await[0].id;

    let (open_id, _, _) = plan_status(&f, AssetStatus::Storage).await;
    let open_item = items(&f, &open_id).await[0].id;

    assert!(
        !f.sets.exclude_item(&open_id, applied).await.unwrap(),
        "an item of another set"
    );
    assert!(
        !f.sets.exclude_item(&done_id, applied).await.unwrap(),
        "an applied item of a committed set"
    );
    assert_eq!(
        items(&f, &done_id).await[0].status,
        ChangeSetItemStatus::Applied
    );

    assert!(f.sets.exclude_item(&open_id, open_item).await.unwrap());
    assert!(
        !f.sets.exclude_item(&open_id, open_item).await.unwrap(),
        "already struck out"
    );
    assert_eq!(
        items(&f, &open_id).await[0].status,
        ChangeSetItemStatus::Skipped
    );
}

/// claim_for_commit stamps claimed_at, which the interrupted window runs from.
#[tokio::test]
async fn the_claim_stamps_when_the_commit_started() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;
    let (id, hash, count) = plan_status(&f, AssetStatus::Repair).await;
    assert!(f
        .sets
        .get_change_set(&id)
        .await
        .unwrap()
        .unwrap()
        .claimed_at
        .is_none());
    let before = Utc::now();
    assert!(f
        .sets
        .claim_for_commit(&id, &hash, count)
        .await
        .unwrap()
        .is_claimed());
    let claimed = f
        .sets
        .get_change_set(&id)
        .await
        .unwrap()
        .unwrap()
        .claimed_at
        .expect("stamped by the claim");
    assert!(claimed >= before - chrono::Duration::seconds(1));
}

// ---------------------------------------------------------------------------
// Compare-and-set against the device (NoSilentOverwrite in the spec)
// ---------------------------------------------------------------------------

/// The regression: the plan hash only compared the stored plan with itself,
/// so a device edited between preview and commit was silently overwritten —
/// here, a bulk assignment would have replaced a hand assignment made in
/// another tab. The item now fails "changed since preview" and the edit
/// stands.
#[tokio::test]
async fn a_device_changed_since_preview_is_failed_not_overwritten() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;
    device(&f, "b", AssetStatus::Active, None).await;
    let plan = plan_change(
        &f.assets,
        &f.sets,
        &all(),
        &PlannedChange::Assign {
            user_sourced_id: "u-1".into(),
        },
        &[],
        "admin",
    )
    .await
    .unwrap();
    let set = f
        .sets
        .get_change_set(&plan.change_set_id)
        .await
        .unwrap()
        .unwrap();

    // Another tab assigns device b by hand after the preview was built.
    f.assets
        .update_asset(
            "b",
            &AssetPatch {
                assigned_user_sourced_id: Patch::Set("u-2".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let outcome = commit_change_set(
        &f.sets,
        &set.id,
        &set.plan_hash,
        set.expected_item_count,
        "admin",
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(outcome.applied, 1, "device a still matched its preview");
    assert_eq!(outcome.failed, 1);

    let b = f.assets.get_asset("b").await.unwrap().unwrap();
    assert_eq!(
        b.assigned_user_sourced_id.as_deref(),
        Some("u-2"),
        "the edit made after the preview stands"
    );
    let failed = items(&f, &set.id)
        .await
        .into_iter()
        .find(|i| i.asset_id.as_deref() == Some("b"))
        .unwrap();
    assert_eq!(failed.status, ChangeSetItemStatus::Failed);
    assert!(failed.error.unwrap().contains("changed since preview"));
    assert_eq!(
        f.assets
            .get_asset("a")
            .await
            .unwrap()
            .unwrap()
            .assigned_user_sourced_id
            .as_deref(),
        Some("u-1")
    );
}

/// Every drift-checked column is one the commit can actually write. The CSV
/// import planned `vendor` and `po_number`, which had no commit rule, so
/// every such item failed with "no commit rule for field".
#[test]
fn every_drift_checked_column_has_a_commit_rule() {
    use chalk_model::models::asset::AssetType;
    for column in chalk_model::models::change_set::DRIFT_CHECKED_COLUMNS {
        let (op, value) = match *column {
            "assigned_user_sourced_id" => (ChangeSetOp::Assign, "u-1".to_string()),
            "status" => (
                ChangeSetOp::ChangeStatus,
                AssetStatus::Active.as_str().to_string(),
            ),
            "match_state" => (
                ChangeSetOp::UpdateField,
                MatchState::Manual.as_str().to_string(),
            ),
            "asset_type" => (
                ChangeSetOp::UpdateField,
                AssetType::Laptop.as_str().to_string(),
            ),
            "purchase_date" | "warranty_expires" => {
                (ChangeSetOp::UpdateField, "2026-01-31".to_string())
            }
            _ => (ChangeSetOp::UpdateField, "value".to_string()),
        };
        let item = ChangeSetItem {
            id: 1,
            change_set_id: "cs".into(),
            asset_id: Some("a".into()),
            target_ref: None,
            google_device_id: None,
            op,
            field: Some((*column).to_string()),
            old_value: None,
            new_value: Some(value),
            remote_target: RemoteTarget::Local,
            status: ChangeSetItemStatus::Pending,
            error: None,
            applied_at: None,
        };
        assert!(patch_for(&item).is_ok(), "no commit rule for {column}");
    }
}

/// The regression for the gap above, end to end: a CSV vendor change lands.
#[tokio::test]
async fn a_vendor_change_commits() {
    let f = fixture().await;
    device(&f, "a", AssetStatus::Active, None).await;
    let item = NewChangeSetItem::update_field("a", "vendor", None, Some("CDW".into()));
    let set = ChangeSet::planned("cs-v", ChangeSetKind::CsvImport, "admin", "h", 1);
    f.sets.create_change_set(&set, &[item]).await.unwrap();
    let outcome = commit_change_set(&f.sets, "cs-v", "h", 1, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(outcome.applied, 1);
    assert_eq!(
        f.assets
            .get_asset("a")
            .await
            .unwrap()
            .unwrap()
            .vendor
            .as_deref(),
        Some("CDW")
    );
}
