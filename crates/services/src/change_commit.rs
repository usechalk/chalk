//! The commit phase of diff-preview-then-commit (ARCHITECTURE.md §6.3, §6.4).
//!
//! # What commit guarantees
//!
//! **Nothing is applied that the operator did not approve.** The claim compares
//! the plan hash and item count against what was previewed, so a change set
//! whose rows drifted — because a sync ran, or someone edited a device in
//! another tab — is refused rather than applied. A diff nobody looked at is
//! never written.
//!
//! **Each item's outcome is persisted before the next one is attempted.**
//! `mark_item_applied` is a single transaction over the asset write, its audit
//! event, and the item's status. There is no state where a device changed but
//! its history disagrees, and a process killed mid-commit leaves per-item truth
//! rather than a set anyone has to guess about.
//!
//! # A re-arm is guarded, never blind
//!
//! [`rearm_for_retry`] is the only way back from a commit: a finished set, or
//! a `committing` one that is interrupted *and* has no commit job still
//! running. Re-arming a set whose commit loop is alive would let a second
//! worker claim it and apply the same items concurrently. A re-armed set can
//! no longer be discarded: part of it has landed.
//!
//! `formal/tla/ChangeSetLifecycle.tla` models all of this — two console tabs,
//! two workers, a crash, a deleted device, and the re-arm.
//!
//! # Google items are refused, not skipped quietly
//!
//! Write-back does not exist yet. An item targeting Google is left `pending`
//! with an explicit reason rather than marked applied or silently dropped —
//! the operator can see exactly which rows are waiting on a capability the
//! product does not have. Marking them `failed` would be worse: it would
//! suggest something went wrong, when nothing was attempted.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::remote_write::{RemoteResult, RemoteWriter, UnavailableWriter};
use chalk_model::error::{ChalkError, Result};
use chalk_model::models::asset::{
    ActorKind, AssetPatch, AssetStatus, MatchState, NewAssetEvent, Patch,
};
use chalk_model::models::change_set::{
    ChangeSet, ChangeSetDisplayStatus, ChangeSetItem, ChangeSetItemStatus, ChangeSetOp,
    ChangeSetStatus, CommitClaim, RemoteTarget,
};
use chalk_model::models::device_action::ChangeStatusAction;
use chalk_model::models::job::{Job, JobFilter, JobKind, JobStatus, NewJob};
use chalk_model::models::page::PageRequest;
use chalk_model::repository::{ChangeSetRepository, JobRepository};

/// How many items one commit pass reads at a time.
const BATCH: i64 = 500;

/// What a `change_set_commit` job carries: the set, and the hash and count the
/// operator's preview was built from, so the worker's claim can refuse a plan
/// that drifted. One type for every producer (the console's commit button,
/// the CLI re-arm) and the consumer (the worker's handler).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitJobPayload {
    pub change_set_id: String,
    pub plan_hash: String,
    pub expected_item_count: i64,
}

impl CommitJobPayload {
    /// The payload approving `set` exactly as it is stored now.
    pub fn for_set(set: &ChangeSet) -> Self {
        Self {
            change_set_id: set.id.clone(),
            plan_hash: set.plan_hash.clone(),
            expected_item_count: set.expected_item_count,
        }
    }

    /// The job to enqueue.
    pub fn job(&self) -> NewJob {
        NewJob::now(JobKind::ChangeSetCommit).with_payload(serde_json::json!(self))
    }

    /// Read a commit job's payload, or say which part is missing.
    pub fn from_job(job: &Job) -> Result<Self> {
        serde_json::from_value(job.payload.clone()).map_err(|e| {
            ChalkError::Sync(format!(
                "commit job {} has a malformed payload: {e}",
                job.id
            ))
        })
    }
}

/// The item status a per-device answer from Google records. `None` is Google
/// saying nothing about the device: never consent for a write, so it is
/// indeterminate, the same as a timeout. `Failed` is the only answer that
/// proves the device did not change.
pub fn outcome_status(answer: Option<&RemoteResult>) -> ChangeSetItemStatus {
    match answer {
        Some(RemoteResult::Applied) => ChangeSetItemStatus::Applied,
        Some(RemoteResult::Failed { .. }) => ChangeSetItemStatus::Failed,
        Some(RemoteResult::Indeterminate { .. }) | None => ChangeSetItemStatus::Indeterminate,
    }
}

/// What a commit did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CommitOutcome {
    pub applied: i64,
    pub skipped: i64,
    /// Sent to Google, outcome unknown. Never retried automatically — a human
    /// re-arms these, because a device that may have been deprovisioned must
    /// not be deprovisioned again on a guess.
    pub indeterminate: i64,
    pub failed: i64,
}

impl CommitOutcome {
    pub fn total(&self) -> i64 {
        self.applied + self.skipped + self.indeterminate + self.failed
    }
}

/// Why a commit could not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitRefusal {
    NotFound,
    AlreadySettled {
        status: String,
    },
    /// The devices moved under the preview. Reported with both sides so an
    /// operator is told what changed rather than merely that something did.
    Stale {
        expected_items: i64,
        actual_items: i64,
    },
}

/// Apply a planned change set.
///
/// `actor` is recorded on every audit event this writes.
pub async fn commit_change_set(
    sets: &Arc<dyn ChangeSetRepository>,
    change_set_id: &str,
    expected_plan_hash: &str,
    expected_item_count: i64,
    actor: &str,
) -> Result<std::result::Result<CommitOutcome, CommitRefusal>> {
    commit_change_set_with(
        sets,
        &(Arc::new(UnavailableWriter::new(
            "Google write-back is not configured on this deployment.",
        )) as Arc<dyn RemoteWriter>),
        change_set_id,
        expected_plan_hash,
        expected_item_count,
        actor,
    )
    .await
}

/// Apply a planned change set, using `writer` for the items only Google can
/// apply.
///
/// Local items are applied first, one at a time, each in its own transaction.
/// Google items are then grouped by operation so a five-hundred-device move
/// goes out as ten calls rather than five hundred — and grouped *after* the
/// local pass, so a failure talking to Google cannot strand local edits that
/// were already safe to make.
pub async fn commit_change_set_with(
    sets: &Arc<dyn ChangeSetRepository>,
    writer: &Arc<dyn RemoteWriter>,
    change_set_id: &str,
    expected_plan_hash: &str,
    expected_item_count: i64,
    actor: &str,
) -> Result<std::result::Result<CommitOutcome, CommitRefusal>> {
    // Read before claiming, purely so the audit trail can say which entry
    // point produced this — "via csv_import" and "via bulk_edit" answer very
    // different questions six months later.
    let kind = sets
        .get_change_set(change_set_id)
        .await?
        .map(|s| s.kind.as_str().to_string())
        .unwrap_or_else(|| "unknown".to_string());

    // The staleness guard. One conditional claim, so two commits of the same
    // set cannot both proceed.
    match sets
        .claim_for_commit(change_set_id, expected_plan_hash, expected_item_count)
        .await?
    {
        CommitClaim::Claimed => {}
        CommitClaim::NotFound => return Ok(Err(CommitRefusal::NotFound)),
        CommitClaim::NotPlanned { status } => {
            return Ok(Err(CommitRefusal::AlreadySettled {
                status: status.as_str().to_string(),
            }))
        }
        CommitClaim::Stale {
            expected_item_count,
            actual_item_count,
            ..
        } => {
            return Ok(Err(CommitRefusal::Stale {
                expected_items: expected_item_count,
                actual_items: actual_item_count,
            }))
        }
    }

    let mut outcome = CommitOutcome::default();
    let mut remote: Vec<ChangeSetItem> = Vec::new();
    let mut offset = 0i64;
    loop {
        let page = sets
            .list_items(change_set_id, None, PageRequest::new(BATCH, offset))
            .await?;
        if page.items.is_empty() {
            break;
        }
        for item in &page.items {
            match apply_one(sets, item, actor, &kind).await {
                Ok(ItemResult::Applied) => outcome.applied += 1,
                Ok(ItemResult::Skipped) => outcome.skipped += 1,
                Ok(ItemResult::Remote) => remote.push(item.clone()),
                Err(e) => {
                    // Recorded against the item, not raised — one device that
                    // cannot be written must not abandon the other 399.
                    tracing::error!("change set {change_set_id} item {} failed: {e}", item.id);
                    sets.mark_item_outcome(
                        item.id,
                        ChangeSetItemStatus::Failed,
                        Some(&e.to_string()),
                    )
                    .await?;
                    outcome.failed += 1;
                }
            }
        }
        offset += page.items.len() as i64;
    }

    if !remote.is_empty() {
        apply_remote(sets, writer, &remote, actor, &kind, &mut outcome).await?;
    }

    sets.finish_commit(change_set_id).await?;
    Ok(Ok(outcome))
}

/// A re-arm that went through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rearmed {
    /// Items moved back to `pending`.
    pub items: i64,
    /// Of those, how many had an unknown outcome and may already have landed.
    pub indeterminate: i64,
    /// The commit job queued to apply them.
    pub job_id: String,
}

/// Why a re-arm was refused. Nothing was changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RearmRefusal {
    NotFound,
    /// No failed, unknown or never-attempted item.
    NothingToRetry,
    /// Planned or discarded (nothing to come back from), or `committing`
    /// inside the liveness window.
    NotRearmable {
        shown: ChangeSetDisplayStatus,
    },
    /// A commit job for this set is still `running`. If its worker died, the
    /// job queue fails it once its lease lapses, and the re-arm is then
    /// allowed.
    CommitStillRunning {
        job_id: String,
    },
}

/// `chalk devices changeset retry-failed`: move the failed, unknown and
/// never-attempted items of a finished (or interrupted) commit back to
/// `pending`, return the set to `planned`, and queue a commit job for them.
///
/// The guard is the point. A set whose stored status cannot become `planned`
/// is refused; a `committing` set must be interrupted (its claim older than
/// the liveness window) **and** have no commit job still running — re-arming
/// under a live commit loop lets a second worker claim the set and apply the
/// same items concurrently. The repository's own conditional `UPDATE` checks
/// the status and window again, atomically.
pub async fn rearm_for_retry(
    sets: &Arc<dyn ChangeSetRepository>,
    jobs: &Arc<dyn JobRepository>,
    change_set_id: &str,
) -> Result<std::result::Result<Rearmed, RearmRefusal>> {
    let Some(set) = sets.get_change_set(change_set_id).await? else {
        return Ok(Err(RearmRefusal::NotFound));
    };
    let before = sets.item_status_counts(change_set_id).await?;
    if before.retryable() == 0 {
        return Ok(Err(RearmRefusal::NothingToRetry));
    }
    let now = chrono::Utc::now();
    let interrupted_or_finished = match set.status {
        ChangeSetStatus::Committing => set.is_interrupted(now),
        status => status.can_transition_to(ChangeSetStatus::Planned),
    };
    if !interrupted_or_finished {
        return Ok(Err(RearmRefusal::NotRearmable {
            shown: before.display_status(&set, now),
        }));
    }
    if set.status == ChangeSetStatus::Committing {
        if let Some(job_id) = running_commit_job(jobs, change_set_id).await? {
            return Ok(Err(RearmRefusal::CommitStillRunning { job_id }));
        }
    }

    let items = sets.rearm_failed_items(change_set_id).await?;
    let after = sets
        .get_change_set(change_set_id)
        .await?
        .ok_or_else(|| ChalkError::Sync(format!("change set {change_set_id} vanished")))?;
    if after.status != ChangeSetStatus::Planned {
        // The repository's guard refused: something moved the set between
        // the read above and the write.
        let shown = sets
            .item_status_counts(change_set_id)
            .await?
            .display_status(&after, chrono::Utc::now());
        return Ok(Err(RearmRefusal::NotRearmable { shown }));
    }

    // The hash and count are unchanged by a re-arm (items are re-armed, not
    // added), so the payload approves exactly the plan that was approved.
    let job = jobs
        .enqueue(&CommitJobPayload::for_set(&after).job())
        .await?;
    Ok(Ok(Rearmed {
        items,
        indeterminate: before.indeterminate,
        job_id: job.id,
    }))
}

/// The id of a `running` commit job for this set, if there is one.
async fn running_commit_job(
    jobs: &Arc<dyn JobRepository>,
    change_set_id: &str,
) -> Result<Option<String>> {
    let filter = JobFilter {
        kind: Some(JobKind::ChangeSetCommit),
        status: Some(JobStatus::Running),
    };
    let mut offset = 0i64;
    loop {
        let page = jobs
            .list_jobs(&filter, PageRequest::new(BATCH, offset))
            .await?;
        if let Some(job) = page
            .items
            .iter()
            .find(|j| CommitJobPayload::from_job(j).is_ok_and(|p| p.change_set_id == change_set_id))
        {
            return Ok(Some(job.id.clone()));
        }
        if page.items.len() < BATCH as usize {
            return Ok(None);
        }
        offset += page.items.len() as i64;
    }
}

/// Apply every Google-targeted item, grouped so each operation goes out once.
///
/// Items with no `google_device_id` are failed rather than sent: Google is
/// addressed by device id, and a device Chalk has never synced has none. That
/// is a real state — a hand-created or CSV-imported asset — and it has to say
/// so rather than being silently dropped.
async fn apply_remote(
    sets: &Arc<dyn ChangeSetRepository>,
    writer: &Arc<dyn RemoteWriter>,
    items: &[ChangeSetItem],
    actor: &str,
    kind: &str,
    outcome: &mut CommitOutcome,
) -> Result<()> {
    // Group by exactly what will be sent, so two different target OUs never
    // end up in one call.
    // The key includes the field: two UpdateField items writing the same
    // value into different columns must never share a call.
    let mut groups: BTreeMap<(&'static str, String, String), (ChangeSetOp, Vec<&ChangeSetItem>)> =
        BTreeMap::new();
    for item in items {
        if item
            .google_device_id
            .as_deref()
            .unwrap_or_default()
            .is_empty()
        {
            sets.mark_item_outcome(
                item.id,
                ChangeSetItemStatus::Failed,
                Some(
                    "this device has no Google device id, so Google has no way to \
                     address it — it was added in Chalk and has never synced",
                ),
            )
            .await?;
            outcome.failed += 1;
            continue;
        }
        let target = item.new_value.clone().unwrap_or_default();
        let field = item.field.clone().unwrap_or_default();
        groups
            .entry((item.op.as_str(), field, target))
            .or_insert_with(|| (item.op, Vec::new()))
            .1
            .push(item);
    }

    for ((_, field, target), (op, group)) in groups {
        let device_ids: Vec<String> = group
            .iter()
            .map(|i| i.google_device_id.clone().unwrap_or_default())
            .collect();

        let results = match op {
            ChangeSetOp::MoveOu => writer.move_to_ou(&target, &device_ids).await,
            // Annotated-metadata write-back: the field names the column, the
            // value is what lands (empty clears). The writer refuses fields
            // it does not recognize.
            ChangeSetOp::UpdateField => writer.write_field(&field, &target, &device_ids).await,
            ChangeSetOp::ChangeStatus => match ChangeStatusAction::parse_item_value(&target) {
                Ok(action) => writer.change_status(action, &device_ids).await,
                Err(e) => {
                    // A malformed action is a plan defect, not a Google
                    // failure. Nothing was sent, so every item is `failed`.
                    for item in &group {
                        sets.mark_item_outcome(
                            item.id,
                            ChangeSetItemStatus::Failed,
                            Some(&e.to_string()),
                        )
                        .await?;
                        outcome.failed += 1;
                    }
                    continue;
                }
            },
            other => {
                for item in &group {
                    sets.mark_item_outcome(
                        item.id,
                        ChangeSetItemStatus::Failed,
                        Some(&format!("no remote rule for op {}", other.as_str())),
                    )
                    .await?;
                    outcome.failed += 1;
                }
                continue;
            }
        };

        // Map answers back by device id. An item Google said nothing about is
        // indeterminate, not applied — silence is never consent for a write.
        let by_device: BTreeMap<&str, &RemoteResult> = results
            .iter()
            .map(|o| (o.device_id.as_str(), &o.result))
            .collect();

        for item in &group {
            let device = item.google_device_id.as_deref().unwrap_or_default();
            let answer = by_device.get(device).copied();
            let detail = match answer {
                Some(RemoteResult::Failed { message }) => message.as_str(),
                Some(RemoteResult::Indeterminate { detail }) => detail.as_str(),
                Some(RemoteResult::Applied) => "",
                None => "Google returned no outcome for this device",
            };
            match outcome_status(answer) {
                ChangeSetItemStatus::Applied => {
                    let event = remote_event(item, actor, kind);
                    match remote_patch(item) {
                        Ok(patch) => {
                            sets.mark_item_applied(item.id, Some(&patch), &event)
                                .await?;
                            outcome.applied += 1;
                        }
                        Err(e) => {
                            // The remote write landed; only the local mirror
                            // failed. Recorded as indeterminate so nobody
                            // re-runs the Google call.
                            sets.mark_item_outcome(
                                item.id,
                                ChangeSetItemStatus::Indeterminate,
                                Some(&format!("applied in Google, not mirrored locally: {e}")),
                            )
                            .await?;
                            outcome.indeterminate += 1;
                        }
                    }
                }
                ChangeSetItemStatus::Failed => {
                    sets.mark_item_outcome(item.id, ChangeSetItemStatus::Failed, Some(detail))
                        .await?;
                    outcome.failed += 1;
                }
                status => {
                    sets.mark_item_outcome(item.id, status, Some(detail))
                        .await?;
                    outcome.indeterminate += 1;
                }
            }
        }
    }
    Ok(())
}

/// The local mirror of a remote write. Chalk records what Google now holds, so
/// the inventory does not disagree with the tenant until the next sync.
fn remote_patch(item: &ChangeSetItem) -> Result<AssetPatch> {
    Ok(match item.op {
        ChangeSetOp::MoveOu => AssetPatch {
            org_unit_path: match item.new_value.as_deref() {
                Some(v) if !v.is_empty() => Patch::Set(v.to_string()),
                _ => Patch::Clear,
            },
            ..Default::default()
        },
        ChangeSetOp::ChangeStatus => {
            let action = ChangeStatusAction::parse_item_value(
                item.new_value.as_deref().unwrap_or_default(),
            )?;
            AssetPatch {
                status: Some(match action {
                    ChangeStatusAction::Deprovision(_) => AssetStatus::Retired,
                    ChangeStatusAction::Disable => AssetStatus::Storage,
                    ChangeStatusAction::Reenable => AssetStatus::Active,
                }),
                ..Default::default()
            }
        }
        // Annotated write-back: mirror what Google now holds into the same
        // columns the sync reads back, so the next sync sees agreement.
        ChangeSetOp::UpdateField => {
            let value = match item.new_value.as_deref() {
                Some(v) if !v.is_empty() => Patch::Set(v.to_string()),
                _ => Patch::Clear,
            };
            match item.field.as_deref() {
                Some("annotated_user") => AssetPatch {
                    annotated_user: value,
                    ..Default::default()
                },
                Some("annotated_asset_id") => AssetPatch {
                    annotated_asset_id: value,
                    ..Default::default()
                },
                other => {
                    return Err(chalk_model::error::ChalkError::Sync(format!(
                        "no local mirror for field {other:?}"
                    )))
                }
            }
        }
        other => {
            return Err(chalk_model::error::ChalkError::Sync(format!(
                "no local mirror for op {}",
                other.as_str()
            )))
        }
    })
}

fn remote_event(item: &ChangeSetItem, actor: &str, kind: &str) -> NewAssetEvent {
    NewAssetEvent {
        asset_id: item.asset_id.clone().unwrap_or_default(),
        actor: actor.to_string(),
        actor_kind: ActorKind::Admin,
        event_type: event_type_for(item.op),
        payload: Some(serde_json::json!({
            "field": item.field,
            "old": item.old_value,
            "new": item.new_value,
            "via": kind,
            "target": "google",
            "changeSetId": item.change_set_id,
        })),
    }
}

enum ItemResult {
    Applied,
    Skipped,
    /// Needs Google. Collected and applied in one grouped pass, so a
    /// five-hundred-device move is ten calls rather than five hundred.
    Remote,
}

async fn apply_one(
    sets: &Arc<dyn ChangeSetRepository>,
    item: &ChangeSetItem,
    actor: &str,
    kind: &str,
) -> Result<ItemResult> {
    // Already decided — struck out at preview, or applied by an earlier pass
    // that was interrupted. Re-applying would double-write.
    if item.status != ChangeSetItemStatus::Pending {
        return Ok(ItemResult::Skipped);
    }

    if item.remote_target == RemoteTarget::Google {
        // Held back for the grouped remote pass rather than applied here.
        return Ok(ItemResult::Remote);
    }

    // A create carries its whole asset, id and all, so the row an operator
    // approved in the preview is exactly the row that gets written.
    if item.op == ChangeSetOp::Create {
        let raw = item.new_value.as_deref().unwrap_or_default();
        let asset: chalk_model::models::asset::Asset = serde_json::from_str(raw).map_err(|e| {
            chalk_model::error::ChalkError::Sync(format!(
                "change set item {} is not an asset: {e}",
                item.id
            ))
        })?;
        let event = NewAssetEvent {
            asset_id: asset.id.clone(),
            actor: actor.to_string(),
            actor_kind: ActorKind::Admin,
            event_type: chalk_model::models::asset::AssetEventType::Imported,
            payload: Some(serde_json::json!({
                "assetTag": asset.asset_tag,
                "serialNumber": asset.serial_number,
                "source": asset.source.as_str(),
                "via": kind,
                "changeSetId": item.change_set_id,
            })),
        };
        sets.mark_item_created(item.id, &asset, &event).await?;
        return Ok(ItemResult::Applied);
    }

    // The device was deleted after planning (`asset_id` is ON DELETE SET
    // NULL). Failed with a reason: leaving it `pending` made a finished
    // commit read as `partial` forever while the outcome counted it skipped,
    // and `skipped` is reserved for a person saying no.
    let Some(asset_id) = item.asset_id.as_deref() else {
        return Err(ChalkError::Sync(format!(
            "the device {} was deleted after this change was planned",
            item.target_ref.as_deref().unwrap_or("this item named")
        )));
    };

    let patch = patch_for(item)?;
    let event = NewAssetEvent {
        asset_id: asset_id.to_string(),
        actor: actor.to_string(),
        actor_kind: ActorKind::Admin,
        event_type: event_type_for(item.op),
        payload: Some(serde_json::json!({
            "field": item.field,
            "old": item.old_value,
            "new": item.new_value,
            "via": kind,
            "changeSetId": item.change_set_id,
        })),
    };

    // The atom: asset write, audit row and item status in one transaction.
    // No `AssetRepository` is needed here — `mark_item_applied` owns the whole
    // write, which is exactly why it exists.
    sets.mark_item_applied(item.id, Some(&patch), &event)
        .await?;
    Ok(ItemResult::Applied)
}

/// Turn one item into the patch that applies it.
///
/// Values are re-parsed from the stored strings rather than trusted, so a row
/// hand-edited in the database cannot write a status the enum does not have.
fn patch_for(item: &ChangeSetItem) -> Result<AssetPatch> {
    let new = item.new_value.as_deref();
    Ok(match item.op {
        ChangeSetOp::Assign => AssetPatch {
            assigned_user_sourced_id: match new {
                Some(v) if !v.is_empty() => Patch::Set(v.to_string()),
                _ => Patch::Clear,
            },
            // An operator's decision outranks the matcher, and must survive the
            // next sync — which refuses to touch `manual` rows.
            match_state: Some(MatchState::Manual),
            ..Default::default()
        },
        ChangeSetOp::Unassign => AssetPatch {
            assigned_user_sourced_id: Patch::Clear,
            match_state: Some(MatchState::Manual),
            ..Default::default()
        },
        ChangeSetOp::ChangeStatus => AssetPatch {
            status: Some(AssetStatus::parse(new.unwrap_or_default())?),
            ..Default::default()
        },
        ChangeSetOp::UpdateField => match item.field.as_deref() {
            Some("match_state") => AssetPatch {
                match_state: Some(MatchState::parse(new.unwrap_or_default())?),
                ..Default::default()
            },
            // The CSV-importable columns. A CSV cannot clear a field — an empty
            // cell means "unchanged" — so every one of these is a `Set`.
            Some("asset_tag") => AssetPatch {
                asset_tag: text(new),
                ..Default::default()
            },
            Some("serial_number") => AssetPatch {
                serial_number: text(new),
                ..Default::default()
            },
            Some("asset_type") => AssetPatch {
                asset_type: Some(chalk_model::models::asset::AssetType::parse(
                    new.unwrap_or_default(),
                )?),
                ..Default::default()
            },
            Some("make") => AssetPatch {
                make: text(new),
                ..Default::default()
            },
            Some("model") => AssetPatch {
                model: text(new),
                ..Default::default()
            },
            Some("location") => AssetPatch {
                location: text(new),
                ..Default::default()
            },
            Some("funding_source") => AssetPatch {
                funding_source: text(new),
                ..Default::default()
            },
            // The CSV import plans these two; without a rule here every such
            // item failed at commit with "no commit rule for field".
            Some("vendor") => AssetPatch {
                vendor: text(new),
                ..Default::default()
            },
            Some("po_number") => AssetPatch {
                po_number: text(new),
                ..Default::default()
            },
            Some("notes") => AssetPatch {
                notes: text(new),
                ..Default::default()
            },
            Some("purchase_date") => AssetPatch {
                purchase_date: date(new)?,
                ..Default::default()
            },
            Some("warranty_expires") => AssetPatch {
                warranty_expires: date(new)?,
                ..Default::default()
            },
            other => {
                return Err(chalk_model::error::ChalkError::Sync(format!(
                    "no commit rule for field {other:?}"
                )))
            }
        },
        other => {
            return Err(chalk_model::error::ChalkError::Sync(format!(
                "no commit rule for op {}",
                other.as_str()
            )))
        }
    })
}

/// A stored string as a nullable text column. An absent value is a clear —
/// which the CSV path never produces, but the bulk-edit path may.
fn text(new: Option<&str>) -> Patch<String> {
    match new {
        Some(v) if !v.is_empty() => Patch::Set(v.to_string()),
        _ => Patch::Clear,
    }
}

/// A stored string as a date, re-parsed rather than trusted so a row
/// hand-edited in the database cannot write a value the column cannot hold.
fn date(new: Option<&str>) -> Result<Patch<chrono::NaiveDate>> {
    let Some(v) = new.filter(|v| !v.is_empty()) else {
        return Ok(Patch::Clear);
    };
    chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d")
        .map(Patch::Set)
        .map_err(|_| chalk_model::error::ChalkError::Sync(format!("{v:?} is not a date")))
}

fn event_type_for(op: ChangeSetOp) -> chalk_model::models::asset::AssetEventType {
    use chalk_model::models::asset::AssetEventType as E;
    match op {
        ChangeSetOp::Assign => E::Assigned,
        ChangeSetOp::Unassign => E::Unassigned,
        ChangeSetOp::ChangeStatus => E::StatusChanged,
        ChangeSetOp::MoveOu => E::MovedOu,
        _ => E::FieldChanged,
    }
}

#[cfg(test)]
mod tests;
