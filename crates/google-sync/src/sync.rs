//! Delta sync engine for Google Workspace user provisioning.
//!
//! Two TLA+ specs model this module. `formal/tla/GoogleUserSync.tla` covers
//! what a run plans and does per user ([`plan_user`], [`gate_action`], the
//! payloads, and what a create does when its address is already taken; see
//! [`crate::adopt`]) and what it records. `formal/tla/GoogleSyncRunGuard.tla`
//! covers the run row and the single-live-run guard (`claim_live_run`).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use chrono::{Duration, Utc};
use sha2::{Digest, Sha256};
use tracing::{debug, info, warn};

use chalk_model::config::GoogleSyncConfig;
use chalk_model::error::{ChalkError, Result};
use chalk_model::models::common::{RoleType, Status};
use chalk_model::models::google_sync::{
    GoogleSyncRunStatus, GoogleSyncStatus, GoogleSyncUserState,
};
use chalk_model::models::sync::UserFilter;
use chalk_model::models::user::User;
use chalk_model::repository::ChalkRepository;

use crate::adopt::{
    external_ids_with_marker, identity_marker, marker_of, settle_taken, AdoptedBy, ConflictReason,
    Directory, Marker, Outcome, Taken,
};
use crate::client::{CreateOutcome, GoogleAdminClient};
use crate::models::{GoogleExternalId, GoogleUser, GoogleUserName};
use crate::ou::{ensure_ou_path, resolve_ou_path};
use crate::username::UsernameAllocator;

/// A live run still `running` after this long is presumed to have crashed:
/// the next live run marks it failed instead of waiting on it forever. A
/// district-sized run finishes in well under this.
pub const STALE_RUN_AFTER_HOURS: i64 = 12;

/// How many recent run rows the single-live-run guard examines.
const RUN_GUARD_LOOKBACK: i64 = 50;

/// An existing Google account a run took over for a roster user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncAdoption {
    pub user_sourced_id: String,
    /// The adopted account's primary address.
    pub address: String,
    pub by: AdoptedBy,
}

/// A roster user left without an account because the address planned for
/// them is held by one the run may not adopt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncConflict {
    pub user_sourced_id: String,
    /// The planned address.
    pub address: String,
    pub reason: ConflictReason,
}

impl SyncConflict {
    /// What an operator reads, and what is stored as the user's reason.
    pub fn message(&self) -> String {
        self.reason.message(&self.address)
    }
}

/// Summary of a sync run.
#[derive(Debug, Clone)]
pub struct SyncSummary {
    pub users_created: i64,
    /// Accounts updated, adopted ones included.
    pub users_updated: i64,
    pub users_suspended: i64,
    pub ous_created: i64,
    pub dry_run: bool,
    /// Existing accounts taken over (each also counted in `users_updated`).
    pub adoptions: Vec<SyncAdoption>,
    /// Users whose create could not go ahead. Each is recorded on the user
    /// and the run carries on: one taken address used to stop the run, on
    /// every run, for everyone after it.
    pub conflicts: Vec<SyncConflict>,
}

impl SyncSummary {
    fn new(dry_run: bool) -> Self {
        Self {
            users_created: 0,
            users_updated: 0,
            users_suspended: 0,
            ous_created: 0,
            dry_run,
            adoptions: Vec::new(),
            conflicts: Vec::new(),
        }
    }

    fn adopted(&mut self, user: &User, account: &GoogleUser, by: AdoptedBy) {
        self.users_updated += 1;
        self.adoptions.push(SyncAdoption {
            user_sourced_id: user.sourced_id.clone(),
            address: account.primary_email.clone(),
            by,
        });
    }

    /// Count what a create would do, for a dry run.
    fn tally_create(&mut self, user: &User, address: String, outcome: Outcome) {
        match outcome {
            Outcome::Create => self.users_created += 1,
            Outcome::Taken(Taken::Adopt { account, by }) => self.adopted(user, &account, by),
            Outcome::Taken(Taken::Conflict(reason)) => self.conflicts.push(SyncConflict {
                user_sourced_id: user.sourced_id.clone(),
                address,
                reason,
            }),
        }
    }
}

/// What a sync does for one roster user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAction {
    /// No account yet: create one (or adopt the one that holds the address,
    /// or record a conflict; see [`crate::adopt`]).
    Create,
    /// Synced fields changed: update the account.
    Update,
    /// Chalk suspended this account and the user is back: update it and
    /// lift the suspension in the same request.
    Reactivate,
    /// The user left the roster: suspend the account.
    Suspend,
    /// Nothing to do.
    Nothing,
}

impl UserAction {
    pub const ALL: [UserAction; 5] = [
        Self::Create,
        Self::Update,
        Self::Reactivate,
        Self::Suspend,
        Self::Nothing,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Reactivate => "reactivate",
            Self::Suspend => "suspend",
            Self::Nothing => "nothing",
        }
    }

    /// The stored status once the action has been applied in Google.
    pub fn status_after(self) -> Option<GoogleSyncStatus> {
        match self {
            Self::Create | Self::Update | Self::Reactivate => Some(GoogleSyncStatus::Synced),
            Self::Suspend => Some(GoogleSyncStatus::Suspended),
            Self::Nothing => None,
        }
    }
}

/// The planning rule: what to do for a user given their stored status
/// (`None` when Chalk has never provisioned them), whether they are active
/// in the roster, and whether their synced fields changed.
///
/// A returning user whose account Chalk suspended is always reactivated.
/// That case used to fall through to "nothing" (fields unchanged) or to a
/// plain update that never lifted the suspension (fields changed), so a
/// re-enrolled student's account stayed suspended for good. A user whose
/// last create was a conflict holds no account: the create is retried while
/// they are active, and there is nothing to suspend once they leave.
pub fn plan_user(stored: Option<&GoogleSyncStatus>, active: bool, changed: bool) -> UserAction {
    match (stored, active) {
        (None | Some(GoogleSyncStatus::Conflict), true) => UserAction::Create,
        (None | Some(GoogleSyncStatus::Conflict), false) => UserAction::Nothing,
        (Some(GoogleSyncStatus::Suspended), true) => UserAction::Reactivate,
        (Some(GoogleSyncStatus::Suspended), false) => UserAction::Nothing,
        (Some(_), true) if changed => UserAction::Update,
        (Some(_), true) => UserAction::Nothing,
        (Some(_), false) => UserAction::Suspend,
    }
}

/// Apply the configuration switches to a planned action: `provision_users =
/// false` creates no accounts (it used to be ignored) and so adopts none
/// either, and `suspend_inactive = false` suspends none.
pub fn gate_action(action: UserAction, config: &GoogleSyncConfig) -> UserAction {
    match action {
        UserAction::Create if !config.provision_users => UserAction::Nothing,
        UserAction::Suspend if !config.suspend_inactive => UserAction::Nothing,
        other => other,
    }
}

/// Whether an action needs the run to list the directory first. A create
/// must know what already holds its address, a dry one included; a live
/// update or reactivation adds Chalk's marker to an account that lacks it,
/// which needs the account's own external ids (Google replaces the list).
pub fn reads_directory(action: UserAction, dry_run: bool) -> bool {
    match action {
        UserAction::Create => true,
        UserAction::Update | UserAction::Reactivate => !dry_run,
        UserAction::Suspend | UserAction::Nothing => false,
    }
}

/// Whether a run takes part in the single-live-run guard. Dry runs write
/// nothing, so any number of them may overlap a live run.
pub fn is_guarded(dry_run: bool) -> bool {
    !dry_run
}

fn user_name(user: &User) -> GoogleUserName {
    GoogleUserName {
        given_name: user.given_name.clone(),
        family_name: user.family_name.clone(),
    }
}

/// The request that creates an account: a random initial password that must
/// be changed at first sign-in, explicitly not suspended, and carrying
/// Chalk's identity marker so the account can be recognised as this user's
/// even if Chalk loses its own record of it.
pub fn create_payload(email: &str, user: &User, ou_path: Option<String>) -> GoogleUser {
    GoogleUser {
        primary_email: email.to_string(),
        name: user_name(user),
        suspended: Some(false),
        org_unit_path: ou_path,
        password: Some(uuid::Uuid::new_v4().to_string()),
        change_password_at_next_login: Some(true),
        external_ids: Some(vec![identity_marker(&user.sourced_id)]),
        ..Default::default()
    }
}

/// The request that updates (or adopts) an account: name and OU. A plain
/// update never mentions suspension (an administrator's own suspension is
/// left alone); a reactivation carries `suspended: false`. `external_ids`
/// is sent only to add Chalk's marker to an account that lacks it.
pub fn update_payload(
    email: &str,
    user: &User,
    ou_path: Option<String>,
    reactivate: bool,
    external_ids: Option<Vec<GoogleExternalId>>,
) -> GoogleUser {
    GoogleUser {
        primary_email: email.to_string(),
        name: user_name(user),
        suspended: reactivate.then_some(false),
        org_unit_path: ou_path,
        external_ids,
        ..Default::default()
    }
}

/// The address a conflicted create planned. The retry keeps it, so a user
/// is never moved on to another address because one they cannot have is
/// taken.
fn retry_address(stored: Option<&GoogleSyncUserState>) -> Option<&str> {
    stored
        .filter(|s| s.sync_status == GoogleSyncStatus::Conflict)
        .and_then(|s| s.google_email.as_deref())
}

/// One active roster user and what the run will do for them.
struct Planned<'a> {
    user: &'a User,
    stored: Option<&'a GoogleSyncUserState>,
    field_hash: String,
    action: UserAction,
}

/// Where users go in the OU tree, and which OUs exist so far.
struct OuPlacement {
    /// Whether Chalk creates missing OUs (live runs with `manage_ous`).
    manage: bool,
    known: HashSet<String>,
    school_names: HashMap<String, String>,
}

/// Delta sync engine that provisions Google Workspace accounts from roster data.
pub struct GoogleSyncEngine<R: ChalkRepository + ?Sized> {
    repo: Arc<R>,
    client: GoogleAdminClient,
    config: GoogleSyncConfig,
}

impl<R: ChalkRepository + ?Sized> GoogleSyncEngine<R> {
    /// Create a new sync engine.
    pub fn new(repo: Arc<R>, client: GoogleAdminClient, config: GoogleSyncConfig) -> Self {
        Self {
            repo,
            client,
            config,
        }
    }

    /// Run a delta sync. A dry run writes nothing, to Google or to Chalk;
    /// one that would create accounts reads the directory to report what
    /// it would adopt and which users have a conflict.
    ///
    /// The run row always ends `completed` or `failed`, and a failed run
    /// records the work it did before failing: it used to record zeros even
    /// after creating or suspending accounts. A conflict is not a failure.
    pub async fn run_sync(&self, dry_run: bool) -> Result<SyncSummary> {
        let run = self.repo.create_google_sync_run(dry_run).await?;
        self.run_sync_in(run.id, dry_run).await
    }

    /// Run a sync recorded on a row the caller already opened with
    /// `create_google_sync_run(dry_run)` and has not touched since. The engine
    /// adopts that row: it is the one the single-live-run guard excludes as
    /// "this run" and the one marked `completed` or `failed` at the end.
    ///
    /// The console runner opens its row before building the engine, so that
    /// a bad key or missing setting still shows up in the History tab. It
    /// used to call [`Self::run_sync`] after that, which opened a second
    /// row, and the guard then saw the runner's own row as another live run
    /// and refused: every console and hosted Google sync failed with "another
    /// Google Workspace sync is still running" (GoogleSyncRunGuard
    /// `RefusedOnlyByAnotherRun`).
    pub async fn run_sync_in(&self, run_id: i64, dry_run: bool) -> Result<SyncSummary> {
        let mut summary = SyncSummary::new(dry_run);

        if is_guarded(dry_run) {
            let refusal = match self.claim_live_run(run_id).await {
                Ok(None) => None,
                Ok(Some(other)) => Some(ChalkError::GoogleSync(format!(
                    "another Google Workspace sync (run #{other}) is still running; \
                     not starting a second one alongside it"
                ))),
                Err(e) => Some(e),
            };
            if let Some(e) = refusal {
                self.record_failure(run_id, &summary, &e).await;
                return Err(e);
            }
        }

        info!(run_id, dry_run, "starting Google Workspace sync");

        match self.execute_sync(dry_run, &mut summary).await {
            Ok(()) => {
                self.record_run(run_id, GoogleSyncRunStatus::Completed, &summary, None)
                    .await?;
                info!(
                    run_id,
                    users_created = summary.users_created,
                    users_updated = summary.users_updated,
                    users_adopted = summary.adoptions.len(),
                    users_suspended = summary.users_suspended,
                    ous_created = summary.ous_created,
                    conflicts = summary.conflicts.len(),
                    dry_run,
                    "Google Workspace sync completed"
                );
                Ok(summary)
            }
            Err(e) => {
                self.record_failure(run_id, &summary, &e).await;
                Err(e)
            }
        }
    }

    async fn record_run(
        &self,
        run_id: i64,
        status: GoogleSyncRunStatus,
        summary: &SyncSummary,
        error: Option<&str>,
    ) -> Result<()> {
        self.repo
            .update_google_sync_run(
                run_id,
                status,
                summary.users_created,
                summary.users_updated,
                summary.users_suspended,
                summary.ous_created,
                error,
            )
            .await
    }

    /// Record a failed run with its partial counts. A failure to record is
    /// logged rather than returned, so the caller sees the error that
    /// actually stopped the run instead of the bookkeeping one.
    async fn record_failure(&self, run_id: i64, summary: &SyncSummary, e: &ChalkError) {
        let message = e.to_string();
        if let Err(record_err) = self
            .record_run(run_id, GoogleSyncRunStatus::Failed, summary, Some(&message))
            .await
        {
            warn!(run_id, error = %record_err, "could not record the failed Google sync run");
        }
    }

    /// The single-live-run guard, run after this run's row exists. Returns
    /// the id of another live run still in progress, if there is one. A live
    /// run still `running` past [`STALE_RUN_AFTER_HOURS`] is presumed crashed
    /// and marked failed so it cannot block every later run.
    ///
    /// Two `chalk google-sync` processes (a cron entry and an operator) used
    /// to run side by side, each acting on its own snapshot: one could
    /// reactivate an account while the other suspended it, leaving the
    /// stored state contradicting Google. Checking *after* inserting means two
    /// simultaneous starters see each other and both stand down, which is
    /// safe; neither can miss the other.
    async fn claim_live_run(&self, run_id: i64) -> Result<Option<i64>> {
        let stale_before = Utc::now() - Duration::hours(STALE_RUN_AFTER_HOURS);
        let mut blocker = None;
        for other in self
            .repo
            .list_google_sync_runs(RUN_GUARD_LOOKBACK)
            .await?
            .iter()
            .filter(|r| {
                r.id != run_id && r.status == GoogleSyncRunStatus::Running && is_guarded(r.dry_run)
            })
        {
            if other.started_at < stale_before {
                warn!(
                    run_id = other.id,
                    "marking a Google sync run that never finished as failed"
                );
                self.repo
                    .update_google_sync_run(
                        other.id,
                        GoogleSyncRunStatus::Failed,
                        other.users_created,
                        other.users_updated,
                        other.users_suspended,
                        other.ous_created,
                        Some(&format!(
                            "interrupted: no completion was recorded within \
                             {STALE_RUN_AFTER_HOURS} hours"
                        )),
                    )
                    .await?;
            } else {
                blocker.get_or_insert(other.id);
            }
        }
        Ok(blocker)
    }

    async fn execute_sync(&self, dry_run: bool, summary: &mut SyncSummary) -> Result<()> {
        let domain = self
            .config
            .workspace_domain
            .as_deref()
            .ok_or_else(|| ChalkError::GoogleSync("workspace_domain not configured".into()))?;

        // Load all active roster users
        let all_users = self.repo.list_users(&UserFilter::default()).await?;
        let active_users: Vec<&User> = all_users
            .iter()
            .filter(|u| u.status == Status::Active && u.enabled_user)
            .collect();

        // Load existing sync states
        let sync_states = self.repo.list_sync_states().await?;
        let state_map: HashMap<&str, &GoogleSyncUserState> = sync_states
            .iter()
            .map(|s| (s.user_sourced_id.as_str(), s))
            .collect();
        let active_ids: HashSet<&str> =
            active_users.iter().map(|u| u.sourced_id.as_str()).collect();

        // Usernames avoid every address Chalk already holds, a conflicted
        // user's planned one included (it stays theirs for the retry).
        let mut usernames = UsernameAllocator::new(
            domain,
            sync_states.iter().filter_map(|s| s.google_email.as_deref()),
        );

        // `{school}` is the school's name. `user.orgs` holds org sourced
        // ids, which used to be substituted verbatim and produced OUs named
        // after opaque identifiers.
        let school_names: HashMap<String, String> = if self.config.ou_mapping.is_some() {
            self.repo
                .list_orgs()
                .await?
                .into_iter()
                .map(|o| (o.sourced_id, o.name))
                .collect()
        } else {
            HashMap::new()
        };

        // OUs are created only when Chalk manages them. The listing failing
        // is an error: it used to be swallowed, after which every OU looked
        // missing and the run died on a confusing create error instead.
        let manage_ous = !dry_run && self.config.manage_ous && self.config.ou_mapping.is_some();
        let known_ous: HashSet<String> = if manage_ous {
            self.client
                .list_org_units()
                .await?
                .into_iter()
                .map(|ou| ou.org_unit_path)
                .collect()
        } else {
            HashSet::new()
        };
        let mut ous = OuPlacement {
            manage: manage_ous,
            known: known_ous,
            school_names,
        };

        // Plan everyone first: whether the run reads the directory depends
        // on what it will do.
        let plans: Vec<Planned> = active_users
            .iter()
            .map(|user| {
                let field_hash = compute_field_hash(user);
                let stored = state_map.get(user.sourced_id.as_str()).copied();
                let planned = plan_user(
                    stored.map(|s| &s.sync_status),
                    true,
                    stored.is_some_and(|s| s.field_hash != field_hash),
                );
                let action = gate_action(planned, &self.config);
                if action != planned {
                    debug!(
                        user = %user.sourced_id,
                        planned = planned.name(),
                        "skipped: switched off in configuration"
                    );
                }
                Planned {
                    user,
                    stored,
                    field_hash,
                    action,
                }
            })
            .collect();

        let directory = if plans.iter().any(|p| reads_directory(p.action, dry_run)) {
            Some(Directory::new(self.client.list_all_users().await?))
        } else {
            None
        };

        for p in &plans {
            match p.action {
                UserAction::Create => {
                    let address = usernames.allocate_for(
                        &p.user.given_name,
                        &p.user.family_name,
                        retry_address(p.stored),
                    );
                    let outcome = directory.as_ref().map_or(Outcome::Create, |d| {
                        d.resolve(&p.user.sourced_id, &address, self.config.adopt_existing)
                    });
                    if dry_run {
                        summary.tally_create(p.user, address, outcome);
                    } else {
                        self.provision(p, address, outcome, &mut ous, summary)
                            .await?;
                    }
                }
                UserAction::Update | UserAction::Reactivate if dry_run => {
                    summary.users_updated += 1;
                }
                UserAction::Update | UserAction::Reactivate => {
                    self.update(p, directory.as_ref(), &mut ous, summary)
                        .await?;
                }
                // plan_user never suspends an active user.
                UserAction::Suspend | UserAction::Nothing => {}
            }
        }

        // Departed users: a sync state whose user is no longer active.
        for state in &sync_states {
            if active_ids.contains(state.user_sourced_id.as_str()) {
                continue;
            }
            let action = gate_action(
                plan_user(Some(&state.sync_status), false, false),
                &self.config,
            );
            let Some(status_after) = action.status_after() else {
                continue;
            };
            // Only a suspension that happens (or would, in a dry run) is
            // counted: one with no address to suspend used to be counted too.
            let Some(email) = state.google_email.as_deref() else {
                warn!(
                    user_sourced_id = state.user_sourced_id,
                    "cannot suspend user without google_email"
                );
                continue;
            };
            if dry_run {
                summary.users_suspended += 1;
                continue;
            }
            self.client.suspend_user(email).await?;
            summary.users_suspended += 1;
            let now = Utc::now();
            self.repo
                .upsert_sync_state(&GoogleSyncUserState {
                    sync_status: status_after,
                    last_synced_at: Some(now),
                    updated_at: now,
                    ..state.clone()
                })
                .await?;
        }

        Ok(())
    }

    /// A live create: make the account, or adopt the one that holds the
    /// address, or record the conflict and move on.
    async fn provision(
        &self,
        p: &Planned<'_>,
        address: String,
        outcome: Outcome,
        ous: &mut OuPlacement,
        summary: &mut SyncSummary,
    ) -> Result<()> {
        let (account, by, ou_path) = match outcome {
            Outcome::Taken(Taken::Conflict(reason)) => {
                return self.record_conflict(p, address, reason, summary).await;
            }
            Outcome::Taken(Taken::Adopt { account, by }) => {
                (account, by, self.place(p.user, ous, summary).await?)
            }
            Outcome::Create => {
                let ou_path = self.place(p.user, ous, summary).await?;
                let payload = create_payload(&address, p.user, ou_path.clone());
                let holder = match self.client.create_user(&payload).await? {
                    CreateOutcome::Created(created) => {
                        // Counted as soon as Google has the account, so a
                        // later failure still records it.
                        summary.users_created += 1;
                        return self.link(p, created.id, address, ou_path).await;
                    }
                    // Taken since the directory was read, or by a group,
                    // which the listing does not show: read the address
                    // back and settle it the same way.
                    CreateOutcome::AddressTaken => self.client.get_user(&address).await?,
                };
                match settle_taken(
                    holder.as_ref(),
                    &p.user.sourced_id,
                    &address,
                    self.config.adopt_existing,
                ) {
                    Taken::Conflict(reason) => {
                        return self.record_conflict(p, address, reason, summary).await;
                    }
                    Taken::Adopt { account, by } => (account, by, ou_path),
                }
            }
        };

        // An adoption is an update: name, OU, and the marker if the account
        // lacks it. It never mentions suspension, so an administrator's own
        // suspension of the account stands.
        let email = account.primary_email.clone();
        let external_ids = external_ids_with_marker(&account, &p.user.sourced_id);
        self.client
            .update_user(
                &email,
                &update_payload(&email, p.user, ou_path.clone(), false, external_ids),
            )
            .await?;
        info!(
            user = %p.user.sourced_id,
            address = %email,
            by = by.name(),
            "adopted an existing Google account"
        );
        summary.adopted(p.user, &account, by);
        self.link(p, account.id, email, ou_path).await
    }

    /// A live update or reactivation of the account Chalk holds for the user.
    async fn update(
        &self,
        p: &Planned<'_>,
        directory: Option<&Directory>,
        ous: &mut OuPlacement,
        summary: &mut SyncSummary,
    ) -> Result<()> {
        // plan_user never updates a user it holds no state for.
        let Some(existing) = p.stored else {
            return Ok(());
        };
        let ou_path = self.place(p.user, ous, summary).await?;
        let email = existing.google_email.clone().ok_or_else(|| {
            ChalkError::GoogleSync(format!("no google_email for user {}", p.user.sourced_id))
        })?;
        // An account Chalk created before it wrote markers gets one now,
        // alongside the ids it already has.
        let account = directory.and_then(|d| d.account_at(&email));
        if let Some(Marker::Foreign(other)) = account.map(|a| marker_of(a, &p.user.sourced_id)) {
            warn!(
                user = %p.user.sourced_id,
                address = %email,
                other,
                "the account Chalk holds for this user carries another user's marker; \
                 leaving its external ids alone"
            );
        }
        let external_ids = account.and_then(|a| external_ids_with_marker(a, &p.user.sourced_id));
        let payload = update_payload(
            &email,
            p.user,
            ou_path.clone(),
            p.action == UserAction::Reactivate,
            external_ids,
        );
        self.client.update_user(&email, &payload).await?;
        summary.users_updated += 1;
        self.link(p, existing.google_id.clone(), email, ou_path)
            .await
    }

    /// Store that the user is linked to the account `email`, synced.
    async fn link(
        &self,
        p: &Planned<'_>,
        google_id: Option<String>,
        email: String,
        ou_path: Option<String>,
    ) -> Result<()> {
        let now = Utc::now();
        self.repo
            .upsert_sync_state(&GoogleSyncUserState {
                user_sourced_id: p.user.sourced_id.clone(),
                google_id,
                google_email: Some(email),
                google_ou: ou_path,
                field_hash: p.field_hash.clone(),
                sync_status: GoogleSyncStatus::Synced,
                status_reason: None,
                last_synced_at: Some(now),
                created_at: p.stored.map_or(now, |s| s.created_at),
                updated_at: now,
            })
            .await
    }

    /// Record that the user's create could not go ahead, and why. Google is
    /// not touched; the planned address stays reserved for the retry.
    async fn record_conflict(
        &self,
        p: &Planned<'_>,
        address: String,
        reason: ConflictReason,
        summary: &mut SyncSummary,
    ) -> Result<()> {
        let conflict = SyncConflict {
            user_sourced_id: p.user.sourced_id.clone(),
            address,
            reason,
        };
        warn!(
            user = %conflict.user_sourced_id,
            address = %conflict.address,
            reason = conflict.reason.code(),
            "Google account conflict: this user was skipped"
        );
        let now = Utc::now();
        self.repo
            .upsert_sync_state(&GoogleSyncUserState {
                user_sourced_id: p.user.sourced_id.clone(),
                google_id: None,
                google_email: Some(conflict.address.clone()),
                google_ou: None,
                field_hash: p.field_hash.clone(),
                sync_status: GoogleSyncStatus::Conflict,
                status_reason: Some(conflict.message()),
                last_synced_at: p.stored.and_then(|s| s.last_synced_at),
                created_at: p.stored.map_or(now, |s| s.created_at),
                updated_at: now,
            })
            .await?;
        summary.conflicts.push(conflict);
        Ok(())
    }

    /// The user's OU, created first (with its ancestors) when Chalk manages
    /// OUs and it does not exist yet.
    async fn place(
        &self,
        user: &User,
        ous: &mut OuPlacement,
        summary: &mut SyncSummary,
    ) -> Result<Option<String>> {
        let ou_path = self.resolve_user_ou(user, &ous.school_names);
        if ous.manage {
            if let Some(ou) = ou_path.as_deref() {
                summary.ous_created += ensure_ou_path(&self.client, ou, &mut ous.known).await?;
            }
        }
        Ok(ou_path)
    }

    /// The OU a user belongs in, from the role's template. `{school}` is the
    /// name of the user's first org (its sourced id if the org is unknown,
    /// "Default" if the user has none).
    fn resolve_user_ou(
        &self,
        user: &User,
        school_names: &HashMap<String, String>,
    ) -> Option<String> {
        let ou_mapping = self.config.ou_mapping.as_ref()?;

        let template = match user.role {
            RoleType::Student => &ou_mapping.students,
            RoleType::Teacher => &ou_mapping.teachers,
            _ => &ou_mapping.staff,
        };

        let school_name = user.orgs.first().map_or("Default", |id| {
            school_names.get(id).map_or(id.as_str(), String::as_str)
        });
        let grade = user.grades.first().map(|s| s.as_str()).unwrap_or("");

        Some(resolve_ou_path(template, school_name, grade))
    }
}

/// Compute a SHA256 hash of user fields relevant for sync change detection.
pub fn compute_field_hash(user: &User) -> String {
    let mut hasher = Sha256::new();
    hasher.update(user.given_name.as_bytes());
    hasher.update(b"|");
    hasher.update(user.family_name.as_bytes());
    hasher.update(b"|");
    hasher.update(user.email.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"|");
    hasher.update(
        serde_json::to_string(&user.role)
            .unwrap_or_default()
            .as_bytes(),
    );
    hasher.update(b"|");
    hasher.update(user.orgs.join(",").as_bytes());
    hasher.update(b"|");
    hasher.update(user.grades.join(",").as_bytes());
    // sha2 0.11 returns a `hybrid_array::Array`, which no longer implements
    // `LowerHex`, so `{:x}` stopped compiling. This produces byte-for-byte the
    // same string it always did — concatenated lowercase hex, two chars per
    // byte — and that matters: the value is a change-detection fingerprint, so
    // a different encoding would make every user look modified exactly once and
    // trigger a full spurious resync on upgrade.
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adopt::{decide, Holder, Resolution};
    use async_trait::async_trait;
    use chalk_model::models::academic_session::AcademicSession;
    use chalk_model::models::class::Class;
    use chalk_model::models::common::Status;
    use chalk_model::models::course::Course;
    use chalk_model::models::demographics::Demographics;
    use chalk_model::models::enrollment::Enrollment;
    use chalk_model::models::google_sync::AdoptExisting;
    use chalk_model::models::google_sync::{GoogleSyncRun, GoogleSyncRunStatus};
    use chalk_model::models::idp::{AuthLogEntry, IdpSession, PicturePassword, QrBadge};
    use chalk_model::models::org::Org;
    use chalk_model::models::sync::{SyncRun, SyncStatus, UserCounts};
    use chalk_model::repository::{
        AcademicSessionRepository, ChalkRepository, ClassRepository, CourseRepository,
        DemographicsRepository, EnrollmentRepository, GoogleSyncRunRepository,
        GoogleSyncStateRepository, IdpAuthLogRepository, IdpSessionRepository,
        MagicLoginRepository, OrgRepository, PasswordRepository, PasswordResetTokenRepository,
        PicturePasswordRepository, QrBadgeRepository, SyncRepository, UserRepository,
        WebhookDeliveryRepository, WebhookEndpointRepository,
    };
    use chalk_model::webhooks::models::{DeliveryStatus, WebhookDelivery, WebhookEndpoint};
    use chrono::TimeZone;
    use std::collections::BTreeSet;
    use std::sync::Mutex;
    use wiremock::matchers::{body_partial_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // A minimal mock repository for sync tests
    struct MockRepo {
        users: Vec<User>,
        orgs: Vec<Org>,
        sync_states: Mutex<Vec<GoogleSyncUserState>>,
        sync_runs: Mutex<Vec<GoogleSyncRun>>,
    }

    impl MockRepo {
        fn new(users: Vec<User>, sync_states: Vec<GoogleSyncUserState>) -> Self {
            Self {
                users,
                orgs: Vec::new(),
                sync_states: Mutex::new(sync_states),
                sync_runs: Mutex::new(Vec::new()),
            }
        }

        fn with_orgs(mut self, orgs: Vec<Org>) -> Self {
            self.orgs = orgs;
            self
        }

        fn with_runs(self, runs: Vec<GoogleSyncRun>) -> Self {
            *self.sync_runs.lock().unwrap() = runs;
            self
        }

        fn runs(&self) -> Vec<GoogleSyncRun> {
            self.sync_runs.lock().unwrap().clone()
        }

        fn state(&self, id: &str) -> GoogleSyncUserState {
            self.sync_states
                .lock()
                .unwrap()
                .iter()
                .find(|s| s.user_sourced_id == id)
                .cloned()
                .unwrap()
        }
    }

    // Implement all required repository traits for MockRepo
    #[async_trait]
    impl OrgRepository for MockRepo {
        async fn upsert_org(&self, _org: &Org) -> Result<()> {
            Ok(())
        }
        async fn get_org(&self, _sourced_id: &str) -> Result<Option<Org>> {
            Ok(None)
        }
        async fn list_orgs(&self) -> Result<Vec<Org>> {
            Ok(self.orgs.clone())
        }
        async fn delete_org(&self, _sourced_id: &str) -> Result<bool> {
            Ok(false)
        }
    }

    #[async_trait]
    impl AcademicSessionRepository for MockRepo {
        async fn upsert_academic_session(&self, _s: &AcademicSession) -> Result<()> {
            Ok(())
        }
        async fn get_academic_session(&self, _id: &str) -> Result<Option<AcademicSession>> {
            Ok(None)
        }
        async fn list_academic_sessions(&self) -> Result<Vec<AcademicSession>> {
            Ok(vec![])
        }
        async fn delete_academic_session(&self, _id: &str) -> Result<bool> {
            Ok(false)
        }
    }

    #[async_trait]
    impl UserRepository for MockRepo {
        async fn upsert_user(&self, _user: &User) -> Result<()> {
            Ok(())
        }
        async fn get_user(&self, _id: &str) -> Result<Option<User>> {
            Ok(None)
        }
        async fn get_user_by_username(&self, _username: &str) -> Result<Option<User>> {
            Ok(None)
        }
        async fn list_users(&self, _filter: &UserFilter) -> Result<Vec<User>> {
            Ok(self.users.clone())
        }
        async fn delete_user(&self, _id: &str) -> Result<bool> {
            Ok(false)
        }
        async fn get_user_counts(&self) -> Result<UserCounts> {
            Ok(UserCounts {
                total: 0,
                students: 0,
                teachers: 0,
                administrators: 0,
                other: 0,
            })
        }
    }

    #[async_trait]
    impl CourseRepository for MockRepo {
        async fn upsert_course(&self, _c: &Course) -> Result<()> {
            Ok(())
        }
        async fn get_course(&self, _id: &str) -> Result<Option<Course>> {
            Ok(None)
        }
        async fn list_courses(&self) -> Result<Vec<Course>> {
            Ok(vec![])
        }
        async fn delete_course(&self, _id: &str) -> Result<bool> {
            Ok(false)
        }
    }

    #[async_trait]
    impl ClassRepository for MockRepo {
        async fn upsert_class(&self, _c: &Class) -> Result<()> {
            Ok(())
        }
        async fn get_class(&self, _id: &str) -> Result<Option<Class>> {
            Ok(None)
        }
        async fn list_classes(&self) -> Result<Vec<Class>> {
            Ok(vec![])
        }
        async fn delete_class(&self, _id: &str) -> Result<bool> {
            Ok(false)
        }
    }

    #[async_trait]
    impl EnrollmentRepository for MockRepo {
        async fn upsert_enrollment(&self, _e: &Enrollment) -> Result<()> {
            Ok(())
        }
        async fn get_enrollment(&self, _id: &str) -> Result<Option<Enrollment>> {
            Ok(None)
        }
        async fn list_enrollments(&self) -> Result<Vec<Enrollment>> {
            Ok(vec![])
        }
        async fn list_enrollments_for_user(
            &self,
            _user_sourced_id: &str,
        ) -> Result<Vec<Enrollment>> {
            Ok(vec![])
        }
        async fn list_enrollments_for_class(
            &self,
            _class_sourced_id: &str,
        ) -> Result<Vec<Enrollment>> {
            Ok(vec![])
        }
        async fn delete_enrollment(&self, _id: &str) -> Result<bool> {
            Ok(false)
        }
    }

    #[async_trait]
    impl DemographicsRepository for MockRepo {
        async fn upsert_demographics(&self, _d: &Demographics) -> Result<()> {
            Ok(())
        }
        async fn get_demographics(&self, _id: &str) -> Result<Option<Demographics>> {
            Ok(None)
        }
        async fn list_demographics(&self) -> Result<Vec<Demographics>> {
            Ok(vec![])
        }
        async fn delete_demographics(&self, _id: &str) -> Result<bool> {
            Ok(false)
        }
    }

    #[async_trait]
    impl SyncRepository for MockRepo {
        async fn create_sync_run(&self, _provider: &str) -> Result<SyncRun> {
            Ok(SyncRun {
                id: 1,
                provider: "test".into(),
                status: SyncStatus::Running,
                started_at: Utc::now(),
                completed_at: None,
                error_message: None,
                users_synced: 0,
                orgs_synced: 0,
                courses_synced: 0,
                classes_synced: 0,
                enrollments_synced: 0,
                warning: None,
            })
        }
        async fn update_sync_status(
            &self,
            _id: i64,
            _status: SyncStatus,
            _err: Option<&str>,
        ) -> Result<()> {
            Ok(())
        }
        async fn update_sync_counts(
            &self,
            _id: i64,
            _u: i64,
            _o: i64,
            _c: i64,
            _cl: i64,
            _e: i64,
        ) -> Result<()> {
            Ok(())
        }
        async fn get_sync_run(&self, _id: i64) -> Result<Option<SyncRun>> {
            Ok(None)
        }
        async fn get_latest_sync_run(&self, _provider: &str) -> Result<Option<SyncRun>> {
            Ok(None)
        }
    }

    #[async_trait]
    impl IdpSessionRepository for MockRepo {
        async fn create_session(&self, _s: &IdpSession) -> Result<()> {
            Ok(())
        }
        async fn get_session(&self, _id: &str) -> Result<Option<IdpSession>> {
            Ok(None)
        }
        async fn delete_session(&self, _id: &str) -> Result<bool> {
            Ok(false)
        }
        async fn delete_expired_sessions(&self) -> Result<u64> {
            Ok(0)
        }
        async fn list_sessions_for_user(&self, _uid: &str) -> Result<Vec<IdpSession>> {
            Ok(vec![])
        }
        async fn list_active_sessions(&self) -> Result<Vec<IdpSession>> {
            Ok(vec![])
        }
    }

    #[async_trait]
    impl QrBadgeRepository for MockRepo {
        async fn create_badge(&self, _b: &QrBadge) -> Result<i64> {
            Ok(1)
        }
        async fn get_badge_by_token(&self, _t: &str) -> Result<Option<QrBadge>> {
            Ok(None)
        }
        async fn list_badges_for_user(&self, _uid: &str) -> Result<Vec<QrBadge>> {
            Ok(vec![])
        }
        async fn list_badges(&self) -> Result<Vec<QrBadge>> {
            Ok(vec![])
        }
        async fn revoke_badge(&self, _id: i64) -> Result<bool> {
            Ok(false)
        }
    }

    #[async_trait]
    impl PicturePasswordRepository for MockRepo {
        async fn upsert_picture_password(&self, _pp: &PicturePassword) -> Result<()> {
            Ok(())
        }
        async fn get_picture_password(&self, _uid: &str) -> Result<Option<PicturePassword>> {
            Ok(None)
        }
        async fn delete_picture_password(&self, _uid: &str) -> Result<bool> {
            Ok(false)
        }
    }

    #[async_trait]
    impl IdpAuthLogRepository for MockRepo {
        async fn log_auth_attempt(&self, _entry: &AuthLogEntry) -> Result<i64> {
            Ok(1)
        }
        async fn list_auth_log(&self, _limit: i64) -> Result<Vec<AuthLogEntry>> {
            Ok(vec![])
        }
        async fn list_auth_log_for_user(
            &self,
            _uid: &str,
            _limit: i64,
        ) -> Result<Vec<AuthLogEntry>> {
            Ok(vec![])
        }
    }

    #[async_trait]
    impl PasswordRepository for MockRepo {
        async fn get_password_hash(&self, _user_sourced_id: &str) -> Result<Option<String>> {
            Ok(None)
        }
        async fn set_password_hash(&self, _user_sourced_id: &str, _hash: &str) -> Result<()> {
            Ok(())
        }
    }

    #[async_trait]
    impl PasswordResetTokenRepository for MockRepo {
        async fn create_reset_token(
            &self,
            _user_sourced_id: &str,
            _token_hash: &str,
            _expires_at: chrono::DateTime<chrono::Utc>,
        ) -> Result<()> {
            Ok(())
        }
        async fn consume_reset_token(&self, _raw_token: &str) -> Result<Option<String>> {
            Ok(None)
        }
        async fn delete_expired_reset_tokens(&self) -> Result<u64> {
            Ok(0)
        }
    }

    #[async_trait]
    impl MagicLoginRepository for MockRepo {
        async fn create_magic_login_token(
            &self,
            _user_sourced_id: &str,
            _token_hash: &str,
            _expires_at: chrono::DateTime<chrono::Utc>,
        ) -> Result<()> {
            Ok(())
        }
        async fn consume_magic_login_token(&self, _raw_token: &str) -> Result<Option<String>> {
            Ok(None)
        }
    }

    #[async_trait]
    impl GoogleSyncStateRepository for MockRepo {
        async fn upsert_sync_state(&self, state: &GoogleSyncUserState) -> Result<()> {
            let mut states = self.sync_states.lock().unwrap();
            states.retain(|s| s.user_sourced_id != state.user_sourced_id);
            states.push(state.clone());
            Ok(())
        }
        async fn get_sync_state(
            &self,
            user_sourced_id: &str,
        ) -> Result<Option<GoogleSyncUserState>> {
            let states = self.sync_states.lock().unwrap();
            Ok(states
                .iter()
                .find(|s| s.user_sourced_id == user_sourced_id)
                .cloned())
        }
        async fn list_sync_states(&self) -> Result<Vec<GoogleSyncUserState>> {
            Ok(self.sync_states.lock().unwrap().clone())
        }
        async fn delete_sync_state(&self, _uid: &str) -> Result<bool> {
            Ok(false)
        }
    }

    #[async_trait]
    impl GoogleSyncRunRepository for MockRepo {
        async fn create_google_sync_run(&self, dry_run: bool) -> Result<GoogleSyncRun> {
            let mut runs = self.sync_runs.lock().unwrap();
            let run = GoogleSyncRun {
                id: runs.iter().map(|r| r.id).max().unwrap_or(0) + 1,
                started_at: Utc::now(),
                completed_at: None,
                status: GoogleSyncRunStatus::Running,
                users_created: 0,
                users_updated: 0,
                users_suspended: 0,
                ous_created: 0,
                dry_run,
                error_message: None,
            };
            runs.push(run.clone());
            Ok(run)
        }
        async fn update_google_sync_run(
            &self,
            id: i64,
            status: GoogleSyncRunStatus,
            created: i64,
            updated: i64,
            suspended: i64,
            ous: i64,
            err: Option<&str>,
        ) -> Result<()> {
            let mut runs = self.sync_runs.lock().unwrap();
            if let Some(run) = runs.iter_mut().find(|r| r.id == id) {
                run.status = status;
                run.completed_at = Some(Utc::now());
                run.users_created = created;
                run.users_updated = updated;
                run.users_suspended = suspended;
                run.ous_created = ous;
                run.error_message = err.map(str::to_string);
            }
            Ok(())
        }
        async fn get_google_sync_run(&self, id: i64) -> Result<Option<GoogleSyncRun>> {
            Ok(self.runs().into_iter().find(|r| r.id == id))
        }
        async fn get_latest_google_sync_run(&self) -> Result<Option<GoogleSyncRun>> {
            Ok(self.runs().into_iter().max_by_key(|r| r.id))
        }
        async fn list_google_sync_runs(&self, limit: i64) -> Result<Vec<GoogleSyncRun>> {
            let mut runs = self.runs();
            runs.sort_by_key(|r| std::cmp::Reverse(r.id));
            runs.truncate(usize::try_from(limit).unwrap_or(0));
            Ok(runs)
        }
    }

    #[async_trait]
    impl chalk_model::repository::AdminSessionRepository for MockRepo {
        async fn create_admin_session(
            &self,
            _session: &chalk_model::models::audit::AdminSession,
        ) -> Result<()> {
            Ok(())
        }
        async fn get_admin_session(
            &self,
            _token: &str,
        ) -> Result<Option<chalk_model::models::audit::AdminSession>> {
            Ok(None)
        }
        async fn delete_admin_session(&self, _token: &str) -> Result<bool> {
            Ok(false)
        }
        async fn delete_expired_admin_sessions(&self) -> Result<u64> {
            Ok(0)
        }
    }

    #[async_trait]
    impl chalk_model::repository::AdminAuditRepository for MockRepo {
        async fn log_admin_action(
            &self,
            _action: &str,
            _details: Option<&str>,
            _admin_ip: Option<&str>,
        ) -> Result<i64> {
            Ok(1)
        }
        async fn list_admin_audit_log(
            &self,
            _limit: i64,
        ) -> Result<Vec<chalk_model::models::audit::AdminAuditEntry>> {
            Ok(vec![])
        }
    }

    #[async_trait]
    impl chalk_model::repository::ConfigRepository for MockRepo {
        async fn get_config_override(&self, _key: &str) -> Result<Option<String>> {
            Ok(None)
        }
        async fn set_config_override(&self, _key: &str, _value: &str) -> Result<()> {
            Ok(())
        }
    }

    #[async_trait]
    impl WebhookEndpointRepository for MockRepo {
        async fn upsert_webhook_endpoint(&self, _endpoint: &WebhookEndpoint) -> Result<()> {
            Ok(())
        }
        async fn get_webhook_endpoint(&self, _id: &str) -> Result<Option<WebhookEndpoint>> {
            Ok(None)
        }
        async fn list_webhook_endpoints(&self) -> Result<Vec<WebhookEndpoint>> {
            Ok(vec![])
        }
        async fn list_webhook_endpoints_by_source(
            &self,
            _source: &str,
        ) -> Result<Vec<WebhookEndpoint>> {
            Ok(vec![])
        }
        async fn delete_webhook_endpoint(&self, _id: &str) -> Result<bool> {
            Ok(false)
        }
    }

    #[async_trait]
    impl WebhookDeliveryRepository for MockRepo {
        async fn create_webhook_delivery(&self, _delivery: &WebhookDelivery) -> Result<i64> {
            Ok(1)
        }
        async fn update_delivery_status(
            &self,
            _id: i64,
            _status: DeliveryStatus,
            _http_status: Option<i32>,
            _response_body: Option<&str>,
        ) -> Result<()> {
            Ok(())
        }
        async fn list_pending_retries(&self, _limit: i64) -> Result<Vec<WebhookDelivery>> {
            Ok(vec![])
        }
        async fn set_delivery_next_retry_at(
            &self,
            _id: i64,
            _next_retry_at: Option<chrono::DateTime<chrono::Utc>>,
        ) -> Result<()> {
            Ok(())
        }
        async fn list_deliveries_by_webhook(
            &self,
            _webhook_endpoint_id: &str,
            _limit: i64,
        ) -> Result<Vec<WebhookDelivery>> {
            Ok(vec![])
        }
        async fn list_deliveries_by_sync_run(
            &self,
            _sync_run_id: i64,
        ) -> Result<Vec<WebhookDelivery>> {
            Ok(vec![])
        }
    }

    #[async_trait]
    impl chalk_model::repository::SsoPartnerRepository for MockRepo {
        async fn upsert_sso_partner(
            &self,
            _partner: &chalk_model::models::sso::SsoPartner,
        ) -> Result<()> {
            Ok(())
        }
        async fn get_sso_partner(
            &self,
            _id: &str,
        ) -> Result<Option<chalk_model::models::sso::SsoPartner>> {
            Ok(None)
        }
        async fn get_sso_partner_by_entity_id(
            &self,
            _entity_id: &str,
        ) -> Result<Option<chalk_model::models::sso::SsoPartner>> {
            Ok(None)
        }
        async fn get_sso_partner_by_client_id(
            &self,
            _client_id: &str,
        ) -> Result<Option<chalk_model::models::sso::SsoPartner>> {
            Ok(None)
        }
        async fn list_sso_partners(&self) -> Result<Vec<chalk_model::models::sso::SsoPartner>> {
            Ok(vec![])
        }
        async fn list_sso_partners_for_role(
            &self,
            _role: &str,
        ) -> Result<Vec<chalk_model::models::sso::SsoPartner>> {
            Ok(vec![])
        }
        async fn delete_sso_partner(&self, _id: &str) -> Result<bool> {
            Ok(false)
        }
    }

    #[async_trait]
    impl chalk_model::repository::OidcCodeRepository for MockRepo {
        async fn create_oidc_code(
            &self,
            _code: &chalk_model::models::sso::OidcAuthorizationCode,
        ) -> Result<()> {
            Ok(())
        }
        async fn get_oidc_code(
            &self,
            _code: &str,
        ) -> Result<Option<chalk_model::models::sso::OidcAuthorizationCode>> {
            Ok(None)
        }
        async fn delete_oidc_code(&self, _code: &str) -> Result<bool> {
            Ok(false)
        }
        async fn delete_expired_oidc_codes(&self) -> Result<u64> {
            Ok(0)
        }
    }

    #[async_trait]
    impl chalk_model::repository::PortalSessionRepository for MockRepo {
        async fn create_portal_session(
            &self,
            _session: &chalk_model::models::sso::PortalSession,
        ) -> Result<()> {
            Ok(())
        }
        async fn get_portal_session(
            &self,
            _id: &str,
        ) -> Result<Option<chalk_model::models::sso::PortalSession>> {
            Ok(None)
        }
        async fn delete_portal_session(&self, _id: &str) -> Result<bool> {
            Ok(false)
        }
        async fn delete_expired_portal_sessions(&self) -> Result<u64> {
            Ok(0)
        }
    }

    #[async_trait]
    impl chalk_model::repository::AdSyncStateRepository for MockRepo {
        async fn upsert_ad_sync_state(
            &self,
            _state: &chalk_model::models::ad_sync::AdSyncUserState,
        ) -> Result<()> {
            Ok(())
        }
        async fn get_ad_sync_state(
            &self,
            _uid: &str,
        ) -> Result<Option<chalk_model::models::ad_sync::AdSyncUserState>> {
            Ok(None)
        }
        async fn list_ad_sync_states(
            &self,
        ) -> Result<Vec<chalk_model::models::ad_sync::AdSyncUserState>> {
            Ok(vec![])
        }
        async fn delete_ad_sync_state(&self, _uid: &str) -> Result<bool> {
            Ok(false)
        }
    }

    #[async_trait]
    impl chalk_model::repository::AdSyncRunRepository for MockRepo {
        async fn create_ad_sync_run(
            &self,
            _dry_run: bool,
        ) -> Result<chalk_model::models::ad_sync::AdSyncRun> {
            Ok(chalk_model::models::ad_sync::AdSyncRun {
                id: "test".to_string(),
                started_at: Utc::now(),
                completed_at: None,
                status: chalk_model::models::ad_sync::AdSyncRunStatus::Running,
                users_created: 0,
                users_updated: 0,
                users_disabled: 0,
                users_skipped: 0,
                groups_created: 0,
                groups_updated: 0,
                errors: 0,
                error_details: None,
                dry_run: false,
            })
        }
        async fn update_ad_sync_run(
            &self,
            _id: &str,
            _status: chalk_model::models::ad_sync::AdSyncRunStatus,
            _c: i64,
            _u: i64,
            _d: i64,
            _s: i64,
            _gc: i64,
            _gu: i64,
            _e: i64,
            _err: Option<&str>,
        ) -> Result<()> {
            Ok(())
        }
        async fn get_ad_sync_run(
            &self,
            _id: &str,
        ) -> Result<Option<chalk_model::models::ad_sync::AdSyncRun>> {
            Ok(None)
        }
        async fn get_latest_ad_sync_run(
            &self,
        ) -> Result<Option<chalk_model::models::ad_sync::AdSyncRun>> {
            Ok(None)
        }
        async fn list_ad_sync_runs(
            &self,
            _limit: i64,
        ) -> Result<Vec<chalk_model::models::ad_sync::AdSyncRun>> {
            Ok(vec![])
        }
    }

    #[async_trait]
    impl chalk_model::repository::ExternalIdRepository for MockRepo {
        async fn get_external_ids(
            &self,
            _uid: &str,
        ) -> Result<serde_json::Map<String, serde_json::Value>> {
            Ok(serde_json::Map::new())
        }
        async fn set_external_ids(
            &self,
            _uid: &str,
            _ids: &serde_json::Map<String, serde_json::Value>,
        ) -> Result<()> {
            Ok(())
        }
        async fn find_user_by_external_id(
            &self,
            _provider: &str,
            _external_id: &str,
        ) -> Result<Option<chalk_model::models::user::User>> {
            Ok(None)
        }
    }

    #[async_trait]
    impl chalk_model::repository::AccessTokenRepository for MockRepo {
        async fn create_access_token(
            &self,
            _token: &chalk_model::models::access_token::AccessToken,
        ) -> Result<()> {
            Ok(())
        }
        async fn get_access_token(
            &self,
            _token: &str,
        ) -> Result<Option<chalk_model::models::access_token::AccessToken>> {
            Ok(None)
        }
        async fn revoke_access_token(&self, _token: &str) -> Result<()> {
            Ok(())
        }
        async fn delete_expired_access_tokens(&self) -> Result<u64> {
            Ok(0)
        }
    }

    #[async_trait]
    impl chalk_model::repository::ApiTokenRepository for MockRepo {
        async fn create_api_token(
            &self,
            _token: &chalk_model::models::api_token::ApiToken,
        ) -> Result<()> {
            Ok(())
        }
        async fn list_api_tokens(&self) -> Result<Vec<chalk_model::models::api_token::ApiToken>> {
            Ok(vec![])
        }
        async fn find_active_api_token_by_hash(
            &self,
            _hash: &str,
        ) -> Result<Option<chalk_model::models::api_token::ApiToken>> {
            Ok(None)
        }
        async fn touch_api_token(&self, _id: &str) -> Result<()> {
            Ok(())
        }
        async fn revoke_api_token(&self, _id: &str) -> Result<()> {
            Ok(())
        }
    }

    #[async_trait]
    impl chalk_model::repository::EntraSyncStateRepository for MockRepo {
        async fn upsert_entra_sync_state(
            &self,
            _s: &chalk_model::models::entra::EntraUserState,
        ) -> Result<()> {
            Ok(())
        }
        async fn get_entra_sync_state(
            &self,
            _id: &str,
        ) -> Result<Option<chalk_model::models::entra::EntraUserState>> {
            Ok(None)
        }
        async fn list_entra_sync_states(
            &self,
        ) -> Result<Vec<chalk_model::models::entra::EntraUserState>> {
            Ok(vec![])
        }
        async fn delete_entra_sync_state(&self, _id: &str) -> Result<bool> {
            Ok(false)
        }
    }

    #[async_trait]
    impl chalk_model::repository::EntraSyncRunRepository for MockRepo {
        async fn create_entra_sync_run(
            &self,
            dry_run: bool,
        ) -> Result<chalk_model::models::entra::EntraSyncRun> {
            Ok(chalk_model::models::entra::EntraSyncRun {
                id: "run-1".into(),
                started_at: chrono::Utc::now(),
                completed_at: None,
                status: chalk_model::models::entra::EntraRunStatus::Running,
                users_created: 0,
                users_updated: 0,
                users_disabled: 0,
                users_skipped: 0,
                errors: 0,
                error_details: None,
                dry_run,
            })
        }
        #[allow(clippy::too_many_arguments)]
        async fn update_entra_sync_run(
            &self,
            _id: &str,
            _status: chalk_model::models::entra::EntraRunStatus,
            _c: i64,
            _u: i64,
            _d: i64,
            _s: i64,
            _e: i64,
            _details: Option<&str>,
        ) -> Result<()> {
            Ok(())
        }
        async fn get_latest_entra_sync_run(
            &self,
        ) -> Result<Option<chalk_model::models::entra::EntraSyncRun>> {
            Ok(None)
        }
        async fn list_entra_sync_runs(
            &self,
            _limit: i64,
        ) -> Result<Vec<chalk_model::models::entra::EntraSyncRun>> {
            Ok(vec![])
        }
    }

    impl ChalkRepository for MockRepo {}

    fn make_test_user(id: &str, given: &str, family: &str, role: RoleType) -> User {
        User {
            sourced_id: id.to_string(),
            status: Status::Active,
            date_last_modified: Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap(),
            metadata: None,
            username: format!("{}{}", given[..1].to_lowercase(), family.to_lowercase()),
            user_ids: vec![],
            enabled_user: true,
            given_name: given.to_string(),
            family_name: family.to_string(),
            middle_name: None,
            role,
            identifier: None,
            email: None,
            sms: None,
            phone: None,
            agents: vec![],
            orgs: vec!["Lincoln HS".to_string()],
            grades: vec!["09".to_string()],
        }
    }

    fn make_config() -> GoogleSyncConfig {
        GoogleSyncConfig {
            enabled: true,
            provision_users: true,
            manage_ous: true,
            suspend_inactive: true,
            sync_schedule: "0 3 * * *".to_string(),
            service_account_key_path: Some("/tmp/sa.json".to_string()),
            admin_email: Some("admin@school.edu".to_string()),
            workspace_domain: Some("school.edu".to_string()),
            ou_mapping: Some(chalk_model::config::OuMappingConfig {
                students: "/Students/{school}/{grade}".to_string(),
                teachers: "/Teachers/{school}".to_string(),
                staff: "/Staff/{school}".to_string(),
            }),
            adopt_existing: AdoptExisting::Marker,
        }
    }

    #[test]
    fn compute_hash_deterministic() {
        let user = make_test_user("u1", "John", "Doe", RoleType::Student);
        let h1 = compute_field_hash(&user);
        let h2 = compute_field_hash(&user);
        assert_eq!(h1, h2);
    }

    #[test]
    fn compute_hash_changes_on_field_change() {
        let user1 = make_test_user("u1", "John", "Doe", RoleType::Student);
        let mut user2 = user1.clone();
        user2.given_name = "Jonathan".to_string();
        assert_ne!(compute_field_hash(&user1), compute_field_hash(&user2));
    }

    #[test]
    fn compute_hash_changes_on_role_change() {
        let user1 = make_test_user("u1", "John", "Doe", RoleType::Student);
        let mut user2 = user1.clone();
        user2.role = RoleType::Teacher;
        assert_ne!(compute_field_hash(&user1), compute_field_hash(&user2));
    }

    #[test]
    fn compute_hash_changes_on_org_change() {
        let user1 = make_test_user("u1", "John", "Doe", RoleType::Student);
        let mut user2 = user1.clone();
        user2.orgs = vec!["Washington MS".to_string()];
        assert_ne!(compute_field_hash(&user1), compute_field_hash(&user2));
    }

    /// A dry run that would create accounts reads the directory, to know
    /// what holds each address, and writes nothing anywhere.
    #[tokio::test]
    async fn dry_run_counts_and_reads_but_never_writes() {
        let server = MockServer::start().await;
        mount_directory(&server, serde_json::json!([])).await;
        let users = vec![
            make_test_user("u1", "John", "Doe", RoleType::Student),
            make_test_user("u2", "Jane", "Smith", RoleType::Student),
        ];
        let repo = Arc::new(MockRepo::new(users, vec![]));

        let engine = GoogleSyncEngine::new(repo.clone(), fast_client(&server), make_config());
        let summary = engine.run_sync(true).await.unwrap();

        assert!(summary.dry_run);
        assert_eq!(summary.users_created, 2);
        assert_eq!(summary.users_updated, 0);
        assert_eq!(summary.users_suspended, 0);
        assert_only_reads(&server).await;
        assert!(repo.sync_states.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn dry_run_detects_changed_users() {
        let user = make_test_user("u1", "John", "Doe", RoleType::Student);
        let old_hash = "different_hash".to_string();

        let sync_state = GoogleSyncUserState {
            user_sourced_id: "u1".to_string(),
            google_id: Some("g1".to_string()),
            google_email: Some("jdoe@school.edu".to_string()),
            google_ou: Some("/Students/Lincoln HS/09".to_string()),
            field_hash: old_hash,
            sync_status: GoogleSyncStatus::Synced,
            status_reason: None,
            last_synced_at: Some(Utc::now()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let repo = Arc::new(MockRepo::new(vec![user], vec![sync_state]));
        let config = make_config();
        let client = GoogleAdminClient::new("token", "C123").with_base_url("http://localhost:1");

        let engine = GoogleSyncEngine::new(repo, client, config);
        let summary = engine.run_sync(true).await.unwrap();

        assert_eq!(summary.users_created, 0);
        assert_eq!(summary.users_updated, 1);
    }

    #[tokio::test]
    async fn dry_run_detects_departed_users() {
        // No active users, but a sync state exists => departed
        let sync_state = GoogleSyncUserState {
            user_sourced_id: "u1".to_string(),
            google_id: Some("g1".to_string()),
            google_email: Some("jdoe@school.edu".to_string()),
            google_ou: Some("/Students".to_string()),
            field_hash: "hash".to_string(),
            sync_status: GoogleSyncStatus::Synced,
            status_reason: None,
            last_synced_at: Some(Utc::now()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let repo = Arc::new(MockRepo::new(vec![], vec![sync_state]));
        let config = make_config();
        let client = GoogleAdminClient::new("token", "C123").with_base_url("http://localhost:1");

        let engine = GoogleSyncEngine::new(repo, client, config);
        let summary = engine.run_sync(true).await.unwrap();

        assert_eq!(summary.users_suspended, 1);
    }

    #[tokio::test]
    async fn dry_run_skips_already_suspended() {
        let sync_state = GoogleSyncUserState {
            user_sourced_id: "u1".to_string(),
            google_id: Some("g1".to_string()),
            google_email: Some("jdoe@school.edu".to_string()),
            google_ou: Some("/Students".to_string()),
            field_hash: "hash".to_string(),
            sync_status: GoogleSyncStatus::Suspended,
            status_reason: None,
            last_synced_at: Some(Utc::now()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let repo = Arc::new(MockRepo::new(vec![], vec![sync_state]));
        let config = make_config();
        let client = GoogleAdminClient::new("token", "C123").with_base_url("http://localhost:1");

        let engine = GoogleSyncEngine::new(repo, client, config);
        let summary = engine.run_sync(true).await.unwrap();

        assert_eq!(summary.users_suspended, 0);
    }

    #[tokio::test]
    async fn dry_run_unchanged_user_no_action() {
        let user = make_test_user("u1", "John", "Doe", RoleType::Student);
        let hash = compute_field_hash(&user);

        let sync_state = GoogleSyncUserState {
            user_sourced_id: "u1".to_string(),
            google_id: Some("g1".to_string()),
            google_email: Some("jdoe@school.edu".to_string()),
            google_ou: Some("/Students/Lincoln HS/09".to_string()),
            field_hash: hash,
            sync_status: GoogleSyncStatus::Synced,
            status_reason: None,
            last_synced_at: Some(Utc::now()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let repo = Arc::new(MockRepo::new(vec![user], vec![sync_state]));
        let config = make_config();
        let client = GoogleAdminClient::new("token", "C123").with_base_url("http://localhost:1");

        let engine = GoogleSyncEngine::new(repo, client, config);
        let summary = engine.run_sync(true).await.unwrap();

        assert_eq!(summary.users_created, 0);
        assert_eq!(summary.users_updated, 0);
        assert_eq!(summary.users_suspended, 0);
    }

    #[tokio::test]
    async fn live_sync_creates_user() {
        let server = MockServer::start().await;
        let users = vec![make_test_user("u1", "John", "Doe", RoleType::Student)];
        let repo = Arc::new(MockRepo::new(users, vec![]));
        let config = make_config();
        let client = GoogleAdminClient::new("token", "C123").with_base_url(&server.uri());

        // Mock list_org_units
        Mock::given(method("GET"))
            .and(path("/admin/directory/v1/customer/C123/orgunits"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "organizationUnits": []
            })))
            .mount(&server)
            .await;

        // Mock create OU
        Mock::given(method("POST"))
            .and(path("/admin/directory/v1/customer/C123/orgunits"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "09",
                "orgUnitPath": "/Students/Lincoln HS/09",
                "parentOrgUnitPath": "/Students/Lincoln HS"
            })))
            .mount(&server)
            .await;

        // Mock create user
        Mock::given(method("POST"))
            .and(path("/admin/directory/v1/users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "primaryEmail": "jdoe@school.edu",
                "name": {"givenName": "John", "familyName": "Doe"},
                "id": "google-id-1"
            })))
            .mount(&server)
            .await;
        mount_directory(&server, serde_json::json!([])).await;

        let engine = GoogleSyncEngine::new(repo.clone(), client, config);
        let summary = engine.run_sync(false).await.unwrap();

        assert!(!summary.dry_run);
        assert_eq!(summary.users_created, 1);
        // The new account carries Chalk's marker for this roster user.
        let created = bodies(&server, "POST", "/admin/directory/v1/users").await;
        assert_eq!(
            created[0]["externalIds"],
            serde_json::json!([{"value": "u1", "type": "custom", "customType": "chalk_sourced_id"}])
        );
        // /Students, /Students/Lincoln HS and /Students/Lincoln HS/09: the
        // ancestors are created before the OU itself.
        assert_eq!(summary.ous_created, 3);

        // Verify state was persisted
        let states = repo.sync_states.lock().unwrap();
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].user_sourced_id, "u1");
        assert_eq!(states[0].google_id.as_deref(), Some("google-id-1"));
        assert_eq!(states[0].sync_status, GoogleSyncStatus::Synced);
    }

    #[tokio::test]
    async fn live_sync_suspends_departed_user() {
        let server = MockServer::start().await;

        let sync_state = GoogleSyncUserState {
            user_sourced_id: "departed-1".to_string(),
            google_id: Some("g1".to_string()),
            google_email: Some("departed@school.edu".to_string()),
            google_ou: Some("/Students".to_string()),
            field_hash: "hash".to_string(),
            sync_status: GoogleSyncStatus::Synced,
            status_reason: None,
            last_synced_at: Some(Utc::now()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let repo = Arc::new(MockRepo::new(vec![], vec![sync_state]));
        let config = make_config();
        let client = GoogleAdminClient::new("token", "C123").with_base_url(&server.uri());

        // Mock list_org_units
        Mock::given(method("GET"))
            .and(path("/admin/directory/v1/customer/C123/orgunits"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;

        // Mock suspend user (PUT with suspended: true)
        Mock::given(method("PUT"))
            .and(path("/admin/directory/v1/users/departed@school.edu"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "primaryEmail": "departed@school.edu",
                "name": {"givenName": "D", "familyName": "User"},
                "suspended": true
            })))
            .mount(&server)
            .await;

        let engine = GoogleSyncEngine::new(repo.clone(), client, config);
        let summary = engine.run_sync(false).await.unwrap();

        assert_eq!(summary.users_suspended, 1);

        // Verify state was updated to Suspended
        let states = repo.sync_states.lock().unwrap();
        assert_eq!(states[0].sync_status, GoogleSyncStatus::Suspended);
    }

    #[test]
    fn disabled_user_not_synced() {
        let mut user = make_test_user("u1", "John", "Doe", RoleType::Student);
        user.enabled_user = false;
        // The sync engine filters to active+enabled only
        // We test via the filter in execute_sync
        assert!(!user.enabled_user);
    }

    #[test]
    fn tobedeleted_user_not_synced() {
        let mut user = make_test_user("u1", "John", "Doe", RoleType::Student);
        user.status = Status::ToBeDeleted;
        assert_eq!(user.status, Status::ToBeDeleted);
    }

    // ---- regressions and the formal models --------------------------------

    fn state_for(
        id: &str,
        email: &str,
        hash: &str,
        status: GoogleSyncStatus,
    ) -> GoogleSyncUserState {
        GoogleSyncUserState {
            user_sourced_id: id.to_string(),
            google_id: Some(format!("g-{id}")),
            google_email: Some(email.to_string()),
            google_ou: None,
            field_hash: hash.to_string(),
            sync_status: status,
            status_reason: None,
            last_synced_at: Some(Utc::now()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    /// A config whose live runs touch no OU endpoint.
    fn config_without_ous() -> GoogleSyncConfig {
        GoogleSyncConfig {
            ou_mapping: None,
            ..make_config()
        }
    }

    fn fast_client(server: &MockServer) -> GoogleAdminClient {
        GoogleAdminClient::new("token", "C123")
            .with_base_url(&server.uri())
            .with_retry_policy(crate::backoff::RetryPolicy::test_fast())
            .with_rate_limiter(crate::backoff::RateLimiter::unlimited())
    }

    fn unreachable_client() -> GoogleAdminClient {
        GoogleAdminClient::new("token", "C123").with_base_url("http://localhost:1")
    }

    async fn mount_put_user(server: &MockServer, email: &str) {
        Mock::given(method("PUT"))
            .and(path(format!("/admin/directory/v1/users/{email}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "primaryEmail": email,
                "name": {"givenName": "J", "familyName": "D"}
            })))
            .mount(server)
            .await;
    }

    async fn put_bodies(server: &MockServer) -> Vec<serde_json::Value> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == "PUT")
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect()
    }

    /// The bodies of the `verb` requests sent to `url_path`.
    async fn bodies(server: &MockServer, verb: &str, url_path: &str) -> Vec<serde_json::Value> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == verb && r.url.path() == url_path)
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect()
    }

    /// The directory listing: `users` is the JSON array of accounts.
    async fn mount_directory(server: &MockServer, users: serde_json::Value) {
        Mock::given(method("GET"))
            .and(path("/admin/directory/v1/users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "users": users
            })))
            .mount(server)
            .await;
    }

    /// An existing account as the directory lists it.
    fn existing_account(email: &str, external_ids: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "primaryEmail": email,
            "id": format!("g-{email}"),
            "name": {"givenName": "Old", "familyName": "Name"},
            "externalIds": external_ids
        })
    }

    fn marker_json(sourced_id: &str) -> serde_json::Value {
        serde_json::json!({"value": sourced_id, "type": "custom", "customType": "chalk_sourced_id"})
    }

    /// Nothing but reads reached Google.
    async fn assert_only_reads(server: &MockServer) {
        let requests = server.received_requests().await.unwrap();
        assert!(!requests.is_empty(), "the directory should have been read");
        for r in requests {
            assert_eq!(r.method.as_str(), "GET", "{} {}", r.method, r.url);
        }
    }

    /// Regression for `ConvergedAfterCleanRun`: a returning student whose
    /// fields had not changed was planned "nothing" and stayed suspended.
    #[tokio::test]
    async fn a_returning_user_is_reactivated_even_when_unchanged() {
        let server = MockServer::start().await;
        mount_put_user(&server, "jdoe@school.edu").await;
        mount_directory(&server, serde_json::json!([])).await;
        let user = make_test_user("u1", "John", "Doe", RoleType::Student);
        let hash = compute_field_hash(&user);
        let repo = Arc::new(MockRepo::new(
            vec![user],
            vec![state_for(
                "u1",
                "jdoe@school.edu",
                &hash,
                GoogleSyncStatus::Suspended,
            )],
        ));

        let summary =
            GoogleSyncEngine::new(repo.clone(), fast_client(&server), config_without_ous())
                .run_sync(false)
                .await
                .unwrap();

        assert_eq!(summary.users_updated, 1);
        let bodies = put_bodies(&server).await;
        assert_eq!(bodies.len(), 1);
        assert_eq!(bodies[0]["suspended"], serde_json::json!(false));
        assert_eq!(repo.state("u1").sync_status, GoogleSyncStatus::Synced);
    }

    /// Regression for `LocalMatchesGoogle`: with changed fields the plain
    /// update carried no `suspended`, so Google kept the account suspended
    /// while Chalk stored "synced".
    #[tokio::test]
    async fn a_returning_user_with_changed_fields_is_unsuspended_in_the_same_request() {
        let server = MockServer::start().await;
        mount_put_user(&server, "jdoe@school.edu").await;
        mount_directory(&server, serde_json::json!([])).await;
        let user = make_test_user("u1", "John", "Doe", RoleType::Student);
        let repo = Arc::new(MockRepo::new(
            vec![user],
            vec![state_for(
                "u1",
                "jdoe@school.edu",
                "old-hash",
                GoogleSyncStatus::Suspended,
            )],
        ));

        GoogleSyncEngine::new(repo.clone(), fast_client(&server), config_without_ous())
            .run_sync(false)
            .await
            .unwrap();

        let bodies = put_bodies(&server).await;
        assert_eq!(bodies[0]["suspended"], serde_json::json!(false));
        assert_eq!(bodies[0]["name"]["givenName"], "John");
        assert_eq!(repo.state("u1").sync_status, GoogleSyncStatus::Synced);
    }

    /// A plain update leaves suspension alone, so an administrator's own
    /// suspension of an active user is never undone by a field change.
    #[tokio::test]
    async fn a_plain_update_does_not_mention_suspension() {
        let server = MockServer::start().await;
        mount_put_user(&server, "jdoe@school.edu").await;
        mount_directory(&server, serde_json::json!([])).await;
        let user = make_test_user("u1", "John", "Doe", RoleType::Student);
        let repo = Arc::new(MockRepo::new(
            vec![user],
            vec![state_for(
                "u1",
                "jdoe@school.edu",
                "old-hash",
                GoogleSyncStatus::Synced,
            )],
        ));
        GoogleSyncEngine::new(repo, fast_client(&server), config_without_ous())
            .run_sync(false)
            .await
            .unwrap();
        assert!(put_bodies(&server).await[0].get("suspended").is_none());
    }

    /// Regression for `FlagsRespected`: `provision_users = false` was ignored.
    #[tokio::test]
    async fn provision_users_false_creates_no_accounts() {
        let users = vec![make_test_user("u1", "John", "Doe", RoleType::Student)];
        let repo = Arc::new(MockRepo::new(users, vec![]));
        let config = GoogleSyncConfig {
            provision_users: false,
            ..config_without_ous()
        };
        // Any API call would fail against this client.
        let summary = GoogleSyncEngine::new(repo.clone(), unreachable_client(), config)
            .run_sync(false)
            .await
            .unwrap();
        assert_eq!(summary.users_created, 0);
        assert!(repo.sync_states.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn suspend_inactive_false_suspends_no_one() {
        let repo = Arc::new(MockRepo::new(
            vec![],
            vec![state_for(
                "gone",
                "gone@school.edu",
                "h",
                GoogleSyncStatus::Synced,
            )],
        ));
        let config = GoogleSyncConfig {
            suspend_inactive: false,
            ..config_without_ous()
        };
        let summary = GoogleSyncEngine::new(repo.clone(), unreachable_client(), config)
            .run_sync(false)
            .await
            .unwrap();
        assert_eq!(summary.users_suspended, 0);
        assert_eq!(repo.state("gone").sync_status, GoogleSyncStatus::Synced);
    }

    /// A departed user Chalk has no address for is not suspended, so it is
    /// not counted as suspended either.
    #[tokio::test]
    async fn a_departure_with_no_address_is_not_counted() {
        let mut state = state_for("gone", "x", "h", GoogleSyncStatus::Synced);
        state.google_email = None;
        let repo = Arc::new(MockRepo::new(vec![], vec![state]));
        let engine = GoogleSyncEngine::new(repo, unreachable_client(), config_without_ous());
        assert_eq!(engine.run_sync(true).await.unwrap().users_suspended, 0);
        assert_eq!(engine.run_sync(false).await.unwrap().users_suspended, 0);
    }

    /// Regression for `RecordedCountsHonest`: a failed run recorded zeros
    /// even after it had created accounts.
    #[tokio::test]
    async fn a_failed_run_records_the_work_it_did() {
        let server = MockServer::start().await;
        mount_directory(&server, serde_json::json!([])).await;
        Mock::given(method("POST"))
            .and(path("/admin/directory/v1/users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "primaryEmail": "jdoe@school.edu",
                "name": {"givenName": "John", "familyName": "Doe"},
                "id": "g-1"
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/admin/directory/v1/users"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": {"code": 400, "message": "Invalid Given/Family Name",
                          "errors": [{"reason": "invalid", "message": "bad name"}]}
            })))
            .mount(&server)
            .await;
        let users = vec![
            make_test_user("u1", "John", "Doe", RoleType::Student),
            make_test_user("u2", "Jane", "Roe", RoleType::Student),
        ];
        let repo = Arc::new(MockRepo::new(users, vec![]));

        let err = GoogleSyncEngine::new(repo.clone(), fast_client(&server), config_without_ous())
            .run_sync(false)
            .await
            .unwrap_err();

        assert!(err.to_string().contains("create user"), "{err}");
        let run = repo.runs().pop().unwrap();
        assert_eq!(run.status, GoogleSyncRunStatus::Failed);
        assert_eq!(run.users_created, 1, "the account Google did create");
        assert!(run.error_message.unwrap().contains("create user"));
        assert_eq!(repo.state("u1").google_id.as_deref(), Some("g-1"));
    }

    fn running_run(id: i64, started_ago: Duration, dry_run: bool) -> GoogleSyncRun {
        GoogleSyncRun {
            id,
            started_at: Utc::now() - started_ago,
            completed_at: None,
            status: GoogleSyncRunStatus::Running,
            users_created: 0,
            users_updated: 0,
            users_suspended: 0,
            ous_created: 0,
            dry_run,
            error_message: None,
        }
    }

    /// Regression for `AtMostOneWorking` (GoogleSyncRunGuard): two live runs
    /// used to work side by side.
    #[tokio::test]
    async fn a_second_live_run_stands_down_while_one_is_running() {
        let users = vec![make_test_user("u1", "John", "Doe", RoleType::Student)];
        let repo = Arc::new(MockRepo::new(users, vec![]).with_runs(vec![running_run(
            7,
            Duration::minutes(5),
            false,
        )]));
        // Unreachable: standing down must happen before any API call.
        let err = GoogleSyncEngine::new(repo.clone(), unreachable_client(), config_without_ous())
            .run_sync(false)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("run #7") && err.contains("still running"),
            "{err}"
        );

        let runs = repo.runs();
        assert_eq!(
            runs[0].status,
            GoogleSyncRunStatus::Running,
            "the other run is untouched"
        );
        assert_eq!(runs[1].status, GoogleSyncRunStatus::Failed);
        assert!(repo.sync_states.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn dry_runs_neither_block_nor_are_blocked() {
        let server = MockServer::start().await;
        mount_directory(&server, serde_json::json!([])).await;
        let users = vec![make_test_user("u1", "John", "Doe", RoleType::Student)];
        let repo = Arc::new(MockRepo::new(users, vec![]).with_runs(vec![
            running_run(1, Duration::minutes(5), false),
            running_run(2, Duration::minutes(1), true),
        ]));
        let summary = GoogleSyncEngine::new(repo, fast_client(&server), config_without_ous())
            .run_sync(true)
            .await
            .unwrap();
        assert_eq!(summary.users_created, 1);
        assert!(is_guarded(false) && !is_guarded(true));
    }

    #[tokio::test]
    async fn a_live_run_stuck_past_the_stale_window_is_marked_failed() {
        let repo = Arc::new(MockRepo::new(vec![], vec![]).with_runs(vec![running_run(
            3,
            Duration::hours(STALE_RUN_AFTER_HOURS + 1),
            false,
        )]));
        GoogleSyncEngine::new(repo.clone(), unreachable_client(), config_without_ous())
            .run_sync(false)
            .await
            .unwrap();
        let runs = repo.runs();
        assert_eq!(runs[0].status, GoogleSyncRunStatus::Failed);
        assert!(runs[0]
            .error_message
            .as_deref()
            .unwrap()
            .contains("interrupted"));
        assert_eq!(runs[1].status, GoogleSyncRunStatus::Completed);
    }

    /// Regression for `RefusedOnlyByAnotherRun` (GoogleSyncRunGuard): the
    /// console runner opens its row, then hands it to the engine. The engine
    /// used to open a second row and refuse because of the first, so every
    /// console and hosted Google sync failed as "still running".
    #[tokio::test]
    async fn a_run_adopts_the_row_its_caller_opened_instead_of_refusing() {
        // A live run: the guard applies, and the caller's own row must never
        // count as another run. Empty roster, so the unreachable client is
        // never called.
        let repo = Arc::new(MockRepo::new(vec![], vec![]));
        let row = repo.create_google_sync_run(false).await.unwrap();
        GoogleSyncEngine::new(repo.clone(), unreachable_client(), config_without_ous())
            .run_sync_in(row.id, false)
            .await
            .expect("a run is never refused because of its own row");
        let runs = repo.runs();
        assert_eq!(runs.len(), 1, "the engine opened no second row: {runs:?}");
        assert_eq!(runs[0].id, row.id);
        assert_eq!(runs[0].status, GoogleSyncRunStatus::Completed);
    }

    /// Adopting a row does not weaken the guard: another live run still
    /// makes the adopted run stand down, recorded on the adopted row.
    #[tokio::test]
    async fn an_adopted_row_still_stands_down_for_another_live_run() {
        let repo = Arc::new(MockRepo::new(vec![], vec![]).with_runs(vec![running_run(
            7,
            Duration::minutes(5),
            false,
        )]));
        let row = repo.create_google_sync_run(false).await.unwrap();
        let err = GoogleSyncEngine::new(repo.clone(), unreachable_client(), config_without_ous())
            .run_sync_in(row.id, false)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("run #7"), "{err}");
        let runs = repo.runs();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].status, GoogleSyncRunStatus::Running);
        assert_eq!(runs[1].id, row.id);
        assert_eq!(runs[1].status, GoogleSyncRunStatus::Failed);
    }

    /// Regression: `{school}` was filled with the org's sourced id, not its
    /// name, so OUs were named after opaque identifiers.
    #[tokio::test]
    async fn the_school_placeholder_is_the_org_name() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/admin/directory/v1/customer/C123/orgunits"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "organizationUnits": [
                    {"name": "Students", "orgUnitPath": "/Students"},
                    {"name": "Lincoln HS", "orgUnitPath": "/Students/Lincoln HS"},
                    {"name": "09", "orgUnitPath": "/Students/Lincoln HS/09"}
                ]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/admin/directory/v1/users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "primaryEmail": "jdoe@school.edu",
                "name": {"givenName": "John", "familyName": "Doe"}
            })))
            .mount(&server)
            .await;
        mount_directory(&server, serde_json::json!([])).await;
        let mut user = make_test_user("u1", "John", "Doe", RoleType::Student);
        user.orgs = vec!["org-17".to_string()];
        let org = Org {
            sourced_id: "org-17".to_string(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            name: "Lincoln HS".to_string(),
            org_type: chalk_model::models::common::OrgType::School,
            identifier: None,
            parent: None,
            children: vec![],
        };
        let repo = Arc::new(MockRepo::new(vec![user], vec![]).with_orgs(vec![org]));

        let summary = GoogleSyncEngine::new(repo.clone(), fast_client(&server), make_config())
            .run_sync(false)
            .await
            .unwrap();

        assert_eq!(summary.ous_created, 0, "the OU already exists by name");
        let created: serde_json::Value = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .find(|r| r.method.as_str() == "POST")
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .unwrap();
        assert_eq!(created["orgUnitPath"], "/Students/Lincoln HS/09");
        assert_eq!(
            repo.state("u1").google_ou.as_deref(),
            Some("/Students/Lincoln HS/09")
        );
    }

    /// Regression: a failed OU listing was swallowed, after which every OU
    /// looked missing.
    #[tokio::test]
    async fn a_failed_ou_listing_fails_the_run() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/admin/directory/v1/customer/C123/orgunits"))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": {"code": 403, "errors": [{"reason": "forbidden", "message": "no"}]}
            })))
            .mount(&server)
            .await;
        let users = vec![make_test_user("u1", "John", "Doe", RoleType::Student)];
        let repo = Arc::new(MockRepo::new(users, vec![]));
        let err = GoogleSyncEngine::new(repo, fast_client(&server), make_config())
            .run_sync(false)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("list OUs"), "{err}");
    }

    // ---- accounts that already exist (adopt.rs) ---------------------------

    fn config_adopting(mode: AdoptExisting) -> GoogleSyncConfig {
        GoogleSyncConfig {
            adopt_existing: mode,
            ..config_without_ous()
        }
    }

    /// Mount a create for `email` that Google answers with `status`.
    async fn mount_create(server: &MockServer, email: &str, status: u16) {
        let body = if status == 409 {
            serde_json::json!({"error": {"code": 409, "message": "Entity already exists.",
                "errors": [{"domain": "global", "reason": "duplicate", "message": "Entity already exists."}]}})
        } else {
            serde_json::json!({"primaryEmail": email, "id": format!("new-{email}"),
                               "name": {"givenName": "N", "familyName": "N"}})
        };
        Mock::given(method("POST"))
            .and(path("/admin/directory/v1/users"))
            .and(body_partial_json(
                serde_json::json!({"primaryEmail": email}),
            ))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(server)
            .await;
    }

    /// Regression for `RunNeverStopsOnOneConflict`: a 409 on one user's
    /// create failed the whole run, so no one after them was provisioned,
    /// on every run.
    #[tokio::test]
    async fn a_409_no_longer_stops_the_run() {
        let server = MockServer::start().await;
        // The listing does not show it (made after it was read): the create
        // finds out.
        mount_directory(&server, serde_json::json!([])).await;
        mount_create(&server, "jdoe@school.edu", 409).await;
        mount_create(&server, "jroe@school.edu", 200).await;
        Mock::given(method("GET"))
            .and(path("/admin/directory/v1/users/jdoe@school.edu"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(existing_account("jdoe@school.edu", serde_json::json!([]))),
            )
            .mount(&server)
            .await;
        let users = vec![
            make_test_user("u1", "John", "Doe", RoleType::Student),
            make_test_user("u2", "Jane", "Roe", RoleType::Student),
        ];
        let repo = Arc::new(MockRepo::new(users, vec![]));

        let summary = GoogleSyncEngine::new(
            repo.clone(),
            fast_client(&server),
            config_adopting(AdoptExisting::Marker),
        )
        .run_sync(false)
        .await
        .unwrap();

        assert_eq!(summary.users_created, 1);
        assert_eq!(summary.conflicts.len(), 1);
        assert_eq!(summary.conflicts[0].user_sourced_id, "u1");
        assert_eq!(summary.conflicts[0].reason, ConflictReason::Unmarked);
        assert_eq!(repo.runs()[0].status, GoogleSyncRunStatus::Completed);
        let conflicted = repo.state("u1");
        assert_eq!(conflicted.sync_status, GoogleSyncStatus::Conflict);
        assert_eq!(conflicted.google_email.as_deref(), Some("jdoe@school.edu"));
        assert_eq!(conflicted.google_id, None);
        assert!(conflicted
            .status_reason
            .unwrap()
            .contains("jdoe@school.edu is an existing Google account"));
        assert_eq!(repo.state("u2").sync_status, GoogleSyncStatus::Synced);
        // The account that holds the address was never written to.
        assert!(put_bodies(&server).await.is_empty());
    }

    /// The case the marker exists for: Chalk created the account, its local
    /// write was lost, and an administrator has since renamed the account.
    /// The next run finds it by the marker and links it, with no second
    /// account and no conflict.
    #[tokio::test]
    async fn a_lost_local_write_is_recovered_by_the_marker() {
        let server = MockServer::start().await;
        mount_directory(
            &server,
            serde_json::json!([existing_account(
                "john.doe@school.edu",
                serde_json::json!([marker_json("u1")])
            )]),
        )
        .await;
        mount_put_user(&server, "john.doe@school.edu").await;
        let repo = Arc::new(MockRepo::new(
            vec![make_test_user("u1", "John", "Doe", RoleType::Student)],
            vec![],
        ));

        let summary = GoogleSyncEngine::new(
            repo.clone(),
            fast_client(&server),
            config_adopting(AdoptExisting::Marker),
        )
        .run_sync(false)
        .await
        .unwrap();

        assert_eq!(summary.users_created, 0);
        assert_eq!(summary.users_updated, 1);
        assert_eq!(
            summary.adoptions,
            [SyncAdoption {
                user_sourced_id: "u1".into(),
                address: "john.doe@school.edu".into(),
                by: AdoptedBy::Marker,
            }]
        );
        let puts = put_bodies(&server).await;
        assert_eq!(puts.len(), 1);
        assert_eq!(puts[0]["name"]["givenName"], "John");
        // Already marked: the ids are not rewritten. And no suspension or
        // password is ever part of an adoption.
        for key in ["externalIds", "suspended", "password"] {
            assert!(puts[0].get(key).is_none(), "{key} in {}", puts[0]);
        }
        let state = repo.state("u1");
        assert_eq!(state.sync_status, GoogleSyncStatus::Synced);
        assert_eq!(state.google_email.as_deref(), Some("john.doe@school.edu"));
        assert_eq!(state.google_id.as_deref(), Some("g-john.doe@school.edu"));
        assert!(bodies(&server, "POST", "/admin/directory/v1/users")
            .await
            .is_empty());
    }

    /// `EmailAdoptionOnlyWhenOptedIn` and `AdminHoldRespected`: an unmarked
    /// account at the planned address is a conflict by default, and adopted
    /// with `adopt_existing = "email"`, keeping the administrator's
    /// suspension and the ids the account already had.
    #[tokio::test]
    async fn email_adoption_happens_only_when_opted_in() {
        let mut account = existing_account(
            "jdoe@school.edu",
            serde_json::json!([{"value": "E-9", "type": "organization"}]),
        );
        account["suspended"] = serde_json::json!(true);
        for mode in AdoptExisting::ALL {
            let server = MockServer::start().await;
            mount_directory(&server, serde_json::json!([account.clone()])).await;
            mount_put_user(&server, "jdoe@school.edu").await;
            let repo = Arc::new(MockRepo::new(
                vec![make_test_user("u1", "John", "Doe", RoleType::Student)],
                vec![],
            ));

            let summary =
                GoogleSyncEngine::new(repo.clone(), fast_client(&server), config_adopting(mode))
                    .run_sync(false)
                    .await
                    .unwrap();

            assert!(bodies(&server, "POST", "/admin/directory/v1/users")
                .await
                .is_empty());
            let puts = put_bodies(&server).await;
            match mode {
                AdoptExisting::Marker => {
                    assert_eq!(summary.conflicts.len(), 1);
                    assert!(puts.is_empty(), "{puts:?}");
                    assert_eq!(repo.state("u1").sync_status, GoogleSyncStatus::Conflict);
                }
                AdoptExisting::Email => {
                    assert_eq!(summary.adoptions[0].by, AdoptedBy::Email);
                    assert!(summary.conflicts.is_empty());
                    assert_eq!(puts.len(), 1);
                    assert!(puts[0].get("suspended").is_none(), "{}", puts[0]);
                    assert_eq!(
                        puts[0]["externalIds"],
                        serde_json::json!([{"value": "E-9", "type": "organization"}, marker_json("u1")])
                    );
                    assert_eq!(repo.state("u1").sync_status, GoogleSyncStatus::Synced);
                }
            }
        }
    }

    /// `NeverAdoptsForeignAccount`: an account carrying another roster
    /// user's marker is a conflict even with adoption by address on.
    #[tokio::test]
    async fn a_foreign_marker_is_a_conflict() {
        let server = MockServer::start().await;
        mount_directory(
            &server,
            serde_json::json!([existing_account(
                "jdoe@school.edu",
                serde_json::json!([marker_json("u9")])
            )]),
        )
        .await;
        let repo = Arc::new(MockRepo::new(
            vec![make_test_user("u1", "John", "Doe", RoleType::Student)],
            vec![],
        ));

        let summary = GoogleSyncEngine::new(
            repo.clone(),
            fast_client(&server),
            config_adopting(AdoptExisting::Email),
        )
        .run_sync(false)
        .await
        .unwrap();

        assert_eq!(
            summary.conflicts[0].reason,
            ConflictReason::ForeignMarker { other: "u9".into() }
        );
        assert!(repo
            .state("u1")
            .status_reason
            .unwrap()
            .contains("roster user u9"));
        assert_only_reads(&server).await;
    }

    /// A dry run lists what it would adopt and which users have a conflict,
    /// and changes nothing.
    #[tokio::test]
    async fn a_dry_run_reports_conflicts_and_adoptions() {
        let server = MockServer::start().await;
        mount_directory(
            &server,
            serde_json::json!([
                existing_account("jdoe@school.edu", serde_json::json!([])),
                existing_account("jroe@school.edu", serde_json::json!([marker_json("u2")])),
            ]),
        )
        .await;
        let users = vec![
            make_test_user("u1", "John", "Doe", RoleType::Student),
            make_test_user("u2", "Jane", "Roe", RoleType::Student),
            make_test_user("u3", "Ann", "Lee", RoleType::Student),
        ];
        let repo = Arc::new(MockRepo::new(users, vec![]));

        let summary = GoogleSyncEngine::new(
            repo.clone(),
            fast_client(&server),
            config_adopting(AdoptExisting::Marker),
        )
        .run_sync(true)
        .await
        .unwrap();

        assert_eq!(summary.users_created, 1, "u3");
        assert_eq!(summary.users_updated, 1, "u2, adopted");
        assert_eq!(summary.adoptions[0].user_sourced_id, "u2");
        assert_eq!(summary.conflicts.len(), 1);
        assert_eq!(summary.conflicts[0].user_sourced_id, "u1");
        assert_eq!(summary.conflicts[0].address, "jdoe@school.edu");
        assert!(summary.conflicts[0].message().contains("adopt_existing"));
        assert_only_reads(&server).await;
        assert!(repo.sync_states.lock().unwrap().is_empty());
    }

    /// A conflict is retried at the address it planned (never moved on to
    /// `jdoe2@`), and once the address is free the account is created and
    /// the reason cleared.
    #[tokio::test]
    async fn a_conflict_is_retried_at_the_same_address() {
        let server = MockServer::start().await;
        mount_directory(&server, serde_json::json!([])).await;
        mount_create(&server, "jdoe@school.edu", 200).await;
        let user = make_test_user("u1", "John", "Doe", RoleType::Student);
        let mut conflicted = state_for(
            "u1",
            "jdoe@school.edu",
            &compute_field_hash(&user),
            GoogleSyncStatus::Conflict,
        );
        conflicted.google_id = None;
        conflicted.status_reason = Some("held".into());
        let repo = Arc::new(MockRepo::new(vec![user], vec![conflicted]));

        let summary =
            GoogleSyncEngine::new(repo.clone(), fast_client(&server), config_without_ous())
                .run_sync(false)
                .await
                .unwrap();

        assert_eq!(summary.users_created, 1);
        let created = bodies(&server, "POST", "/admin/directory/v1/users").await;
        assert_eq!(created[0]["primaryEmail"], "jdoe@school.edu");
        let state = repo.state("u1");
        assert_eq!(state.sync_status, GoogleSyncStatus::Synced);
        assert_eq!(state.status_reason, None);
        assert_eq!(state.google_id.as_deref(), Some("new-jdoe@school.edu"));
    }

    /// A user whose create was a conflict holds no account, so leaving the
    /// roster suspends nothing; and provision_users = false neither creates
    /// nor adopts (nor reads the directory for it).
    #[tokio::test]
    async fn conflicts_and_gates_touch_no_account() {
        let mut conflicted = state_for("gone", "jdoe@school.edu", "h", GoogleSyncStatus::Conflict);
        conflicted.google_id = None;
        let repo = Arc::new(MockRepo::new(vec![], vec![conflicted]));
        // Any API call would fail against this client.
        let summary = GoogleSyncEngine::new(repo, unreachable_client(), config_without_ous())
            .run_sync(false)
            .await
            .unwrap();
        assert_eq!(summary.users_suspended, 0);

        let repo = Arc::new(MockRepo::new(
            vec![make_test_user("u1", "John", "Doe", RoleType::Student)],
            vec![],
        ));
        let config = GoogleSyncConfig {
            provision_users: false,
            ..config_adopting(AdoptExisting::Email)
        };
        let summary = GoogleSyncEngine::new(repo, unreachable_client(), config)
            .run_sync(false)
            .await
            .unwrap();
        assert!(summary.adoptions.is_empty() && summary.conflicts.is_empty());
    }

    /// `AdoptedAccountsCarryMarker` for accounts Chalk made before it wrote
    /// markers: an update adds the marker, keeping the account's own ids,
    /// and leaves the ids alone once it is there.
    #[tokio::test]
    async fn an_update_adds_the_marker_where_it_is_missing() {
        for (ids, expect) in [
            (
                serde_json::json!([{"value": "E-9", "type": "organization"}]),
                Some(
                    serde_json::json!([{"value": "E-9", "type": "organization"}, marker_json("u1")]),
                ),
            ),
            (serde_json::json!([marker_json("u1")]), None),
        ] {
            let server = MockServer::start().await;
            mount_directory(
                &server,
                serde_json::json!([existing_account("jdoe@school.edu", ids)]),
            )
            .await;
            mount_put_user(&server, "jdoe@school.edu").await;
            let repo = Arc::new(MockRepo::new(
                vec![make_test_user("u1", "John", "Doe", RoleType::Student)],
                vec![state_for(
                    "u1",
                    "jdoe@school.edu",
                    "old-hash",
                    GoogleSyncStatus::Synced,
                )],
            ));
            GoogleSyncEngine::new(repo, fast_client(&server), config_without_ous())
                .run_sync(false)
                .await
                .unwrap();
            let puts = put_bodies(&server).await;
            assert_eq!(puts[0].get("externalIds").cloned(), expect);
        }
    }

    /// End to end through the real SQLite repository (migration 055): the
    /// conflict and its reason are stored, the next run retries the same
    /// address, and once it is free the user is created and the reason
    /// cleared.
    #[tokio::test]
    async fn a_conflict_is_stored_and_resolved_through_sqlite() {
        let chalk_db::db::DatabasePool::Sqlite(pool) =
            chalk_db::db::DatabasePool::new_sqlite_memory()
                .await
                .unwrap()
        else {
            unreachable!("an in-memory pool is SQLite");
        };
        let repo = Arc::new(chalk_db::db::sqlite::SqliteRepository::new(pool));
        repo.upsert_org(&Org {
            sourced_id: "Lincoln HS".to_string(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            name: "Lincoln HS".to_string(),
            org_type: chalk_model::models::common::OrgType::School,
            identifier: None,
            parent: None,
            children: vec![],
        })
        .await
        .unwrap();
        repo.upsert_user(&make_test_user("u1", "John", "Doe", RoleType::Student))
            .await
            .unwrap();

        // First run: jdoe@ is a pre-Chalk account.
        let server = MockServer::start().await;
        mount_directory(
            &server,
            serde_json::json!([existing_account("jdoe@school.edu", serde_json::json!([]))]),
        )
        .await;
        let summary =
            GoogleSyncEngine::new(repo.clone(), fast_client(&server), config_without_ous())
                .run_sync(false)
                .await
                .unwrap();
        assert_eq!(summary.conflicts.len(), 1);
        let stored = repo.get_sync_state("u1").await.unwrap().unwrap();
        assert_eq!(stored.sync_status, GoogleSyncStatus::Conflict);
        assert_eq!(stored.google_email.as_deref(), Some("jdoe@school.edu"));
        assert!(stored.status_reason.unwrap().contains("did not create"));

        // The administrator renames that account: the retry creates jdoe@.
        let server = MockServer::start().await;
        mount_directory(&server, serde_json::json!([])).await;
        mount_create(&server, "jdoe@school.edu", 200).await;
        let summary =
            GoogleSyncEngine::new(repo.clone(), fast_client(&server), config_without_ous())
                .run_sync(false)
                .await
                .unwrap();
        assert_eq!(summary.users_created, 1);
        let stored = repo.get_sync_state("u1").await.unwrap().unwrap();
        assert_eq!(stored.sync_status, GoogleSyncStatus::Synced);
        assert_eq!(stored.status_reason, None);
        assert_eq!(stored.google_email.as_deref(), Some("jdoe@school.edu"));
    }

    #[test]
    fn only_creates_and_live_updates_read_the_directory() {
        for action in UserAction::ALL {
            for dry in [false, true] {
                let expected = match action {
                    UserAction::Create => true,
                    UserAction::Update | UserAction::Reactivate => !dry,
                    _ => false,
                };
                assert_eq!(
                    reads_directory(action, dry),
                    expected,
                    "{action:?} dry={dry}"
                );
            }
        }
    }

    #[test]
    fn conforms_to_tla_google_user_sync() {
        let spec = chalk_formal::Spec::load("GoogleUserSync");
        spec.assert_strings(
            "SyncStatuses",
            GoogleSyncStatus::ALL.iter().map(GoogleSyncStatus::as_str),
        );
        spec.assert_strings(
            "EngineWrites",
            UserAction::ALL
                .iter()
                .filter_map(|a| a.status_after())
                .chain(Resolution::ALL.map(Resolution::status_after))
                .map(|s| s.as_str()),
        );
        spec.assert_strings("Actions", UserAction::ALL.map(UserAction::name));

        // plan_user over every stored status (or none), active or departed,
        // changed or not.
        let mut cases = Vec::new();
        let stored: Vec<Option<GoogleSyncStatus>> = std::iter::once(None)
            .chain(GoogleSyncStatus::ALL.into_iter().map(Some))
            .collect();
        for st in &stored {
            for active in [true, false] {
                for changed in [true, false] {
                    let key = format!(
                        "{}/{}/{}",
                        st.as_ref().map_or("none", |s| s.as_str()),
                        if active { "active" } else { "departed" },
                        if changed { "changed" } else { "same" }
                    );
                    cases.push((key, plan_user(st.as_ref(), active, changed).name()));
                }
            }
        }
        spec.assert_mapping("Plan", cases, |(k, _)| k.clone(), |(_, a)| *a);

        // GatedBy: the actions each switch turns off, and nothing else.
        let gated = |config: GoogleSyncConfig| -> Vec<&'static str> {
            UserAction::ALL
                .into_iter()
                .filter(|a| gate_action(*a, &config) != *a)
                .map(UserAction::name)
                .collect()
        };
        let all_on = make_config();
        assert!(gated(all_on.clone()).is_empty());
        let off = [
            (
                "provision_users",
                gated(GoogleSyncConfig {
                    provision_users: false,
                    ..all_on.clone()
                }),
            ),
            (
                "suspend_inactive",
                gated(GoogleSyncConfig {
                    suspend_inactive: false,
                    ..all_on
                }),
            ),
        ];
        for (_, actions) in &off {
            assert_eq!(actions.len(), 1, "{actions:?}");
        }
        spec.assert_mapping("GatedBy", off, |(f, _)| *f, |(_, a)| a[0]);

        // PayloadFields: the JSON keys each request carries, with an OU.
        // "mark" is what an update gains when it adds the marker.
        let user = make_test_user("u1", "John", "Doe", RoleType::Student);
        let ou = Some("/Students".to_string());
        let key_set = |v: &serde_json::Value| -> BTreeSet<String> {
            v.as_object().unwrap().keys().cloned().collect()
        };
        let to_value = |keys: BTreeSet<String>| {
            chalk_formal::Value::Set(keys.into_iter().map(chalk_formal::Value::Str).collect())
        };
        let create = serde_json::to_value(create_payload("a@b", &user, ou.clone())).unwrap();
        let update =
            serde_json::to_value(update_payload("a@b", &user, ou.clone(), false, None)).unwrap();
        let marking = serde_json::to_value(update_payload(
            "a@b",
            &user,
            ou.clone(),
            false,
            Some(vec![identity_marker("u1")]),
        ))
        .unwrap();
        let payloads = [
            ("create", key_set(&create)),
            ("update", key_set(&update)),
            (
                "reactivate",
                key_set(
                    &serde_json::to_value(update_payload("a@b", &user, ou, true, None)).unwrap(),
                ),
            ),
            ("suspend", key_set(&crate::client::suspend_payload())),
            (
                "mark",
                key_set(&marking)
                    .difference(&key_set(&update))
                    .cloned()
                    .collect(),
            ),
        ];
        spec.assert_mapping(
            "PayloadFields",
            payloads,
            |(a, _)| *a,
            |(_, keys)| to_value(keys.clone()),
        );

        // MarkerField: where the create puts the marker, and what it is.
        let marker = serde_json::to_value(identity_marker("u1")).unwrap();
        let field = create
            .as_object()
            .unwrap()
            .iter()
            .find(|(_, v)| v.as_array().is_some_and(|a| a.contains(&marker)))
            .map(|(k, _)| k.clone())
            .expect("the create carries the marker");
        spec.assert_value(
            "MarkerField",
            chalk_formal::Value::Record(
                [
                    ("field", field),
                    ("type", marker["type"].as_str().unwrap().to_string()),
                    (
                        "customType",
                        marker["customType"].as_str().unwrap().to_string(),
                    ),
                ]
                .into_iter()
                .map(|(k, v)| (k.to_string(), chalk_formal::Value::Str(v)))
                .collect(),
            ),
        );
        assert_eq!(marker["type"], crate::adopt::MARKER_TYPE);
        assert_eq!(marker["customType"], crate::adopt::MARKER_CUSTOM_TYPE);

        // Holders and Resolve: decide over every holder and adoption mode.
        spec.assert_strings("Holders", Holder::ALL.map(Holder::name));
        let mut resolve = Vec::new();
        for holder in Holder::ALL {
            for mode in AdoptExisting::ALL {
                resolve.push((
                    format!("{}/{}", holder.name(), mode.as_str()),
                    decide(holder, mode).name(),
                ));
            }
        }
        spec.assert_mapping("Resolve", resolve, |(k, _)| k.clone(), |(_, r)| *r);
    }

    #[test]
    fn conforms_to_tla_google_sync_run_guard() {
        let spec = chalk_formal::Spec::load("GoogleSyncRunGuard");
        spec.assert_int("StaleRunAfterHours", STALE_RUN_AFTER_HOURS);
        let kinds = [("live", false), ("dry", true)];
        spec.assert_predicate(
            "GuardedKinds",
            kinds,
            |(k, _)| *k,
            |(_, dry)| is_guarded(*dry),
        );
    }
}
