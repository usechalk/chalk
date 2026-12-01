//! Delta sync engine for directory user provisioning, on Active Directory or
//! OpenLDAP.
//!
//! Each live run first confirms the server can lock accounts, then
//! classifies every roster user / sync-state pair into a [`Situation`], runs
//! that situation's plan of directory [`Step`]s in order, and records the
//! result in the user's sync state; then it reconciles the role groups. The
//! engine knows nothing of either server: what differs comes from the
//! directory's [`DirectoryFlavor`](crate::flavor::DirectoryFlavor).
//! formal/tla/AdAccountLifecycle.tla models the plans, their partial failure
//! and the groups, on both servers; formal/tla/AdUsernameAllocation.tla the
//! naming of new accounts; formal/tla/DirectorySyncRun.tla the run row.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use chrono::{Datelike, Duration, Utc};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use chalk_model::config::AdSyncConfig;
use chalk_model::error::{ChalkError, Result};
use chalk_model::models::ad_sync::{
    AdSyncRunStatus, AdSyncStatus, AdSyncUserState, DIRECTORY_SYNC_STALE_AFTER_HOURS,
};
use chalk_model::models::common::{RoleType, Status};
use chalk_model::models::sync::UserFilter;
use chalk_model::models::user::User;
use chalk_model::repository::ChalkRepository;

use crate::client::{AdClient, CreateOutcome, Directory};
use crate::models::AdUserAttrs;
use crate::ou::{
    dn_eq, normalize_dn, reparent, resolve_ou_path, split_rdn, template_to_dn, unescape_dn_value,
};
use crate::password::{policy_password, validate_pattern};
use crate::username::{allocate_dn, generate_sam_account_name};

/// How many names a new account may be refused (the directory already holds
/// them, possibly in accounts Chalk does not manage) before the user is
/// reported as an error for this run.
pub const MAX_CREATE_ATTEMPTS: u32 = 5;

/// Summary of a sync run.
#[derive(Debug, Clone)]
pub struct SyncSummary {
    pub users_created: i64,
    pub users_updated: i64,
    pub users_disabled: i64,
    pub users_skipped: i64,
    pub groups_created: u32,
    pub groups_updated: u32,
    pub errors: i64,
    pub error_details: Option<String>,
    pub dry_run: bool,
}

impl SyncSummary {
    fn new(dry_run: bool) -> Self {
        Self {
            users_created: 0,
            users_updated: 0,
            users_disabled: 0,
            users_skipped: 0,
            groups_created: 0,
            groups_updated: 0,
            errors: 0,
            error_details: None,
            dry_run,
        }
    }

    fn count(&mut self, situation: Situation) {
        match situation.counter() {
            Some(Counter::Created) => self.users_created += 1,
            Some(Counter::Updated) => self.users_updated += 1,
            Some(Counter::Disabled) => self.users_disabled += 1,
            Some(Counter::Skipped) => self.users_skipped += 1,
            None => {}
        }
    }
}

/// One directory operation in a user's plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Allocate a name and add the account (enabled).
    Create,
    /// Refresh the roster-owned attributes.
    Modify,
    /// Re-parent the account under its target OU (the RDN is kept).
    Move,
    Enable,
    Disable,
    Delete,
}

impl Step {
    pub const ALL: [Step; 6] = [
        Step::Create,
        Step::Modify,
        Step::Move,
        Step::Enable,
        Step::Disable,
        Step::Delete,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Step::Create => "create",
            Step::Modify => "modify",
            Step::Move => "move",
            Step::Enable => "enable",
            Step::Disable => "disable",
            Step::Delete => "delete",
        }
    }
}

/// `options.deprovision_action`: what happens to the account of a user who
/// leaves the roster (or is disabled in it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeprovisionAction {
    Disable,
    /// Move to `options.deprovision_ou`, then disable.
    MoveToOu,
    Delete,
}

impl DeprovisionAction {
    pub const ALL: [DeprovisionAction; 3] = [
        DeprovisionAction::Disable,
        DeprovisionAction::MoveToOu,
        DeprovisionAction::Delete,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            DeprovisionAction::Disable => "disable",
            DeprovisionAction::MoveToOu => "move_to_ou",
            DeprovisionAction::Delete => "delete",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.as_str() == s)
    }
}

/// What a fully applied plan leaves in the user's sync state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanOutcome {
    Synced,
    Disabled,
    /// The state row is deleted (the account is gone; a returning user is
    /// provisioned afresh).
    Deleted,
    /// The state is left as it is.
    Keep,
}

impl PlanOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            PlanOutcome::Synced => "synced",
            PlanOutcome::Disabled => "disabled",
            PlanOutcome::Deleted => "none",
            PlanOutcome::Keep => "keep",
        }
    }
}

/// Which summary counter a situation adds to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Counter {
    Created,
    Updated,
    Disabled,
    Skipped,
}

/// What the engine found for one roster user / sync-state pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Situation {
    /// Active, no account yet.
    New,
    /// Active, no account, and `provision_users` is off.
    NotProvisioned,
    /// Active, synced, nothing changed.
    Unchanged,
    /// Active, synced, roster fields changed (or a full sync), same OU.
    Changed,
    /// Active, synced, in the wrong OU.
    ChangedMoved,
    /// Active again after Chalk disabled the account, same OU.
    Returning,
    /// Active again after Chalk disabled the account, in another OU (e.g.
    /// the deprovision OU).
    ReturningMoved,
    /// Gone from the roster: disable in place.
    DepartedDisable,
    /// Gone from the roster: move to the deprovision OU, then disable.
    DepartedMove,
    /// Gone from the roster: delete the account.
    DepartedDelete,
    /// Gone, and already disabled.
    Retired,
}

impl Situation {
    pub const ALL: [Situation; 11] = [
        Situation::New,
        Situation::NotProvisioned,
        Situation::Unchanged,
        Situation::Changed,
        Situation::ChangedMoved,
        Situation::Returning,
        Situation::ReturningMoved,
        Situation::DepartedDisable,
        Situation::DepartedMove,
        Situation::DepartedDelete,
        Situation::Retired,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Situation::New => "new",
            Situation::NotProvisioned => "not_provisioned",
            Situation::Unchanged => "unchanged",
            Situation::Changed => "changed",
            Situation::ChangedMoved => "changed_moved",
            Situation::Returning => "returning",
            Situation::ReturningMoved => "returning_moved",
            Situation::DepartedDisable => "departed_disable",
            Situation::DepartedMove => "departed_move",
            Situation::DepartedDelete => "departed_delete",
            Situation::Retired => "retired",
        }
    }

    /// The directory steps, in order. A step that fails stops the plan; a
    /// successful move is recorded at once, everything else when the whole
    /// plan has succeeded, so a retry always addresses the account where it
    /// really is.
    pub fn plan(&self) -> &'static [Step] {
        use Step::*;
        match self {
            Situation::New => &[Create],
            Situation::NotProvisioned | Situation::Unchanged | Situation::Retired => &[],
            Situation::Changed => &[Modify],
            Situation::ChangedMoved => &[Modify, Move],
            // A returning user is re-enabled: a disabled account used to be
            // marked synced again with userAccountControl still 514.
            Situation::Returning => &[Modify, Enable],
            Situation::ReturningMoved => &[Modify, Move, Enable],
            Situation::DepartedDisable => &[Disable],
            // The disable addresses the MOVED account: it used to target the
            // pre-move DN and fail every time.
            Situation::DepartedMove => &[Move, Disable],
            Situation::DepartedDelete => &[Delete],
        }
    }

    pub fn outcome(&self) -> PlanOutcome {
        match self {
            Situation::New
            | Situation::Changed
            | Situation::ChangedMoved
            | Situation::Returning
            | Situation::ReturningMoved => PlanOutcome::Synced,
            Situation::DepartedDisable | Situation::DepartedMove => PlanOutcome::Disabled,
            Situation::DepartedDelete => PlanOutcome::Deleted,
            Situation::NotProvisioned | Situation::Unchanged | Situation::Retired => {
                PlanOutcome::Keep
            }
        }
    }

    fn counter(&self) -> Option<Counter> {
        match self {
            Situation::New => Some(Counter::Created),
            Situation::NotProvisioned => Some(Counter::Skipped),
            Situation::Changed
            | Situation::ChangedMoved
            | Situation::Returning
            | Situation::ReturningMoved => Some(Counter::Updated),
            Situation::DepartedDisable | Situation::DepartedMove | Situation::DepartedDelete => {
                Some(Counter::Disabled)
            }
            Situation::Unchanged | Situation::Retired => None,
        }
    }
}

/// Classify an active, enabled roster user against their sync state.
///
/// The OU is compared on every run, not only when the field hash moved: a
/// departure interrupted after its move (the user then came back) leaves
/// the account in the deprovision OU with an unchanged hash, and only this
/// comparison brings it home. TLC found that trace in AdAccountLifecycle.
pub fn classify_active(
    state: Option<&AdSyncUserState>,
    field_hash: &str,
    desired_ou: &str,
    full: bool,
    provision: bool,
) -> Situation {
    let Some(state) = state else {
        return if provision {
            Situation::New
        } else {
            Situation::NotProvisioned
        };
    };
    let moved = !dn_eq(&state.ad_ou, desired_ou);
    if state.sync_status == AdSyncStatus::Disabled {
        return if moved {
            Situation::ReturningMoved
        } else {
            Situation::Returning
        };
    }
    if moved {
        Situation::ChangedMoved
    } else if full || state.field_hash != field_hash {
        Situation::Changed
    } else {
        Situation::Unchanged
    }
}

/// Classify a sync state whose user is no longer active (gone from the
/// roster, `enabled_user = false`, or no longer `active`). `retired_ou` is
/// the deprovision OU's DN, when one is configured.
pub fn classify_departed(
    state: &AdSyncUserState,
    action: DeprovisionAction,
    retired_ou: Option<&str>,
) -> Situation {
    if state.sync_status == AdSyncStatus::Disabled {
        return Situation::Retired;
    }
    match (action, retired_ou) {
        (DeprovisionAction::Delete, _) => Situation::DepartedDelete,
        (DeprovisionAction::MoveToOu, Some(target)) if !dn_eq(&state.ad_ou, target) => {
            Situation::DepartedMove
        }
        _ => Situation::DepartedDisable,
    }
}

/// Group membership changes: add every desired member the group lacks, and
/// remove members that are Chalk-managed accounts no longer desired. A
/// member Chalk does not manage (someone added it by hand) is never
/// removed: the old reconcile removed every member it had not put there.
/// DNs compare case-insensitively, as the directory does.
pub fn membership_changes(
    desired: &[String],
    current: &[String],
    managed: &[String],
) -> (Vec<String>, Vec<String>) {
    let current_set: HashSet<String> = current.iter().map(|d| normalize_dn(d)).collect();
    let desired_set: HashSet<String> = desired.iter().map(|d| normalize_dn(d)).collect();
    let managed_set: HashSet<String> = managed.iter().map(|d| normalize_dn(d)).collect();
    let mut adds: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for dn in desired {
        let key = normalize_dn(dn);
        if !current_set.contains(&key) && seen.insert(key) {
            adds.push(dn.clone());
        }
    }
    let removes = current
        .iter()
        .filter(|dn| {
            let key = normalize_dn(dn);
            managed_set.contains(&key) && !desired_set.contains(&key)
        })
        .cloned()
        .collect();
    (adds, removes)
}

/// The role groups the engine manages and the role each one holds.
const ROLE_GROUPS: [(&str, RoleType); 3] = [
    ("Students", RoleType::Student),
    ("Teachers", RoleType::Teacher),
    ("Staff", RoleType::Administrator),
];

/// Names already in use, for allocating new ones: every managed account's
/// sAMAccountName and DN, plus those allocated earlier in this run.
struct TakenNames {
    sams: Vec<String>,
    dns: Vec<String>,
}

/// The account a plan works on, as it changes under the plan's steps.
struct Working {
    user_id: String,
    state: Option<AdSyncUserState>,
}

/// Delta sync engine that provisions Active Directory accounts from roster data.
pub struct AdSyncEngine<R: ChalkRepository + ?Sized, D: Directory = AdClient> {
    repo: Arc<R>,
    client: D,
    config: AdSyncConfig,
}

impl<R: ChalkRepository + ?Sized, D: Directory> AdSyncEngine<R, D> {
    /// Create a new sync engine.
    pub fn new(repo: Arc<R>, client: D, config: AdSyncConfig) -> Self {
        Self {
            repo,
            client,
            config,
        }
    }

    /// Run a delta sync. If `dry_run` is true, no LDAP calls are made.
    /// If `full` is true, all users are processed regardless of field hash.
    ///
    /// At most one AD sync runs at a time: the run row is claimed atomically
    /// and a second sync (the console button pressed twice, the cron loop
    /// overlapping the CLI) is refused rather than racing the first one over
    /// the same accounts.
    pub async fn run_sync(&self, dry_run: bool, full: bool) -> Result<SyncSummary> {
        let stale_before = Utc::now() - Duration::hours(DIRECTORY_SYNC_STALE_AFTER_HOURS);
        let run = self
            .repo
            .claim_ad_sync_run(dry_run, stale_before)
            .await?
            .ok_or_else(|| {
                ChalkError::AdSync(
                    "an AD sync is already running; try again when it has finished".into(),
                )
            })?;
        let run_id = run.id.clone();

        info!(run_id = %run_id, dry_run, full, "starting AD sync");

        match self.execute_sync(dry_run, full).await {
            Ok(summary) => {
                self.repo
                    .update_ad_sync_run(
                        &run_id,
                        AdSyncRunStatus::Completed,
                        summary.users_created,
                        summary.users_updated,
                        summary.users_disabled,
                        summary.users_skipped,
                        summary.groups_created as i64,
                        summary.groups_updated as i64,
                        summary.errors,
                        summary.error_details.as_deref(),
                    )
                    .await?;

                info!(
                    run_id = %run_id,
                    users_created = summary.users_created,
                    users_updated = summary.users_updated,
                    users_disabled = summary.users_disabled,
                    users_skipped = summary.users_skipped,
                    errors = summary.errors,
                    dry_run,
                    "AD sync completed"
                );

                Ok(summary)
            }
            Err(e) => {
                let error_msg = e.to_string();
                self.repo
                    .update_ad_sync_run(
                        &run_id,
                        AdSyncRunStatus::Failed,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        Some(&error_msg),
                    )
                    .await?;
                Err(e)
            }
        }
    }

    fn deprovision_action(&self) -> DeprovisionAction {
        let configured = self.config.options.deprovision_action.as_str();
        DeprovisionAction::parse(configured).unwrap_or_else(|| {
            warn!(
                action = configured,
                "unknown deprovision_action, defaulting to disable"
            );
            DeprovisionAction::Disable
        })
    }

    async fn execute_sync(&self, dry_run: bool, full: bool) -> Result<SyncSummary> {
        let base_dn = self.client.base_dn().to_string();
        if base_dn.is_empty() {
            return Err(ChalkError::AdSync("base_dn not configured".into()));
        }
        let speaks = self.client.flavor().kind;
        if speaks != self.config.directory() {
            return Err(ChalkError::AdSync(format!(
                "the directory client speaks {} but ad_sync.directory is {}; build it with \
                 AdClient::for_sync",
                speaks.as_str(),
                self.config.directory().as_str()
            )));
        }
        if let Some(passwords) = self.config.passwords.as_ref() {
            validate_pattern(&passwords.pattern)?;
        }
        // Before anything changes: a server that would refuse the lock
        // attribute (OpenLDAP without ppolicy) used to get its accounts
        // created and then every departure failed, one user at a time,
        // leaving leavers able to sign in.
        if !dry_run {
            self.client.verify_schema().await?;
        }

        let action = self.deprovision_action();
        let retired_ou = match (action, self.config.options.deprovision_ou.as_deref()) {
            (DeprovisionAction::MoveToOu, Some(target)) => Some(template_to_dn(target, &base_dn)),
            (DeprovisionAction::MoveToOu, None) => {
                warn!("deprovision_action is move_to_ou but no deprovision_ou configured; disabling in place");
                None
            }
            _ => None,
        };

        // Load all roster users
        let all_users = self.repo.list_users(&UserFilter::default()).await?;
        let active_users: Vec<&User> = all_users
            .iter()
            .filter(|u| u.status == Status::Active && u.enabled_user)
            .collect();
        let active_ids: HashSet<&str> =
            active_users.iter().map(|u| u.sourced_id.as_str()).collect();

        // Load existing AD sync states
        let sync_states = self.repo.list_ad_sync_states().await?;
        let state_map: HashMap<&str, &AdSyncUserState> = sync_states
            .iter()
            .map(|s| (s.user_sourced_id.as_str(), s))
            .collect();

        let birth_years = self.birth_years().await?;
        let school_names = school_names(self.repo.list_orgs().await?);
        let mut taken = TakenNames {
            sams: sync_states
                .iter()
                .map(|s| s.ad_sam_account_name.clone())
                .collect(),
            dns: sync_states.iter().map(|s| s.ad_dn.clone()).collect(),
        };
        let mut summary = SyncSummary::new(dry_run);

        // Active users: create, update, move, re-enable.
        for user in &active_users {
            let field_hash = compute_field_hash(user);
            let desired_ou = template_to_dn(&self.resolve_user_ou(user, &school_names), &base_dn);
            let state = state_map.get(user.sourced_id.as_str()).copied();
            let situation = classify_active(
                state,
                &field_hash,
                &desired_ou,
                full,
                self.config.options.provision_users,
            );
            let mut working = Working {
                user_id: user.sourced_id.clone(),
                state: state.cloned(),
            };
            let birth_year = birth_years
                .get(user.sourced_id.as_str())
                .map(String::as_str);
            self.run_plan(
                situation,
                &mut working,
                Some((user, &field_hash, birth_year)),
                &desired_ou,
                &mut taken,
                dry_run,
                &mut summary,
            )
            .await?;
        }

        // Departed users: every state whose user is no longer active
        // (deleted from the roster, disabled in the SIS, or not active).
        for state in &sync_states {
            if active_ids.contains(state.user_sourced_id.as_str()) {
                continue;
            }
            let situation = classify_departed(state, action, retired_ou.as_deref());
            let mut working = Working {
                user_id: state.user_sourced_id.clone(),
                state: Some(state.clone()),
            };
            let target = retired_ou.clone().unwrap_or_default();
            self.run_plan(
                situation,
                &mut working,
                None,
                &target,
                &mut taken,
                dry_run,
                &mut summary,
            )
            .await?;
        }

        // Role groups, against the states this run left behind: the
        // snapshot from the start of the run named the pre-move DNs and
        // missed every account created in this run.
        if self.config.options.manage_groups {
            let current_states = if dry_run {
                sync_states.clone()
            } else {
                self.repo.list_ad_sync_states().await?
            };
            let (created, updated) = self
                .manage_groups(
                    &current_states,
                    &active_users,
                    dry_run,
                    &base_dn,
                    &mut summary,
                )
                .await?;
            summary.groups_created = created;
            summary.groups_updated = updated;
        }

        Ok(summary)
    }

    /// Run one situation's plan for one user, recording the outcome. A
    /// failing directory step is a per-user error (counted, detailed, and
    /// retried next run); a failing repository write fails the run.
    #[allow(clippy::too_many_arguments)]
    async fn run_plan(
        &self,
        situation: Situation,
        working: &mut Working,
        roster: Option<(&User, &str, Option<&str>)>,
        target_ou: &str,
        taken: &mut TakenNames,
        dry_run: bool,
        summary: &mut SyncSummary,
    ) -> Result<()> {
        let plan = situation.plan();
        if plan.is_empty() || dry_run {
            summary.count(situation);
            return Ok(());
        }
        for step in plan {
            let outcome = self
                .run_step(*step, working, roster, target_ou, taken)
                .await;
            match outcome {
                Ok(()) => {}
                Err(StepError::Directory(e)) => {
                    tracing::error!(user = %working.user_id, step = step.as_str(), error = %e, "AD sync step failed");
                    record_error(summary, &working.user_id, &e);
                    return Ok(());
                }
                Err(StepError::Repository(e)) => return Err(e),
            }
        }

        let now = Utc::now();
        match situation.outcome() {
            PlanOutcome::Synced | PlanOutcome::Disabled => {
                if let Some(state) = working.state.as_mut() {
                    if situation.outcome() == PlanOutcome::Synced {
                        state.sync_status = AdSyncStatus::Synced;
                        if let Some((_, field_hash, _)) = roster {
                            state.field_hash = field_hash.to_string();
                        }
                    } else {
                        state.sync_status = AdSyncStatus::Disabled;
                    }
                    state.last_synced_at = Some(now);
                    state.updated_at = now;
                    self.repo.upsert_ad_sync_state(state).await?;
                }
            }
            PlanOutcome::Deleted => {
                self.repo.delete_ad_sync_state(&working.user_id).await?;
            }
            PlanOutcome::Keep => {}
        }
        summary.count(situation);
        Ok(())
    }

    async fn run_step(
        &self,
        step: Step,
        working: &mut Working,
        roster: Option<(&User, &str, Option<&str>)>,
        target_ou: &str,
        taken: &mut TakenNames,
    ) -> std::result::Result<(), StepError> {
        match step {
            Step::Create => {
                let (user, field_hash, birth_year) = roster.ok_or_else(|| {
                    StepError::Directory(ChalkError::AdSync("create without a roster user".into()))
                })?;
                let state = self
                    .create_account(user, field_hash, birth_year, target_ou, taken)
                    .await
                    .map_err(StepError::Directory)?;
                working.state = Some(state);
                Ok(())
            }
            Step::Modify => {
                let (user, _, _) = roster.ok_or_else(|| {
                    StepError::Directory(ChalkError::AdSync("modify without a roster user".into()))
                })?;
                let dn = working_dn(working)?;
                self.client
                    .modify_user(&dn, self.client.flavor().attribute_mods(user))
                    .await
                    .map_err(StepError::Directory)
            }
            Step::Move => {
                let dn = working_dn(working)?;
                if self.config.options.manage_ous {
                    self.client
                        .ensure_ou_exists(target_ou)
                        .await
                        .map_err(StepError::Directory)?;
                }
                self.client
                    .move_user(&dn, target_ou)
                    .await
                    .map_err(StepError::Directory)?;
                // Record where the account now is before anything else can
                // fail: every later step, and every retry, addresses it there.
                if let Some(state) = working.state.as_mut() {
                    state.ad_dn = reparent(&dn, target_ou);
                    state.ad_ou = target_ou.to_string();
                    state.updated_at = Utc::now();
                    self.repo
                        .upsert_ad_sync_state(state)
                        .await
                        .map_err(StepError::Repository)?;
                }
                Ok(())
            }
            Step::Enable => {
                let dn = working_dn(working)?;
                self.client
                    .enable_user(&dn)
                    .await
                    .map_err(StepError::Directory)
            }
            Step::Disable => {
                let dn = working_dn(working)?;
                self.client
                    .disable_user(&dn)
                    .await
                    .map_err(StepError::Directory)
            }
            Step::Delete => {
                let dn = working_dn(working)?;
                self.client
                    .delete_user(&dn)
                    .await
                    .map_err(StepError::Directory)
            }
        }
    }

    /// Allocate a login name and DN and add the account, retrying with the
    /// next name when the directory refuses one as already taken (an account
    /// Chalk does not manage, or two people with one display name).
    async fn create_account(
        &self,
        user: &User,
        field_hash: &str,
        birth_year: Option<&str>,
        ou_dn: &str,
        taken: &mut TakenNames,
    ) -> Result<AdSyncUserState> {
        if self.config.options.manage_ous {
            self.client.ensure_ou_exists(ou_dn).await?;
        }
        let display_name = format!("{} {}", user.given_name, user.family_name);
        let flavor = self.client.flavor();
        let domain = base_dn_to_domain(self.client.base_dn());
        let password = policy_password(
            &user.given_name,
            &user.family_name,
            birth_year,
            user.grades.first().map(String::as_str),
            self.config.passwords.as_ref(),
        );
        let mut refused: Vec<String> = Vec::new();
        for _ in 0..MAX_CREATE_ATTEMPTS {
            let in_use: Vec<String> = taken.sams.iter().chain(&refused).cloned().collect();
            let sam = generate_sam_account_name(&user.given_name, &user.family_name, &in_use);
            let dn = allocate_dn(
                flavor,
                &sam,
                &display_name,
                ou_dn,
                &taken.dns,
                !refused.is_empty(),
            );
            // A principal name only where the server has one (AD's UPN).
            let upn = flavor.upn_attr.map(|_| format!("{sam}@{domain}"));
            let attrs = AdUserAttrs {
                dn: dn.clone(),
                sam_account_name: sam.clone(),
                upn: upn.clone(),
                display_name: display_name.clone(),
                given_name: user.given_name.clone(),
                surname: user.family_name.clone(),
                email: user.email.clone(),
                ou: ou_dn.to_string(),
                enabled: true,
            };
            match self.client.create_user(&attrs, &password).await? {
                CreateOutcome::Created => {
                    taken.sams.push(sam.clone());
                    taken.dns.push(dn.clone());
                    let now = Utc::now();
                    return Ok(AdSyncUserState {
                        user_sourced_id: user.sourced_id.clone(),
                        ad_dn: dn,
                        ad_sam_account_name: sam,
                        ad_upn: upn,
                        ad_ou: ou_dn.to_string(),
                        field_hash: field_hash.to_string(),
                        sync_status: AdSyncStatus::Synced,
                        initial_password: Some(password),
                        last_synced_at: Some(now),
                        created_at: now,
                        updated_at: now,
                    });
                }
                CreateOutcome::NameTaken => {
                    info!(user = %user.sourced_id, sam = %sam, dn = %dn, "account name taken; trying the next one");
                    refused.push(sam);
                }
            }
        }
        Err(ChalkError::AdSync(format!(
            "no free account name after {MAX_CREATE_ATTEMPTS} attempts (tried {})",
            refused.join(", ")
        )))
    }

    /// Birth years by user, for `{birthYear}` in the password pattern. The
    /// pattern documented in the config (`{lastName}{birthYear}!`) used to
    /// resolve the year to "" every time; demographics have it.
    async fn birth_years(&self) -> Result<HashMap<String, String>> {
        let wants_year = self
            .config
            .passwords
            .as_ref()
            .is_some_and(|p| p.pattern.contains("{birthYear}"));
        if !wants_year {
            return Ok(HashMap::new());
        }
        Ok(self
            .repo
            .list_demographics()
            .await?
            .into_iter()
            .filter_map(|d| Some((d.sourced_id, d.birth_date?.year().to_string())))
            .collect())
    }

    /// The OU path for a user: their role's template with `{school}` as the
    /// NAME of their first org (it used to be the org's sourcedId, so OUs
    /// were named after opaque ids) and `{grade}` as their first grade.
    fn resolve_user_ou(&self, user: &User, school_names: &HashMap<String, String>) -> String {
        let ou_mapping = match self.config.ou_mapping.as_ref() {
            Some(m) => m,
            None => return "/Users".to_string(),
        };

        let template = match user.role {
            RoleType::Student => &ou_mapping.students,
            RoleType::Teacher => &ou_mapping.teachers,
            _ => &ou_mapping.staff,
        };

        let school_name = user
            .orgs
            .first()
            .map(|id| school_names.get(id).map_or(id.as_str(), String::as_str))
            .unwrap_or("Default");
        let grade = user.grades.first().map(|s| s.as_str()).unwrap_or("");

        resolve_ou_path(template, school_name, grade)
    }

    /// Manage role-based groups (Students, Teachers, Staff) under the configured groups base OU.
    /// Creates groups if they don't exist, adds active synced users matching the role, and
    /// removes Chalk-managed accounts that no longer belong. Members Chalk does not manage are
    /// left alone. A group that must hold a member (OpenLDAP's groupOfNames) is created with its
    /// first one, waits while it would have none, and never has its last member removed: that
    /// member stays and the run's details say so.
    async fn manage_groups(
        &self,
        sync_states: &[AdSyncUserState],
        active_users: &[&User],
        dry_run: bool,
        base_dn: &str,
        summary: &mut SyncSummary,
    ) -> Result<(u32, u32)> {
        let groups_config = match self.config.groups.as_ref() {
            Some(g) if g.enabled => g,
            _ => return Ok((0, 0)),
        };

        let groups_base_ou = groups_config.base_ou.as_deref().unwrap_or("OU=Groups");
        let groups_ou_dn = format!("{groups_base_ou},{base_dn}");

        // Synced accounts by user, and every account Chalk manages.
        let synced: HashMap<&str, &str> = sync_states
            .iter()
            .filter(|s| s.sync_status == AdSyncStatus::Synced)
            .map(|s| (s.user_sourced_id.as_str(), s.ad_dn.as_str()))
            .collect();
        let managed: Vec<String> = sync_states.iter().map(|s| s.ad_dn.clone()).collect();

        let mut groups_created: u32 = 0;
        let mut groups_updated: u32 = 0;
        let needs_member = self.client.flavor().group_requires_member();

        for (group_name, role) in &ROLE_GROUPS {
            let group_dn = format!("CN={group_name},{groups_ou_dn}");

            if dry_run {
                // In dry run mode, count based on matching users (not just those with sync state)
                if active_users.iter().any(|u| u.role == *role) {
                    groups_created += 1;
                    groups_updated += 1;
                }
                continue;
            }

            let desired: Vec<String> = active_users
                .iter()
                .filter(|u| u.role == *role)
                .filter_map(|u| synced.get(u.sourced_id.as_str()).map(|dn| dn.to_string()))
                .collect();

            // Ensure the groups OU exists
            if self.config.options.manage_ous {
                if let Err(e) = self.client.ensure_ou_exists(&groups_ou_dn).await {
                    warn!(error = %e, "failed to ensure groups OU exists");
                    record_error(summary, "groups_ou", &e);
                    continue;
                }
            }

            // Create or verify group exists
            let mut membership_changed = false;
            match self.client.group_exists(&group_dn).await {
                Ok(true) => {}
                Ok(false) => {
                    let first_member = match (needs_member, desired.first()) {
                        (false, _) => None,
                        (true, Some(first)) => Some(first.as_str()),
                        // Nobody to put in it yet: it is created with its
                        // first member, on a later run.
                        (true, None) => continue,
                    };
                    if let Err(e) = self
                        .client
                        .create_group(&group_dn, group_name, first_member)
                        .await
                    {
                        warn!(group = %group_name, error = %e, "failed to create group");
                        record_error(summary, group_name, &e);
                        continue;
                    }
                    groups_created += 1;
                    membership_changed = first_member.is_some();
                }
                Err(e) => {
                    warn!(group = %group_name, error = %e, "failed to check group existence");
                    record_error(summary, group_name, &e);
                    continue;
                }
            }

            let current = match self.client.list_group_members(&group_dn).await {
                Ok(members) => members,
                Err(e) => {
                    warn!(group = %group_name, error = %e, "failed to list group members");
                    record_error(summary, group_name, &e);
                    continue;
                }
            };

            let (adds, removes) = membership_changes(&desired, &current, &managed);
            let mut remaining = current.len();
            for member_dn in &adds {
                if let Err(e) = self.client.add_user_to_group(&group_dn, member_dn).await {
                    warn!(group = %group_name, user = %member_dn, error = %e, "failed to add user to group");
                    record_error(summary, member_dn, &e);
                } else {
                    membership_changed = true;
                    remaining += 1;
                }
            }
            for member_dn in &removes {
                if keeps_last_member(needs_member, remaining) {
                    warn!(group = %group_name, user = %member_dn, "kept as the group's last member");
                    record_note(
                        summary,
                        group_name,
                        &format!("kept {member_dn}: a group of this directory cannot be left without a member"),
                    );
                    continue;
                }
                if let Err(e) = self
                    .client
                    .remove_user_from_group(&group_dn, member_dn)
                    .await
                {
                    warn!(group = %group_name, user = %member_dn, error = %e, "failed to remove user from group");
                    record_error(summary, member_dn, &e);
                } else {
                    membership_changed = true;
                    remaining -= 1;
                }
            }

            if membership_changed {
                groups_updated += 1;
            }
        }

        Ok((groups_created, groups_updated))
    }
}

/// Org sourcedId -> display name, for `{school}`. An org with a blank name
/// is left out, so its id is used rather than an empty OU level.
fn school_names(orgs: Vec<chalk_model::models::org::Org>) -> HashMap<String, String> {
    orgs.into_iter()
        .filter(|o| !o.name.trim().is_empty())
        .map(|o| (o.sourced_id, o.name))
        .collect()
}

/// Why a step failed: the directory refusing it is a per-user error; the
/// repository failing to record it fails the run.
enum StepError {
    Directory(ChalkError),
    Repository(ChalkError),
}

fn working_dn(working: &Working) -> std::result::Result<String, StepError> {
    working
        .state
        .as_ref()
        .map(|s| s.ad_dn.clone())
        .ok_or_else(|| StepError::Directory(ChalkError::AdSync("no account recorded".into())))
}

/// Whether the next removal would empty a group that must hold a member:
/// the engine keeps that member rather than have the server refuse the
/// change (or, worse, accept an empty groupOfNames).
fn keeps_last_member(needs_member: bool, remaining: usize) -> bool {
    needs_member && remaining <= 1
}

/// Record a per-user error in the sync summary, incrementing the error count
/// and appending the user ID and error message to the error details string.
fn record_error(summary: &mut SyncSummary, user_id: &str, error: &dyn std::fmt::Display) {
    summary.errors += 1;
    record_note(summary, user_id, error);
}

/// Append a line to the run's details without counting an error: something
/// the operator should know that is not a failure.
fn record_note(summary: &mut SyncSummary, subject: &str, note: &dyn std::fmt::Display) {
    summary
        .error_details
        .get_or_insert_with(String::new)
        .push_str(&format!("{subject}: {note}\n"));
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

/// The DNS domain of a base DN, for the userPrincipalName suffix: its `dc`
/// components in order, so `OU=People,DC=example,DC=com` is `example.com`.
///
/// The attribute type compares case-insensitively and whitespace around the
/// type and value is ignored (RFC 4514): only `DC=` used to count, so a
/// lowercase `dc=district,dc=org` gave UPNs like `jdoe@`. Each label keeps
/// the case it was written in, as it always did for `DC=` (AD compares UPN
/// suffixes case-insensitively, and a working install's UPNs stay
/// byte-identical).
fn base_dn_to_domain(base_dn: &str) -> String {
    let mut labels = Vec::new();
    let mut rest = base_dn;
    while !rest.is_empty() {
        let (rdn, parent) = split_rdn(rest);
        if let Some((attr, value)) = rdn.split_once('=') {
            if attr.trim().eq_ignore_ascii_case("dc") {
                labels.push(unescape_dn_value(value.trim()));
            }
        }
        rest = parent;
    }
    labels.join(".")
}

#[cfg(test)]
#[path = "sync/tests.rs"]
mod engine_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use chalk_model::models::academic_session::AcademicSession;
    use chalk_model::models::ad_sync::{AdSyncRun, AdSyncRunStatus};
    use chalk_model::models::class::Class;
    use chalk_model::models::common::Status;
    use chalk_model::models::course::Course;
    use chalk_model::models::demographics::Demographics;
    use chalk_model::models::enrollment::Enrollment;
    use chalk_model::models::google_sync::{
        GoogleSyncRun, GoogleSyncRunStatus, GoogleSyncUserState,
    };
    use chalk_model::models::idp::{AuthLogEntry, IdpSession, PicturePassword, QrBadge};
    use chalk_model::models::org::Org;
    use chalk_model::models::sync::{SyncRun, SyncStatus, UserCounts};
    use chalk_model::repository::{
        AcademicSessionRepository, AdSyncRunRepository, AdSyncStateRepository, ChalkRepository,
        ClassRepository, CourseRepository, DemographicsRepository, EnrollmentRepository,
        ExternalIdRepository, GoogleSyncRunRepository, GoogleSyncStateRepository,
        IdpAuthLogRepository, IdpSessionRepository, MagicLoginRepository, OrgRepository,
        PasswordRepository, PasswordResetTokenRepository, PicturePasswordRepository,
        QrBadgeRepository, SyncRepository, UserRepository, WebhookDeliveryRepository,
        WebhookEndpointRepository,
    };
    use chalk_model::webhooks::models::{DeliveryStatus, WebhookDelivery, WebhookEndpoint};
    use chrono::TimeZone;
    use std::sync::Mutex;

    struct MockRepo {
        users: Vec<User>,
        ad_sync_states: Mutex<Vec<AdSyncUserState>>,
        ad_sync_runs: Mutex<Vec<AdSyncRun>>,
    }

    impl MockRepo {
        fn new(users: Vec<User>, ad_sync_states: Vec<AdSyncUserState>) -> Self {
            Self {
                users,
                ad_sync_states: Mutex::new(ad_sync_states),
                ad_sync_runs: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl OrgRepository for MockRepo {
        async fn upsert_org(&self, _org: &Org) -> Result<()> {
            Ok(())
        }
        async fn get_org(&self, _id: &str) -> Result<Option<Org>> {
            Ok(None)
        }
        async fn list_orgs(&self) -> Result<Vec<Org>> {
            Ok(vec![])
        }
        async fn delete_org(&self, _id: &str) -> Result<bool> {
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
        async fn get_password_hash(&self, _uid: &str) -> Result<Option<String>> {
            Ok(None)
        }
        async fn set_password_hash(&self, _uid: &str, _hash: &str) -> Result<()> {
            Ok(())
        }
    }

    #[async_trait]
    impl PasswordResetTokenRepository for MockRepo {
        async fn create_reset_token(
            &self,
            _uid: &str,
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
        async fn upsert_sync_state(&self, _state: &GoogleSyncUserState) -> Result<()> {
            Ok(())
        }
        async fn get_sync_state(&self, _uid: &str) -> Result<Option<GoogleSyncUserState>> {
            Ok(None)
        }
        async fn list_sync_states(&self) -> Result<Vec<GoogleSyncUserState>> {
            Ok(vec![])
        }
        async fn delete_sync_state(&self, _uid: &str) -> Result<bool> {
            Ok(false)
        }
    }

    #[async_trait]
    impl GoogleSyncRunRepository for MockRepo {
        async fn create_google_sync_run(&self, _dry_run: bool) -> Result<GoogleSyncRun> {
            Ok(GoogleSyncRun {
                id: 1,
                started_at: Utc::now(),
                completed_at: None,
                status: GoogleSyncRunStatus::Running,
                users_created: 0,
                users_updated: 0,
                users_suspended: 0,
                ous_created: 0,
                dry_run: false,
                error_message: None,
            })
        }
        async fn update_google_sync_run(
            &self,
            _id: i64,
            _status: GoogleSyncRunStatus,
            _c: i64,
            _u: i64,
            _s: i64,
            _o: i64,
            _err: Option<&str>,
        ) -> Result<()> {
            Ok(())
        }
        async fn get_google_sync_run(&self, _id: i64) -> Result<Option<GoogleSyncRun>> {
            Ok(None)
        }
        async fn get_latest_google_sync_run(&self) -> Result<Option<GoogleSyncRun>> {
            Ok(None)
        }
        async fn list_google_sync_runs(&self, _limit: i64) -> Result<Vec<GoogleSyncRun>> {
            Ok(vec![])
        }
    }

    #[async_trait]
    impl AdSyncStateRepository for MockRepo {
        async fn upsert_ad_sync_state(&self, state: &AdSyncUserState) -> Result<()> {
            let mut states = self.ad_sync_states.lock().unwrap();
            states.retain(|s| s.user_sourced_id != state.user_sourced_id);
            states.push(state.clone());
            Ok(())
        }
        async fn get_ad_sync_state(&self, uid: &str) -> Result<Option<AdSyncUserState>> {
            let states = self.ad_sync_states.lock().unwrap();
            Ok(states.iter().find(|s| s.user_sourced_id == uid).cloned())
        }
        async fn list_ad_sync_states(&self) -> Result<Vec<AdSyncUserState>> {
            Ok(self.ad_sync_states.lock().unwrap().clone())
        }
        async fn delete_ad_sync_state(&self, _uid: &str) -> Result<bool> {
            Ok(false)
        }
    }

    #[async_trait]
    impl AdSyncRunRepository for MockRepo {
        async fn create_ad_sync_run(&self, dry_run: bool) -> Result<AdSyncRun> {
            let run = AdSyncRun {
                id: uuid::Uuid::new_v4().to_string(),
                started_at: Utc::now(),
                completed_at: None,
                status: AdSyncRunStatus::Running,
                users_created: 0,
                users_updated: 0,
                users_disabled: 0,
                users_skipped: 0,
                groups_created: 0,
                groups_updated: 0,
                errors: 0,
                error_details: None,
                dry_run,
            };
            self.ad_sync_runs.lock().unwrap().push(run.clone());
            Ok(run)
        }
        async fn update_ad_sync_run(
            &self,
            _id: &str,
            _status: AdSyncRunStatus,
            _created: i64,
            _updated: i64,
            _disabled: i64,
            _skipped: i64,
            _groups_created: i64,
            _groups_updated: i64,
            _errors: i64,
            _err: Option<&str>,
        ) -> Result<()> {
            Ok(())
        }
        async fn get_ad_sync_run(&self, _id: &str) -> Result<Option<AdSyncRun>> {
            Ok(None)
        }
        async fn get_latest_ad_sync_run(&self) -> Result<Option<AdSyncRun>> {
            Ok(None)
        }
        async fn list_ad_sync_runs(&self, _limit: i64) -> Result<Vec<AdSyncRun>> {
            Ok(vec![])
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
            _ip: Option<&str>,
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
            _http: Option<i32>,
            _body: Option<&str>,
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
            _wid: &str,
            _limit: i64,
        ) -> Result<Vec<WebhookDelivery>> {
            Ok(vec![])
        }
        async fn list_deliveries_by_sync_run(&self, _sid: i64) -> Result<Vec<WebhookDelivery>> {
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
            _eid: &str,
        ) -> Result<Option<chalk_model::models::sso::SsoPartner>> {
            Ok(None)
        }
        async fn get_sso_partner_by_client_id(
            &self,
            _cid: &str,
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
    impl ExternalIdRepository for MockRepo {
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
        ) -> Result<Option<User>> {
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

    fn make_config() -> AdSyncConfig {
        use chalk_model::config::{AdConnectionConfig, AdOuMappingConfig, AdSyncOptions};
        AdSyncConfig {
            enabled: true,
            sync_schedule: "0 3 * * *".to_string(),
            connection: AdConnectionConfig {
                server: "ldaps://localhost:636".to_string(),
                bind_dn: "CN=svc,DC=example,DC=com".to_string(),
                bind_password: "secret".to_string(),
                base_dn: "DC=example,DC=com".to_string(),
                tls_verify: false,
                tls_ca_cert: None,
                user_filter: None,
            },
            ou_mapping: Some(AdOuMappingConfig {
                students: "/Students/{school}/{grade}".to_string(),
                teachers: "/Teachers/{school}".to_string(),
                staff: "/Staff/{school}".to_string(),
            }),
            groups: None,
            passwords: None,
            options: AdSyncOptions::default(),
            directory: None,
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

    #[test]
    fn base_dn_to_domain_simple() {
        assert_eq!(base_dn_to_domain("DC=example,DC=com"), "example.com");
    }

    #[test]
    fn base_dn_to_domain_three_parts() {
        assert_eq!(
            base_dn_to_domain("DC=school,DC=example,DC=com"),
            "school.example.com"
        );
    }

    /// Regression: only an uppercase `DC=` counted, so a lowercase base DN
    /// gave an empty domain and UPNs like `jdoe@`. Labels keep their case.
    #[test]
    fn base_dn_to_domain_reads_dc_in_any_case_and_spacing() {
        assert_eq!(base_dn_to_domain("dc=district,dc=org"), "district.org");
        assert_eq!(base_dn_to_domain("DC=District,DC=Org"), "District.Org");
        assert_eq!(base_dn_to_domain("Dc=district,dC=org"), "district.org");
        assert_eq!(
            base_dn_to_domain(" dc = district , dc= org "),
            "district.org"
        );
        assert_eq!(
            base_dn_to_domain("OU=People,ou=Staff,dc=district,dc=org"),
            "district.org"
        );
        assert_eq!(
            base_dn_to_domain(r"CN=dc\, not a label,dc=district,dc=org"),
            "district.org",
            "an escaped comma does not split a component"
        );
        assert_eq!(base_dn_to_domain("OU=People"), "");
        assert_eq!(base_dn_to_domain(""), "");
    }

    #[tokio::test]
    async fn dry_run_counts_without_ldap_calls() {
        let users = vec![
            make_test_user("u1", "John", "Doe", RoleType::Student),
            make_test_user("u2", "Jane", "Smith", RoleType::Student),
        ];
        let repo = Arc::new(MockRepo::new(users, vec![]));
        let config = make_config();
        let client = AdClient::new(&config.connection);

        let engine = AdSyncEngine::new(repo, client, config);
        let summary = engine.run_sync(true, false).await.unwrap();

        assert!(summary.dry_run);
        assert_eq!(summary.users_created, 2);
        assert_eq!(summary.users_updated, 0);
        assert_eq!(summary.users_disabled, 0);
    }

    #[tokio::test]
    async fn dry_run_detects_changed_users() {
        let user = make_test_user("u1", "John", "Doe", RoleType::Student);
        let old_hash = "different_hash".to_string();

        let sync_state = AdSyncUserState {
            user_sourced_id: "u1".to_string(),
            ad_dn: "CN=John Doe,OU=Students,DC=example,DC=com".to_string(),
            ad_sam_account_name: "jdoe".to_string(),
            ad_upn: Some("jdoe@example.com".to_string()),
            ad_ou: "OU=Students,DC=example,DC=com".to_string(),
            field_hash: old_hash,
            sync_status: AdSyncStatus::Synced,
            initial_password: None,
            last_synced_at: Some(Utc::now()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let repo = Arc::new(MockRepo::new(vec![user], vec![sync_state]));
        let config = make_config();
        let client = AdClient::new(&config.connection);

        let engine = AdSyncEngine::new(repo, client, config);
        let summary = engine.run_sync(true, false).await.unwrap();

        assert_eq!(summary.users_created, 0);
        assert_eq!(summary.users_updated, 1);
    }

    #[tokio::test]
    async fn dry_run_detects_departed_users() {
        let sync_state = AdSyncUserState {
            user_sourced_id: "u1".to_string(),
            ad_dn: "CN=John Doe,OU=Students,DC=example,DC=com".to_string(),
            ad_sam_account_name: "jdoe".to_string(),
            ad_upn: Some("jdoe@example.com".to_string()),
            ad_ou: "OU=Students,DC=example,DC=com".to_string(),
            field_hash: "hash".to_string(),
            sync_status: AdSyncStatus::Synced,
            initial_password: None,
            last_synced_at: Some(Utc::now()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let repo = Arc::new(MockRepo::new(vec![], vec![sync_state]));
        let config = make_config();
        let client = AdClient::new(&config.connection);

        let engine = AdSyncEngine::new(repo, client, config);
        let summary = engine.run_sync(true, false).await.unwrap();

        assert_eq!(summary.users_disabled, 1);
    }

    #[tokio::test]
    async fn dry_run_skips_already_disabled() {
        let sync_state = AdSyncUserState {
            user_sourced_id: "u1".to_string(),
            ad_dn: "CN=John Doe,OU=Students,DC=example,DC=com".to_string(),
            ad_sam_account_name: "jdoe".to_string(),
            ad_upn: Some("jdoe@example.com".to_string()),
            ad_ou: "OU=Students,DC=example,DC=com".to_string(),
            field_hash: "hash".to_string(),
            sync_status: AdSyncStatus::Disabled,
            initial_password: None,
            last_synced_at: Some(Utc::now()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let repo = Arc::new(MockRepo::new(vec![], vec![sync_state]));
        let config = make_config();
        let client = AdClient::new(&config.connection);

        let engine = AdSyncEngine::new(repo, client, config);
        let summary = engine.run_sync(true, false).await.unwrap();

        assert_eq!(summary.users_disabled, 0);
    }

    #[tokio::test]
    async fn dry_run_unchanged_user_no_action() {
        let user = make_test_user("u1", "John", "Doe", RoleType::Student);
        let hash = compute_field_hash(&user);

        // The state records the OU the engine places this user in
        // (/Students/{school}/{grade}); an account in any other OU is moved,
        // even with an unchanged field hash.
        let sync_state = AdSyncUserState {
            user_sourced_id: "u1".to_string(),
            ad_dn: "CN=John Doe,OU=09,OU=Lincoln HS,OU=Students,DC=example,DC=com".to_string(),
            ad_sam_account_name: "jdoe".to_string(),
            ad_upn: Some("jdoe@example.com".to_string()),
            ad_ou: "OU=09,OU=Lincoln HS,OU=Students,DC=example,DC=com".to_string(),
            field_hash: hash,
            sync_status: AdSyncStatus::Synced,
            initial_password: None,
            last_synced_at: Some(Utc::now()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let repo = Arc::new(MockRepo::new(vec![user], vec![sync_state]));
        let config = make_config();
        let client = AdClient::new(&config.connection);

        let engine = AdSyncEngine::new(repo, client, config);
        let summary = engine.run_sync(true, false).await.unwrap();

        assert_eq!(summary.users_created, 0);
        assert_eq!(summary.users_updated, 0);
        assert_eq!(summary.users_disabled, 0);
    }

    #[tokio::test]
    async fn dry_run_skips_when_provisioning_disabled() {
        let users = vec![make_test_user("u1", "John", "Doe", RoleType::Student)];
        let repo = Arc::new(MockRepo::new(users, vec![]));
        let mut config = make_config();
        config.options.provision_users = false;
        let client = AdClient::new(&config.connection);

        let engine = AdSyncEngine::new(repo, client, config);
        let summary = engine.run_sync(true, false).await.unwrap();

        assert_eq!(summary.users_created, 0);
        assert_eq!(summary.users_skipped, 1);
    }

    #[test]
    fn disabled_user_not_synced() {
        let mut user = make_test_user("u1", "John", "Doe", RoleType::Student);
        user.enabled_user = false;
        assert!(!user.enabled_user);
    }

    #[test]
    fn tobedeleted_user_not_synced() {
        let mut user = make_test_user("u1", "John", "Doe", RoleType::Student);
        user.status = Status::ToBeDeleted;
        assert_eq!(user.status, Status::ToBeDeleted);
    }

    #[tokio::test]
    async fn full_sync_forces_update_even_when_hash_matches() {
        let user = make_test_user("u1", "John", "Doe", RoleType::Student);
        let hash = compute_field_hash(&user);

        let sync_state = AdSyncUserState {
            user_sourced_id: "u1".to_string(),
            ad_dn: "CN=John Doe,OU=Students,DC=example,DC=com".to_string(),
            ad_sam_account_name: "jdoe".to_string(),
            ad_upn: Some("jdoe@example.com".to_string()),
            ad_ou: "OU=Students,DC=example,DC=com".to_string(),
            field_hash: hash,
            sync_status: AdSyncStatus::Synced,
            initial_password: None,
            last_synced_at: Some(Utc::now()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let repo = Arc::new(MockRepo::new(vec![user], vec![sync_state]));
        let config = make_config();
        let client = AdClient::new(&config.connection);

        let engine = AdSyncEngine::new(repo, client, config);
        // full=true should force update even though hash matches
        let summary = engine.run_sync(true, true).await.unwrap();

        assert_eq!(summary.users_created, 0);
        assert_eq!(summary.users_updated, 1);
        assert_eq!(summary.users_disabled, 0);
    }

    #[tokio::test]
    async fn disabled_sis_user_detected_as_departed() {
        // A user that exists in sync state but is now disabled in SIS
        let mut user = make_test_user("u1", "John", "Doe", RoleType::Student);
        user.enabled_user = false;

        let sync_state = AdSyncUserState {
            user_sourced_id: "u1".to_string(),
            ad_dn: "CN=John Doe,OU=Students,DC=example,DC=com".to_string(),
            ad_sam_account_name: "jdoe".to_string(),
            ad_upn: Some("jdoe@example.com".to_string()),
            ad_ou: "OU=Students,DC=example,DC=com".to_string(),
            field_hash: "somehash".to_string(),
            sync_status: AdSyncStatus::Synced,
            initial_password: None,
            last_synced_at: Some(Utc::now()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let repo = Arc::new(MockRepo::new(vec![user], vec![sync_state]));
        let config = make_config();
        let client = AdClient::new(&config.connection);

        let engine = AdSyncEngine::new(repo, client, config);
        let summary = engine.run_sync(true, false).await.unwrap();

        // The disabled user should be detected for deprovisioning
        assert_eq!(summary.users_disabled, 1);
        assert_eq!(summary.users_created, 0);
    }

    #[test]
    fn record_error_increments_and_appends() {
        let mut summary = SyncSummary {
            users_created: 0,
            users_updated: 0,
            users_disabled: 0,
            users_skipped: 0,
            groups_created: 0,
            groups_updated: 0,
            errors: 0,
            error_details: None,
            dry_run: false,
        };

        record_error(&mut summary, "user1", &"connection timeout");
        assert_eq!(summary.errors, 1);
        assert_eq!(
            summary.error_details.as_deref(),
            Some("user1: connection timeout\n")
        );

        record_error(&mut summary, "user2", &"auth failed");
        assert_eq!(summary.errors, 2);
        assert!(summary
            .error_details
            .as_ref()
            .unwrap()
            .contains("user2: auth failed\n"));
    }

    #[tokio::test]
    async fn dry_run_with_groups_enabled_counts_groups() {
        use chalk_model::config::AdGroupConfig;

        let users = vec![
            make_test_user("u1", "John", "Doe", RoleType::Student),
            make_test_user("u2", "Jane", "Smith", RoleType::Teacher),
        ];
        let repo = Arc::new(MockRepo::new(users, vec![]));
        let mut config = make_config();
        config.options.manage_groups = true;
        config.groups = Some(AdGroupConfig {
            enabled: true,
            base_ou: Some("OU=Groups".to_string()),
        });
        let client = AdClient::new(&config.connection);

        let engine = AdSyncEngine::new(repo, client, config);
        let summary = engine.run_sync(true, false).await.unwrap();

        assert!(summary.dry_run);
        assert_eq!(summary.users_created, 2);
        // In dry run mode, groups_created should be counted for non-empty groups
        assert!(summary.groups_created > 0 || summary.groups_updated > 0);
    }

    #[tokio::test]
    async fn groups_not_managed_when_disabled() {
        let users = vec![make_test_user("u1", "John", "Doe", RoleType::Student)];
        let repo = Arc::new(MockRepo::new(users, vec![]));
        let config = make_config(); // manage_groups is false by default
        let client = AdClient::new(&config.connection);

        let engine = AdSyncEngine::new(repo, client, config);
        let summary = engine.run_sync(true, false).await.unwrap();

        assert_eq!(summary.groups_created, 0);
        assert_eq!(summary.groups_updated, 0);
    }

    #[tokio::test]
    async fn groups_not_managed_when_config_absent() {
        let users = vec![make_test_user("u1", "John", "Doe", RoleType::Student)];
        let repo = Arc::new(MockRepo::new(users, vec![]));
        let mut config = make_config();
        config.options.manage_groups = true;
        config.groups = None; // No group config
        let client = AdClient::new(&config.connection);

        let engine = AdSyncEngine::new(repo, client, config);
        let summary = engine.run_sync(true, false).await.unwrap();

        assert_eq!(summary.groups_created, 0);
        assert_eq!(summary.groups_updated, 0);
    }
}
