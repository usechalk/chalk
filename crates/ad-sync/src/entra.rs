//! Entra ID (Azure AD) user provisioning over the Microsoft Graph API —
//! the cloud sibling of the LDAP sync in [`crate::sync`], sharing its
//! operational discipline: a run row around every sync, per-user state with
//! a field hash so unchanged users cost nothing, and departures disabled
//! rather than deleted.
//!
//! **Validation caveat:** exercised against a mocked Graph API only. Nobody
//! has pointed this at a real Entra tenant yet, and nothing here should be
//! described as field-proven until somebody has.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use chalk_model::config::EntraConfig;
use chalk_model::error::{ChalkError, Result};
use chalk_model::models::ad_sync::DIRECTORY_SYNC_STALE_AFTER_HOURS;
use chalk_model::models::common::Status;
use chalk_model::models::entra::{EntraRunStatus, EntraSyncStatus, EntraUserState};
use chalk_model::models::sync::UserFilter;
use chalk_model::models::user::User;
use chalk_model::repository::ChalkRepository;
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::json;
use tracing::{info, warn};

use crate::sync::compute_field_hash;

/// What one run did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntraSummary {
    pub users_created: i64,
    pub users_updated: i64,
    pub users_disabled: i64,
    pub users_skipped: i64,
    pub errors: i64,
    pub error_details: Option<String>,
}

// ---------------------------------------------------------------------------
// Graph client
// ---------------------------------------------------------------------------

/// A minimal Graph client for `/users`: token, lookup, create, patch.
pub struct GraphClient {
    config: EntraConfig,
    http: reqwest::Client,
}

/// An existing Graph account, as much of it as the sync reads.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphUser {
    pub id: String,
    #[serde(default)]
    pub account_enabled: Option<bool>,
}

impl GraphClient {
    pub fn new(config: EntraConfig) -> Self {
        Self {
            config,
            http: reqwest::Client::new(),
        }
    }

    fn login_base(&self) -> String {
        self.config
            .base_url
            .clone()
            .unwrap_or_else(|| "https://login.microsoftonline.com".to_string())
    }

    fn graph_base(&self) -> String {
        self.config
            .base_url
            .clone()
            .unwrap_or_else(|| "https://graph.microsoft.com".to_string())
    }

    async fn token(&self) -> Result<String> {
        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: String,
        }
        let url = format!(
            "{}/{}/oauth2/v2.0/token",
            self.login_base(),
            self.config.tenant_id.trim()
        );
        let response = self
            .http
            .post(&url)
            .form(&[
                ("client_id", self.config.client_id.trim()),
                ("client_secret", self.config.client_secret.trim()),
                ("scope", "https://graph.microsoft.com/.default"),
                ("grant_type", "client_credentials"),
            ])
            .send()
            .await
            .map_err(|e| ChalkError::Sync(format!("Entra token request failed: {e}")))?;
        if !response.status().is_success() {
            // The status without the body: token error bodies can echo the
            // request, and a client secret does not belong in a log line.
            return Err(ChalkError::Sync(format!(
                "Entra token request was refused ({})",
                response.status()
            )));
        }
        let token: TokenResponse = response
            .json()
            .await
            .map_err(|e| ChalkError::Sync(format!("Entra token response unreadable: {e}")))?;
        Ok(token.access_token)
    }

    /// The URL of one user, with the id or UPN percent-encoded as a single
    /// path segment (a `#`, `?` or `/` in a username used to truncate or
    /// redirect the request).
    fn user_url(&self, id_or_upn: &str) -> Result<reqwest::Url> {
        let mut url = reqwest::Url::parse(&format!("{}/v1.0/users", self.graph_base()))
            .map_err(|e| ChalkError::Sync(format!("Entra base URL is invalid: {e}")))?;
        url.path_segments_mut()
            .map_err(|()| ChalkError::Sync("Entra base URL cannot take a path".into()))?
            .push(id_or_upn);
        Ok(url)
    }

    /// Look one account up by UPN. `Ok(None)` when Graph has never heard of
    /// it — the signal to create.
    pub async fn get_user_by_upn(&self, token: &str, upn: &str) -> Result<Option<GraphUser>> {
        let mut url = self.user_url(upn)?;
        url.set_query(Some("$select=id,accountEnabled"));
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| ChalkError::Sync(format!("Entra user lookup failed: {e}")))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(ChalkError::Sync(format!(
                "Entra user lookup was refused ({})",
                response.status()
            )));
        }
        let user: GraphUser = response
            .json()
            .await
            .map_err(|e| ChalkError::Sync(format!("Entra user response unreadable: {e}")))?;
        Ok(Some(user))
    }

    /// Create one account, initially enabled, with a random single-use
    /// password the user must change at first sign-in.
    pub async fn create_user(&self, token: &str, user: &User, upn: &str) -> Result<GraphUser> {
        let url = format!("{}/v1.0/users", self.graph_base());
        let body = json!({
            "accountEnabled": true,
            "displayName": format!("{} {}", user.given_name, user.family_name),
            "givenName": user.given_name,
            "surname": user.family_name,
            "mailNickname": upn.split('@').next().unwrap_or(upn),
            "userPrincipalName": upn,
            "passwordProfile": {
                // Random, never stored, never shown: the account is expected
                // to be used through SSO, and a first-sign-in reset covers
                // the rest.
                "password": format!("Ch@{}", uuid::Uuid::new_v4()),
                "forceChangePasswordNextSignIn": true,
            },
        });
        let response = self
            .http
            .post(&url)
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .map_err(|e| ChalkError::Sync(format!("Entra user create failed: {e}")))?;
        if !response.status().is_success() {
            return Err(ChalkError::Sync(format!(
                "Entra refused to create {upn} ({})",
                response.status()
            )));
        }
        response
            .json()
            .await
            .map_err(|e| ChalkError::Sync(format!("Entra create response unreadable: {e}")))
    }

    /// Update the name fields on an existing account.
    pub async fn update_user(&self, token: &str, object_id: &str, user: &User) -> Result<()> {
        self.patch(token, object_id, name_fields(user)).await
    }

    /// Update the name fields and switch sign-in back on, in one PATCH: the
    /// return of a user Chalk disabled.
    pub async fn reenable_user(&self, token: &str, object_id: &str, user: &User) -> Result<()> {
        let mut body = name_fields(user);
        body["accountEnabled"] = json!(true);
        self.patch(token, object_id, body).await
    }

    /// Disable sign-in without deleting anything.
    pub async fn disable_user(&self, token: &str, object_id: &str) -> Result<()> {
        self.patch(token, object_id, json!({ "accountEnabled": false }))
            .await
    }

    async fn patch(&self, token: &str, object_id: &str, body: serde_json::Value) -> Result<()> {
        if object_id.trim().is_empty() {
            // Never PATCH /v1.0/users/ itself: an empty id means Chalk does
            // not know the account, and the engine must look it up instead.
            return Err(ChalkError::Sync(
                "refusing to update an Entra account with no object id".into(),
            ));
        }
        let url = self.user_url(object_id)?;
        let response = self
            .http
            .patch(url)
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .map_err(|e| ChalkError::Sync(format!("Entra user update failed: {e}")))?;
        if !response.status().is_success() {
            return Err(ChalkError::Sync(format!(
                "Entra refused the update ({})",
                response.status()
            )));
        }
        Ok(())
    }
}

fn name_fields(user: &User) -> serde_json::Value {
    json!({
        "displayName": format!("{} {}", user.given_name, user.family_name),
        "givenName": user.given_name,
        "surname": user.family_name,
    })
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

/// One Graph call in a situation's plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphCall {
    /// GET the account at the user's UPN.
    Lookup,
    /// Adopt the looked-up account (PATCH names), or create one if there is
    /// none.
    AdoptOrCreate,
    /// PATCH the names of the known account.
    Patch,
    /// PATCH the names and `accountEnabled: true`.
    PatchEnable,
    /// PATCH `accountEnabled: false` on the known (or looked-up) account.
    PatchDisable,
}

impl GraphCall {
    pub fn as_str(&self) -> &'static str {
        match self {
            GraphCall::Lookup => "lookup",
            GraphCall::AdoptOrCreate => "adopt_or_create",
            GraphCall::Patch => "patch",
            GraphCall::PatchEnable => "patch_enable",
            GraphCall::PatchDisable => "patch_disable",
        }
    }
}

/// What the engine found for one roster user / Entra state pair
/// (formal/tla/EntraProvisioning.tla).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntraSituation {
    /// Active, and Chalk does not know the account's object id: adopt the
    /// account at the UPN, or create one. This includes a state left by a
    /// failed create, whose object id is empty: it used to be "updated" with
    /// a PATCH to `/v1.0/users/` on every run, forever.
    Provision,
    /// Active, synced, unchanged.
    Skip,
    /// Active, known account, changed (or previously errored).
    Update,
    /// Active again after Chalk disabled the account: names and sign-in
    /// back on. It used to patch the names only, leaving the account off.
    Reenable,
    /// Departed, known account.
    Disable,
    /// Departed, object id unknown: look the UPN up and disable what is
    /// there (an account Chalk created whose create response was lost).
    DisableUnknown,
    /// Departed and disabled already, or never provisioned.
    Retired,
}

impl EntraSituation {
    pub const ALL: [EntraSituation; 7] = [
        EntraSituation::Provision,
        EntraSituation::Skip,
        EntraSituation::Update,
        EntraSituation::Reenable,
        EntraSituation::Disable,
        EntraSituation::DisableUnknown,
        EntraSituation::Retired,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            EntraSituation::Provision => "provision",
            EntraSituation::Skip => "skip",
            EntraSituation::Update => "update",
            EntraSituation::Reenable => "reenable",
            EntraSituation::Disable => "disable",
            EntraSituation::DisableUnknown => "disable_unknown",
            EntraSituation::Retired => "retired",
        }
    }

    /// The Graph calls this situation makes, in order.
    pub fn calls(&self) -> &'static [GraphCall] {
        use GraphCall::*;
        match self {
            EntraSituation::Provision => &[Lookup, AdoptOrCreate],
            EntraSituation::Skip | EntraSituation::Retired => &[],
            EntraSituation::Update => &[Patch],
            EntraSituation::Reenable => &[PatchEnable],
            EntraSituation::Disable => &[PatchDisable],
            EntraSituation::DisableUnknown => &[Lookup, PatchDisable],
        }
    }

    /// The status a failure leaves in the state (`None`: the state is left
    /// as it was). A failed re-enable stays `Disabled`, so the next run
    /// re-enables again rather than patching names onto an account that is
    /// still switched off.
    pub fn status_on_error(&self) -> Option<EntraSyncStatus> {
        match self {
            EntraSituation::Provision | EntraSituation::Update => Some(EntraSyncStatus::Error),
            EntraSituation::Reenable => Some(EntraSyncStatus::Disabled),
            EntraSituation::Disable
            | EntraSituation::DisableUnknown
            | EntraSituation::Skip
            | EntraSituation::Retired => None,
        }
    }

    fn counter<'a>(&self, summary: &'a mut EntraSummary) -> Option<&'a mut i64> {
        match self {
            EntraSituation::Provision => Some(&mut summary.users_created),
            EntraSituation::Update | EntraSituation::Reenable => Some(&mut summary.users_updated),
            EntraSituation::Disable | EntraSituation::DisableUnknown => {
                Some(&mut summary.users_disabled)
            }
            EntraSituation::Skip => Some(&mut summary.users_skipped),
            EntraSituation::Retired => None,
        }
    }
}

/// Classify one user (`active`: in the roster, active and enabled).
pub fn entra_situation(
    state: Option<&EntraUserState>,
    active: bool,
    field_hash: &str,
) -> EntraSituation {
    let known = state.is_some_and(|s| !s.entra_object_id.trim().is_empty());
    match (active, state) {
        (true, None) => EntraSituation::Provision,
        (true, Some(_)) if !known => EntraSituation::Provision,
        (true, Some(s)) if s.sync_status == EntraSyncStatus::Disabled => EntraSituation::Reenable,
        (true, Some(s))
            if s.sync_status == EntraSyncStatus::Synced && s.field_hash == field_hash =>
        {
            EntraSituation::Skip
        }
        (true, Some(_)) => EntraSituation::Update,
        (false, None) => EntraSituation::Retired,
        (false, Some(s)) if s.sync_status == EntraSyncStatus::Disabled => EntraSituation::Retired,
        (false, Some(_)) if known => EntraSituation::Disable,
        (false, Some(_)) => EntraSituation::DisableUnknown,
    }
}

pub struct EntraSyncEngine<R: ChalkRepository + ?Sized> {
    repo: Arc<R>,
    client: GraphClient,
    config: EntraConfig,
}

impl<R: ChalkRepository + ?Sized> EntraSyncEngine<R> {
    pub fn new(repo: Arc<R>, client: GraphClient, config: EntraConfig) -> Self {
        Self {
            repo,
            client,
            config,
        }
    }

    /// Run a delta sync, wrapped in a run row like the AD sync's.
    ///
    /// At most one Entra sync runs at a time: the run row is claimed
    /// atomically and a concurrent second sync is refused.
    pub async fn run_sync(&self, dry_run: bool) -> Result<EntraSummary> {
        let stale_before = Utc::now() - Duration::hours(DIRECTORY_SYNC_STALE_AFTER_HOURS);
        let run = self
            .repo
            .claim_entra_sync_run(dry_run, stale_before)
            .await?
            .ok_or_else(|| {
                ChalkError::Sync(
                    "an Entra sync is already running; try again when it has finished".into(),
                )
            })?;
        info!(run_id = %run.id, dry_run, "starting Entra sync");
        match self.execute(dry_run).await {
            Ok(summary) => {
                self.repo
                    .update_entra_sync_run(
                        &run.id,
                        EntraRunStatus::Completed,
                        summary.users_created,
                        summary.users_updated,
                        summary.users_disabled,
                        summary.users_skipped,
                        summary.errors,
                        summary.error_details.as_deref(),
                    )
                    .await?;
                info!(
                    run_id = %run.id,
                    created = summary.users_created,
                    updated = summary.users_updated,
                    disabled = summary.users_disabled,
                    skipped = summary.users_skipped,
                    errors = summary.errors,
                    "Entra sync completed"
                );
                Ok(summary)
            }
            Err(e) => {
                self.repo
                    .update_entra_sync_run(
                        &run.id,
                        EntraRunStatus::Failed,
                        0,
                        0,
                        0,
                        0,
                        0,
                        Some(&e.to_string()),
                    )
                    .await?;
                Err(e)
            }
        }
    }

    /// The UPN a roster user provisions under: their roster username,
    /// lowercased, at the configured domain.
    fn upn_for(&self, user: &User) -> String {
        format!(
            "{}@{}",
            user.username.trim().to_lowercase(),
            self.config.domain.trim()
        )
    }

    async fn execute(&self, dry_run: bool) -> Result<EntraSummary> {
        if self.config.domain.trim().is_empty() {
            return Err(ChalkError::Sync("entra.domain is not configured".into()));
        }
        let all_users = self.repo.list_users(&UserFilter::default()).await?;
        let active: Vec<&User> = all_users
            .iter()
            .filter(|u| u.status == Status::Active && u.enabled_user)
            .collect();
        let active_ids: HashSet<&str> = active.iter().map(|u| u.sourced_id.as_str()).collect();

        let states = self.repo.list_entra_sync_states().await?;
        let state_map: HashMap<&str, &EntraUserState> = states
            .iter()
            .map(|s| (s.user_sourced_id.as_str(), s))
            .collect();

        // One token for the whole run; dry runs never contact anything.
        let token = if dry_run {
            String::new()
        } else {
            self.client.token().await?
        };

        let mut summary = EntraSummary::default();
        let mut error_lines: Vec<String> = Vec::new();

        for user in &active {
            let field_hash = compute_field_hash(user);
            let state = state_map.get(user.sourced_id.as_str()).copied();
            let situation = entra_situation(state, true, &field_hash);
            self.visit(
                situation,
                &user.sourced_id,
                Some((user, &field_hash)),
                state,
                &token,
                dry_run,
                &mut summary,
                &mut error_lines,
            )
            .await?;
        }

        // Departures: state exists, roster no longer active — disable, once.
        for state in &states {
            if active_ids.contains(state.user_sourced_id.as_str()) {
                continue;
            }
            let situation = entra_situation(Some(state), false, "");
            self.visit(
                situation,
                &state.user_sourced_id,
                None,
                Some(state),
                &token,
                dry_run,
                &mut summary,
                &mut error_lines,
            )
            .await?;
        }

        if !error_lines.is_empty() {
            summary.error_details = Some(error_lines.join("\n"));
        }
        Ok(summary)
    }

    /// Run one situation's Graph calls for one user and record the outcome.
    /// A Graph failure is a per-user error (counted, detailed, retried next
    /// run); a repository failure fails the run.
    #[allow(clippy::too_many_arguments)]
    async fn visit(
        &self,
        situation: EntraSituation,
        user_id: &str,
        roster: Option<(&User, &str)>,
        state: Option<&EntraUserState>,
        token: &str,
        dry_run: bool,
        summary: &mut EntraSummary,
        error_lines: &mut Vec<String>,
    ) -> Result<()> {
        if situation.calls().is_empty() || dry_run {
            if let Some(counter) = situation.counter(summary) {
                *counter += 1;
            }
            return Ok(());
        }
        // The UPN the account lives under: the one recorded for a known
        // account (update_user never renames it), else the roster's.
        let upn = match (state, roster) {
            (Some(s), _) if !s.upn.is_empty() => s.upn.clone(),
            (_, Some((user, _))) => self.upn_for(user),
            _ => String::new(),
        };
        let mut object_id = state.map(|s| s.entra_object_id.clone()).unwrap_or_default();
        let mut found: Option<Option<GraphUser>> = None;

        for call in situation.calls() {
            let result: Result<()> = match call {
                GraphCall::Lookup => {
                    let lookup_upn = match roster {
                        Some((user, _)) => self.upn_for(user),
                        None => upn.clone(),
                    };
                    match self.client.get_user_by_upn(token, &lookup_upn).await {
                        Ok(hit) => {
                            if let Some(ref existing) = hit {
                                object_id = existing.id.clone();
                            }
                            found = Some(hit);
                            Ok(())
                        }
                        Err(e) => Err(e),
                    }
                }
                GraphCall::AdoptOrCreate => match (roster, found.as_ref()) {
                    // Adoption: the account exists (hand-made or from a
                    // previous tool, or created by a run whose response was
                    // lost); update it in place rather than colliding on
                    // create. Its id is already known even if this fails.
                    (Some((user, _)), Some(Some(existing))) => {
                        self.client.update_user(token, &existing.id, user).await
                    }
                    (Some((user, _)), _) => {
                        let upn = self.upn_for(user);
                        match self.client.create_user(token, user, &upn).await {
                            Ok(created) => {
                                object_id = created.id;
                                Ok(())
                            }
                            Err(e) => Err(e),
                        }
                    }
                    (None, _) => Err(ChalkError::Sync("provision without a roster user".into())),
                },
                GraphCall::Patch | GraphCall::PatchEnable => match roster {
                    Some((user, _)) if *call == GraphCall::Patch => {
                        self.client.update_user(token, &object_id, user).await
                    }
                    Some((user, _)) => self.client.reenable_user(token, &object_id, user).await,
                    None => Err(ChalkError::Sync("update without a roster user".into())),
                },
                GraphCall::PatchDisable => match found {
                    // Looked up and nothing is there: nothing to disable.
                    Some(None) => Ok(()),
                    _ => self.client.disable_user(token, &object_id).await,
                },
            };
            if let Err(e) = result {
                summary.errors += 1;
                warn!(user = %user_id, situation = situation.as_str(), "Entra sync error: {e}");
                error_lines.push(format!("{user_id}: {e}"));
                if let Some(status) = situation.status_on_error() {
                    // An errored user keeps an *empty hash*, so the next run
                    // retries instead of skipping on a stale one. A known
                    // object id is preserved: losing it would turn the retry
                    // into a duplicate-account attempt.
                    let upn = match roster {
                        Some((user, _)) if object_id.is_empty() => self.upn_for(user),
                        _ => upn.clone(),
                    };
                    self.save(user_id, state, &object_id, &upn, "", status)
                        .await?;
                }
                return Ok(());
            }
        }

        let (hash, status) = match situation {
            EntraSituation::Disable | EntraSituation::DisableUnknown => (
                state.map(|s| s.field_hash.clone()).unwrap_or_default(),
                EntraSyncStatus::Disabled,
            ),
            _ => (
                roster.map(|(_, h)| h.to_string()).unwrap_or_default(),
                EntraSyncStatus::Synced,
            ),
        };
        let upn = match (situation, roster) {
            (EntraSituation::Provision, Some((user, _))) => self.upn_for(user),
            _ => upn,
        };
        self.save(user_id, state, &object_id, &upn, &hash, status)
            .await?;
        if let Some(counter) = situation.counter(summary) {
            *counter += 1;
        }
        Ok(())
    }

    async fn save(
        &self,
        user_id: &str,
        previous: Option<&EntraUserState>,
        object_id: &str,
        upn: &str,
        field_hash: &str,
        status: EntraSyncStatus,
    ) -> Result<()> {
        let now = Utc::now();
        let synced = status != EntraSyncStatus::Error;
        self.repo
            .upsert_entra_sync_state(&EntraUserState {
                user_sourced_id: user_id.to_string(),
                entra_object_id: object_id.to_string(),
                upn: upn.to_string(),
                field_hash: field_hash.to_string(),
                sync_status: status,
                last_synced_at: if synced {
                    Some(now)
                } else {
                    previous.and_then(|p| p.last_synced_at)
                },
                created_at: previous.map_or(now, |p| p.created_at),
                updated_at: now,
            })
            .await
    }
}

#[cfg(test)]
mod tests;
