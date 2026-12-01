//! Webhook admin UI handlers.
//!
//! Exposes a `/webhooks` admin section that lists, creates, edits, deletes,
//! and tests webhook endpoints stored in the database. Only console-created
//! endpoints are console-managed ([`WebhookSource::is_ui_managed`]): TOML
//! endpoints belong to `chalk.toml` and marketplace ones to the marketplace
//! that holds the partner's secret, so both are read-only here — in the
//! templates *and* in every mutating handler. Modelled in
//! `formal/tla/WebhookAdmin.tla`.

use std::sync::Arc;

use askama::Template;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{Html, IntoResponse, Redirect, Response},
};
use chalk_core::webhooks::models::{
    DeliveryStatus, EntityType, WebhookDelivery, WebhookEndpoint, WebhookEvent, WebhookEventData,
    WebhookMode, WebhookScoping, WebhookSecurityMode, WebhookSource,
};
use rand::rngs::SysRng;
use rand::TryRng;

use crate::AppState;

/// Maximum deliveries shown on the detail page.
const DELIVERY_HISTORY_LIMIT: i64 = 50;

/// Length of the URL field rendered on the list page before truncation.
const URL_TRUNCATE_LEN: usize = 56;

// ---------------------------------------------------------------------------
// Secret handling
// ---------------------------------------------------------------------------

/// Wrapper around a 32-byte HMAC secret rendered as a 64-character lowercase
/// hex string. The custom `Debug` impl avoids leaking the secret if a struct
/// containing it is ever traced or panicked over.
#[derive(Clone)]
pub struct HmacSecret(String);

impl HmacSecret {
    /// Generate a new random 32-byte secret using the operating system's
    /// cryptographically secure RNG.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        // The system RNG is fallible because asking the operating
        // system for entropy is a syscall and syscalls can fail. Kept as the OS
        // RNG rather than swapped for `rand::rng()`: this secret signs every
        // outbound webhook, and the doc comment above promises the OS source.
        //
        // A panic is the right response to the failure. There is no weaker
        // entropy worth falling back to for a signing key, and a webhook secret
        // that is merely probably random is the kind of defect that is invisible
        // until somebody forges a delivery.
        SysRng
            .try_fill_bytes(&mut bytes)
            .expect("the operating system RNG is unavailable");
        Self(hex::encode(bytes))
    }

    /// Borrow the hex-encoded secret value.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume and return the underlying hex string.
    pub fn into_string(self) -> String {
        self.0
    }
}

impl std::fmt::Debug for HmacSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HmacSecret(<redacted>)")
    }
}

// ---------------------------------------------------------------------------
// View models
// ---------------------------------------------------------------------------

/// Row data for the webhook list page.
pub struct WebhookRowView {
    pub id: String,
    pub name: String,
    pub url_truncated: String,
    pub events: String,
    pub security_mode: String,
    pub enabled: bool,
    pub is_toml: bool,
    pub is_marketplace: bool,
    /// Edit/delete/re-key offered: exactly when the handlers allow them.
    pub is_editable: bool,
    pub last_status: String,
    pub last_status_class: String,
    pub created_at: String,
}

impl WebhookRowView {
    fn from_model(endpoint: &WebhookEndpoint, last: Option<&WebhookDelivery>) -> Self {
        let url_truncated = truncate_url(&endpoint.url, URL_TRUNCATE_LEN);
        let events = format_entity_types(&endpoint.scoping.entity_types);
        let (last_status, last_status_class) = last
            .map(|d| {
                let label = delivery_status_label(&d.status);
                let class = delivery_status_class(&d.status);
                (label.to_string(), class.to_string())
            })
            .unwrap_or_default();
        Self {
            id: endpoint.id.clone(),
            name: endpoint.name.clone(),
            url_truncated,
            events,
            security_mode: endpoint.security_mode.as_str().to_string(),
            enabled: endpoint.enabled,
            is_toml: endpoint.source == WebhookSource::Toml,
            is_marketplace: endpoint.source == WebhookSource::Marketplace,
            is_editable: endpoint.source.is_ui_managed(),
            last_status,
            last_status_class,
            created_at: endpoint.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
        }
    }
}

/// Form/detail data for a single webhook endpoint.
pub struct WebhookEndpointView {
    pub id: String,
    pub name: String,
    pub url: String,
    pub mode: String,
    pub security_mode: String,
    pub enabled: bool,
    pub is_toml: bool,
    pub is_marketplace: bool,
    /// Edit/delete/re-key offered: exactly when the handlers allow them.
    pub is_editable: bool,
    pub entity_types: String,
    pub org_sourced_ids: String,
    pub roles: String,
    pub excluded_fields: String,
    pub created_at: String,
    pub updated_at: String,
}

impl WebhookEndpointView {
    fn from_model(endpoint: &WebhookEndpoint) -> Self {
        Self {
            id: endpoint.id.clone(),
            name: endpoint.name.clone(),
            url: endpoint.url.clone(),
            mode: endpoint.mode.as_str().to_string(),
            security_mode: endpoint.security_mode.as_str().to_string(),
            enabled: endpoint.enabled,
            is_toml: endpoint.source == WebhookSource::Toml,
            is_marketplace: endpoint.source == WebhookSource::Marketplace,
            is_editable: endpoint.source.is_ui_managed(),
            entity_types: format_entity_types(&endpoint.scoping.entity_types),
            org_sourced_ids: endpoint.scoping.org_sourced_ids.join(", "),
            roles: endpoint.scoping.roles.join(", "),
            excluded_fields: endpoint.scoping.excluded_fields.join(", "),
            created_at: endpoint
                .created_at
                .format("%Y-%m-%d %H:%M:%S UTC")
                .to_string(),
            updated_at: endpoint
                .updated_at
                .format("%Y-%m-%d %H:%M:%S UTC")
                .to_string(),
        }
    }

    fn empty() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            url: String::new(),
            mode: "batched".to_string(),
            security_mode: "sign_only".to_string(),
            enabled: true,
            is_toml: false,
            is_marketplace: false,
            is_editable: true,
            entity_types: String::new(),
            org_sourced_ids: String::new(),
            roles: String::new(),
            excluded_fields: String::new(),
            created_at: String::new(),
            updated_at: String::new(),
        }
    }
}

/// Row data for the delivery history table.
pub struct DeliveryRowView {
    pub event_id: String,
    pub status: String,
    pub status_class: String,
    pub http_status: String,
    pub attempt_count: i32,
    pub next_retry_at: String,
    pub created_at: String,
}

impl DeliveryRowView {
    fn from_model(delivery: &WebhookDelivery) -> Self {
        Self {
            event_id: delivery.event_id.clone(),
            status: delivery_status_label(&delivery.status).to_string(),
            status_class: delivery_status_class(&delivery.status).to_string(),
            http_status: delivery
                .http_status
                .map(|c| c.to_string())
                .unwrap_or_default(),
            attempt_count: delivery.attempt_count,
            next_retry_at: delivery
                .next_retry_at
                .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
                .unwrap_or_default(),
            created_at: delivery
                .created_at
                .format("%Y-%m-%d %H:%M:%S UTC")
                .to_string(),
        }
    }
}

/// Checkbox option for the entity-type multi-select on the form.
pub struct EntityTypeOption {
    pub value: &'static str,
    pub label: &'static str,
    pub checked: bool,
}

fn entity_type_label(et: &EntityType) -> &'static str {
    match et {
        EntityType::Org => "Org",
        EntityType::AcademicSession => "Academic Session",
        EntityType::User => "User",
        EntityType::Course => "Course",
        EntityType::Class => "Class",
        EntityType::Enrollment => "Enrollment",
        EntityType::Demographics => "Demographics",
    }
}

fn entity_type_options(selected: &[EntityType]) -> Vec<EntityTypeOption> {
    EntityType::ALL
        .iter()
        .map(|et| EntityTypeOption {
            value: et.as_str(),
            label: entity_type_label(et),
            checked: selected.contains(et),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Templates
// ---------------------------------------------------------------------------

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "webhooks/list.html")]
pub struct WebhooksListTemplate {
    pub nav: crate::nav::Nav,
    pub endpoints: Vec<WebhookRowView>,
    pub csrf_token: String,
}

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "webhooks/form.html")]
pub struct WebhookFormTemplate {
    pub nav: crate::nav::Nav,
    pub is_edit: bool,
    pub endpoint: WebhookEndpointView,
    pub entity_type_options: Vec<EntityTypeOption>,
    pub new_secret: String,
    pub csrf_token: String,
}

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "webhooks/detail.html")]
pub struct WebhookDetailTemplate {
    pub nav: crate::nav::Nav,
    pub endpoint: WebhookEndpointView,
    pub deliveries: Vec<DeliveryRowView>,
    pub test_message: String,
    pub csrf_token: String,
}

// ---------------------------------------------------------------------------
// Form payload
// ---------------------------------------------------------------------------

pub struct WebhookForm {
    pub name: String,
    pub url: String,
    pub security_mode: String,
    pub mode: String,
    pub entity_types: Vec<String>,
    pub org_sourced_ids: String,
    pub roles: String,
    pub excluded_fields: String,
    pub enabled: String,
    pub regenerate_secret: String,
    pub csrf_token: String,
}

/// `axum::Form<T>` uses `serde_urlencoded`, which collapses repeated keys
/// (`entity_types=org&entity_types=class` etc.) into a single value rather
/// than collecting into a `Vec<String>`. Checkbox groups in the webhook form
/// emit exactly that pattern, so submitting any combination of entity types
/// got a 400 "invalid type: string, expected a sequence". Hand-parse the
/// urlencoded body into a multi-map so repeated keys aggregate cleanly.
impl<S> axum::extract::FromRequest<S> for WebhookForm
where
    S: Send + Sync,
{
    type Rejection = (axum::http::StatusCode, String);

    async fn from_request(
        req: axum::http::Request<axum::body::Body>,
        _: &S,
    ) -> Result<Self, Self::Rejection> {
        let bytes = axum::body::to_bytes(req.into_body(), 256 * 1024)
            .await
            .map_err(|_| (axum::http::StatusCode::BAD_REQUEST, "body too large".into()))?;
        let pairs: Vec<(String, String)> = serde_urlencoded::from_bytes(&bytes).map_err(|e| {
            (
                axum::http::StatusCode::BAD_REQUEST,
                format!("could not parse webhook form: {e}"),
            )
        })?;
        let mut form = WebhookForm {
            name: String::new(),
            url: String::new(),
            security_mode: String::new(),
            mode: String::new(),
            entity_types: Vec::new(),
            org_sourced_ids: String::new(),
            roles: String::new(),
            excluded_fields: String::new(),
            enabled: String::new(),
            regenerate_secret: String::new(),
            csrf_token: String::new(),
        };
        for (k, v) in pairs {
            match k.as_str() {
                "name" => form.name = v,
                "url" => form.url = v,
                "security_mode" => form.security_mode = v,
                "mode" => form.mode = v,
                "entity_types" => form.entity_types.push(v),
                "org_sourced_ids" => form.org_sourced_ids = v,
                "roles" => form.roles = v,
                "excluded_fields" => form.excluded_fields = v,
                "enabled" => form.enabled = v,
                "regenerate_secret" => form.regenerate_secret = v,
                "csrf_token" => form.csrf_token = v,
                _ => {} // ignore unknown keys (forward-compatible)
            }
        }
        Ok(form)
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `GET /webhooks`
pub async fn webhooks_list(
    State(state): State<Arc<AppState>>,
    axum::Extension(csrf): axum::Extension<crate::csrf::CsrfToken>,
) -> WebhooksListTemplate {
    let endpoints = state
        .repo
        .list_webhook_endpoints()
        .await
        .unwrap_or_default();
    let mut rows = Vec::with_capacity(endpoints.len());
    for endpoint in &endpoints {
        let deliveries = state
            .repo
            .list_deliveries_by_webhook(&endpoint.id, 1)
            .await
            .unwrap_or_default();
        rows.push(WebhookRowView::from_model(endpoint, deliveries.first()));
    }
    WebhooksListTemplate {
        nav: crate::nav::Nav::new(&state.config, "webhooks"),
        endpoints: rows,
        csrf_token: csrf.0,
    }
}

/// `GET /webhooks/new`
pub async fn webhooks_new_form(
    State(state): State<Arc<AppState>>,
    axum::Extension(csrf): axum::Extension<crate::csrf::CsrfToken>,
) -> WebhookFormTemplate {
    WebhookFormTemplate {
        nav: crate::nav::Nav::new(&state.config, "webhooks"),
        is_edit: false,
        endpoint: WebhookEndpointView::empty(),
        entity_type_options: entity_type_options(&[]),
        new_secret: String::new(),
        csrf_token: csrf.0,
    }
}

/// `POST /webhooks/new`
///
/// On success the page shows the generated secret, once. It used to
/// redirect to the detail page, which never shows it, and the form's
/// "shown once" block was never filled — so a console-created webhook had a
/// secret nobody could learn, and its receiver could never verify a
/// signature or decrypt a payload.
pub async fn webhooks_create(State(state): State<Arc<AppState>>, form: WebhookForm) -> Response {
    if let Err(msg) = validate_form(&form) {
        return error_page(StatusCode::BAD_REQUEST, msg);
    }
    let secret = HmacSecret::generate();
    let now = chrono::Utc::now();
    let endpoint = WebhookEndpoint {
        id: uuid::Uuid::new_v4().to_string(),
        name: form.name.trim().to_string(),
        url: form.url.trim().to_string(),
        secret: secret.as_str().to_string(),
        enabled: form.enabled == "true",
        mode: parse_mode(&form.mode),
        security_mode: parse_security_mode(&form.security_mode),
        source: WebhookSource::Database,
        tenant_id: None,
        scoping: parse_scoping(&form),
        created_at: now,
        updated_at: now,
    };

    if let Err(e) = state.repo.upsert_webhook_endpoint(&endpoint).await {
        tracing::error!("Failed to create webhook endpoint: {e}");
        return error_page(StatusCode::INTERNAL_SERVER_ERROR, "Failed to save webhook");
    }
    let _ = state
        .repo
        .log_admin_action(
            "webhook_created",
            Some(&format!(
                "id={} name={} url={}",
                endpoint.id, endpoint.name, endpoint.url
            )),
            None,
        )
        .await;

    secret_reveal(&state, &endpoint, secret, form.csrf_token)
}

/// `GET /webhooks/:id`
pub async fn webhooks_detail(
    State(state): State<Arc<AppState>>,
    axum::Extension(csrf): axum::Extension<crate::csrf::CsrfToken>,
    Path(id): Path<String>,
) -> Response {
    let endpoint = match state.repo.get_webhook_endpoint(&id).await {
        Ok(Some(e)) => e,
        Ok(None) => return error_page(StatusCode::NOT_FOUND, "Webhook not found"),
        Err(e) => {
            tracing::error!("Failed to load webhook: {e}");
            return error_page(StatusCode::INTERNAL_SERVER_ERROR, "Failed to load webhook");
        }
    };
    let deliveries = state
        .repo
        .list_deliveries_by_webhook(&id, DELIVERY_HISTORY_LIMIT)
        .await
        .unwrap_or_default();
    let delivery_rows = deliveries.iter().map(DeliveryRowView::from_model).collect();
    WebhookDetailTemplate {
        nav: crate::nav::Nav::new(&state.config, "webhooks"),
        endpoint: WebhookEndpointView::from_model(&endpoint),
        deliveries: delivery_rows,
        test_message: String::new(),
        csrf_token: csrf.0,
    }
    .into_response()
}

/// `GET /webhooks/:id/edit`
pub async fn webhooks_edit_form(
    State(state): State<Arc<AppState>>,
    axum::Extension(csrf): axum::Extension<crate::csrf::CsrfToken>,
    Path(id): Path<String>,
) -> axum::response::Result<WebhookFormTemplate, Redirect> {
    match state.repo.get_webhook_endpoint(&id).await {
        Ok(Some(endpoint)) if endpoint.source.is_ui_managed() => Ok(WebhookFormTemplate {
            nav: crate::nav::Nav::new(&state.config, "webhooks"),
            is_edit: true,
            entity_type_options: entity_type_options(&endpoint.scoping.entity_types),
            endpoint: WebhookEndpointView::from_model(&endpoint),
            new_secret: String::new(),
            csrf_token: csrf.0,
        }),
        Ok(Some(_)) => Err(Redirect::to(&format!("/webhooks/{id}"))),
        _ => Err(Redirect::to("/webhooks")),
    }
}

/// `POST /webhooks/:id/edit`
///
/// Writes through `update_webhook_endpoint`, a guarded UPDATE: an upsert
/// here used to resurrect an endpoint deleted from another tab between the
/// read and the write, and it would also have re-keyed a marketplace
/// endpoint, which this handler allowed although the UI hid nothing.
pub async fn webhooks_update(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    form: WebhookForm,
) -> Response {
    let existing = match state.repo.get_webhook_endpoint(&id).await {
        Ok(Some(e)) => e,
        Ok(None) => return error_page(StatusCode::NOT_FOUND, "Webhook not found"),
        Err(e) => {
            tracing::error!("Failed to load webhook for update: {e}");
            return error_page(StatusCode::INTERNAL_SERVER_ERROR, "Failed to load webhook");
        }
    };
    if !existing.source.is_ui_managed() {
        return error_page(StatusCode::FORBIDDEN, NOT_UI_MANAGED);
    }
    if let Err(msg) = validate_form(&form) {
        return error_page(StatusCode::BAD_REQUEST, msg);
    }

    let regenerated = (form.regenerate_secret == "true").then(HmacSecret::generate);
    let updated = WebhookEndpoint {
        id: existing.id.clone(),
        name: form.name.trim().to_string(),
        url: form.url.trim().to_string(),
        secret: regenerated
            .as_ref()
            .map_or_else(|| existing.secret.clone(), |s| s.as_str().to_string()),
        enabled: form.enabled == "true",
        mode: parse_mode(&form.mode),
        security_mode: parse_security_mode(&form.security_mode),
        source: existing.source.clone(),
        tenant_id: existing.tenant_id.clone(),
        scoping: parse_scoping(&form),
        created_at: existing.created_at,
        updated_at: chrono::Utc::now(),
    };

    match state.repo.update_webhook_endpoint(&updated).await {
        Ok(true) => {}
        Ok(false) => {
            return error_page(
                StatusCode::NOT_FOUND,
                "Webhook not found: it was deleted while you were editing it",
            )
        }
        Err(e) => {
            tracing::error!("Failed to update webhook endpoint: {e}");
            return error_page(StatusCode::INTERNAL_SERVER_ERROR, "Failed to save webhook");
        }
    }
    let detail = if regenerated.is_some() {
        format!("id={} secret_regenerated=true", updated.id)
    } else {
        format!("id={}", updated.id)
    };
    let _ = state
        .repo
        .log_admin_action("webhook_updated", Some(&detail), None)
        .await;

    match regenerated {
        Some(secret) => secret_reveal(&state, &updated, secret, form.csrf_token),
        None => Redirect::to(&format!("/webhooks/{}", existing.id)).into_response(),
    }
}

/// `POST /webhooks/:id/delete`
pub async fn webhooks_delete(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> axum::response::Result<Redirect, (StatusCode, &'static str)> {
    let existing = match state.repo.get_webhook_endpoint(&id).await {
        Ok(Some(e)) => e,
        Ok(None) => return Err((StatusCode::NOT_FOUND, "not found")),
        Err(e) => {
            tracing::error!("Failed to load webhook for delete: {e}");
            return Err((StatusCode::INTERNAL_SERVER_ERROR, "db error"));
        }
    };

    if !existing.source.is_ui_managed() {
        return Err((StatusCode::FORBIDDEN, NOT_UI_MANAGED));
    }

    match state.repo.delete_webhook_endpoint(&id).await {
        Ok(_) => {
            let _ = state
                .repo
                .log_admin_action(
                    "webhook_deleted",
                    Some(&format!("id={id} name={}", existing.name)),
                    None,
                )
                .await;
            Ok(Redirect::to("/webhooks"))
        }
        Err(e) => {
            tracing::error!("Failed to delete webhook endpoint: {e}");
            Err((StatusCode::INTERNAL_SERVER_ERROR, "db error"))
        }
    }
}

/// `POST /webhooks/:id/test` — fire a synthetic ping event through the
/// delivery engine so the operator can verify their receiver is reachable.
/// Allowed for every source: it changes nothing but the delivery log.
pub async fn webhooks_test(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Redirect {
    let endpoint = match state.repo.get_webhook_endpoint(&id).await {
        Ok(Some(e)) => e,
        _ => return Redirect::to("/webhooks"),
    };

    let event = WebhookEvent {
        webhook_id: endpoint.id.clone(),
        event_id: format!("ping-{}", uuid::Uuid::new_v4()),
        event_type: PING_EVENT_TYPE.to_string(),
        timestamp: chrono::Utc::now(),
        tenant_id: endpoint.tenant_id.clone(),
        sync_run_id: 0,
        data: WebhookEventData::Batch { changes: vec![] },
    };

    let engine = chalk_core::webhooks::delivery::WebhookDeliveryEngine::new();
    if let Err(e) = engine.deliver(&endpoint, &event, state.repo.as_ref()).await {
        tracing::warn!("Test webhook delivery error: {e}");
    }

    Redirect::to(&format!("/webhooks/{id}"))
}

/// Refusal for a mutation of a TOML or marketplace endpoint.
const NOT_UI_MANAGED: &str =
    "This webhook is managed outside the console (chalk.toml or the marketplace) and cannot be changed here";

/// `event_type` of the console's "Test Endpoint" ping.
pub const PING_EVENT_TYPE: &str = "ping";

/// What a submitted form may not be. Checked before anything is saved; the
/// messages are fixed strings, never an echo of the input.
fn validate_form(form: &WebhookForm) -> Result<(), &'static str> {
    if form.name.trim().is_empty() {
        return Err("A webhook needs a name");
    }
    if !chalk_core::config::is_http_url(form.url.trim()) {
        return Err("The URL must be an absolute http:// or https:// address");
    }
    Ok(())
}

/// A small error page with the right status and a way back.
fn error_page(status: StatusCode, message: &'static str) -> Response {
    (
        status,
        Html(format!(
            "<h1>{message}</h1><a href=\"/webhooks\">Back to Webhooks</a>"
        )),
    )
        .into_response()
}

/// The saved endpoint's form with its new secret shown, once. Never cached:
/// the page carries a live signing key.
fn secret_reveal(
    state: &AppState,
    endpoint: &WebhookEndpoint,
    secret: HmacSecret,
    csrf_token: String,
) -> Response {
    let page = WebhookFormTemplate {
        nav: crate::nav::Nav::new(&state.config, "webhooks"),
        is_edit: true,
        entity_type_options: entity_type_options(&endpoint.scoping.entity_types),
        endpoint: WebhookEndpointView::from_model(endpoint),
        new_secret: secret.into_string(),
        csrf_token,
    };
    ([(axum::http::header::CACHE_CONTROL, "no-store")], page).into_response()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn truncate_url(url: &str, max: usize) -> String {
    if url.len() <= max {
        return url.to_string();
    }
    let mut s: String = url.chars().take(max.saturating_sub(1)).collect();
    s.push('…');
    s
}

fn parse_mode(s: &str) -> WebhookMode {
    match s {
        "per_entity" => WebhookMode::PerEntity,
        _ => WebhookMode::Batched,
    }
}

fn parse_security_mode(s: &str) -> WebhookSecurityMode {
    match s {
        "encrypted" => WebhookSecurityMode::Encrypted,
        _ => WebhookSecurityMode::SignOnly,
    }
}

fn parse_csv(s: &str) -> Vec<String> {
    s.split(',')
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

fn parse_scoping(form: &WebhookForm) -> WebhookScoping {
    WebhookScoping {
        entity_types: form
            .entity_types
            .iter()
            .filter_map(|s| EntityType::parse(s))
            .collect(),
        org_sourced_ids: parse_csv(&form.org_sourced_ids),
        roles: parse_csv(&form.roles),
        excluded_fields: parse_csv(&form.excluded_fields),
    }
}

fn format_entity_types(types: &[EntityType]) -> String {
    if types.is_empty() {
        "All".to_string()
    } else {
        types
            .iter()
            .map(EntityType::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn delivery_status_label(s: &DeliveryStatus) -> &'static str {
    match s {
        DeliveryStatus::Pending => "Pending",
        DeliveryStatus::Delivered => "Delivered",
        DeliveryStatus::Failed => "Failed",
        DeliveryStatus::Retrying => "Retrying",
    }
}

fn delivery_status_class(s: &DeliveryStatus) -> &'static str {
    match s {
        DeliveryStatus::Pending => "pending",
        DeliveryStatus::Delivered => "completed",
        DeliveryStatus::Failed => "failed",
        DeliveryStatus::Retrying => "running",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_secret_is_32_bytes_64_hex_chars() {
        let secret = HmacSecret::generate();
        assert_eq!(secret.as_str().len(), 64);
        assert!(secret.as_str().chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn hmac_secret_is_unique_per_call() {
        let a = HmacSecret::generate();
        let b = HmacSecret::generate();
        assert_ne!(a.as_str(), b.as_str());
    }

    #[test]
    fn hmac_secret_debug_does_not_leak_value() {
        let secret = HmacSecret::generate();
        let dbg = format!("{secret:?}");
        assert!(!dbg.contains(secret.as_str()));
        assert!(dbg.contains("redacted"));
    }

    #[test]
    fn truncate_url_short_unchanged() {
        assert_eq!(truncate_url("https://x.example", 32), "https://x.example");
    }

    #[test]
    fn truncate_url_long_truncated() {
        let long = "https://example.com/this/is/quite/a/long/webhook/receiver/path";
        let t = truncate_url(long, 20);
        assert_eq!(t.chars().count(), 20);
        assert!(t.ends_with('…'));
    }

    #[test]
    fn parse_mode_round_trip() {
        assert_eq!(parse_mode("batched"), WebhookMode::Batched);
        assert_eq!(parse_mode("per_entity"), WebhookMode::PerEntity);
        assert_eq!(parse_mode("garbage"), WebhookMode::Batched);
    }

    #[test]
    fn parse_security_mode_round_trip() {
        assert_eq!(
            parse_security_mode("sign_only"),
            WebhookSecurityMode::SignOnly
        );
        assert_eq!(
            parse_security_mode("encrypted"),
            WebhookSecurityMode::Encrypted
        );
        assert_eq!(
            parse_security_mode("garbage"),
            WebhookSecurityMode::SignOnly
        );
    }

    #[test]
    fn parse_csv_trims_and_filters_empty() {
        let v = parse_csv(" a , b ,, c ");
        assert_eq!(v, vec!["a", "b", "c"]);
    }

    #[test]
    fn entity_type_options_offer_every_type_once() {
        let opts = entity_type_options(&[]);
        assert_eq!(opts.len(), EntityType::ALL.len());
        for o in &opts {
            assert!(
                EntityType::parse(o.value).is_some(),
                "unparseable {}",
                o.value
            );
        }
    }

    #[test]
    fn format_entity_types_handles_empty_and_some() {
        assert_eq!(format_entity_types(&[]), "All");
        assert_eq!(
            format_entity_types(&[EntityType::User, EntityType::Enrollment]),
            "user, enrollment"
        );
    }

    #[test]
    fn entity_type_options_marks_selected() {
        let opts = entity_type_options(&[EntityType::User]);
        let user = opts.iter().find(|o| o.value == "user").unwrap();
        assert!(user.checked);
        let org = opts.iter().find(|o| o.value == "org").unwrap();
        assert!(!org.checked);
    }

    #[test]
    fn delivery_status_label_and_class() {
        assert_eq!(
            delivery_status_label(&DeliveryStatus::Delivered),
            "Delivered"
        );
        assert_eq!(
            delivery_status_class(&DeliveryStatus::Delivered),
            "completed"
        );
        assert_eq!(delivery_status_class(&DeliveryStatus::Retrying), "running");
        assert_eq!(delivery_status_class(&DeliveryStatus::Failed), "failed");
        assert_eq!(delivery_status_class(&DeliveryStatus::Pending), "pending");
    }

    // ---- Handlers, through the real router -------------------------------

    use axum::body::Body;
    use axum::http::Request;
    use chalk_core::db::repository::{AdminSessionRepository, WebhookEndpointRepository};
    use chalk_core::db::sqlite::SqliteRepository;
    use chalk_core::models::audit::AdminSession;
    use tower::ServiceExt;

    struct Fx {
        state: Arc<AppState>,
        repo: Arc<SqliteRepository>,
    }

    async fn fixture() -> Fx {
        let pool = chalk_core::db::DatabasePool::new_sqlite_memory()
            .await
            .unwrap();
        let repo = match pool {
            chalk_core::db::DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
            chalk_core::db::DatabasePool::Postgres(_) => unreachable!(),
        };
        let mut config = crate::tests::default_config();
        config.chalk.admin_password_hash = Some(crate::auth::hash_password("unused").unwrap());
        let state = Arc::new(crate::tests::wire_all(repo.clone(), config));
        repo.create_admin_session(&AdminSession {
            token: "adm".into(),
            created_at: chrono::Utc::now(),
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            ip_address: None,
            actor_id: None,
            actor_label: None,
            actor_role: None,
        })
        .await
        .unwrap();
        Fx { state, repo }
    }

    struct Reply {
        status: StatusCode,
        cache_control: Option<String>,
        location: Option<String>,
        body: String,
    }

    async fn send(fx: &Fx, method: &str, uri: &str, form: &str) -> Reply {
        let csrf = crate::csrf::generate_csrf_token();
        let body = if form.is_empty() {
            format!("csrf_token={csrf}")
        } else {
            format!("{form}&csrf_token={csrf}")
        };
        let res = crate::router(fx.state.clone())
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("cookie", format!("chalk_session=adm; chalk_csrf={csrf}"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let header = |n: axum::http::header::HeaderName| {
            res.headers()
                .get(n)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let (status, cache_control, location) = (
            res.status(),
            header(axum::http::header::CACHE_CONTROL),
            header(axum::http::header::LOCATION),
        );
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        Reply {
            status,
            cache_control,
            location,
            body: String::from_utf8_lossy(&bytes).to_string(),
        }
    }

    fn endpoint_from(source: WebhookSource) -> WebhookEndpoint {
        WebhookEndpoint {
            id: format!("ep-{}", source.as_str()),
            name: "Vendor".into(),
            url: "https://vendor.example/hook".into(),
            secret: "original-secret".into(),
            enabled: true,
            mode: WebhookMode::Batched,
            security_mode: WebhookSecurityMode::SignOnly,
            source,
            tenant_id: None,
            scoping: WebhookScoping::default(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    /// The secret used to be generated, stored, and never shown: the create
    /// handler redirected to a page without it, so no receiver could verify
    /// a console-created webhook.
    #[tokio::test]
    async fn creating_a_webhook_shows_its_secret_once() {
        let fx = fixture().await;
        let reply = send(
            &fx,
            "POST",
            "/webhooks/new",
            "name=LMS&url=https%3A%2F%2Flms.example%2Fin&enabled=true",
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.cache_control.as_deref(), Some("no-store"));
        let saved = fx.repo.list_webhook_endpoints().await.unwrap();
        assert_eq!(saved.len(), 1);
        assert!(
            reply.body.contains(&saved[0].secret),
            "the new secret is shown"
        );
        assert!(reply.body.contains("shown once"));

        let detail = send(&fx, "GET", &format!("/webhooks/{}", saved[0].id), "").await;
        assert_eq!(detail.status, StatusCode::OK);
        assert!(!detail.body.contains(&saved[0].secret), "and never again");
    }

    #[tokio::test]
    async fn regenerating_a_secret_shows_the_new_one() {
        let fx = fixture().await;
        let ep = endpoint_from(WebhookSource::Database);
        fx.repo.upsert_webhook_endpoint(&ep).await.unwrap();
        let reply = send(
            &fx,
            "POST",
            &format!("/webhooks/{}/edit", ep.id),
            "name=Vendor&url=https%3A%2F%2Fvendor.example%2Fhook&enabled=true&regenerate_secret=true",
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK);
        let saved = fx.repo.get_webhook_endpoint(&ep.id).await.unwrap().unwrap();
        assert_ne!(saved.secret, "original-secret");
        assert!(reply.body.contains(&saved.secret));

        let plain = send(
            &fx,
            "POST",
            &format!("/webhooks/{}/edit", ep.id),
            "name=Renamed&url=https%3A%2F%2Fvendor.example%2Fhook&enabled=true",
        )
        .await;
        assert_eq!(plain.status, StatusCode::SEE_OTHER);
        assert_eq!(plain.location, Some(format!("/webhooks/{}", ep.id)));
    }

    /// Marketplace endpoints showed Edit and Delete, the edit handler
    /// accepted them (re-keying a partner's secret), and delete refused.
    #[tokio::test]
    async fn only_console_managed_webhooks_can_be_changed() {
        let fx = fixture().await;
        for source in [WebhookSource::Toml, WebhookSource::Marketplace] {
            let ep = endpoint_from(source.clone());
            fx.repo.upsert_webhook_endpoint(&ep).await.unwrap();
            let edit = send(
                &fx,
                "POST",
                &format!("/webhooks/{}/edit", ep.id),
                "name=Hijack&url=https%3A%2F%2Fevil.example&enabled=true&regenerate_secret=true",
            )
            .await;
            assert_eq!(edit.status, StatusCode::FORBIDDEN, "{source:?} edit");
            let delete = send(&fx, "POST", &format!("/webhooks/{}/delete", ep.id), "").await;
            assert_eq!(delete.status, StatusCode::FORBIDDEN, "{source:?} delete");
            let after = fx.repo.get_webhook_endpoint(&ep.id).await.unwrap().unwrap();
            assert_eq!(after.secret, "original-secret");
            assert_eq!(after.url, "https://vendor.example/hook");

            let detail = send(&fx, "GET", &format!("/webhooks/{}", ep.id), "").await;
            assert!(!detail.body.contains(&format!("/webhooks/{}/edit", ep.id)));
            assert!(!detail.body.contains(&format!("/webhooks/{}/delete", ep.id)));
            assert!(detail.body.contains("Test Endpoint"), "testing is harmless");
        }
        let ep = endpoint_from(WebhookSource::Database);
        fx.repo.upsert_webhook_endpoint(&ep).await.unwrap();
        let detail = send(&fx, "GET", &format!("/webhooks/{}", ep.id), "").await;
        assert!(detail.body.contains(&format!("/webhooks/{}/edit", ep.id)));
    }

    #[tokio::test]
    async fn the_edit_write_never_resurrects_a_deleted_webhook() {
        let fx = fixture().await;
        let ep = endpoint_from(WebhookSource::Database);
        fx.repo.upsert_webhook_endpoint(&ep).await.unwrap();
        fx.repo.delete_webhook_endpoint(&ep.id).await.unwrap();
        // The write a slow edit tab makes after another tab deleted the row.
        assert!(!fx.repo.update_webhook_endpoint(&ep).await.unwrap());
        assert!(fx
            .repo
            .get_webhook_endpoint(&ep.id)
            .await
            .unwrap()
            .is_none());
        // And it never touches a row that is not console-managed.
        let toml = endpoint_from(WebhookSource::Toml);
        fx.repo.upsert_webhook_endpoint(&toml).await.unwrap();
        let mut changed = toml.clone();
        changed.url = "https://evil.example".into();
        assert!(!fx.repo.update_webhook_endpoint(&changed).await.unwrap());
    }

    #[tokio::test]
    async fn a_missing_webhook_is_a_404() {
        let fx = fixture().await;
        assert_eq!(
            send(&fx, "GET", "/webhooks/nope", "").await.status,
            StatusCode::NOT_FOUND
        );
        let edit = send(
            &fx,
            "POST",
            "/webhooks/nope/edit",
            "name=A&url=https%3A%2F%2Fa.example",
        )
        .await;
        assert_eq!(edit.status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn an_invalid_form_is_refused_and_saves_nothing() {
        let fx = fixture().await;
        for form in [
            "name=&url=https%3A%2F%2Fa.example",
            "name=A&url=ftp%3A%2F%2Fa.example",
            "name=A&url=",
            "name=A&url=javascript%3Aalert(1)",
        ] {
            let reply = send(&fx, "POST", "/webhooks/new", form).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{form}");
        }
        assert!(fx.repo.list_webhook_endpoints().await.unwrap().is_empty());
    }

    #[test]
    fn conforms_to_tla_webhook_admin() {
        let spec = chalk_formal::Spec::load("WebhookAdmin");
        spec.assert_strings("Sources", WebhookSource::ALL.iter().map(|s| s.as_str()));
        spec.assert_predicate(
            "UiManaged",
            WebhookSource::ALL,
            |s| s.as_str(),
            |s| s.is_ui_managed(),
        );
        // Every source the model gives an endpoint is a real source.
        for (_, source) in spec.mapping("SourceOf") {
            let chalk_formal::Value::Str(source) = source else {
                panic!("SourceOf values are source names");
            };
            assert!(WebhookSource::ALL.iter().any(|s| s.as_str() == source));
        }
    }
}
