//! Per-section settings handlers for tenant-config DB rows.
//!
//! Exposes admin-console forms for the SIS connector, Google Workspace sync,
//! Identity provider, and Active Directory sync. Each page mirrors the
//! pattern of the SSO partner and webhook forms: render the current record
//! as form defaults, accept a POST, persist via the optional tenant-config
//! repo on `AppState`, redirect 303 back to the GET form with a flash
//! `?ok=1` query param.
//!
//! Secrets (PowerSchool client secret, Google service-account JSON, SAML
//! signing key, AD bind password, ...) are NEVER rendered back into the
//! form. Instead the form shows a `(set)` indicator and a fresh input that,
//! when left blank, leaves the stored value untouched. Submitting a new
//! value replaces it; an explicit `clear_*` checkbox removes it.

use std::sync::Arc;

use askama::Template;
use axum::{
    extract::{Multipart, Query, State},
    response::{Html, Redirect},
};
use chalk_core::db::repository::{
    AdSyncConfigRecord, GoogleSyncConfigRecord, IdpConfigRecord, SisConfigRecord,
};

use crate::AppState;

/// Multipart body cap for the upload pages. Service-account JSONs are well
/// under 5 KB, SAML cert + key bundles top out a few KB, AD TLS CAs a few
/// hundred KB. Axum's default 2 MiB is sufficient for everything we accept,
/// but we set the limit explicitly on the upload routes so future operators
/// reading the router can see the policy. 4 MiB chosen so a doubled-up
/// chain certificate still fits.
pub const UPLOAD_BODY_LIMIT: usize = 4 * 1024 * 1024;

/// The CSRF middleware buffers a multipart body before this route's limit is
/// ever consulted, so a limit above its cap rejects at 400 without the handler
/// running. Checked here rather than trusted.
const _: () = assert!(UPLOAD_BODY_LIMIT <= crate::csrf::MULTIPART_BODY_LIMIT);

/// Audit actor label written by the per-section `put_*_config` calls. The
/// console's auth middleware enforces an admin session before these
/// handlers run, but it does not surface the admin's identity into request
/// extensions — for now we record a fixed actor and rely on the
/// `admin_audit_log` row's timestamp + IP for individual attribution.
pub(crate) const ADMIN_ACTOR: &str = "admin_console";

// ---------------------------------------------------------------------------
// Source-badge label
// ---------------------------------------------------------------------------

/// `"database"` if a DB row exists for this section, `"defaults"` otherwise.
/// The settings pages show this badge at the top so an operator can tell at
/// a glance whether their edits will take effect or whether they're looking
/// at fresh defaults (the previous label `"toml"` was confusing for hosted
/// tenants who don't have a TOML file at all).
pub(crate) fn source_label(has_db_row: bool) -> &'static str {
    if has_db_row {
        "database"
    } else {
        "defaults"
    }
}

// ---------------------------------------------------------------------------
// Query string for flash messages
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct FlashQuery {
    #[serde(default)]
    pub ok: Option<String>,
    #[serde(default)]
    pub err: Option<String>,
}

impl FlashQuery {
    pub(crate) fn message(&self) -> String {
        match (self.ok.as_deref(), self.err.as_deref()) {
            (Some("1"), _) => "Settings saved.".to_string(),
            (_, Some(e)) if !e.is_empty() => format!("Error: {e}"),
            _ => String::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Shared "missing tenant_config" error response
// ---------------------------------------------------------------------------

pub(crate) fn no_tenant_config_html() -> Html<String> {
    Html(
        "<h1>Tenant config storage not wired up</h1>\
         <p>This console is running without a database-backed tenant-config repository. \
         Configure these settings via <code>chalk.toml</code> or run under the hosted \
         (multi-tenant) runtime.</p>"
            .to_string(),
    )
}

// ===========================================================================
// SIS settings
// ===========================================================================

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "sync_settings.html")]
pub struct SisSettingsTemplate {
    pub nav: crate::nav::Nav,
    pub source: &'static str,
    pub flash: String,
    pub enabled: bool,
    pub provider: String,
    pub powerschool_base_url: String,
    pub powerschool_token_url: String,
    pub powerschool_client_id: String,
    pub powerschool_secret_set: bool,
    pub infinite_campus_base_url: String,
    pub infinite_campus_token_url: String,
    pub infinite_campus_client_id: String,
    pub infinite_campus_secret_set: bool,
    pub skyward_base_url: String,
    pub skyward_token_url: String,
    pub skyward_client_id: String,
    pub skyward_secret_set: bool,
    pub oneroster_csv_dir: String,
    pub sync_schedule: String,
    pub csrf_token: String,
}

#[derive(serde::Deserialize, Default)]
pub struct SisSettingsForm {
    #[serde(default)]
    pub enabled: Option<String>,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub powerschool_base_url: String,
    #[serde(default)]
    pub powerschool_token_url: String,
    #[serde(default)]
    pub powerschool_client_id: String,
    #[serde(default)]
    pub powerschool_client_secret: String,
    #[serde(default)]
    pub clear_powerschool_secret: Option<String>,
    #[serde(default)]
    pub infinite_campus_base_url: String,
    #[serde(default)]
    pub infinite_campus_token_url: String,
    #[serde(default)]
    pub infinite_campus_client_id: String,
    #[serde(default)]
    pub infinite_campus_client_secret: String,
    #[serde(default)]
    pub clear_infinite_campus_secret: Option<String>,
    #[serde(default)]
    pub skyward_base_url: String,
    #[serde(default)]
    pub skyward_token_url: String,
    #[serde(default)]
    pub skyward_client_id: String,
    #[serde(default)]
    pub skyward_client_secret: String,
    #[serde(default)]
    pub clear_skyward_secret: Option<String>,
    #[serde(default)]
    pub oneroster_csv_dir: String,
    #[serde(default)]
    pub sync_schedule: String,
    #[serde(default)]
    pub csrf_token: String,
}

pub(crate) fn opt_string(s: String) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

pub async fn sis_settings_form(
    State(state): State<Arc<AppState>>,
    Query(flash): Query<FlashQuery>,
    axum::Extension(csrf): axum::Extension<crate::csrf::CsrfToken>,
) -> Result<SisSettingsTemplate, Html<String>> {
    let repo = match &state.tenant_config {
        Some(r) => r.clone(),
        None => return Err(no_tenant_config_html()),
    };
    let record = repo
        .get_sis_config()
        .await
        .map_err(|e| Html(format!("<h1>DB error: {e}</h1>")))?;
    let has_row = record.is_some();
    let r = record.unwrap_or_default();
    Ok(SisSettingsTemplate {
        nav: crate::nav::Nav::new(&state.config, "sync"),
        source: source_label(has_row),
        flash: flash.message(),
        enabled: r.enabled,
        provider: r.provider.unwrap_or_default(),
        powerschool_base_url: r.powerschool_base_url.unwrap_or_default(),
        powerschool_token_url: r.powerschool_token_url.unwrap_or_default(),
        powerschool_client_id: r.powerschool_client_id.unwrap_or_default(),
        powerschool_secret_set: r.powerschool_client_secret.is_some(),
        infinite_campus_base_url: r.infinite_campus_base_url.unwrap_or_default(),
        infinite_campus_token_url: r.infinite_campus_token_url.unwrap_or_default(),
        infinite_campus_client_id: r.infinite_campus_client_id.unwrap_or_default(),
        infinite_campus_secret_set: r.infinite_campus_client_secret.is_some(),
        skyward_base_url: r.skyward_base_url.unwrap_or_default(),
        skyward_token_url: r.skyward_token_url.unwrap_or_default(),
        skyward_client_id: r.skyward_client_id.unwrap_or_default(),
        skyward_secret_set: r.skyward_client_secret.is_some(),
        oneroster_csv_dir: r.oneroster_csv_dir.unwrap_or_default(),
        sync_schedule: r.sync_schedule.unwrap_or_default(),
        csrf_token: csrf.0,
    })
}

pub async fn sis_settings_submit(
    State(state): State<Arc<AppState>>,
    axum::Form(form): axum::Form<SisSettingsForm>,
) -> Result<Redirect, Html<String>> {
    let repo = match &state.tenant_config {
        Some(r) => r.clone(),
        None => return Err(no_tenant_config_html()),
    };
    let existing = repo
        .get_sis_config()
        .await
        .map_err(|e| Html(format!("<h1>DB error: {e}</h1>")))?
        .unwrap_or_default();

    let powerschool_client_secret = secret_field_bytes(
        &form.powerschool_client_secret,
        form.clear_powerschool_secret.is_some(),
        existing.powerschool_client_secret,
    );
    let infinite_campus_client_secret = secret_field_bytes(
        &form.infinite_campus_client_secret,
        form.clear_infinite_campus_secret.is_some(),
        existing.infinite_campus_client_secret,
    );
    let skyward_client_secret = secret_field_bytes(
        &form.skyward_client_secret,
        form.clear_skyward_secret.is_some(),
        existing.skyward_client_secret,
    );

    let record = SisConfigRecord {
        enabled: form.enabled.as_deref() == Some("true"),
        provider: opt_string(form.provider),
        powerschool_base_url: opt_string(form.powerschool_base_url),
        powerschool_token_url: opt_string(form.powerschool_token_url),
        powerschool_client_id: opt_string(form.powerschool_client_id),
        powerschool_client_secret,
        infinite_campus_base_url: opt_string(form.infinite_campus_base_url),
        infinite_campus_token_url: opt_string(form.infinite_campus_token_url),
        infinite_campus_client_id: opt_string(form.infinite_campus_client_id),
        infinite_campus_client_secret,
        skyward_base_url: opt_string(form.skyward_base_url),
        skyward_token_url: opt_string(form.skyward_token_url),
        skyward_client_id: opt_string(form.skyward_client_id),
        skyward_client_secret,
        oneroster_csv_dir: opt_string(form.oneroster_csv_dir),
        sync_schedule: opt_string(form.sync_schedule),
        updated_at: None,
        updated_by: None,
    };

    match repo.put_sis_config(record, ADMIN_ACTOR).await {
        Ok(_) => {
            state.notify_tenant_config_changed();
            Ok(Redirect::to("/sync/settings?ok=1"))
        }
        Err(e) => Ok(Redirect::to(&format!(
            "/sync/settings?err={}",
            urlencoding::encode(&e.to_string())
        ))),
    }
}

/// Resolve a secret-bearing form field against the previously sealed value:
/// - `clear` set => `None`
/// - new value supplied => `Some(new bytes)`
/// - otherwise => previous value passthrough
fn secret_field_bytes(new_text: &str, clear: bool, previous: Option<Vec<u8>>) -> Option<Vec<u8>> {
    if clear {
        return None;
    }
    let trimmed = new_text.trim();
    if !trimmed.is_empty() {
        Some(trimmed.as_bytes().to_vec())
    } else {
        previous
    }
}

// ===========================================================================
// Google Sync settings
// ===========================================================================

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "google_sync_settings.html")]
pub struct GoogleSyncSettingsTemplate {
    pub nav: crate::nav::Nav,
    pub source: &'static str,
    pub flash: String,
    pub enabled: bool,
    pub workspace_domain: String,
    pub admin_email: String,
    pub service_account_key_set: bool,
    pub provision_users: bool,
    pub manage_ous: bool,
    pub suspend_inactive: bool,
    pub sync_schedule: String,
    pub csrf_token: String,
}

pub async fn google_sync_settings_form(
    State(state): State<Arc<AppState>>,
    Query(flash): Query<FlashQuery>,
    axum::Extension(csrf): axum::Extension<crate::csrf::CsrfToken>,
) -> Result<GoogleSyncSettingsTemplate, Html<String>> {
    let repo = match &state.tenant_config {
        Some(r) => r.clone(),
        None => return Err(no_tenant_config_html()),
    };
    let record = repo
        .get_google_sync_config()
        .await
        .map_err(|e| Html(format!("<h1>DB error: {e}</h1>")))?;
    let has_row = record.is_some();
    let r = record.unwrap_or_default();
    Ok(GoogleSyncSettingsTemplate {
        nav: crate::nav::Nav::new(&state.config, "google_sync"),
        source: source_label(has_row),
        flash: flash.message(),
        enabled: r.enabled,
        workspace_domain: r.workspace_domain.unwrap_or_default(),
        admin_email: r.admin_email.unwrap_or_default(),
        service_account_key_set: r.service_account_key.is_some(),
        provision_users: r.provision_users,
        manage_ous: r.manage_ous,
        suspend_inactive: r.suspend_inactive,
        sync_schedule: r.sync_schedule.unwrap_or_default(),
        csrf_token: csrf.0,
    })
}

pub async fn google_sync_settings_submit(
    State(state): State<Arc<AppState>>,
    multipart: Multipart,
) -> Result<Redirect, Html<String>> {
    let repo = match &state.tenant_config {
        Some(r) => r.clone(),
        None => return Err(no_tenant_config_html()),
    };
    // The body before the stored row: read the row right before the write,
    // so "keep" keeps a key saved meanwhile rather than an older one.
    let parts = match read_multipart_parts(multipart).await {
        Ok(p) => p,
        Err(e) => {
            return Ok(Redirect::to(&format!(
                "/google-sync/settings?err={}",
                urlencoding::encode(&e)
            )))
        }
    };
    let existing = repo
        .get_google_sync_config()
        .await
        .map_err(|e| Html(format!("<h1>DB error: {e}</h1>")))?
        .unwrap_or_default();

    let service_account_key = upload_or_keep(
        parts.file_bytes("service_account_key_file"),
        parts.text_or_empty("clear_service_account_key") == "true",
        existing.service_account_key,
    );

    let record = GoogleSyncConfigRecord {
        enabled: parts.text_or_empty("enabled") == "true",
        workspace_domain: opt_string(parts.text_or_empty("workspace_domain")),
        admin_email: opt_string(parts.text_or_empty("admin_email")),
        service_account_key,
        provision_users: parts.text_or_empty("provision_users") == "true",
        manage_ous: parts.text_or_empty("manage_ous") == "true",
        suspend_inactive: parts.text_or_empty("suspend_inactive") == "true",
        sync_schedule: opt_string(parts.text_or_empty("sync_schedule")),
        updated_at: None,
        updated_by: None,
    };

    match repo.put_google_sync_config(record, ADMIN_ACTOR).await {
        Ok(_) => {
            state.notify_tenant_config_changed();
            Ok(Redirect::to("/google-sync/settings?ok=1"))
        }
        Err(e) => Ok(Redirect::to(&format!(
            "/google-sync/settings?err={}",
            urlencoding::encode(&e.to_string())
        ))),
    }
}

// ===========================================================================
// Identity / IDP settings
// ===========================================================================

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "identity_settings.html")]
pub struct IdentitySettingsTemplate {
    pub nav: crate::nav::Nav,
    pub source: &'static str,
    pub flash: String,
    pub enabled: bool,
    pub qr_badge_login: bool,
    pub picture_passwords: bool,
    pub session_timeout_minutes: i32,
    pub default_password_pattern: String,
    pub default_password_roles: String,
    pub saml_cert_set: bool,
    pub saml_signing_key_set: bool,
    pub csrf_token: String,
}

pub async fn identity_settings_form(
    State(state): State<Arc<AppState>>,
    Query(flash): Query<FlashQuery>,
    axum::Extension(csrf): axum::Extension<crate::csrf::CsrfToken>,
) -> Result<IdentitySettingsTemplate, Html<String>> {
    let repo = match &state.tenant_config {
        Some(r) => r.clone(),
        None => return Err(no_tenant_config_html()),
    };
    let record = repo
        .get_idp_config()
        .await
        .map_err(|e| Html(format!("<h1>DB error: {e}</h1>")))?;
    let has_row = record.is_some();
    let r = record.unwrap_or_default();
    Ok(IdentitySettingsTemplate {
        nav: crate::nav::Nav::new(&state.config, "identity"),
        source: source_label(has_row),
        flash: flash.message(),
        enabled: r.enabled,
        qr_badge_login: r.qr_badge_login,
        picture_passwords: r.picture_passwords,
        session_timeout_minutes: r.session_timeout_minutes.unwrap_or(60),
        default_password_pattern: r.default_password_pattern.unwrap_or_default(),
        default_password_roles: r
            .default_password_roles
            .as_ref()
            .map(|v| v.to_string())
            .unwrap_or_default(),
        saml_cert_set: r.saml_cert.is_some(),
        saml_signing_key_set: r.saml_signing_key.is_some(),
        csrf_token: csrf.0,
    })
}

pub async fn identity_settings_submit(
    State(state): State<Arc<AppState>>,
    multipart: Multipart,
) -> Result<Redirect, Html<String>> {
    let repo = match &state.tenant_config {
        Some(r) => r.clone(),
        None => return Err(no_tenant_config_html()),
    };
    let parts = match read_multipart_parts(multipart).await {
        Ok(p) => p,
        Err(e) => {
            return Ok(Redirect::to(&format!(
                "/identity/settings?err={}",
                urlencoding::encode(&e)
            )))
        }
    };
    let existing = repo
        .get_idp_config()
        .await
        .map_err(|e| Html(format!("<h1>DB error: {e}</h1>")))?
        .unwrap_or_default();

    let saml_cert = upload_or_keep(
        parts.file_bytes("saml_cert_file"),
        parts.text_or_empty("clear_saml_cert") == "true",
        existing.saml_cert,
    );
    let saml_signing_key = upload_or_keep(
        parts.file_bytes("saml_signing_key_file"),
        parts.text_or_empty("clear_saml_signing_key") == "true",
        existing.saml_signing_key,
    );

    let session_timeout_minutes = parts
        .text_or_empty("session_timeout_minutes")
        .parse::<i32>()
        .ok();

    let default_password_roles = match parse_or_redirect(
        "default_password_roles",
        &parts.text_or_empty("default_password_roles"),
        "/identity/settings",
    ) {
        Ok(v) => v,
        Err(redirect) => return Ok(redirect),
    };

    let record = IdpConfigRecord {
        enabled: parts.text_or_empty("enabled") == "true",
        qr_badge_login: parts.text_or_empty("qr_badge_login") == "true",
        picture_passwords: parts.text_or_empty("picture_passwords") == "true",
        session_timeout_minutes,
        default_password_pattern: opt_string(parts.text_or_empty("default_password_pattern")),
        default_password_roles,
        saml_cert,
        saml_signing_key,
        updated_at: None,
        updated_by: None,
    };

    match repo.put_idp_config(record, ADMIN_ACTOR).await {
        Ok(_) => {
            state.notify_tenant_config_changed();
            Ok(Redirect::to("/identity/settings?ok=1"))
        }
        Err(e) => Ok(Redirect::to(&format!(
            "/identity/settings?err={}",
            urlencoding::encode(&e.to_string())
        ))),
    }
}

/// File-upload variant of `secret_field_bytes`: `clear` wins, then a
/// non-empty upload, then the previously stored value. Every key-bearing form
/// (these settings pages and the Google connect page) resolves through this
/// one rule; `formal/tla/FirstRunConnect.tla` holds it as `KeyResolution`.
pub(crate) fn upload_or_keep(
    uploaded: Option<Vec<u8>>,
    clear: bool,
    previous: Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    if clear {
        return None;
    }
    if let Some(b) = uploaded {
        if !b.is_empty() {
            return Some(b);
        }
    }
    previous
}

// ===========================================================================
// AD Sync landing + settings
// ===========================================================================

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "ad_sync.html")]
pub struct AdSyncLandingTemplate {
    pub nav: crate::nav::Nav,
    pub source: &'static str,
    pub configured: bool,
    pub enabled: bool,
    pub host: String,
    pub base_dn: String,
    pub csrf_token: String,
}

pub async fn ad_sync_landing(
    State(state): State<Arc<AppState>>,
    axum::Extension(csrf): axum::Extension<crate::csrf::CsrfToken>,
) -> Result<AdSyncLandingTemplate, Html<String>> {
    let repo = match &state.tenant_config {
        Some(r) => r.clone(),
        None => return Err(no_tenant_config_html()),
    };
    let record = repo
        .get_ad_sync_config()
        .await
        .map_err(|e| Html(format!("<h1>DB error: {e}</h1>")))?;
    let has_row = record.is_some();
    let r = record.unwrap_or_default();
    Ok(AdSyncLandingTemplate {
        nav: crate::nav::Nav::new(&state.config, "ad_sync"),
        source: source_label(has_row),
        configured: has_row,
        enabled: r.enabled,
        host: r.host.unwrap_or_default(),
        base_dn: r.base_dn.unwrap_or_default(),
        csrf_token: csrf.0,
    })
}

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "ad_sync_settings.html")]
pub struct AdSyncSettingsTemplate {
    pub nav: crate::nav::Nav,
    pub source: &'static str,
    pub flash: String,
    pub enabled: bool,
    pub host: String,
    pub port: i32,
    pub bind_dn: String,
    pub bind_password_set: bool,
    pub base_dn: String,
    pub user_filter: String,
    pub use_tls: bool,
    pub tls_ca_cert_set: bool,
    pub sync_schedule: String,
    pub ou_mapping: String,
    pub groups: String,
    pub csrf_token: String,
}

pub async fn ad_sync_settings_form(
    State(state): State<Arc<AppState>>,
    Query(flash): Query<FlashQuery>,
    axum::Extension(csrf): axum::Extension<crate::csrf::CsrfToken>,
) -> Result<AdSyncSettingsTemplate, Html<String>> {
    let repo = match &state.tenant_config {
        Some(r) => r.clone(),
        None => return Err(no_tenant_config_html()),
    };
    let record = repo
        .get_ad_sync_config()
        .await
        .map_err(|e| Html(format!("<h1>DB error: {e}</h1>")))?;
    let has_row = record.is_some();
    let r = record.unwrap_or_default();
    Ok(AdSyncSettingsTemplate {
        nav: crate::nav::Nav::new(&state.config, "ad_sync"),
        source: source_label(has_row),
        flash: flash.message(),
        enabled: r.enabled,
        host: r.host.unwrap_or_default(),
        port: r.port.unwrap_or(636),
        bind_dn: r.bind_dn.unwrap_or_default(),
        bind_password_set: r.bind_password.is_some(),
        base_dn: r.base_dn.unwrap_or_default(),
        user_filter: r.user_filter.unwrap_or_default(),
        use_tls: r.use_tls,
        tls_ca_cert_set: r.tls_ca_cert.is_some(),
        sync_schedule: r.sync_schedule.unwrap_or_default(),
        ou_mapping: r
            .ou_mapping
            .as_ref()
            .map(|v| v.to_string())
            .unwrap_or_default(),
        groups: r.groups.as_ref().map(|v| v.to_string()).unwrap_or_default(),
        csrf_token: csrf.0,
    })
}

pub async fn ad_sync_settings_submit(
    State(state): State<Arc<AppState>>,
    multipart: Multipart,
) -> Result<Redirect, Html<String>> {
    let repo = match &state.tenant_config {
        Some(r) => r.clone(),
        None => return Err(no_tenant_config_html()),
    };
    let parts = match read_multipart_parts(multipart).await {
        Ok(p) => p,
        Err(e) => {
            return Ok(Redirect::to(&format!(
                "/ad-sync/settings?err={}",
                urlencoding::encode(&e)
            )))
        }
    };
    let existing = repo
        .get_ad_sync_config()
        .await
        .map_err(|e| Html(format!("<h1>DB error: {e}</h1>")))?
        .unwrap_or_default();

    let bind_password = {
        let new_pw = parts.text_or_empty("bind_password");
        let clear = parts.text_or_empty("clear_bind_password") == "true";
        secret_field_bytes(&new_pw, clear, existing.bind_password)
    };
    let tls_ca_cert = upload_or_keep(
        parts.file_bytes("tls_ca_cert_file"),
        parts.text_or_empty("clear_tls_ca_cert") == "true",
        existing.tls_ca_cert,
    );

    let ou_mapping = match parse_or_redirect(
        "ou_mapping",
        &parts.text_or_empty("ou_mapping"),
        "/ad-sync/settings",
    ) {
        Ok(v) => v,
        Err(redirect) => return Ok(redirect),
    };
    let groups = match parse_or_redirect(
        "groups",
        &parts.text_or_empty("groups"),
        "/ad-sync/settings",
    ) {
        Ok(v) => v,
        Err(redirect) => return Ok(redirect),
    };

    // Be forgiving when the operator pastes a full LDAP URI into the Host
    // field instead of just the hostname (it's what the OSS TOML uses, and
    // the import-toml path stores it). When the raw input contains a scheme
    // or a `host:port` colon, parse it through `parse_ldap_uri` and let it
    // override the separate port/use_tls form fields. Plain hostnames
    // (no `:` and no `://`) fall through to the explicit form values.
    let raw_host = parts.text_or_empty("host");
    let raw_port = parts.text_or_empty("port");
    let raw_use_tls = parts.text_or_empty("use_tls") == "true";
    let host_looks_like_uri = raw_host.contains("://") || raw_host.contains(':');
    let (host, port, use_tls) = if host_looks_like_uri {
        match chalk_core::ldap::parse_ldap_uri(&raw_host) {
            Some((tls, h, p)) => (Some(h), p.map(i32::from), tls),
            None => (
                opt_string(raw_host),
                raw_port.parse::<i32>().ok(),
                raw_use_tls,
            ),
        }
    } else {
        (
            opt_string(raw_host),
            raw_port.parse::<i32>().ok(),
            raw_use_tls,
        )
    };

    let record = AdSyncConfigRecord {
        enabled: parts.text_or_empty("enabled") == "true",
        host,
        port,
        bind_dn: opt_string(parts.text_or_empty("bind_dn")),
        bind_password,
        base_dn: opt_string(parts.text_or_empty("base_dn")),
        user_filter: opt_string(parts.text_or_empty("user_filter")),
        use_tls,
        tls_ca_cert,
        sync_schedule: opt_string(parts.text_or_empty("sync_schedule")),
        ou_mapping,
        groups,
        updated_at: None,
        updated_by: None,
    };

    match repo.put_ad_sync_config(record, ADMIN_ACTOR).await {
        Ok(_) => {
            state.notify_tenant_config_changed();
            Ok(Redirect::to("/ad-sync/settings?ok=1"))
        }
        Err(e) => Ok(Redirect::to(&format!(
            "/ad-sync/settings?err={}",
            urlencoding::encode(&e.to_string())
        ))),
    }
}

/// Empty input → `None`; otherwise parse as JSON and surface the error so the
/// handler can redirect with `?err=`. Silently swallowing parse failures and
/// returning `None` would wipe a previously-saved value when the operator
/// makes a typo, with no UI feedback.
fn parse_json_field(s: &str) -> Result<Option<serde_json::Value>, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    serde_json::from_str(trimmed)
        .map(Some)
        .map_err(|e| e.to_string())
}

/// Parse a JSON form field for a settings submit handler. On parse failure,
/// log the detail server-side and return an `Err(Redirect)` carrying a
/// generic user-facing message — serde_json error strings can echo input
/// fragments, and the redirect URL ends up in access logs and browser
/// history. Callers `?`-propagate the redirect to abort the handler.
fn parse_or_redirect(
    field: &'static str,
    raw: &str,
    redirect_base: &'static str,
) -> Result<Option<serde_json::Value>, Redirect> {
    parse_json_field(raw).map_err(|detail| {
        tracing::warn!(
            field, detail = %detail,
            "settings form: invalid JSON, aborting save"
        );
        Redirect::to(&format!(
            "{redirect_base}?err={}",
            urlencoding::encode(&format!("{field}: invalid JSON"))
        ))
    })
}

// ===========================================================================
// Multipart helpers
// ===========================================================================

/// Decoded multipart submission. Text fields are stored as strings; file
/// fields are stored as raw bytes keyed by their form name.
#[derive(Default)]
pub(crate) struct MultipartParts {
    fields: std::collections::HashMap<String, String>,
    files: std::collections::HashMap<String, Vec<u8>>,
}

impl MultipartParts {
    pub(crate) fn text_or_empty(&self, name: &str) -> String {
        self.fields.get(name).cloned().unwrap_or_default()
    }

    pub(crate) fn file_bytes(&self, name: &str) -> Option<Vec<u8>> {
        self.files.get(name).cloned().filter(|b| !b.is_empty())
    }
}

pub(crate) async fn read_multipart_parts(
    mut multipart: Multipart,
) -> Result<MultipartParts, String> {
    let mut out = MultipartParts::default();
    loop {
        match multipart.next_field().await {
            Ok(Some(field)) => {
                let name = match field.name() {
                    Some(n) => n.to_string(),
                    None => continue,
                };
                let has_filename = field.file_name().is_some();
                if has_filename {
                    let bytes = field
                        .bytes()
                        .await
                        .map_err(|e| format!("upload read failed: {e}"))?;
                    out.files.insert(name, bytes.to_vec());
                } else {
                    let text = field
                        .text()
                        .await
                        .map_err(|e| format!("field read failed: {e}"))?;
                    out.fields.insert(name, text);
                }
            }
            Ok(None) => break,
            Err(e) => return Err(format!("multipart error: {e}")),
        }
    }
    Ok(out)
}

// ===========================================================================
// Tests
// ===========================================================================

// ---------------------------------------------------------------------------
// AD sync — run history, per-user state, manual trigger
//
// Deliberate parity with the Google sync pages: an operator who has used one
// console should not have to relearn the other. Same table shapes, same
// htmx trigger, same "recent history" panel on the landing page.
// ---------------------------------------------------------------------------

use chalk_core::models::ad_sync::{AdSyncRun, AdSyncRunStatus, AdSyncStatus, AdSyncUserState};

/// One AD sync run, pre-formatted for its history row.
pub struct AdSyncRunView {
    pub id_short: String,
    pub status_label: &'static str,
    pub status_class: &'static str,
    pub started_at: String,
    pub users_created: i64,
    pub users_updated: i64,
    pub users_disabled: i64,
    pub users_skipped: i64,
    pub groups: i64,
    pub errors: i64,
    pub dry_run: bool,
    pub error_details: String,
}

impl AdSyncRunView {
    fn from_model(run: &AdSyncRun) -> Self {
        let (status_label, status_class) = match run.status {
            AdSyncRunStatus::Running => ("Running", "pending"),
            AdSyncRunStatus::Completed => ("Completed", "synced"),
            AdSyncRunStatus::Failed => ("Failed", "error"),
        };
        Self {
            id_short: run.id.chars().take(8).collect(),
            status_label,
            status_class,
            started_at: run.started_at.format("%Y-%m-%d %H:%M").to_string(),
            users_created: run.users_created,
            users_updated: run.users_updated,
            users_disabled: run.users_disabled,
            users_skipped: run.users_skipped,
            groups: run.groups_created + run.groups_updated,
            errors: run.errors,
            dry_run: run.dry_run,
            error_details: run.error_details.clone().unwrap_or_default(),
        }
    }
}

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "ad_sync_history.html")]
pub struct AdSyncHistoryTemplate {
    pub runs: Vec<AdSyncRunView>,
}

/// `GET /ad-sync/history` — the last 20 runs, newest first. Served as a
/// fragment so the landing page can embed it, exactly like Google's.
pub async fn ad_sync_history(State(state): State<Arc<AppState>>) -> AdSyncHistoryTemplate {
    let runs = state
        .repo
        .list_ad_sync_runs(20)
        .await
        .unwrap_or_default()
        .iter()
        .map(AdSyncRunView::from_model)
        .collect();
    AdSyncHistoryTemplate { runs }
}

/// One user's AD provisioning state, pre-formatted.
pub struct AdSyncUserView {
    pub user_sourced_id: String,
    pub sam_account_name: String,
    pub upn: String,
    pub ou: String,
    pub status_label: &'static str,
    pub status_class: &'static str,
    pub last_synced: String,
}

impl AdSyncUserView {
    fn from_model(st: &AdSyncUserState) -> Self {
        let (status_label, status_class) = match st.sync_status {
            AdSyncStatus::Pending => ("Pending", "pending"),
            AdSyncStatus::Synced => ("Synced", "synced"),
            AdSyncStatus::Error => ("Error", "error"),
            AdSyncStatus::Disabled => ("Disabled", "suspended"),
        };
        Self {
            user_sourced_id: st.user_sourced_id.clone(),
            sam_account_name: st.ad_sam_account_name.clone(),
            upn: st.ad_upn.clone().unwrap_or_default(),
            ou: st.ad_ou.clone(),
            status_label,
            status_class,
            last_synced: st
                .last_synced_at
                .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_else(|| "—".to_string()),
        }
    }
}

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "ad_sync_users.html")]
pub struct AdSyncUsersTemplate {
    pub nav: crate::nav::Nav,
    pub users: Vec<AdSyncUserView>,
}

/// `GET /ad-sync/users` — every user the AD sync tracks and where it left
/// them.
pub async fn ad_sync_users(State(state): State<Arc<AppState>>) -> AdSyncUsersTemplate {
    let users = state
        .repo
        .list_ad_sync_states()
        .await
        .unwrap_or_default()
        .iter()
        .map(AdSyncUserView::from_model)
        .collect();
    AdSyncUsersTemplate {
        nav: crate::nav::Nav::new(&state.config, "ad_sync"),
        users,
    }
}

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "sync/result.html")]
pub struct AdSyncResultTemplate {
    pub message: String,
}

/// `POST /ad-sync/trigger` — run the AD sync in the background, like the
/// Google trigger.
///
/// The engine records its own `ad_sync_runs` row once it starts; the failure
/// mode that would otherwise vanish is "the engine never started" (bad bind
/// credentials, unreachable host), so exactly that case writes a Failed row
/// here — the Google dashboard's lesson, applied without double-counting the
/// runs the engine does record.
pub async fn ad_sync_trigger(State(state): State<Arc<AppState>>) -> AdSyncResultTemplate {
    if !state.config.ad_sync.enabled {
        return AdSyncResultTemplate {
            message: "AD sync is not enabled in configuration.".to_string(),
        };
    }
    // One at a time, like the SIS and Google buttons: two clicks used to
    // start two engines binding and writing the same directory at once.
    // The guard moves into the task and is released however it ends.
    let Some(guard) = crate::SyncInFlight::claim(&state.ad_sync_in_flight) else {
        return AdSyncResultTemplate {
            message: "An AD sync is already running. Refresh the history below to follow it."
                .to_string(),
        };
    };
    let repo = state.repo.clone();
    let config = state.config.clone();
    tokio::spawn(async move {
        let _guard = guard;
        run_ad_sync_from_console(repo, &config).await;
    });
    AdSyncResultTemplate {
        message: "AD sync started in the background. Refresh the history below to follow it."
            .to_string(),
    }
}

/// The background half of [`ad_sync_trigger`]: run the sync and, when it
/// fails before the engine recorded anything, leave a Failed row so the
/// history shows why. The engine's refusal because another run (the cron
/// loop, the CLI, another replica) holds the claim is not a failure: no run
/// happened, so none is recorded — that used to add a spurious Failed row
/// beside the run that was in fact going fine.
pub(crate) async fn run_ad_sync_from_console(
    repo: Arc<dyn chalk_core::db::repository::ChalkRepository>,
    config: &chalk_core::config::ChalkConfig,
) {
    tracing::info!("Background AD sync started");
    match crate::run_ad_sync_for_tenant(repo.clone(), config).await {
        Ok(()) => tracing::info!("Background AD sync finished"),
        Err(e) if crate::is_concurrent_run_refusal(&e) => {
            tracing::info!("AD sync not started: {e}");
        }
        Err(e) => {
            tracing::error!("Background AD sync failed before the engine ran: {e}");
            if let Ok(run) = repo.create_ad_sync_run(false).await {
                let _ = repo
                    .update_ad_sync_run(
                        &run.id,
                        AdSyncRunStatus::Failed,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        1,
                        Some(&e.to_string()),
                    )
                    .await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chalk_core::db::repository::TenantConfigRepo;
    use chalk_core::db::sqlite::SqliteRepository;
    use chalk_core::db::DatabasePool;

    async fn make_repo() -> Arc<dyn TenantConfigRepo> {
        let pool = DatabasePool::new_sqlite_memory().await.unwrap();
        match pool {
            DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
            DatabasePool::Postgres(_) => unreachable!(),
        }
    }

    async fn full_state() -> Arc<AppState> {
        let pool = DatabasePool::new_sqlite_memory().await.unwrap();
        let repo = match pool {
            DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
            DatabasePool::Postgres(_) => unreachable!(),
        };
        let chalk_repo: Arc<dyn chalk_core::db::repository::ChalkRepository> = repo.clone();
        let tenant: Arc<dyn TenantConfigRepo> = repo;
        Arc::new(
            AppState::new(
                chalk_repo,
                chalk_core::config::ChalkConfig::generate_default(),
            )
            .with_tenant_config(tenant),
        )
    }

    async fn body_of(res: axum::response::Response) -> String {
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8_lossy(&bytes).to_string()
    }

    /// The AD landing page carries the same operator affordances as the
    /// Google one: a manual trigger, the synced-users link, and the embedded
    /// history panel.
    #[tokio::test]
    async fn a_ad_landing_has_google_parity_affordances() {
        use tower::ServiceExt;
        let state = full_state().await;
        let res = crate::router(state)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/ad-sync")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), axum::http::StatusCode::OK);
        let html = body_of(res).await;
        assert!(html.contains("Trigger Manual Sync"));
        assert!(html.contains("/ad-sync/users"));
        assert!(html.contains("/ad-sync/history"));
    }

    /// History renders what the engine recorded, with the failure's detail
    /// preserved; the users page renders the per-user state list.
    #[tokio::test]
    async fn a_ad_history_and_users_render_recorded_state() {
        use chalk_core::models::ad_sync::{AdSyncRunStatus, AdSyncStatus, AdSyncUserState};
        use tower::ServiceExt;
        let state = full_state().await;

        let run = state.repo.create_ad_sync_run(false).await.unwrap();
        state
            .repo
            .update_ad_sync_run(
                &run.id,
                AdSyncRunStatus::Failed,
                3,
                2,
                1,
                0,
                4,
                5,
                1,
                Some("bind refused"),
            )
            .await
            .unwrap();
        state
            .repo
            .upsert_ad_sync_state(&AdSyncUserState {
                user_sourced_id: "u-1".into(),
                ad_dn: "CN=Maya Chen,OU=Students,DC=district,DC=org".into(),
                ad_sam_account_name: "maya.chen".into(),
                ad_upn: Some("maya.chen@district.org".into()),
                ad_ou: "OU=Students".into(),
                field_hash: "h".into(),
                sync_status: AdSyncStatus::Synced,
                initial_password: None,
                last_synced_at: Some(chrono::Utc::now()),
                created_at: chrono::Utc::now(),
                updated_at: chrono::Utc::now(),
            })
            .await
            .unwrap();

        let res = crate::router(state.clone())
            .oneshot(
                axum::http::Request::builder()
                    .uri("/ad-sync/history")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let html = body_of(res).await;
        assert!(html.contains("Failed"));
        assert!(html.contains("bind refused"));
        assert!(html.contains(">9<"), "groups = created 4 + updated 5");

        let res = crate::router(state)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/ad-sync/users")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let html = body_of(res).await;
        assert!(html.contains("maya.chen@district.org"));
        assert!(html.contains("OU=Students"));
        assert!(html.contains("Synced"));
    }

    /// Triggering while AD sync is disabled refuses in words, not a spawn.
    #[tokio::test]
    async fn a_ad_trigger_refuses_when_disabled() {
        use tower::ServiceExt;
        let state = full_state().await;
        let token = crate::csrf::generate_csrf_token();
        let res = crate::router(state)
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/ad-sync/trigger")
                    .header("cookie", format!("chalk_csrf={token}"))
                    .header("x-csrf-token", &token)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let html = body_of(res).await;
        assert!(html.contains("not enabled"));
    }

    #[test]
    fn source_label_db_when_row_present() {
        assert_eq!(source_label(true), "database");
        assert_eq!(source_label(false), "defaults");
    }

    #[test]
    fn opt_string_trims_and_filters_empty() {
        assert_eq!(opt_string("".into()), None);
        assert_eq!(opt_string("   ".into()), None);
        assert_eq!(opt_string(" abc ".into()), Some("abc".to_string()));
    }

    #[test]
    fn secret_field_clear_returns_none() {
        let prev = Some(b"old".to_vec());
        assert_eq!(secret_field_bytes("ignored", true, prev), None);
    }

    #[test]
    fn secret_field_empty_keeps_previous() {
        let prev = Some(b"old".to_vec());
        assert_eq!(
            secret_field_bytes("", false, prev.clone()),
            Some(b"old".to_vec())
        );
    }

    #[test]
    fn secret_field_new_value_overrides() {
        let prev = Some(b"old".to_vec());
        assert_eq!(
            secret_field_bytes("new", false, prev),
            Some(b"new".to_vec())
        );
    }

    #[test]
    fn upload_or_keep_priority_order() {
        // clear wins
        assert_eq!(
            upload_or_keep(Some(b"u".to_vec()), true, Some(b"p".to_vec())),
            None
        );
        // uploaded wins over previous
        assert_eq!(
            upload_or_keep(Some(b"u".to_vec()), false, Some(b"p".to_vec())),
            Some(b"u".to_vec())
        );
        // empty upload falls through to previous
        assert_eq!(
            upload_or_keep(Some(vec![]), false, Some(b"p".to_vec())),
            Some(b"p".to_vec())
        );
        // nothing supplied => previous
        assert_eq!(
            upload_or_keep(None, false, Some(b"p".to_vec())),
            Some(b"p".to_vec())
        );
    }

    /// The three-way rule every key-bearing form uses, against the spec.
    #[test]
    fn conforms_to_tla_first_run_connect_key_resolution() {
        let spec = chalk_formal::Spec::load("FirstRunConnect");
        let previous = Some(b"previous".to_vec());
        let new = Some(b"new".to_vec());
        spec.assert_mapping(
            "KeyResolution",
            ["clear", "upload", "blank"],
            |c| *c,
            |c| {
                let (uploaded, clear) = match *c {
                    "clear" => (new.clone(), true),
                    "upload" => (new.clone(), false),
                    _ => (None, false),
                };
                match upload_or_keep(uploaded, clear, previous.clone()) {
                    None => "none",
                    Some(v) if v == b"new" => "new",
                    Some(_) => "previous",
                }
            },
        );
        // The text-field twin agrees: blank keeps, a value replaces, clear
        // removes — and clear wins over a value.
        assert_eq!(secret_field_bytes("  ", false, previous.clone()), previous);
        assert_eq!(secret_field_bytes("new", true, previous.clone()), None);
    }

    #[test]
    fn parse_optional_json_handles_object_and_garbage() {
        assert_eq!(parse_json_field("").unwrap(), None);
        assert_eq!(parse_json_field("   ").unwrap(), None);
        assert!(parse_json_field("{\"k\":1}").unwrap().is_some());
        assert!(parse_json_field("not json").is_err());
    }

    #[test]
    fn flash_message_renders() {
        let f = FlashQuery {
            ok: Some("1".into()),
            err: None,
        };
        assert!(f.message().contains("saved"));
        let f = FlashQuery {
            ok: None,
            err: Some("boom".into()),
        };
        assert!(f.message().contains("boom"));
        let f = FlashQuery {
            ok: None,
            err: None,
        };
        assert!(f.message().is_empty());
    }

    #[tokio::test]
    async fn sis_put_then_get_round_trip() {
        let repo = make_repo().await;
        let rec = SisConfigRecord {
            enabled: true,
            provider: Some("powerschool".into()),
            powerschool_client_id: Some("abc".into()),
            powerschool_client_secret: Some(b"sek".to_vec()),
            ..Default::default()
        };
        repo.put_sis_config(rec.clone(), "actor").await.unwrap();
        let got = repo.get_sis_config().await.unwrap().unwrap();
        assert!(got.enabled);
        assert_eq!(got.provider.as_deref(), Some("powerschool"));
        assert_eq!(got.powerschool_client_id.as_deref(), Some("abc"));
        assert_eq!(got.powerschool_client_secret.as_deref(), Some(&b"sek"[..]));
    }

    #[tokio::test]
    async fn submit_without_new_secret_preserves_existing() {
        // Simulate the handler's resolution path: previous secret is in the
        // repo, the form supplied an empty string + no clear flag.
        let repo = make_repo().await;
        repo.put_sis_config(
            SisConfigRecord {
                enabled: true,
                powerschool_client_secret: Some(b"old".to_vec()),
                ..Default::default()
            },
            "actor",
        )
        .await
        .unwrap();
        let existing = repo.get_sis_config().await.unwrap().unwrap();
        let resolved = secret_field_bytes("", false, existing.powerschool_client_secret);
        assert_eq!(resolved.as_deref(), Some(&b"old"[..]));
    }

    #[tokio::test]
    async fn google_put_get_with_service_account_key() {
        let repo = make_repo().await;
        let rec = GoogleSyncConfigRecord {
            enabled: true,
            workspace_domain: Some("example.com".into()),
            service_account_key: Some(b"{\"type\":\"service_account\"}".to_vec()),
            provision_users: true,
            ..Default::default()
        };
        repo.put_google_sync_config(rec.clone(), "actor")
            .await
            .unwrap();
        let got = repo.get_google_sync_config().await.unwrap().unwrap();
        assert!(got.enabled);
        assert_eq!(got.workspace_domain.as_deref(), Some("example.com"));
        assert!(got.service_account_key.is_some());
    }

    #[tokio::test]
    async fn idp_round_trip_with_saml_blobs() {
        let repo = make_repo().await;
        let rec = IdpConfigRecord {
            enabled: true,
            qr_badge_login: true,
            session_timeout_minutes: Some(120),
            saml_cert: Some(b"-----BEGIN CERTIFICATE-----".to_vec()),
            saml_signing_key: Some(b"-----BEGIN PRIVATE KEY-----".to_vec()),
            ..Default::default()
        };
        repo.put_idp_config(rec, "actor").await.unwrap();
        let got = repo.get_idp_config().await.unwrap().unwrap();
        assert!(got.qr_badge_login);
        assert_eq!(got.session_timeout_minutes, Some(120));
        assert!(got.saml_cert.is_some());
        assert!(got.saml_signing_key.is_some());
    }

    #[tokio::test]
    async fn ad_round_trip() {
        let repo = make_repo().await;
        let rec = AdSyncConfigRecord {
            enabled: true,
            host: Some("ldap.example.com".into()),
            port: Some(636),
            base_dn: Some("dc=example,dc=com".into()),
            bind_password: Some(b"pw".to_vec()),
            use_tls: true,
            ..Default::default()
        };
        repo.put_ad_sync_config(rec, "actor").await.unwrap();
        let got = repo.get_ad_sync_config().await.unwrap().unwrap();
        assert!(got.use_tls);
        assert_eq!(got.host.as_deref(), Some("ldap.example.com"));
        assert_eq!(got.bind_password.as_deref(), Some(&b"pw"[..]));
    }

    #[tokio::test]
    async fn empty_db_landing_marks_unconfigured() {
        let repo = make_repo().await;
        assert!(repo.get_ad_sync_config().await.unwrap().is_none());
        assert!(repo.get_sis_config().await.unwrap().is_none());
        assert!(repo.get_google_sync_config().await.unwrap().is_none());
        assert!(repo.get_idp_config().await.unwrap().is_none());
    }
}
