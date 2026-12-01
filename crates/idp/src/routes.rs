//! Axum routes for the IDP.
//!
//! The login protocol (formal/tla/IdpPortalSession.tla): a switched-off
//! method is refused; the per-username throttle reserves an attempt; the
//! credential is checked, then the account's eligibility; every attempt is
//! written to the auth log; a success creates a portal session with the
//! configured lifetime and continues to the SAML partner, the local page the
//! login was started from, or the legacy Google fallback.

use std::sync::Arc;

use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::{header::SET_COOKIE, HeaderMap},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Form, Router,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use chalk_core::config::{ChalkConfig, IdpConfig};
use chalk_core::cookies::{set_cookie, CookieAttrs, SameSite};
use chalk_core::db::repository::ChalkRepository;
use chalk_core::http::extract_client_ip;
use chalk_core::models::idp::{AuthLogEntry, AuthMethod};
use chalk_core::models::sso::SsoPartner;
use chalk_core::models::user::User;
use chrono::Utc;
use serde::Deserialize;

use crate::auth::LoginThrottle;
use crate::compat_common::{escape_html, portal_session_user, user_may_use_partner, PORTAL_COOKIE};

/// Shared state for IDP routes.
pub struct IdpState {
    pub repo: Arc<dyn ChalkRepository>,
    pub config: ChalkConfig,
    pub partners: Vec<SsoPartner>,
    pub signing_key: Option<Vec<u8>>,
    pub signing_cert: Option<String>,
    /// Brute-force throttle for password and picture logins.
    pub throttle: LoginThrottle,
}

impl IdpState {
    /// Construct a new `IdpState` from its dependencies.
    pub fn new(
        repo: Arc<dyn ChalkRepository>,
        config: ChalkConfig,
        partners: Vec<SsoPartner>,
        signing_key: Option<Vec<u8>>,
        signing_cert: Option<String>,
    ) -> Self {
        Self {
            repo,
            config,
            partners,
            signing_key,
            signing_cert,
            throttle: LoginThrottle::new(),
        }
    }

    fn public_url(&self) -> &str {
        self.config
            .chalk
            .public_url
            .as_deref()
            .unwrap_or("https://chalk.local")
    }
}

/// Build the IDP Axum router.
///
/// There are deliberately no badge-management routes here. `/badges/...`
/// used to be served from this router with no authentication at all: anyone
/// who could reach `/idp` could mint a QR badge for any user (teachers and
/// administrators included) and sign in as them, or list a user's badge
/// tokens outright. Badges are managed from the console (`/identity/badges`,
/// behind admin auth) and, for their own students, by teachers in the portal.
/// Where `chalk serve` mounts [`router`].
pub const IDP_MOUNT: &str = "/idp";

/// The SP-initiated SSO endpoint, relative to [`router`]. It is the one place
/// a SAMLRequest is read, and the metadata advertises exactly this URL.
const SAML_SSO_ROUTE: &str = "/saml/sso";

/// The absolute SSO URL the metadata publishes for every binding it lists.
///
/// The metadata used to advertise `/idp/login`, which never reads a
/// SAMLRequest: an SP configured from the metadata sent its AuthnRequests
/// there, they were silently dropped, and the user landed on a bare login
/// page that could not answer the SP.
fn saml_sso_url(public_url: &str) -> String {
    format!("{public_url}{IDP_MOUNT}{SAML_SSO_ROUTE}")
}

pub fn router(state: Arc<IdpState>) -> Router {
    Router::new()
        .route("/saml/metadata", get(saml_metadata))
        .route(SAML_SSO_ROUTE, get(saml_sso).post(saml_sso_post))
        .route("/saml/initiate/{partner_id}", post(saml_initiate))
        .route("/login", get(login_page))
        .route("/login/password", post(login_password))
        .route("/login/qr", post(login_qr))
        .route("/login/qr-scan", get(login_qr_page))
        .route("/login/picture", post(login_picture))
        .route("/login/picture-select", get(login_picture_page))
        .with_state(state)
}

// -- Login rules ----------------------------------------------------------------

/// The IdpConfig switch that gates a login method ("always" = cannot be
/// switched off). `None` for SAML, which is not a way to sign in to Chalk.
pub(crate) fn login_gate(method: &AuthMethod) -> Option<&'static str> {
    match method {
        AuthMethod::Password => Some("always"),
        AuthMethod::QrBadge => Some("qr_badge_login"),
        AuthMethod::PicturePassword => Some("picture_passwords"),
        AuthMethod::Saml => None,
    }
}

/// Whether `method` is switched on. The QR and picture handlers used to
/// authenticate whatever the config said, so turning a method off only hid
/// its link.
pub(crate) fn login_method_enabled(method: &AuthMethod, idp: &IdpConfig) -> bool {
    match login_gate(method) {
        Some("always") => true,
        Some("qr_badge_login") => idp.qr_badge_login,
        Some("picture_passwords") => idp.picture_passwords,
        _ => false,
    }
}

/// Portal session lifetime in minutes: the configured
/// `idp.session_timeout_minutes` (0 means the default). It used to be a
/// hard-coded 8 hours whatever the console said.
pub(crate) fn session_ttl_minutes(idp: &IdpConfig) -> i64 {
    match idp.session_timeout_minutes {
        0 => i64::from(IdpConfig::default().session_timeout_minutes),
        n => i64::from(n),
    }
}

/// The local path to send a browser to after login, if `target` is safe to
/// follow: a path on this server, or an absolute URL on this server's own
/// origin (which is what the OIDC, Clever and ClassLink authorize endpoints
/// pass). Anything else (another host, `//host`, a backslash a browser would
/// read as one, control characters) is refused.
pub(crate) fn safe_local_redirect(target: &str, public_url: &str) -> Option<String> {
    let target = target.trim();
    if target.chars().any(|c| c.is_control() || c == '\\') {
        return None;
    }
    let base = public_url.trim_end_matches('/');
    let path = match target.strip_prefix(base) {
        Some("") if !base.is_empty() => "/",
        Some(rest) if !base.is_empty() && rest.starts_with('/') => rest,
        _ => target,
    };
    (path.starts_with('/') && !path.starts_with("//")).then(|| path.to_string())
}

// -- Templates --

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "login.html")]
struct LoginTemplate {
    qr_badge_enabled: bool,
    picture_passwords_enabled: bool,
    relay_state: Option<String>,
    saml_request_id: Option<String>,
    partner_id: Option<String>,
    redirect: Option<String>,
    qr_href: String,
    picture_href: String,
}

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "login_qr.html")]
struct LoginQrTemplate {
    redirect: Option<String>,
}

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "login_picture.html")]
struct LoginPictureTemplate {
    pictures: Vec<String>,
    redirect: Option<String>,
}

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "login_error.html")]
struct LoginErrorTemplate {
    message: String,
}

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "saml_post_binding.html")]
struct SamlPostBindingTemplate {
    acs_url: String,
    saml_response_b64: String,
    relay_state: Option<String>,
}

// -- Form payloads --

#[derive(Deserialize)]
pub struct PasswordLoginForm {
    pub username: String,
    pub password: String,
    pub relay_state: Option<String>,
    pub saml_request_id: Option<String>,
    pub partner_id: Option<String>,
    #[serde(default)]
    pub redirect: Option<String>,
}

#[derive(Deserialize)]
pub struct QrLoginForm {
    pub badge_token: String,
    pub partner_id: Option<String>,
    #[serde(default)]
    pub redirect: Option<String>,
}

#[derive(Deserialize)]
pub struct PictureLoginForm {
    pub username: String,
    pub image_sequence: String,
    pub partner_id: Option<String>,
    #[serde(default)]
    pub redirect: Option<String>,
}

/// `?redirect=` on the login pages: where to go once signed in.
#[derive(Deserialize, Default)]
pub struct LoginQuery {
    #[serde(default)]
    pub redirect: Option<String>,
}

/// Query params for SP-initiated SAML SSO.
#[derive(Deserialize)]
pub struct SamlSsoQuery {
    #[serde(rename = "SAMLRequest")]
    pub saml_request: String,
    #[serde(rename = "RelayState")]
    pub relay_state: Option<String>,
}

/// What a successful login goes on to do.
#[derive(Default)]
struct LoginContinuation {
    relay_state: Option<String>,
    saml_request_id: Option<String>,
    partner_id: Option<String>,
    redirect: Option<String>,
}

// -- Handlers --

async fn saml_metadata(State(state): State<Arc<IdpState>>) -> Response {
    let entity_id = state.public_url();
    let sso_url = saml_sso_url(entity_id);

    // Hosted mode hands the unsealed cert in via `IdpState::signing_cert` as
    // base64 (PEM body with the BEGIN/END lines stripped). OSS mode reads
    // from the configured PEM file path. Prefer the in-memory value so
    // hosted tenants don't return empty <X509Certificate> in their metadata.
    let cert_pem = state
        .signing_cert
        .clone()
        .or_else(|| {
            state
                .config
                .idp
                .saml_cert_path
                .as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok())
        })
        .unwrap_or_default();

    let xml = crate::saml::generate_metadata(entity_id, &sso_url, &cert_pem);

    (
        [(
            axum::http::header::CONTENT_TYPE,
            "application/samlmetadata+xml",
        )],
        xml,
    )
        .into_response()
}

/// SP-initiated SAML SSO, HTTP-Redirect binding: the SAMLRequest (deflated)
/// arrives in the query string.
async fn saml_sso(
    State(state): State<Arc<IdpState>>,
    Query(query): Query<SamlSsoQuery>,
) -> Response {
    sp_initiated_login(&state, query)
}

/// SP-initiated SAML SSO, HTTP-POST binding: the SAMLRequest (not deflated)
/// arrives as a form field. The metadata advertises both bindings at the
/// same URL, so both must be answered there.
async fn saml_sso_post(
    State(state): State<Arc<IdpState>>,
    Form(form): Form<SamlSsoQuery>,
) -> Response {
    sp_initiated_login(&state, form)
}

/// Parse the AuthnRequest, look up the SP by its issuer, and render the login
/// page carrying the SP context onward.
fn sp_initiated_login(state: &IdpState, query: SamlSsoQuery) -> Response {
    let parsed = match crate::saml::parse_authn_request(&query.saml_request) {
        Ok(p) => p,
        Err(e) => return render_error(&format!("Invalid SAMLRequest: {e}")),
    };

    // Look up the SP by matching issuer to a partner's saml_entity_id
    let partner = state.partners.iter().find(|p| {
        p.enabled
            && p.saml_entity_id
                .as_deref()
                .map(|eid| eid == parsed.issuer)
                .unwrap_or(false)
    });

    let partner = match partner {
        Some(p) => p,
        None => return render_error(&format!("Unknown service provider: {}", parsed.issuer)),
    };

    // Redirect to login page with SP context via query params
    render_login(
        state,
        LoginContinuation {
            relay_state: query.relay_state,
            saml_request_id: Some(parsed.request_id),
            partner_id: Some(partner.id.clone()),
            redirect: None,
        },
    )
}

fn render_login(state: &IdpState, cont: LoginContinuation) -> Response {
    let suffix = cont
        .redirect
        .as_deref()
        .map(|r| format!("?redirect={}", urlencoding::encode(r)))
        .unwrap_or_default();
    let template = LoginTemplate {
        qr_badge_enabled: state.config.idp.qr_badge_login,
        picture_passwords_enabled: state.config.idp.picture_passwords,
        relay_state: cont.relay_state,
        saml_request_id: cont.saml_request_id,
        partner_id: cont.partner_id,
        redirect: cont.redirect,
        qr_href: format!("/idp/login/qr-scan{suffix}"),
        picture_href: format!("/idp/login/picture-select{suffix}"),
    };
    Html(template.render().unwrap_or_default()).into_response()
}

async fn login_page(State(state): State<Arc<IdpState>>, Query(q): Query<LoginQuery>) -> Response {
    render_login(
        &state,
        LoginContinuation {
            redirect: q.redirect,
            ..LoginContinuation::default()
        },
    )
}

async fn login_qr_page(
    State(state): State<Arc<IdpState>>,
    Query(q): Query<LoginQuery>,
) -> Response {
    if !login_method_enabled(&AuthMethod::QrBadge, &state.config.idp) {
        return render_error("QR badge sign-in is turned off.");
    }
    let template = LoginQrTemplate {
        redirect: q.redirect,
    };
    Html(template.render().unwrap_or_default()).into_response()
}

async fn login_picture_page(
    State(state): State<Arc<IdpState>>,
    Query(q): Query<LoginQuery>,
) -> Response {
    if !login_method_enabled(&AuthMethod::PicturePassword, &state.config.idp) {
        return render_error("Picture password sign-in is turned off.");
    }
    let template = LoginPictureTemplate {
        pictures: crate::picture::PICTURE_OPTIONS
            .iter()
            .map(|s| s.to_string())
            .collect(),
        redirect: q.redirect,
    };
    Html(template.render().unwrap_or_default()).into_response()
}

fn render_error(message: &str) -> Response {
    let template = LoginErrorTemplate {
        message: message.to_string(),
    };
    Html(template.render().unwrap_or_default()).into_response()
}

/// Resolve the target partner for a login attempt.
/// If partner_id is provided, look up from state.partners.
/// Otherwise, fall back to synthesized Google partner from config.
fn resolve_partner<'a>(
    state: &'a IdpState,
    partner_id: Option<&str>,
) -> Option<ResolvedPartner<'a>> {
    if let Some(pid) = partner_id {
        let partner = state.partners.iter().find(|p| p.id == pid && p.enabled)?;
        let acs_url = partner.saml_acs_url.as_deref()?;
        let entity_id = partner.saml_entity_id.as_deref().unwrap_or(acs_url);
        Some(ResolvedPartner {
            acs_url,
            audience: entity_id,
        })
    } else {
        // Fall back to Google config
        let google = state.config.idp.google.as_ref()?;
        Some(ResolvedPartner {
            acs_url: &google.google_acs_url,
            audience: &google.google_entity_id,
        })
    }
}

/// Resolved target for SAML response generation.
struct ResolvedPartner<'a> {
    acs_url: &'a str,
    audience: &'a str,
}

/// Create a portal session and return the Set-Cookie header value.
async fn create_portal_session_cookie(state: &IdpState, user_sourced_id: &str) -> Option<String> {
    let session_id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now();
    let ttl_minutes = session_ttl_minutes(&state.config.idp);
    let session = chalk_core::models::sso::PortalSession {
        id: session_id.clone(),
        user_sourced_id: user_sourced_id.to_string(),
        created_at: now,
        expires_at: now + chrono::Duration::minutes(ttl_minutes),
    };

    if let Err(e) = state.repo.create_portal_session(&session).await {
        tracing::error!("could not create portal session: {e}");
        return None;
    }

    Some(set_cookie(
        PORTAL_COOKIE,
        &session_id,
        &CookieAttrs {
            same_site: SameSite::Lax,
            http_only: true,
            secure: state.config.chalk.cookies_secure(),
            path: "/",
            max_age_secs: Some(ttl_minutes * 60),
        },
    ))
}

fn build_saml_post_response(
    state: &IdpState,
    user_email: &str,
    relay_state: Option<String>,
    request_id: Option<&str>,
    partner_id: Option<&str>,
) -> Option<Response> {
    let resolved = resolve_partner(state, partner_id)?;
    let entity_id = state.public_url();

    let saml_response = match crate::saml::build_response_for_login(
        state
            .signing_key
            .as_deref()
            .zip(state.signing_cert.as_deref()),
        user_email,
        entity_id,
        resolved.acs_url,
        resolved.audience,
        request_id,
    ) {
        Ok(xml) => xml,
        Err(e) => {
            tracing::error!("SAML signing failed; refusing to issue an unsigned assertion: {e}");
            return None;
        }
    };

    let saml_response_b64 = BASE64.encode(saml_response.as_bytes());

    let template = SamlPostBindingTemplate {
        acs_url: resolved.acs_url.to_string(),
        saml_response_b64,
        relay_state,
    };
    Some(Html(template.render().unwrap_or_default()).into_response())
}

/// Create the portal session and continue the login: to the SAML partner the
/// form names (if it admits this user), to the local page the login started
/// from, or to the legacy Google fallback.
async fn build_authenticated_response(
    state: &IdpState,
    user: &User,
    cont: LoginContinuation,
) -> Response {
    let user_email = user.email.as_deref().unwrap_or(&user.username);
    let cookie = create_portal_session_cookie(state, &user.sourced_id).await;

    let partner_id = cont.partner_id.as_deref().filter(|p| !p.is_empty());
    let mut response = if let Some(pid) = partner_id {
        // partner_id comes back from the login form, so it is whatever the
        // browser sent: the partner must admit this user, exactly as a portal
        // launch requires, or a student could name a teachers-only app here.
        match state.partners.iter().find(|p| p.id == pid && p.enabled) {
            None => render_error("Unknown or disabled partner"),
            Some(partner) if !user_may_use_partner(state.repo.as_ref(), user, partner).await => {
                render_error("You do not have access to this application")
            }
            Some(_) => build_saml_post_response(
                state,
                user_email,
                cont.relay_state,
                cont.saml_request_id.as_deref(),
                Some(pid),
            )
            .unwrap_or_else(|| {
                render_error("Single sign-on to this application could not be completed. Contact your administrator.")
            }),
        }
    } else if let Some(target) = cont
        .redirect
        .as_deref()
        .and_then(|r| safe_local_redirect(r, state.public_url()))
    {
        Redirect::to(&target).into_response()
    } else if let Some(response) = build_saml_post_response(
        state,
        user_email,
        cont.relay_state,
        cont.saml_request_id.as_deref(),
        None,
    ) {
        response
    } else {
        Html(format!("Login successful for {}", escape_html(user_email))).into_response()
    };

    if let Some(hv) = cookie.and_then(|c| c.parse().ok()) {
        response.headers_mut().insert(SET_COOKIE, hv);
    }
    response
}

/// Write one login attempt to the auth log. Failure to log is reported but
/// never blocks the login itself.
async fn audit_login(
    state: &IdpState,
    headers: &HeaderMap,
    method: AuthMethod,
    username: Option<&str>,
    user: Option<&User>,
    success: bool,
) {
    let entry = AuthLogEntry {
        id: 0,
        user_sourced_id: user.map(|u| u.sourced_id.clone()),
        username: user
            .map(|u| u.username.clone())
            .or_else(|| username.map(|u| u.trim().to_lowercase())),
        auth_method: method,
        success,
        ip_address: extract_client_ip(headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())),
        user_agent: headers
            .get(axum::http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
        created_at: Utc::now(),
    };
    if let Err(e) = state.repo.log_auth_attempt(&entry).await {
        tracing::warn!("could not write the IdP auth log: {e}");
    }
}

/// The steps every interactive login shares once the method's handler has
/// a credential to check: gate, throttle, check, audit, continue.
async fn run_login<F>(
    state: &IdpState,
    headers: &HeaderMap,
    method: AuthMethod,
    throttle_key: Option<&str>,
    cont: LoginContinuation,
    authenticate: F,
) -> Response
where
    F: std::future::Future<Output = chalk_core::error::Result<User>>,
{
    if !login_method_enabled(&method, &state.config.idp) {
        audit_login(state, headers, method, throttle_key, None, false).await;
        return render_error("This sign-in method is turned off.");
    }
    let attempt = match throttle_key {
        Some(key) => match state.throttle.try_begin(key, Utc::now()) {
            Some(attempt) => Some(attempt),
            None => {
                audit_login(state, headers, method, throttle_key, None, false).await;
                return render_error(&format!(
                    "Too many failed sign-in attempts for this account. Try again in {} minutes.",
                    crate::auth::LOCKOUT_WINDOW_MINUTES
                ));
            }
        },
        None => None,
    };
    match authenticate.await {
        Ok(user) => {
            if let Some(attempt) = attempt {
                state.throttle.succeeded(attempt);
            }
            audit_login(state, headers, method, throttle_key, Some(&user), true).await;
            build_authenticated_response(state, &user, cont).await
        }
        Err(e) => {
            audit_login(state, headers, method, throttle_key, None, false).await;
            render_error(&e.to_string())
        }
    }
}

async fn login_password(
    State(state): State<Arc<IdpState>>,
    headers: HeaderMap,
    Form(form): Form<PasswordLoginForm>,
) -> Response {
    let authenticate =
        crate::auth::authenticate_password(state.repo.as_ref(), &form.username, &form.password);
    run_login(
        &state,
        &headers,
        AuthMethod::Password,
        Some(&form.username),
        LoginContinuation {
            relay_state: form.relay_state,
            saml_request_id: form.saml_request_id,
            partner_id: form.partner_id,
            redirect: form.redirect,
        },
        authenticate,
    )
    .await
}

/// Badge tokens are 122-bit random UUIDs, so QR logins are not throttled
/// (there is no username to throttle by, and nothing to guess).
async fn login_qr(
    State(state): State<Arc<IdpState>>,
    headers: HeaderMap,
    Form(form): Form<QrLoginForm>,
) -> Response {
    let authenticate = crate::auth::authenticate_qr_badge(state.repo.as_ref(), &form.badge_token);
    run_login(
        &state,
        &headers,
        AuthMethod::QrBadge,
        None,
        LoginContinuation {
            partner_id: form.partner_id,
            redirect: form.redirect,
            ..LoginContinuation::default()
        },
        authenticate,
    )
    .await
}

async fn login_picture(
    State(state): State<Arc<IdpState>>,
    headers: HeaderMap,
    Form(form): Form<PictureLoginForm>,
) -> Response {
    let sequence: Vec<String> = form
        .image_sequence
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let authenticate =
        crate::auth::authenticate_picture_password(state.repo.as_ref(), &form.username, &sequence);
    run_login(
        &state,
        &headers,
        AuthMethod::PicturePassword,
        Some(&form.username),
        LoginContinuation {
            partner_id: form.partner_id,
            redirect: form.redirect,
            ..LoginContinuation::default()
        },
        authenticate,
    )
    .await
}

/// IDP-initiated SAML flow: requires a valid portal session.
async fn saml_initiate(
    State(state): State<Arc<IdpState>>,
    Path(partner_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let user = match portal_session_user(state.repo.as_ref(), &headers, Utc::now()).await {
        Ok(Some(u)) => u,
        Ok(None) => return render_error("No valid portal session. Please log in first."),
        Err(e) => return render_error(&format!("Session lookup failed: {e}")),
    };

    // Look up partner
    let partner = match state
        .partners
        .iter()
        .find(|p| p.id == partner_id && p.enabled)
    {
        Some(p) => p,
        None => return render_error("Unknown or disabled partner"),
    };

    // Role AND audience: this path used to check the role only, so an app
    // scoped to some sections was reachable here by anyone in an allowed role.
    if !user_may_use_partner(state.repo.as_ref(), &user, partner).await {
        return render_error("You do not have access to this application");
    }

    let email = user.email.as_deref().unwrap_or(&user.username);
    let entity_id = state.public_url();

    let acs_url = match partner.saml_acs_url.as_deref() {
        Some(url) => url,
        None => return render_error("Partner has no ACS URL configured"),
    };
    let audience = partner.saml_entity_id.as_deref().unwrap_or(acs_url);

    let saml_response = match crate::saml::build_response_for_login(
        state
            .signing_key
            .as_deref()
            .zip(state.signing_cert.as_deref()),
        email,
        entity_id,
        acs_url,
        audience,
        None,
    ) {
        Ok(xml) => xml,
        Err(e) => {
            tracing::error!("SAML signing failed; refusing to issue an unsigned assertion: {e}");
            return render_error(
                "Single sign-on is misconfigured: this tenant's SAML signing key cannot \
                 sign. Contact your administrator.",
            );
        }
    };

    let saml_response_b64 = BASE64.encode(saml_response.as_bytes());
    let template = SamlPostBindingTemplate {
        acs_url: acs_url.to_string(),
        saml_response_b64,
        relay_state: None,
    };
    Html(template.render().unwrap_or_default()).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use chalk_core::config::{ChalkConfig, ChalkSection, DatabaseConfig, IdpConfig, SisConfig};
    use chalk_core::db::sqlite::SqliteRepository;
    use chalk_core::db::DatabasePool;
    use tower::ServiceExt;

    async fn setup_state() -> Arc<IdpState> {
        let pool = DatabasePool::new_sqlite_memory().await.unwrap();
        let repo = match pool {
            DatabasePool::Sqlite(p) => {
                let r: Arc<dyn ChalkRepository> = Arc::new(SqliteRepository::new(p));
                r
            }

            DatabasePool::Postgres(_) => unreachable!("test setup uses sqlite memory"),
        };
        let config = ChalkConfig {
            chalk: ChalkSection {
                instance_name: "Test".into(),
                data_dir: "/tmp".into(),
                public_url: Some("https://chalk.test".into()),
                database: DatabaseConfig::default(),
                telemetry: Default::default(),
                admin_password_hash: None,
                alerts_email: None,
                daily_digest: false,
            },
            modules: Default::default(),
            sis: SisConfig::default(),
            idp: IdpConfig {
                enabled: true,
                qr_badge_login: true,
                picture_passwords: true,
                saml_cert_path: None,
                saml_key_path: None,
                session_timeout_minutes: 480,
                default_password_pattern: None,
                default_password_roles: vec![],
                google: None,
            },
            google_sync: Default::default(),
            device_sync: Default::default(),
            ad_sync: Default::default(),
            agent: Default::default(),
            marketplace: Default::default(),
            sso_partners: Vec::new(),
            webhooks: Vec::new(),
            ..ChalkConfig::generate_default()
        };
        Arc::new(IdpState {
            repo,
            config,
            partners: Vec::new(),
            signing_key: None,
            signing_cert: None,
            throttle: LoginThrottle::new(),
        })
    }

    async fn setup_state_with_partners() -> Arc<IdpState> {
        let pool = DatabasePool::new_sqlite_memory().await.unwrap();
        let repo = match pool {
            DatabasePool::Sqlite(p) => {
                let r: Arc<dyn ChalkRepository> = Arc::new(SqliteRepository::new(p));
                r
            }

            DatabasePool::Postgres(_) => unreachable!("test setup uses sqlite memory"),
        };
        let config = ChalkConfig {
            chalk: ChalkSection {
                instance_name: "Test".into(),
                data_dir: "/tmp".into(),
                public_url: Some("https://chalk.test".into()),
                database: DatabaseConfig::default(),
                telemetry: Default::default(),
                admin_password_hash: None,
                alerts_email: None,
                daily_digest: false,
            },
            modules: Default::default(),
            sis: SisConfig::default(),
            idp: IdpConfig {
                enabled: true,
                qr_badge_login: true,
                picture_passwords: true,
                saml_cert_path: None,
                saml_key_path: None,
                session_timeout_minutes: 480,
                default_password_pattern: None,
                default_password_roles: vec![],
                google: None,
            },
            google_sync: Default::default(),
            device_sync: Default::default(),
            ad_sync: Default::default(),
            agent: Default::default(),
            marketplace: Default::default(),
            sso_partners: Vec::new(),
            webhooks: Vec::new(),
            ..ChalkConfig::generate_default()
        };
        let now = Utc::now();
        let partners = vec![
            SsoPartner {
                id: "partner-clever".to_string(),
                name: "Clever".to_string(),
                logo_url: None,
                protocol: chalk_core::models::sso::SsoProtocol::Saml,
                enabled: true,
                source: chalk_core::models::sso::SsoPartnerSource::Toml,
                tenant_id: None,
                roles: vec![],
                audience: None,
                saml_entity_id: Some("https://clever.com".to_string()),
                saml_acs_url: Some("https://clever.com/saml/consume".to_string()),
                oidc_client_id: None,
                oidc_client_secret: None,
                oidc_redirect_uris: vec![],
                launch_url: None,
                created_at: now,
                updated_at: now,
            },
            SsoPartner {
                id: "partner-canvas".to_string(),
                name: "Canvas".to_string(),
                logo_url: None,
                protocol: chalk_core::models::sso::SsoProtocol::Saml,
                enabled: true,
                source: chalk_core::models::sso::SsoPartnerSource::Toml,
                tenant_id: None,
                roles: vec!["teacher".to_string()],
                audience: None,
                saml_entity_id: Some("https://canvas.example.com".to_string()),
                saml_acs_url: Some("https://canvas.example.com/saml/consume".to_string()),
                oidc_client_id: None,
                oidc_client_secret: None,
                oidc_redirect_uris: vec![],
                launch_url: None,
                created_at: now,
                updated_at: now,
            },
        ];
        Arc::new(IdpState {
            repo,
            config,
            partners,
            signing_key: None,
            signing_cert: None,
            throttle: LoginThrottle::new(),
        })
    }

    #[tokio::test]
    async fn login_page_returns_200() {
        let state = setup_state().await;
        let app = router(state);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn saml_metadata_returns_xml() {
        let state = setup_state().await;
        let app = router(state);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/saml/metadata")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let content_type = response
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(content_type.contains("samlmetadata+xml"));
    }

    /// SamlSso's MetadataSsoPath and SsoBindings are what the metadata
    /// advertises and what the router answers.
    #[test]
    fn conforms_to_tla_saml_sso_endpoint() {
        let spec = chalk_formal::Spec::load("SamlSso");
        let url = saml_sso_url("https://chalk.test");
        spec.assert_value(
            "MetadataSsoPath",
            url.strip_prefix("https://chalk.test").unwrap(),
        );
        spec.assert_strings(
            "SsoBindings",
            crate::saml::SSO_BINDINGS
                .iter()
                .map(|b| b.rsplit(':').next().unwrap()),
        );
    }

    /// An SP configured from the metadata must reach the endpoint that reads
    /// its AuthnRequest, on every binding the metadata lists. The metadata
    /// used to advertise `/idp/login`, which ignores SAMLRequest, so every
    /// SP-initiated login from a metadata-configured SP was dropped.
    #[tokio::test]
    async fn metadata_sso_url_accepts_authn_requests_on_every_binding() {
        let state = setup_state_with_partners().await;
        let response = router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/saml/metadata")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let xml = String::from_utf8(body.to_vec()).unwrap();

        // Every advertised SingleSignOnService, read from the document itself.
        let services: Vec<(String, String)> = xml
            .split("<md:SingleSignOnService")
            .skip(1)
            .map(|el| {
                let attr = |name: &str| {
                    let start = el.find(&format!("{name}=\"")).unwrap() + name.len() + 2;
                    el[start..start + el[start..].find('"').unwrap()].to_string()
                };
                (attr("Binding"), attr("Location"))
            })
            .collect();
        assert_eq!(services.len(), 2, "{xml}");
        assert!(!xml.contains("/idp/login"), "{xml}");

        let authn_request = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                             xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                             ID="_req_from_metadata" Version="2.0">
          <saml:Issuer>https://clever.com</saml:Issuer>
        </samlp:AuthnRequest>"#;
        let encoded = urlencoding::encode(&BASE64.encode(authn_request)).into_owned();
        for (binding, location) in services {
            let path = location
                .strip_prefix(&format!("https://chalk.test{IDP_MOUNT}"))
                .unwrap_or_else(|| panic!("{location} is not under the IdP mount"))
                .to_string();
            let request = if binding.ends_with("HTTP-POST") {
                Request::builder()
                    .method("POST")
                    .uri(&path)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("SAMLRequest={encoded}&RelayState=rs-1")))
            } else {
                Request::builder()
                    .uri(format!("{path}?SAMLRequest={encoded}&RelayState=rs-1"))
                    .body(Body::empty())
            }
            .unwrap();
            let response = router(state.clone()).oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{binding} {location}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let page = String::from_utf8_lossy(&body);
            assert!(
                page.contains(r#"name="saml_request_id" value="_req_from_metadata""#),
                "{binding}: the login page must carry the AuthnRequest onward"
            );
            assert!(page.contains(r#"name="partner_id" value="partner-clever""#));
        }
    }

    #[tokio::test]
    async fn qr_scan_page_returns_200() {
        let state = setup_state().await;
        let app = router(state);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/login/qr-scan")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn picture_page_returns_200() {
        let state = setup_state().await;
        let app = router(state);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/login/picture-select")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn password_login_invalid_returns_error() {
        let state = setup_state().await;
        let app = router(state);
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/login/password")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("username=nouser&password=nopass"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body_str = String::from_utf8_lossy(&body);
        assert!(body_str.contains("Login Error"));
    }

    #[tokio::test]
    async fn qr_login_invalid_returns_error() {
        let state = setup_state().await;
        let app = router(state);
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/login/qr")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("badge_token=invalid-token"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&body).contains("Login Error"));
    }

    /// `/idp/badges/...` used to mint, list and revoke QR badges for any
    /// user with no authentication. A minted badge signs in as that user.
    #[tokio::test]
    async fn badge_management_is_not_served_unauthenticated() {
        let state = setup_state().await;
        for (method, uri) in [
            ("GET", "/badges/user/teacher-1"),
            ("POST", "/badges/user/teacher-1/generate"),
            ("POST", "/badges/revoke/1"),
        ] {
            let response = router(state.clone())
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {uri}");
        }
        assert!(state.repo.list_badges().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn saml_sso_unknown_issuer_returns_error() {
        let state = setup_state_with_partners().await;
        let app = router(state);

        let xml = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                             xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                             ID="_req_test"
                             Version="2.0">
          <saml:Issuer>https://unknown.com</saml:Issuer>
        </samlp:AuthnRequest>"#;
        let encoded = BASE64.encode(xml.as_bytes());

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/saml/sso?SAMLRequest={}", encoded))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&body).contains("Unknown service provider"));
    }

    #[tokio::test]
    async fn saml_sso_known_issuer_shows_login() {
        let state = setup_state_with_partners().await;
        let app = router(state);

        let xml = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                             xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                             ID="_req_clever"
                             Version="2.0">
          <saml:Issuer>https://clever.com</saml:Issuer>
        </samlp:AuthnRequest>"#;
        let encoded = BASE64.encode(xml.as_bytes());

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/saml/sso?SAMLRequest={}", encoded))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn saml_initiate_no_session_returns_error() {
        let state = setup_state_with_partners().await;
        let app = router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/saml/initiate/partner-clever")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&body).contains("No valid portal session"));
    }

    #[tokio::test]
    async fn saml_initiate_invalid_session_returns_error() {
        let state = setup_state_with_partners().await;
        let app = router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/saml/initiate/partner-clever")
                    .header("cookie", "chalk_portal=nonexistent-session")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&body).contains("No valid portal session"));
    }

    #[tokio::test]
    async fn resolve_partner_finds_by_id() {
        let state = setup_state_with_partners().await;
        let resolved = resolve_partner(&state, Some("partner-clever"));
        assert!(resolved.is_some());
        let r = resolved.unwrap();
        assert_eq!(r.acs_url, "https://clever.com/saml/consume");
    }

    #[tokio::test]
    async fn resolve_partner_returns_none_for_unknown() {
        let state = setup_state_with_partners().await;
        let resolved = resolve_partner(&state, Some("partner-unknown"));
        assert!(resolved.is_none());
    }

    #[tokio::test]
    async fn resolve_partner_falls_back_to_google() {
        let state = setup_state().await;
        // No google config, so should return None
        let resolved = resolve_partner(&state, None);
        assert!(resolved.is_none());
    }

    // -- Login protocol regressions --

    use chalk_core::models::common::{OrgType, RoleType, Status};
    use chalk_core::models::idp::{PicturePassword, QrBadge};
    use chalk_core::models::org::Org;
    use chalk_core::models::sso::{SsoPartnerSource, SsoProtocol};

    fn roster_user(id: &str, role: RoleType) -> User {
        User {
            sourced_id: id.to_string(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            username: id.to_string(),
            user_ids: vec![],
            enabled_user: true,
            given_name: "Pat".to_string(),
            family_name: "Doe".to_string(),
            middle_name: None,
            role,
            identifier: None,
            email: Some(format!("{id}@school.edu")),
            sms: None,
            phone: None,
            agents: vec![],
            orgs: vec!["org-1".to_string()],
            grades: vec![],
        }
    }

    /// The base state with `user` on the roster, password "pw", picture
    /// password cat,dog and badge "badge-1".
    async fn with_user(user: &User, edit: impl FnOnce(&mut IdpState)) -> Arc<IdpState> {
        let base = setup_state().await;
        let repo = base.repo.clone();
        repo.upsert_org(&Org {
            sourced_id: "org-1".to_string(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            name: "School".to_string(),
            org_type: OrgType::School,
            identifier: None,
            parent: None,
            children: vec![],
        })
        .await
        .unwrap();
        repo.upsert_user(user).await.unwrap();
        repo.set_password_hash(&user.sourced_id, &crate::auth::hash_password("pw").unwrap())
            .await
            .unwrap();
        repo.upsert_picture_password(&PicturePassword {
            user_sourced_id: user.sourced_id.clone(),
            image_sequence: vec!["cat".to_string(), "dog".to_string()],
        })
        .await
        .unwrap();
        repo.create_badge(&QrBadge {
            id: 0,
            badge_token: "badge-1".to_string(),
            user_sourced_id: user.sourced_id.clone(),
            is_active: true,
            created_at: Utc::now(),
            revoked_at: None,
        })
        .await
        .unwrap();
        let mut state = IdpState::new(repo, base.config.clone(), Vec::new(), None, None);
        edit(&mut state);
        Arc::new(state)
    }

    async fn post_form(
        state: &Arc<IdpState>,
        uri: &str,
        body: &str,
    ) -> (StatusCode, HeaderMap, String) {
        let response = router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .header("user-agent", "test-agent")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    fn signed_in(headers: &HeaderMap) -> bool {
        headers
            .get(SET_COOKIE)
            .is_some_and(|c| c.to_str().unwrap().starts_with("chalk_portal="))
    }

    #[test]
    fn conforms_to_tla_idp_portal_session() {
        let spec = chalk_formal::Spec::load("IdpPortalSession");
        spec.assert_strings("AuthMethods", AuthMethod::ALL.iter().map(|m| m.as_str()));
        spec.assert_mapping(
            "LoginGate",
            AuthMethod::ALL.iter().filter(|m| login_gate(m).is_some()),
            |m| m.as_str(),
            |m| login_gate(m).unwrap_or_default(),
        );
        // login_method_enabled reads exactly the switch LoginGate names.
        for (qr, pic) in [(false, false), (true, false), (false, true), (true, true)] {
            let idp = IdpConfig {
                qr_badge_login: qr,
                picture_passwords: pic,
                ..IdpConfig::default()
            };
            for m in AuthMethod::ALL {
                let expected = match login_gate(&m) {
                    Some("always") => true,
                    Some("qr_badge_login") => qr,
                    Some("picture_passwords") => pic,
                    _ => false,
                };
                assert_eq!(login_method_enabled(&m, &idp), expected, "{m:?}");
            }
        }
        spec.assert_int("MaxFailedLogins", crate::auth::MAX_FAILED_LOGINS);
        spec.assert_int("LockoutWindowMinutes", crate::auth::LOCKOUT_WINDOW_MINUTES);
        spec.assert_int(
            "DefaultSessionTimeoutMinutes",
            session_ttl_minutes(&IdpConfig {
                session_timeout_minutes: 0,
                ..IdpConfig::default()
            }),
        );
        spec.assert_value("BadgeQrPrefix", crate::qr::BADGE_QR_PREFIX);
        let examples = [
            ("local_path", "/portal"),
            (
                "same_origin_url",
                "https://chalk.test/idp/oidc/authorize?client_id=x",
            ),
            ("foreign_url", "https://evil.example/portal"),
            ("scheme_relative", "//evil.example/portal"),
            ("backslash_path", "/\\evil.example"),
        ];
        spec.assert_strings("RedirectShapes", examples.iter().map(|(shape, _)| *shape));
        spec.assert_predicate(
            "RedirectFollowed",
            examples,
            |(shape, _)| *shape,
            |(_, url)| safe_local_redirect(url, "https://chalk.test").is_some(),
        );
    }

    #[test]
    fn safe_local_redirect_keeps_paths_and_same_origin_only() {
        let base = "https://chalk.test";
        assert_eq!(
            safe_local_redirect("/portal", base).as_deref(),
            Some("/portal")
        );
        assert_eq!(
            safe_local_redirect("https://chalk.test/oauth/authorize?a=1", base).as_deref(),
            Some("/oauth/authorize?a=1")
        );
        assert_eq!(
            safe_local_redirect("https://chalk.test", base).as_deref(),
            Some("/")
        );
        // A host that merely starts with ours is another host.
        assert_eq!(
            safe_local_redirect("https://chalk.test.evil.example/x", base),
            None
        );
        assert_eq!(safe_local_redirect("//evil.example", base), None);
        assert_eq!(safe_local_redirect("/\\evil.example", base), None);
        assert_eq!(safe_local_redirect("/x\r\nSet-Cookie: a=b", base), None);
        assert_eq!(safe_local_redirect("javascript:alert(1)", base), None);
        assert_eq!(safe_local_redirect("", base), None);
    }

    /// The `redirect` the OIDC / Clever / ClassLink authorize endpoints and
    /// the portal send to the login page was dropped, so a person who had to
    /// sign in first ended on "Login successful" instead of going back.
    #[tokio::test]
    async fn login_returns_to_the_page_that_sent_the_browser() {
        let user = roster_user("stu", RoleType::Student);
        let state = with_user(&user, |_| {}).await;
        let (status, headers, _) = post_form(
            &state,
            "/login/password",
            "username=stu&password=pw&redirect=https%3A%2F%2Fchalk.test%2Fidp%2Foidc%2Fauthorize%3Fclient_id%3Dx",
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(headers["location"], "/idp/oidc/authorize?client_id=x");
        assert!(signed_in(&headers));

        // Somewhere else entirely is not followed.
        let (status, headers, body) = post_form(
            &state,
            "/login/password",
            "username=stu&password=pw&redirect=https%3A%2F%2Fevil.example%2F",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get("location").is_none());
        assert!(body.contains("Login successful"));

        // And the login page carries the redirect into its form and links.
        let response = router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/login?redirect=%2Fportal")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let page = String::from_utf8_lossy(&bytes);
        assert!(
            page.contains(r#"name="redirect" value="/portal""#),
            "{page}"
        );
        assert!(page.contains("/idp/login/qr-scan?redirect=%2Fportal"));
    }

    /// Turning QR badges or picture passwords off used to hide the link and
    /// nothing else: the POST handlers authenticated regardless.
    #[tokio::test]
    async fn switched_off_methods_are_refused() {
        let user = roster_user("stu", RoleType::Student);
        let state = with_user(&user, |s| {
            s.config.idp.qr_badge_login = false;
            s.config.idp.picture_passwords = false;
        })
        .await;
        let (_, headers, body) = post_form(&state, "/login/qr", "badge_token=badge-1").await;
        assert!(!signed_in(&headers));
        assert!(body.contains("turned off"));
        let (_, headers, body) = post_form(
            &state,
            "/login/picture",
            "username=stu&image_sequence=cat,dog",
        )
        .await;
        assert!(!signed_in(&headers));
        assert!(body.contains("turned off"));
        // Password is always available.
        let (_, headers, _) =
            post_form(&state, "/login/password", "username=stu&password=pw").await;
        assert!(signed_in(&headers));
    }

    /// A scanner types the whole QR payload, `chalk-badge:<token>`; the
    /// lookup was for that literal string, so scanned badges never worked.
    #[tokio::test]
    async fn a_scanned_badge_payload_signs_in() {
        let user = roster_user("stu", RoleType::Student);
        let state = with_user(&user, |_| {}).await;
        let (_, headers, _) =
            post_form(&state, "/login/qr", "badge_token=chalk-badge%3Abadge-1").await;
        assert!(signed_in(&headers));
    }

    /// A student who has left (disabled, or marked tobedeleted) must not sign
    /// in with any method, even with the right secret.
    #[tokio::test]
    async fn inactive_accounts_cannot_sign_in() {
        for disable in [
            (|u: &mut User| u.enabled_user = false) as fn(&mut User),
            |u: &mut User| u.status = Status::ToBeDeleted,
        ] {
            let mut user = roster_user("stu", RoleType::Student);
            disable(&mut user);
            let state = with_user(&user, |_| {}).await;
            for (uri, body) in [
                ("/login/password", "username=stu&password=pw"),
                ("/login/qr", "badge_token=badge-1"),
                ("/login/picture", "username=stu&image_sequence=cat,dog"),
            ] {
                let (_, headers, page) = post_form(&state, uri, body).await;
                assert!(!signed_in(&headers), "{uri}");
                assert!(page.contains("disabled"), "{uri}: {page}");
            }
        }
    }

    /// Five wrong guesses lock the username for the window: the sixth
    /// attempt is refused even with the right password. Before there was no
    /// limit, and a picture password is a short sequence over 12 images.
    #[tokio::test]
    async fn repeated_failures_lock_the_username() {
        let user = roster_user("stu", RoleType::Student);
        let state = with_user(&user, |_| {}).await;
        for _ in 0..crate::auth::MAX_FAILED_LOGINS {
            let (_, headers, _) = post_form(
                &state,
                "/login/picture",
                "username=STU&image_sequence=dog,cat",
            )
            .await;
            assert!(!signed_in(&headers));
        }
        let (_, headers, body) =
            post_form(&state, "/login/password", "username=stu&password=pw").await;
        assert!(!signed_in(&headers));
        assert!(body.contains("Too many failed sign-in attempts"), "{body}");
    }

    /// Successful logins give their reservation back, so a student signing in
    /// many times is never locked out by their own successes.
    #[tokio::test]
    async fn successes_do_not_count_toward_the_lockout() {
        let user = roster_user("stu", RoleType::Student);
        let state = with_user(&user, |_| {}).await;
        for _ in 0..(crate::auth::MAX_FAILED_LOGINS + 2) {
            let (_, headers, _) = post_form(
                &state,
                "/login/picture",
                "username=stu&image_sequence=cat,dog",
            )
            .await;
            assert!(signed_in(&headers));
        }
    }

    /// `idp.session_timeout_minutes` is the session lifetime; it used to be
    /// ignored in favour of a hard-coded 8 hours.
    #[tokio::test]
    async fn the_session_lifetime_follows_the_config() {
        let user = roster_user("stu", RoleType::Student);
        let state = with_user(&user, |s| s.config.idp.session_timeout_minutes = 90).await;
        let (_, headers, _) =
            post_form(&state, "/login/password", "username=stu&password=pw").await;
        let cookie = headers[SET_COOKIE].to_str().unwrap().to_string();
        assert!(cookie.contains("Max-Age=5400"), "{cookie}");
        let id = cookie
            .trim_start_matches("chalk_portal=")
            .split(';')
            .next()
            .unwrap();
        let session = state.repo.get_portal_session(id).await.unwrap().unwrap();
        let minutes = (session.expires_at - session.created_at).num_minutes();
        assert_eq!(minutes, 90);
    }

    /// Every attempt lands in the auth log the console shows. Nothing wrote
    /// to it before, so that page was always empty.
    #[tokio::test]
    async fn every_attempt_is_written_to_the_auth_log() {
        let user = roster_user("stu", RoleType::Student);
        let state = with_user(&user, |_| {}).await;
        post_form(&state, "/login/password", "username=stu&password=nope").await;
        post_form(&state, "/login/password", "username=stu&password=pw").await;
        post_form(&state, "/login/qr", "badge_token=badge-1").await;
        let log = state.repo.list_auth_log(10).await.unwrap();
        assert_eq!(log.len(), 3);
        let failed: Vec<_> = log.iter().filter(|e| !e.success).collect();
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].username.as_deref(), Some("stu"));
        assert!(log.iter().any(|e| e.success
            && e.auth_method == AuthMethod::QrBadge
            && e.user_sourced_id.as_deref() == Some("stu")));
        assert!(log
            .iter()
            .all(|e| e.user_agent.as_deref() == Some("test-agent")));
    }

    fn saml_partner(id: &str, roles: Vec<String>) -> SsoPartner {
        SsoPartner {
            id: id.to_string(),
            name: id.to_string(),
            logo_url: None,
            protocol: SsoProtocol::Saml,
            enabled: true,
            source: SsoPartnerSource::Toml,
            tenant_id: None,
            roles,
            audience: None,
            saml_entity_id: Some(format!("https://{id}.example.com")),
            saml_acs_url: Some(format!("https://{id}.example.com/acs")),
            oidc_client_id: None,
            oidc_client_secret: None,
            oidc_redirect_uris: vec![],
            launch_url: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    /// The login form's partner_id is whatever the browser sends. Naming a
    /// teachers-only app there used to get a student an assertion for it.
    #[tokio::test]
    async fn sp_initiated_login_checks_the_partner_admits_the_user() {
        let user = roster_user("stu", RoleType::Student);
        let state = with_user(&user, |s| {
            s.partners = vec![
                saml_partner("open", vec![]),
                saml_partner("staff", vec!["teacher".to_string()]),
            ]
        })
        .await;
        let (_, headers, body) = post_form(
            &state,
            "/login/password",
            "username=stu&password=pw&partner_id=staff&saml_request_id=r1",
        )
        .await;
        assert!(signed_in(&headers), "the login itself succeeded");
        assert!(!body.contains("SAMLResponse"));
        assert!(body.contains("do not have access"));

        let (_, _, body) = post_form(
            &state,
            "/login/password",
            "username=stu&password=pw&partner_id=open&saml_request_id=r1",
        )
        .await;
        assert!(body.contains("SAMLResponse"));
        assert!(body.contains("https://open.example.com/acs"));
    }

    /// IdP-initiated SAML checked the role but not the audience, so an app
    /// installed for some sections was reachable by everyone in the role.
    #[tokio::test]
    async fn saml_initiate_checks_the_audience_too() {
        use chalk_core::models::sso::{PortalSession, SsoAudience};
        let user = roster_user("stu", RoleType::Student);
        let mut scoped = saml_partner("scoped", vec![]);
        scoped.audience = Some(SsoAudience {
            classes: vec!["class-not-mine".to_string()],
            orgs: vec![],
            grades: vec![],
        });
        let state = with_user(&user, |s| s.partners = vec![scoped]).await;
        state
            .repo
            .create_portal_session(&PortalSession {
                id: "ps".to_string(),
                user_sourced_id: "stu".to_string(),
                created_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::hours(1),
            })
            .await
            .unwrap();
        let response = router(state)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/saml/initiate/scoped")
                    .header("cookie", "chalk_portal=ps")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&bytes);
        assert!(!body.contains("SAMLResponse"));
        assert!(body.contains("do not have access"));
    }
}
