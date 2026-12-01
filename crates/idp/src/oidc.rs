//! OIDC Authorization Code flow provider for Chalk IDP.
//!
//! Implements OpenID Connect 1.0 with Authorization Code flow.
//! This module is self-contained and exposes an Axum router that can
//! be nested under `/idp/oidc/` in the main IDP router.
//!
//! The grant's rules (who gets a code, single-use redemption, which API
//! honours which token) are shared with the Clever and ClassLink endpoints
//! in [`crate::compat_common`] and modelled in
//! `formal/tla/OidcAuthorizationCode.tla`.

use std::sync::Arc;

use askama::Template;
use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Form, Json, Router,
};
use chalk_core::db::repository::ChalkRepository;
use chalk_core::error::ChalkError;
use chalk_core::models::sso::{SsoPartner, SsoProtocol};
use chrono::{Duration, Utc};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};

use crate::compat_common::{
    append_query, authorize_decision, client_secret_matches, extract_client_credentials,
    find_client, generate_random_hex, issue_access_token, mint_authorization_code,
    portal_session_user, redeem_authorization_code, resolve_bearer, role_name,
    AuthorizeDecision, ACCESS_TOKEN_TTL_SECS, GRANT_TYPE_AUTHORIZATION_CODE,
};

/// The console's own first-party OIDC client id (SS-6). Registered at serve
/// startup with a per-boot secret; recognized here so its authorize skips the
/// consent page — asking a technician to consent to Chalk telling Chalk who
/// they are would be theater.
pub const CONSOLE_CLIENT_ID: &str = "chalk-console";

/// Shared state for OIDC routes.
pub struct OidcState {
    pub repo: Arc<dyn ChalkRepository>,
    pub partners: Vec<SsoPartner>,
    pub signing_key: Vec<u8>,
    pub public_url: String,
}

impl OidcState {
    /// Construct a new `OidcState` from its dependencies.
    pub fn new(
        repo: Arc<dyn ChalkRepository>,
        partners: Vec<SsoPartner>,
        signing_key: Vec<u8>,
        public_url: String,
    ) -> Self {
        Self {
            repo,
            partners,
            signing_key,
            public_url,
        }
    }

    /// Find an OIDC partner by client_id.
    fn find_partner(&self, client_id: &str) -> Option<&SsoPartner> {
        find_client(&self.partners, SsoProtocol::Oidc, client_id)
    }

    /// The partner, if `redirect_uri` is one it registered: the validation
    /// every authorize-side redirect (code, error, or consent denial) passes
    /// before the browser is sent anywhere.
    fn validated_client(
        &self,
        client_id: &str,
        redirect_uri: &str,
    ) -> Result<&SsoPartner, OidcError> {
        let partner = self
            .find_partner(client_id)
            .ok_or_else(|| OidcError::bad_request("unknown client_id"))?;
        if !partner.oidc_redirect_uris.iter().any(|u| u == redirect_uri) {
            return Err(OidcError::bad_request("invalid redirect_uri"));
        }
        Ok(partner)
    }
}

// -- Discovery Document --

#[derive(Serialize)]
struct DiscoveryDocument {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: String,
    jwks_uri: String,
    response_types_supported: Vec<String>,
    subject_types_supported: Vec<String>,
    id_token_signing_alg_values_supported: Vec<String>,
    scopes_supported: Vec<String>,
    grant_types_supported: Vec<String>,
    token_endpoint_auth_methods_supported: Vec<String>,
}

async fn oidc_discovery(State(state): State<Arc<OidcState>>) -> Json<DiscoveryDocument> {
    let base = &state.public_url;
    Json(DiscoveryDocument {
        issuer: base.clone(),
        authorization_endpoint: format!("{base}/idp/oidc/authorize"),
        token_endpoint: format!("{base}/idp/oidc/token"),
        userinfo_endpoint: format!("{base}/idp/oidc/userinfo"),
        jwks_uri: format!("{base}/idp/oidc/jwks"),
        response_types_supported: vec!["code".to_string()],
        subject_types_supported: vec!["public".to_string()],
        id_token_signing_alg_values_supported: vec![crate::certs::JWK_ALG.to_string()],
        scopes_supported: vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
        ],
        grant_types_supported: vec![GRANT_TYPE_AUTHORIZATION_CODE.to_string()],
        token_endpoint_auth_methods_supported: vec![
            "client_secret_post".to_string(),
            "client_secret_basic".to_string(),
        ],
    })
}

// -- JWKS Endpoint --

async fn oidc_jwks(
    State(state): State<Arc<OidcState>>,
) -> Result<Json<crate::certs::JwkSet>, OidcError> {
    crate::certs::jwks_for_key(&state.signing_key)
        .map(Json)
        .map_err(|e| OidcError::internal(format!("invalid signing key: {e}")))
}

// -- Authorization Endpoint (GET) --

#[derive(Deserialize)]
struct AuthorizeParams {
    client_id: String,
    redirect_uri: String,
    response_type: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
}

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "oidc_consent.html")]
struct ConsentTemplate {
    app_name: String,
    scopes: Vec<String>,
    user_name: String,
    user_email: String,
    client_id: String,
    redirect_uri: String,
    response_type: String,
    scope: String,
    state: String,
    nonce: String,
}

/// The browser goes back to the client with `error=access_denied`.
fn access_denied(redirect_uri: &str, oauth_state: Option<&str>) -> Response {
    Redirect::temporary(&append_query(
        redirect_uri,
        &[
            ("error", "access_denied"),
            ("state", oauth_state.unwrap_or("")),
        ],
    ))
    .into_response()
}

async fn oidc_authorize(
    State(state): State<Arc<OidcState>>,
    headers: HeaderMap,
    Query(params): Query<AuthorizeParams>,
) -> Result<Response, OidcError> {
    // Validate response_type
    if params.response_type != "code" {
        return Err(OidcError::bad_request(
            "unsupported response_type, must be 'code'",
        ));
    }

    let partner = state.validated_client(&params.client_id, &params.redirect_uri)?;

    let decision = authorize_decision(state.repo.as_ref(), &headers, partner, Utc::now())
        .await
        .map_err(oidc_db_err)?;

    match decision {
        AuthorizeDecision::Login => {
            // Redirect to login, preserving all OIDC params
            let return_path = build_authorize_return_url(&state.public_url, &params);
            let login_url = format!("/idp/login?redirect={}", urlencoding::encode(&return_path));
            Ok(Redirect::temporary(&login_url).into_response())
        }
        AuthorizeDecision::Denied => Ok(access_denied(
            &params.redirect_uri,
            params.state.as_deref(),
        )),
        // First-party console client: the person already authenticated to
        // this very server — issue the code without a consent page.
        AuthorizeDecision::Granted(user) if params.client_id == CONSOLE_CLIENT_ID => {
            issue_code_redirect(
                &state,
                &params.client_id,
                &params.redirect_uri,
                &params.scope,
                params.nonce.clone(),
                params.state.as_deref(),
                &user.sourced_id,
            )
            .await
        }
        AuthorizeDecision::Granted(user) => {
            let scopes: Vec<String> = params
                .scope
                .split_whitespace()
                .map(|s| s.to_string())
                .collect();

            let template = ConsentTemplate {
                app_name: partner.name.clone(),
                scopes,
                user_name: format!("{} {}", user.given_name, user.family_name),
                user_email: user.email.clone().unwrap_or_default(),
                client_id: params.client_id,
                redirect_uri: params.redirect_uri,
                response_type: params.response_type,
                scope: params.scope,
                state: params.state.unwrap_or_default(),
                nonce: params.nonce.unwrap_or_default(),
            };

            Ok(Html(
                template
                    .render()
                    .map_err(|e| OidcError::internal(format!("template error: {e}")))?,
            )
            .into_response())
        }
    }
}

fn build_authorize_return_url(public_url: &str, params: &AuthorizeParams) -> String {
    let base = format!("{public_url}/idp/oidc/authorize");
    append_query(
        &base,
        &[
            ("client_id", &params.client_id),
            ("redirect_uri", &params.redirect_uri),
            ("response_type", &params.response_type),
            ("scope", &params.scope),
            ("state", params.state.as_deref().unwrap_or("")),
            ("nonce", params.nonce.as_deref().unwrap_or("")),
        ],
    )
}

// -- Consent POST (authorize decision) --

#[derive(Deserialize)]
struct ConsentForm {
    consent: String,
    client_id: String,
    redirect_uri: String,
    #[allow(dead_code)]
    response_type: String,
    scope: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
}

async fn oidc_authorize_consent(
    State(state): State<Arc<OidcState>>,
    headers: HeaderMap,
    Form(form): Form<ConsentForm>,
) -> Result<Response, OidcError> {
    // The client and redirect_uri are validated before either answer. The
    // deny branch used to redirect to whatever redirect_uri the form carried,
    // which made this endpoint an open redirect anyone could POST to.
    let partner = state.validated_client(&form.client_id, &form.redirect_uri)?;

    if form.consent != "approve" {
        return Ok(access_denied(&form.redirect_uri, form.state.as_deref()));
    }

    let user = portal_session_user(state.repo.as_ref(), &headers, Utc::now())
        .await
        .map_err(oidc_db_err)?
        .ok_or_else(|| OidcError::unauthorized("session expired"))?;

    // Approval re-checks admission: the consent form is a POST anyone can
    // build, so it must not be a way around the authorize-time check.
    if !crate::compat_common::user_may_use_partner(state.repo.as_ref(), &user, partner).await {
        return Ok(access_denied(&form.redirect_uri, form.state.as_deref()));
    }

    issue_code_redirect(
        &state,
        &form.client_id,
        &form.redirect_uri,
        &form.scope,
        form.nonce,
        form.state.as_deref(),
        &user.sourced_id,
    )
    .await
}

/// Mint the authorization code and bounce back to the client — the shared
/// tail of consent approval and the first-party skip.
async fn issue_code_redirect(
    state: &Arc<OidcState>,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    nonce: Option<String>,
    oauth_state: Option<&str>,
    user_sourced_id: &str,
) -> Result<Response, OidcError> {
    let url = mint_authorization_code(
        state.repo.as_ref(),
        generate_random_hex(32),
        client_id,
        user_sourced_id,
        redirect_uri,
        scope,
        nonce,
        oauth_state,
        Utc::now(),
    )
    .await
    .map_err(oidc_db_err)?;
    Ok(Redirect::temporary(&url).into_response())
}

// -- Token Endpoint --

#[derive(Deserialize)]
struct TokenRequest {
    grant_type: String,
    code: String,
    redirect_uri: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
}

#[derive(Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    expires_in: i64,
    id_token: String,
}

/// JWT claims for the id_token.
#[derive(Serialize)]
struct IdTokenClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
    iat: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    name: String,
    given_name: String,
    family_name: String,
    role: String,
}

/// Sign `claims` as an RS256 JWT whose `kid` names the published key.
pub(crate) fn sign_id_token<T: Serialize>(signing_key: &[u8], claims: &T) -> Result<String, String> {
    let kid = crate::certs::jwk_from_pem(signing_key)?.kid;
    let encoding_key =
        EncodingKey::from_rsa_pem(signing_key).map_err(|e| format!("signing key error: {e}"))?;
    let mut jwt_header = Header::new(Algorithm::RS256);
    jwt_header.kid = Some(kid);
    encode(&jwt_header, claims, &encoding_key).map_err(|e| format!("JWT encoding error: {e}"))
}

async fn oidc_token(
    State(state): State<Arc<OidcState>>,
    headers: HeaderMap,
    Form(form): Form<TokenRequest>,
) -> Result<Json<TokenResponse>, OidcError> {
    if form.grant_type != GRANT_TYPE_AUTHORIZATION_CODE {
        return Err(OidcError::token_error(
            "unsupported_grant_type",
            "only authorization_code is supported",
        ));
    }

    // Authenticate the client before the code is touched.
    let (client_id, client_secret) = extract_client_credentials(
        &headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    )
    .ok_or_else(|| OidcError::token_error("invalid_client", "client credentials required"))?;
    let partner = state
        .find_partner(&client_id)
        .ok_or_else(|| OidcError::token_error("invalid_client", "unknown client_id"))?;
    if !client_secret_matches(partner, &client_secret) {
        return Err(OidcError::token_error(
            "invalid_client",
            "invalid client_secret",
        ));
    }

    let now = Utc::now();
    let oidc_code = redeem_authorization_code(
        state.repo.as_ref(),
        &form.code,
        &client_id,
        &form.redirect_uri,
        now,
    )
    .await
    .map_err(oidc_db_err)?
    .map_err(|r| OidcError::token_error("invalid_grant", r.description()))?;

    // Look up the user
    let user = state
        .repo
        .get_user(&oidc_code.user_sourced_id)
        .await
        .map_err(oidc_db_err)?
        .ok_or_else(|| OidcError::token_error("server_error", "user not found"))?;

    let claims = IdTokenClaims {
        iss: state.public_url.clone(),
        sub: user.sourced_id.clone(),
        aud: client_id.clone(),
        exp: (now + Duration::seconds(ACCESS_TOKEN_TTL_SECS)).timestamp(),
        iat: now.timestamp(),
        nonce: oidc_code.nonce,
        email: user.email.clone(),
        name: format!("{} {}", user.given_name, user.family_name),
        given_name: user.given_name.clone(),
        family_name: user.family_name.clone(),
        role: role_name(&user.role),
    };
    let id_token = sign_id_token(&state.signing_key, &claims).map_err(OidcError::internal)?;

    let access = issue_access_token(
        state.repo.as_ref(),
        &client_id,
        &user.sourced_id,
        &oidc_code.scope,
        now,
    )
    .await
    .map_err(oidc_db_err)?;

    Ok(Json(TokenResponse {
        access_token: access.token,
        token_type: "Bearer".to_string(),
        expires_in: ACCESS_TOKEN_TTL_SECS,
        id_token,
    }))
}

// -- UserInfo Endpoint --

#[derive(Serialize)]
struct UserInfoResponse {
    sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    name: String,
    given_name: String,
    family_name: String,
    role: String,
}

async fn oidc_userinfo(
    State(state): State<Arc<OidcState>>,
    headers: HeaderMap,
) -> Result<Json<UserInfoResponse>, OidcError> {
    let token = resolve_bearer(state.repo.as_ref(), &headers, Utc::now(), |client| {
        state.find_partner(client).is_some()
    })
    .await
    .map_err(oidc_db_err)?
    .map_err(|r| OidcError::unauthorized(r.description()))?;

    // Look up user
    let user = state
        .repo
        .get_user(&token.user_sourced_id)
        .await
        .map_err(oidc_db_err)?
        .ok_or_else(|| OidcError::internal("user not found"))?;

    Ok(Json(UserInfoResponse {
        sub: user.sourced_id,
        email: user.email,
        name: format!("{} {}", user.given_name, user.family_name),
        given_name: user.given_name,
        family_name: user.family_name,
        role: role_name(&user.role),
    }))
}

// -- Router --

/// Build the OIDC router. Mount at `/idp/oidc`.
pub fn oidc_router(state: Arc<OidcState>) -> Router {
    Router::new()
        .route("/.well-known/openid-configuration", get(oidc_discovery))
        .route("/jwks", get(oidc_jwks))
        .route(
            "/authorize",
            get(oidc_authorize).post(oidc_authorize_consent),
        )
        .route("/token", post(oidc_token))
        .route("/userinfo", get(oidc_userinfo))
        .with_state(state)
}

// -- Error types --

/// OIDC-specific error response.
struct OidcError {
    status: StatusCode,
    error: String,
    description: String,
}

impl OidcError {
    fn bad_request(desc: &str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            error: "invalid_request".to_string(),
            description: desc.to_string(),
        }
    }

    fn unauthorized(desc: &str) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            error: "unauthorized".to_string(),
            description: desc.to_string(),
        }
    }

    fn internal(desc: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            error: "server_error".to_string(),
            description: desc.into(),
        }
    }

    fn token_error(error: &str, desc: &str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            error: error.to_string(),
            description: desc.to_string(),
        }
    }
}

impl IntoResponse for OidcError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({
            "error": self.error,
            "error_description": self.description,
        });
        (self.status, Json(body)).into_response()
    }
}

fn oidc_db_err(e: ChalkError) -> OidcError {
    OidcError::internal(format!("database error: {e}"))
}

// -- Unit Tests --

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use chalk_core::db::repository::{
        AccessTokenRepository, OidcCodeRepository, PortalSessionRepository, UserRepository,
    };
    use chalk_core::db::sqlite::SqliteRepository;
    use chalk_core::models::common::{RoleType, Status};
    use chalk_core::models::sso::{
        OidcAuthorizationCode, PortalSession, SsoPartner, SsoPartnerSource, SsoProtocol,
    };
    use chalk_core::models::user::User;
    use chrono::Utc;
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use tower::ServiceExt;

    /// Generate a test RSA key pair and return PEM bytes.
    fn test_signing_key() -> Vec<u8> {
        // rsa 0.9 is built against rand_core 0.6 while rand 0.9 uses 0.9, so an
        // RNG from `rand` no longer satisfies its bound. Take the one rsa itself
        // re-exports rather than pinning rand back.
        let mut rng = rsa::rand_core::OsRng;
        let private_key =
            rsa::RsaPrivateKey::new(&mut rng, 2048).expect("failed to generate RSA key");
        let pem = private_key
            .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
            .expect("failed to encode PEM");
        pem.as_bytes().to_vec()
    }

    fn test_partner() -> SsoPartner {
        SsoPartner {
            id: "partner-oidc-1".to_string(),
            name: "Test OIDC App".to_string(),
            logo_url: None,
            protocol: SsoProtocol::Oidc,
            enabled: true,
            source: SsoPartnerSource::Toml,
            tenant_id: None,
            roles: vec![],
            audience: None,
            saml_entity_id: None,
            saml_acs_url: None,
            oidc_client_id: Some("test-client".to_string()),
            oidc_client_secret: Some("test-secret".to_string()),
            oidc_redirect_uris: vec!["https://app.example.com/callback".to_string()],
            launch_url: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    async fn test_repo() -> SqliteRepository {
        use chalk_core::db::DatabasePool;
        let pool = DatabasePool::new_sqlite_memory().await.expect("memory DB");
        match pool {
            DatabasePool::Sqlite(p) => SqliteRepository::new(p),

            DatabasePool::Postgres(_) => unreachable!("test setup uses sqlite memory"),
        }
    }

    fn test_state(repo: SqliteRepository, key: Vec<u8>) -> Arc<OidcState> {
        let repo: Arc<dyn ChalkRepository> = Arc::new(repo);
        Arc::new(OidcState {
            repo,
            partners: vec![test_partner()],
            signing_key: key,
            public_url: "https://chalk.school.edu".to_string(),
        })
    }

    fn test_app(state: Arc<OidcState>) -> Router {
        oidc_router(state)
    }

    #[tokio::test]
    async fn discovery_has_all_required_fields() {
        let key = test_signing_key();
        let repo = test_repo().await;
        let state = test_state(repo, key);
        let app = test_app(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(doc["issuer"], "https://chalk.school.edu");
        assert_eq!(
            doc["authorization_endpoint"],
            "https://chalk.school.edu/idp/oidc/authorize"
        );
        assert_eq!(
            doc["token_endpoint"],
            "https://chalk.school.edu/idp/oidc/token"
        );
        assert_eq!(
            doc["userinfo_endpoint"],
            "https://chalk.school.edu/idp/oidc/userinfo"
        );
        assert_eq!(doc["jwks_uri"], "https://chalk.school.edu/idp/oidc/jwks");
        assert!(doc["response_types_supported"].is_array());
        assert!(doc["scopes_supported"].is_array());
        assert!(doc["grant_types_supported"].is_array());
        assert!(doc["id_token_signing_alg_values_supported"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("RS256")));
    }

    #[tokio::test]
    async fn jwks_returns_valid_jwk_format() {
        let key = test_signing_key();
        let repo = test_repo().await;
        let state = test_state(repo, key);
        let app = test_app(state);

        let resp = app
            .oneshot(Request::builder().uri("/jwks").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let jwks: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert!(jwks["keys"].is_array());
        let keys = jwks["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 1);

        let key = &keys[0];
        assert_eq!(key["kty"], "RSA");
        assert_eq!(key["use"], "sig");
        assert_eq!(key["alg"], "RS256");
        // The kid is the key's RFC 7638 thumbprint, not a constant.
        assert_eq!(key["kid"].as_str().unwrap().len(), 43);
        assert!(key["n"].is_string());
        assert!(key["e"].is_string());
        // Verify n and e are valid base64url
        assert!(URL_SAFE_NO_PAD.decode(key["n"].as_str().unwrap()).is_ok());
        assert!(URL_SAFE_NO_PAD.decode(key["e"].as_str().unwrap()).is_ok());
    }

    #[tokio::test]
    async fn authorize_rejects_unknown_client_id() {
        let key = test_signing_key();
        let repo = test_repo().await;
        let state = test_state(repo, key);
        let app = test_app(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/authorize?client_id=unknown&redirect_uri=https://evil.com&response_type=code&scope=openid")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let err: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(err["error_description"]
            .as_str()
            .unwrap()
            .contains("client_id"));
    }

    #[tokio::test]
    async fn authorize_rejects_invalid_redirect_uri() {
        let key = test_signing_key();
        let repo = test_repo().await;
        let state = test_state(repo, key);
        let app = test_app(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/authorize?client_id=test-client&redirect_uri=https://evil.com/callback&response_type=code&scope=openid")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let err: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(err["error_description"]
            .as_str()
            .unwrap()
            .contains("redirect_uri"));
    }

    #[tokio::test]
    async fn token_rejects_invalid_client_credentials() {
        let key = test_signing_key();
        let repo = test_repo().await;

        // Create a valid auth code first
        let now = Utc::now();
        let code = OidcAuthorizationCode {
            code: "test-code-123".to_string(),
            client_id: "test-client".to_string(),
            user_sourced_id: "user-1".to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid profile email".to_string(),
            nonce: None,
            created_at: now,
            expires_at: now + Duration::minutes(10),
        };
        repo.create_oidc_code(&code).await.unwrap();

        let state = test_state(repo, key);
        let app = test_app(state);

        let body = "grant_type=authorization_code&code=test-code-123&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&client_secret=wrong-secret";
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let err: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(err["error"], "invalid_client");
    }

    #[tokio::test]
    async fn token_rejects_expired_code() {
        let key = test_signing_key();
        let repo = test_repo().await;

        // Create an expired auth code
        let now = Utc::now();
        let code = OidcAuthorizationCode {
            code: "expired-code".to_string(),
            client_id: "test-client".to_string(),
            user_sourced_id: "user-1".to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            nonce: None,
            created_at: now - Duration::minutes(20),
            expires_at: now - Duration::minutes(10),
        };
        repo.create_oidc_code(&code).await.unwrap();

        let state = test_state(repo, key);
        let app = test_app(state);

        let body = "grant_type=authorization_code&code=expired-code&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&client_secret=test-secret";
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let err: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(err["error"], "invalid_grant");
        assert!(err["error_description"]
            .as_str()
            .unwrap()
            .contains("expired"));
    }

    #[tokio::test]
    async fn full_token_and_userinfo_flow() {
        use chalk_core::db::repository::OrgRepository;
        use chalk_core::models::common::OrgType;
        use chalk_core::models::org::Org;

        let key = test_signing_key();
        let repo = test_repo().await;

        // Create org first (FK constraint)
        let org = Org {
            sourced_id: "org-1".to_string(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            name: "Test School".to_string(),
            org_type: OrgType::School,
            identifier: None,
            parent: None,
            children: vec![],
        };
        repo.upsert_org(&org).await.unwrap();

        // Create a test user
        let user = User {
            sourced_id: "user-1".to_string(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            username: "jdoe".to_string(),
            user_ids: vec![],
            enabled_user: true,
            given_name: "John".to_string(),
            family_name: "Doe".to_string(),
            middle_name: None,
            role: RoleType::Student,
            identifier: None,
            email: Some("jdoe@school.edu".to_string()),
            sms: None,
            phone: None,
            agents: vec![],
            orgs: vec!["org-1".to_string()],
            grades: vec!["09".to_string()],
        };
        repo.upsert_user(&user).await.unwrap();

        // Create a valid auth code
        let now = Utc::now();
        let code = OidcAuthorizationCode {
            code: "valid-code".to_string(),
            client_id: "test-client".to_string(),
            user_sourced_id: "user-1".to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid profile email".to_string(),
            nonce: Some("test-nonce".to_string()),
            created_at: now,
            expires_at: now + Duration::minutes(10),
        };
        repo.create_oidc_code(&code).await.unwrap();

        let state = test_state(repo, key);

        // -- Token request --
        let app = test_app(Arc::clone(&state));
        let body = "grant_type=authorization_code&code=valid-code&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&client_secret=test-secret";
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let token_resp: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();

        assert_eq!(token_resp["token_type"], "Bearer");
        assert_eq!(token_resp["expires_in"], 3600);
        assert!(token_resp["access_token"].is_string());
        assert!(token_resp["id_token"].is_string());

        let access_token = token_resp["access_token"].as_str().unwrap();

        // -- Verify id_token is a valid JWT --
        let id_token = token_resp["id_token"].as_str().unwrap();
        let parts: Vec<&str> = id_token.split('.').collect();
        assert_eq!(parts.len(), 3, "JWT should have 3 parts");

        // Decode payload
        let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[1])
            .unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&payload_bytes).unwrap();
        assert_eq!(claims["sub"], "user-1");
        assert_eq!(claims["aud"], "test-client");
        assert_eq!(claims["email"], "jdoe@school.edu");
        assert_eq!(claims["given_name"], "John");
        assert_eq!(claims["family_name"], "Doe");
        assert_eq!(claims["nonce"], "test-nonce");
        assert_eq!(claims["role"], "student");

        // -- UserInfo request --
        let app = test_app(state);
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/userinfo")
                    .header("authorization", format!("Bearer {}", access_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let userinfo: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(userinfo["sub"], "user-1");
        assert_eq!(userinfo["email"], "jdoe@school.edu");
        assert_eq!(userinfo["name"], "John Doe");
        assert_eq!(userinfo["given_name"], "John");
        assert_eq!(userinfo["family_name"], "Doe");
        assert_eq!(userinfo["role"], "student");
    }

    #[tokio::test]
    async fn userinfo_rejects_missing_bearer() {
        let key = test_signing_key();
        let repo = test_repo().await;
        let state = test_state(repo, key);
        let app = test_app(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/userinfo")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn userinfo_rejects_invalid_token() {
        let key = test_signing_key();
        let repo = test_repo().await;
        let state = test_state(repo, key);
        let app = test_app(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/userinfo")
                    .header("authorization", "Bearer invalid-token-xyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn oidc_state_find_partner_filters_by_protocol() {
        let repo = test_repo().await;
        let mut saml_partner = test_partner();
        saml_partner.protocol = SsoProtocol::Saml;
        saml_partner.oidc_client_id = Some("test-client".to_string());

        let state = OidcState {
            repo: Arc::new(repo),
            partners: vec![saml_partner],
            signing_key: vec![],
            public_url: String::new(),
        };

        assert!(state.find_partner("test-client").is_none());
    }

    #[tokio::test]
    async fn oidc_state_find_partner_filters_disabled() {
        let repo = test_repo().await;
        let mut disabled = test_partner();
        disabled.enabled = false;

        let state = OidcState {
            repo: Arc::new(repo),
            partners: vec![disabled],
            signing_key: vec![],
            public_url: String::new(),
        };

        assert!(state.find_partner("test-client").is_none());
    }

    /// The first-party console client skips consent: with a live portal
    /// session, authorize answers 307-to-callback with a code — no consent
    /// page in between. A third-party client still gets the consent page.
    #[tokio::test]
    async fn console_client_skips_consent_but_third_parties_do_not() {

        let key = test_signing_key();
        let repo = test_repo().await;
        // The roster user the portal session belongs to.
        repo.upsert_user(&User {
            sourced_id: "user-1".to_string(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            username: "jdoe".to_string(),
            user_ids: vec![],
            enabled_user: true,
            given_name: "John".to_string(),
            family_name: "Doe".to_string(),
            middle_name: None,
            role: RoleType::Student,
            identifier: None,
            email: Some("jdoe@school.edu".to_string()),
            sms: None,
            phone: None,
            agents: vec![],
            orgs: vec![],
            grades: vec![],
        })
        .await
        .unwrap();
        repo.create_portal_session(&PortalSession {
            id: "psess-1".to_string(),
            user_sourced_id: "user-1".to_string(),
            created_at: Utc::now(),
            expires_at: Utc::now() + Duration::hours(1),
        })
        .await
        .unwrap();

        let mut console_partner = test_partner();
        console_partner.oidc_client_id = Some(CONSOLE_CLIENT_ID.to_string());
        console_partner.oidc_redirect_uris =
            vec!["https://chalk.school.edu/login/sso/callback".to_string()];
        let repo_arc: Arc<dyn ChalkRepository> = Arc::new(repo);
        let state = Arc::new(OidcState {
            repo: repo_arc,
            partners: vec![test_partner(), console_partner],
            signing_key: key,
            public_url: "https://chalk.school.edu".to_string(),
        });

        // Console client: straight to the callback with a code.
        let resp = test_app(state.clone())
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/authorize?client_id={CONSOLE_CLIENT_ID}&redirect_uri=https%3A%2F%2Fchalk.school.edu%2Flogin%2Fsso%2Fcallback&response_type=code&scope=openid%20email&state=n-1"
                    ))
                    .header("cookie", "chalk_portal=psess-1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = resp
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            location.starts_with("https://chalk.school.edu/login/sso/callback?code="),
            "got {location}"
        );
        assert!(location.contains("state=n-1"));

        // Third-party client with the same session: the consent page renders.
        let resp = test_app(state)
            .oneshot(
                Request::builder()
                    .uri("/authorize?client_id=test-client&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&response_type=code&scope=openid")
                    .header("cookie", "chalk_portal=psess-1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "consent page, not a redirect"
        );
    }

    // -- Shared fixtures for the regressions below --

    fn student(id: &str) -> User {
        User {
            sourced_id: id.to_string(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            username: id.to_string(),
            user_ids: vec![],
            enabled_user: true,
            given_name: "Sam".to_string(),
            family_name: "Student".to_string(),
            middle_name: None,
            role: RoleType::Student,
            identifier: None,
            email: Some(format!("{id}@school.edu")),
            sms: None,
            phone: None,
            agents: vec![],
            orgs: vec![],
            grades: vec![],
        }
    }

    /// A repo with `user` signed in under portal session "psess".
    async fn signed_in(user: &User) -> SqliteRepository {
        let repo = test_repo().await;
        repo.upsert_user(user).await.unwrap();
        repo.create_portal_session(&PortalSession {
            id: "psess".to_string(),
            user_sourced_id: user.sourced_id.clone(),
            created_at: Utc::now(),
            expires_at: Utc::now() + Duration::hours(1),
        })
        .await
        .unwrap();
        repo
    }

    fn state_with(repo: SqliteRepository, partners: Vec<SsoPartner>) -> Arc<OidcState> {
        Arc::new(OidcState {
            repo: Arc::new(repo),
            partners,
            signing_key: test_signing_key(),
            public_url: "https://chalk.school.edu".to_string(),
        })
    }

    async fn send(app: Router, req: Request<Body>) -> (StatusCode, String, serde_json::Value) {
        let resp = app.oneshot(req).await.unwrap();
        let status = resp.status();
        let location = resp
            .headers()
            .get("location")
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, location, json)
    }

    fn token_request(code: &str, redirect_uri: &str) -> Request<Body> {
        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri={}&client_id=test-client&client_secret=test-secret",
            urlencoding::encode(redirect_uri)
        );
        Request::builder()
            .method("POST")
            .uri("/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap()
    }

    async fn store_code(repo: &SqliteRepository, code: &str, user: &str) {
        let now = Utc::now();
        repo.create_oidc_code(&OidcAuthorizationCode {
            code: code.to_string(),
            client_id: "test-client".to_string(),
            user_sourced_id: user.to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            nonce: None,
            created_at: now,
            expires_at: now + Duration::minutes(10),
        })
        .await
        .unwrap();
    }

    #[test]
    fn conforms_to_tla_oidc_authorization_code() {
        use crate::compat_common::{RedeemRejection, CODE_TTL_MINUTES};
        let spec = chalk_formal::Spec::load("OidcAuthorizationCode");
        spec.assert_predicate(
            "TokenProtocols",
            SsoProtocol::ALL,
            |p| p.to_string(),
            |p| p.issues_oauth_tokens(),
        );
        spec.assert_strings("GrantTypes", [GRANT_TYPE_AUTHORIZATION_CODE]);
        spec.assert_int("CodeTtlMinutes", CODE_TTL_MINUTES);
        spec.assert_int("AccessTokenTtlSeconds", ACCESS_TOKEN_TTL_SECS);
        spec.assert_strings(
            "RedeemRejections",
            RedeemRejection::ALL.iter().map(|r| r.as_str()),
        );
    }

    /// Two token requests racing on one code: exactly one gets tokens. The
    /// endpoint used to ignore whether its DELETE removed anything, so both
    /// requests that had read the row went on to issue tokens.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_code_redeemed_concurrently_yields_one_token_response() {
        let user = student("user-1");
        let repo = signed_in(&user).await;
        for i in 0..8 {
            store_code(&repo, &format!("race-{i}"), "user-1").await;
        }
        let state = state_with(repo, vec![test_partner()]);
        for i in 0..8 {
            let code = format!("race-{i}");
            let a = send(
                test_app(state.clone()),
                token_request(&code, "https://app.example.com/callback"),
            );
            let b = send(
                test_app(state.clone()),
                token_request(&code, "https://app.example.com/callback"),
            );
            let ((sa, _, ja), (sb, _, jb)) = tokio::join!(a, b);
            let ok = [sa, sb].iter().filter(|s| **s == StatusCode::OK).count();
            assert_eq!(ok, 1, "code {code}: {sa} {ja} / {sb} {jb}");
            let loser = if sa == StatusCode::OK { jb } else { ja };
            assert_eq!(loser["error"], "invalid_grant");
        }
    }

    #[tokio::test]
    async fn a_code_cannot_be_redeemed_twice() {
        let user = student("user-1");
        let repo = signed_in(&user).await;
        store_code(&repo, "once", "user-1").await;
        let state = state_with(repo, vec![test_partner()]);
        let cb = "https://app.example.com/callback";
        let (first, _, _) = send(test_app(state.clone()), token_request("once", cb)).await;
        assert_eq!(first, StatusCode::OK);
        let (second, _, err) = send(test_app(state), token_request("once", cb)).await;
        assert_eq!(second, StatusCode::BAD_REQUEST);
        assert_eq!(err["error"], "invalid_grant");
    }

    /// Codes and access tokens are different things: a token is not a code
    /// (it used to be stored as one and could be "redeemed" for a fresh token
    /// forever), and a code is not a bearer credential.
    #[tokio::test]
    async fn codes_and_access_tokens_are_not_interchangeable() {
        let user = student("user-1");
        let repo = signed_in(&user).await;
        store_code(&repo, "code-x", "user-1").await;
        let state = state_with(repo, vec![test_partner()]);
        let cb = "https://app.example.com/callback";

        // A code presented as a bearer token.
        let (status, _, _) = send(
            test_app(state.clone()),
            Request::builder()
                .uri("/userinfo")
                .header("authorization", "Bearer code-x")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _, tokens) = send(test_app(state.clone()), token_request("code-x", cb)).await;
        assert_eq!(status, StatusCode::OK);
        let access = tokens["access_token"].as_str().unwrap().to_string();

        // The access token presented as a code, with the empty redirect_uri
        // the old access-token rows carried.
        let (status, _, err) = send(test_app(state.clone()), token_request(&access, "")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(err["error"], "invalid_grant");
        // And the token itself still works.
        let (status, _, info) = send(
            test_app(state),
            Request::builder()
                .uri("/userinfo")
                .header("authorization", format!("Bearer {access}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(info["sub"], "user-1");
    }

    /// A token issued to a Clever-compatible partner is not an OIDC userinfo
    /// credential, nor is one whose partner has been disabled.
    #[tokio::test]
    async fn userinfo_refuses_tokens_of_other_protocols_and_disabled_partners() {
        let user = student("user-1");
        let repo = signed_in(&user).await;
        let now = Utc::now();
        for (tok, client) in [("clever-tok", "clever-client"), ("off-tok", "off-client")] {
            repo.create_access_token(&chalk_core::models::access_token::AccessToken::issue(
                tok.to_string(),
                client,
                "user-1",
                "openid",
                now,
                3600,
            ))
            .await
            .unwrap();
        }
        let mut clever = test_partner();
        clever.protocol = SsoProtocol::CleverCompat;
        clever.oidc_client_id = Some("clever-client".to_string());
        let mut disabled = test_partner();
        disabled.enabled = false;
        disabled.oidc_client_id = Some("off-client".to_string());
        let state = state_with(repo, vec![test_partner(), clever, disabled]);
        for tok in ["clever-tok", "off-tok"] {
            let (status, _, _) = send(
                test_app(state.clone()),
                Request::builder()
                    .uri("/userinfo")
                    .header("authorization", format!("Bearer {tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{tok}");
        }
    }

    /// A partner limited to teachers must not hand a student a code just
    /// because the student asked its authorize endpoint directly: the portal
    /// hides the tile, but authorize never checked.
    #[tokio::test]
    async fn authorize_denies_a_user_the_partner_does_not_admit() {
        let user = student("user-1");
        let repo = signed_in(&user).await;
        let mut teachers_only = test_partner();
        teachers_only.roles = vec!["teacher".to_string()];
        teachers_only.oidc_client_id = Some(CONSOLE_CLIENT_ID.to_string());
        let state = state_with(repo, vec![teachers_only]);
        let (status, location, _) = send(
            test_app(state),
            Request::builder()
                .uri(format!(
                    "/authorize?client_id={CONSOLE_CLIENT_ID}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&response_type=code&scope=openid&state=s%201"
                ))
                .header("cookie", "chalk_portal=psess")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            location,
            "https://app.example.com/callback?error=access_denied&state=s%201"
        );
    }

    /// A session whose account has since been disabled is no session.
    #[tokio::test]
    async fn authorize_sends_a_disabled_account_to_login() {
        let mut user = student("user-1");
        user.enabled_user = false;
        let repo = signed_in(&user).await;
        let state = state_with(repo, vec![test_partner()]);
        let (status, location, _) = send(
            test_app(state),
            Request::builder()
                .uri("/authorize?client_id=test-client&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&response_type=code&scope=openid")
                .header("cookie", "chalk_portal=psess")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
        assert!(location.starts_with("/idp/login?redirect="), "{location}");
    }

    fn consent(body: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/authorize")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("cookie", "chalk_portal=psess")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    /// Denying consent used to redirect to whatever redirect_uri the form
    /// carried: a POST anyone could build, making this an open redirect.
    #[tokio::test]
    async fn consent_deny_only_redirects_to_a_registered_uri() {
        let user = student("user-1");
        let repo = signed_in(&user).await;
        let state = state_with(repo, vec![test_partner()]);
        let (status, location, _) = send(
            test_app(state.clone()),
            consent("consent=deny&client_id=test-client&redirect_uri=https%3A%2F%2Fevil.example%2F&response_type=code&scope=openid"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(location.is_empty());

        let (status, location, _) = send(
            test_app(state),
            consent("consent=deny&client_id=test-client&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&response_type=code&scope=openid&state=a%26b"),
        )
        .await;
        assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
        // state is URL-encoded, not spliced in raw.
        assert_eq!(
            location,
            "https://app.example.com/callback?error=access_denied&state=a%26b"
        );
    }

    /// A redirect_uri registered with a query of its own keeps it, and the
    /// code is appended with `&`; an empty nonce is no nonce.
    #[tokio::test]
    async fn approve_appends_the_code_to_a_redirect_uri_with_a_query() {
        let user = student("user-1");
        let repo = signed_in(&user).await;
        let mut partner = test_partner();
        partner.oidc_redirect_uris = vec!["https://app.example.com/cb?tenant=9".to_string()];
        let state = state_with(repo, vec![partner]);
        let (status, location, _) = send(
            test_app(state.clone()),
            consent("consent=approve&client_id=test-client&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb%3Ftenant%3D9&response_type=code&scope=openid&state=&nonce="),
        )
        .await;
        assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
        assert!(
            location.starts_with("https://app.example.com/cb?tenant=9&code="),
            "{location}"
        );
        assert!(!location.contains("state="), "{location}");
        let code = location.rsplit("code=").next().unwrap();
        let row = state.repo.get_oidc_code(code).await.unwrap().unwrap();
        assert_eq!(row.nonce, None, "an empty nonce must not become nonce \"\"");
    }

    /// `chalk init` writes a PKCS#8 key. The JWKS endpoint parsed PKCS#1 only
    /// and answered 500 for it, so no relying party could verify an id_token.
    /// The id_token's kid must also name the key the JWKS publishes.
    #[tokio::test]
    async fn jwks_publishes_a_pkcs8_key_and_tokens_name_it() {
        let (_cert, key_pem) = crate::certs::generate_saml_keypair("chalk.school.edu").unwrap();
        let user = student("user-1");
        let repo = signed_in(&user).await;
        store_code(&repo, "kid-code", "user-1").await;
        let state = Arc::new(OidcState {
            repo: Arc::new(repo),
            partners: vec![test_partner()],
            signing_key: key_pem.into_bytes(),
            public_url: "https://chalk.school.edu".to_string(),
        });
        let (status, _, jwks) = send(
            test_app(state.clone()),
            Request::builder().uri("/jwks").body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let kid = jwks["keys"][0]["kid"].as_str().unwrap().to_string();

        let (status, _, tokens) = send(
            test_app(state),
            token_request("kid-code", "https://app.example.com/callback"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{tokens}");
        let id_token = tokens["id_token"].as_str().unwrap();
        let header = id_token.split('.').next().unwrap();
        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap();
        assert_eq!(header["kid"], kid.as_str());
        assert_eq!(header["alg"], "RS256");
    }
}
