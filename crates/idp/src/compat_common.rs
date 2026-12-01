//! Shared helper functions used across SSO compatibility modules.
//!
//! These helpers are used by the OIDC, Clever-compat, ClassLink-compat,
//! portal, and routes modules. Centralised here to avoid duplication: the
//! authorization-code grant runs three ways (OIDC, Clever, ClassLink) and
//! every one of them must mint, redeem, and honour codes and tokens by the
//! same rules (formal/tla/OidcAuthorizationCode.tla).

use axum::http::{header, HeaderMap};
use base64::Engine;
use chalk_core::db::repository::ChalkRepository;
use chalk_core::error::Result;
use chalk_core::models::access_token::AccessToken;
use chalk_core::models::common::{RoleType, Status};
use chalk_core::models::sso::{OidcAuthorizationCode, SsoPartner, SsoProtocol};
use chalk_core::models::user::User;
use chrono::{DateTime, Duration, Utc};
use rand::Rng;

/// The portal session cookie, read by every endpoint that acts for a
/// signed-in person.
pub const PORTAL_COOKIE: &str = "chalk_portal";
/// The only `grant_type` any of the token endpoints accepts.
pub const GRANT_TYPE_AUTHORIZATION_CODE: &str = "authorization_code";
/// How long an authorization code may wait to be redeemed.
pub const CODE_TTL_MINUTES: i64 = 10;
/// How long an access token (and the id_token issued with it) lives.
pub const ACCESS_TOKEN_TTL_SECS: i64 = 3600;

/// Extract a named cookie value from request headers.
pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|pair| {
            let pair = pair.trim();
            let (k, v) = pair.split_once('=')?;
            if k.trim() == name {
                Some(v.trim().to_string())
            } else {
                None
            }
        })
}

/// Generate a cryptographically random hex string of `byte_count` bytes.
pub fn generate_random_hex(byte_count: usize) -> String {
    let mut bytes = vec![0u8; byte_count];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Extract client credentials from HTTP Basic auth header or form body.
///
/// Tries HTTP Basic authentication first, falling back to form body parameters.
pub fn extract_client_credentials(
    headers: &HeaderMap,
    form_client_id: Option<&str>,
    form_client_secret: Option<&str>,
) -> Option<(String, String)> {
    // Try HTTP Basic first
    if let Some(auth) = headers.get(header::AUTHORIZATION) {
        if let Ok(auth_str) = auth.to_str() {
            if let Some(encoded) = auth_str.strip_prefix("Basic ") {
                if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) {
                    if let Ok(cred_str) = String::from_utf8(decoded) {
                        if let Some((id, secret)) = cred_str.split_once(':') {
                            return Some((id.to_string(), secret.to_string()));
                        }
                    }
                }
            }
        }
    }

    // Fall back to form body
    match (form_client_id, form_client_secret) {
        (Some(id), Some(secret)) if !id.is_empty() && !secret.is_empty() => {
            Some((id.to_string(), secret.to_string()))
        }
        _ => None,
    }
}

/// Escape text for an HTML body or attribute.
pub fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

/// `uri` with `params` appended as a query string. A registered redirect URI
/// may carry a query of its own (RFC 6749 §3.1.2 says it must be kept), so
/// the separator is `&` when one is already there; the old `{uri}?code=`
/// produced `?a=b?code=...` for such clients. Empty values are skipped, so an
/// absent `state` is simply not sent.
pub fn append_query(uri: &str, params: &[(&str, &str)]) -> String {
    let mut out = uri.to_string();
    let mut sep = if uri.contains('?') { '&' } else { '?' };
    for (k, v) in params.iter().filter(|(_, v)| !v.is_empty()) {
        out.push(sep);
        out.push_str(&urlencoding::encode(k));
        out.push('=');
        out.push_str(&urlencoding::encode(v));
        sep = '&';
    }
    out
}

/// The enabled partner of `protocol` registered with `client_id`.
pub fn find_client<'a>(
    partners: &'a [SsoPartner],
    protocol: SsoProtocol,
    client_id: &str,
) -> Option<&'a SsoPartner> {
    partners.iter().find(|p| {
        p.protocol == protocol && p.enabled && p.oidc_client_id.as_deref() == Some(client_id)
    })
}

/// Whether `secret` is the partner's client secret, compared in constant time
/// so a token endpoint does not leak how much of a guess was right. A partner
/// with no secret configured authenticates nobody.
pub fn client_secret_matches(partner: &SsoPartner, secret: &str) -> bool {
    let Some(expected) = partner.oidc_client_secret.as_deref() else {
        return false;
    };
    if expected.len() != secret.len() {
        return false;
    }
    expected
        .bytes()
        .zip(secret.bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

// -- Who may sign in, and to what ------------------------------------------

/// Whether an account may sign in at all: active in the roster and not
/// disabled. A student who has left keeps their roster row (marked
/// `tobedeleted` or disabled) and must lose IdP access with it.
pub fn is_login_eligible(user: &User) -> bool {
    user.status == Status::Active && user.enabled_user
}

/// The role name partner role lists are written in (the serde form).
pub fn role_name(role: &RoleType) -> String {
    role.as_str().to_string()
}

/// The classes, orgs (schools) and grades a partner's audience is matched
/// against. Classes come from the user's active enrollments; orgs from the
/// user record plus the schools of those enrollments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AudienceContext {
    pub classes: Vec<String>,
    pub orgs: Vec<String>,
    pub grades: Vec<String>,
}

/// Compute a user's [`AudienceContext`].
pub async fn audience_context(repo: &dyn ChalkRepository, user: &User) -> AudienceContext {
    let mut orgs = user.orgs.clone();
    let mut classes = Vec::new();
    if let Ok(enrollments) = repo.list_enrollments_for_user(&user.sourced_id).await {
        for e in enrollments {
            if e.status == Status::Active {
                classes.push(e.class);
                if !orgs.contains(&e.school) {
                    orgs.push(e.school);
                }
            }
        }
    }
    AudienceContext {
        classes,
        orgs,
        grades: user.grades.clone(),
    }
}

/// Whether `user` may be signed in to `partner` right now: an eligible
/// account, an allowed role, and within the partner's audience. The one
/// check every path that hands a partner an identity makes.
pub async fn user_may_use_partner(
    repo: &dyn ChalkRepository,
    user: &User,
    partner: &SsoPartner,
) -> bool {
    if !is_login_eligible(user) {
        return false;
    }
    let ctx = audience_context(repo, user).await;
    partner.admits(&role_name(&user.role), &ctx.classes, &ctx.orgs, &ctx.grades)
}

/// The person a request's portal session belongs to: a live, unexpired
/// session whose account is still eligible. `None` sends them to log in.
pub async fn portal_session_user(
    repo: &dyn ChalkRepository,
    headers: &HeaderMap,
    now: DateTime<Utc>,
) -> Result<Option<User>> {
    let Some(session_id) = extract_cookie(headers, PORTAL_COOKIE) else {
        return Ok(None);
    };
    let Some(session) = repo.get_portal_session(&session_id).await? else {
        return Ok(None);
    };
    if session.expires_at <= now {
        return Ok(None);
    }
    Ok(repo
        .get_user(&session.user_sourced_id)
        .await?
        .filter(is_login_eligible))
}

/// What an authorize endpoint should do once the client and redirect_uri
/// have been validated.
#[derive(Debug)]
pub enum AuthorizeDecision {
    /// No live session: send the browser to log in and come back.
    Login,
    /// Signed in, but the partner does not admit this user: bounce back to
    /// the client with `error=access_denied` and no code.
    Denied,
    /// Signed in and admitted.
    Granted(Box<User>),
}

/// Decide an authorize request for `partner`.
pub async fn authorize_decision(
    repo: &dyn ChalkRepository,
    headers: &HeaderMap,
    partner: &SsoPartner,
    now: DateTime<Utc>,
) -> Result<AuthorizeDecision> {
    let Some(user) = portal_session_user(repo, headers, now).await? else {
        return Ok(AuthorizeDecision::Login);
    };
    if user_may_use_partner(repo, &user, partner).await {
        Ok(AuthorizeDecision::Granted(Box::new(user)))
    } else {
        Ok(AuthorizeDecision::Denied)
    }
}

// -- Authorization codes ------------------------------------------------------

/// Store a fresh authorization code and return the URL that hands it to the
/// client.
#[allow(clippy::too_many_arguments)]
pub async fn mint_authorization_code(
    repo: &dyn ChalkRepository,
    code: String,
    client_id: &str,
    user_sourced_id: &str,
    redirect_uri: &str,
    scope: &str,
    nonce: Option<String>,
    oauth_state: Option<&str>,
    now: DateTime<Utc>,
) -> Result<String> {
    let row = OidcAuthorizationCode {
        code: code.clone(),
        client_id: client_id.to_string(),
        user_sourced_id: user_sourced_id.to_string(),
        redirect_uri: redirect_uri.to_string(),
        scope: scope.to_string(),
        nonce: nonce.filter(|n| !n.is_empty()),
        created_at: now,
        expires_at: now + Duration::minutes(CODE_TTL_MINUTES),
    };
    repo.create_oidc_code(&row).await?;
    Ok(append_query(
        redirect_uri,
        &[("code", &code), ("state", oauth_state.unwrap_or(""))],
    ))
}

/// Why a token endpoint refused an authorization code presented by an
/// authenticated client. All of them answer `invalid_grant`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedeemRejection {
    /// Unknown, or already redeemed (possibly by a request racing this one).
    NotFound,
    Expired,
    ClientMismatch,
    RedirectMismatch,
}

impl RedeemRejection {
    pub const ALL: [RedeemRejection; 4] = [
        RedeemRejection::NotFound,
        RedeemRejection::Expired,
        RedeemRejection::ClientMismatch,
        RedeemRejection::RedirectMismatch,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            RedeemRejection::NotFound => "not_found",
            RedeemRejection::Expired => "expired",
            RedeemRejection::ClientMismatch => "client_mismatch",
            RedeemRejection::RedirectMismatch => "redirect_mismatch",
        }
    }

    /// The `error_description` sent with `invalid_grant`.
    pub fn description(&self) -> &'static str {
        match self {
            RedeemRejection::NotFound => "authorization code not found",
            RedeemRejection::Expired => "authorization code expired",
            RedeemRejection::ClientMismatch => "client_id mismatch",
            RedeemRejection::RedirectMismatch => "redirect_uri mismatch",
        }
    }
}

/// The checks a consumed code must still pass: unexpired, minted for this
/// client, and presented with the exact redirect_uri it was minted for. A row
/// with no redirect_uri was never an authorization code (the access tokens
/// once shared this table) and is refused.
pub fn check_redemption(
    row: &OidcAuthorizationCode,
    client_id: &str,
    redirect_uri: &str,
    now: DateTime<Utc>,
) -> std::result::Result<(), RedeemRejection> {
    if row.expires_at <= now {
        return Err(RedeemRejection::Expired);
    }
    if row.client_id != client_id {
        return Err(RedeemRejection::ClientMismatch);
    }
    if row.redirect_uri.is_empty() || row.redirect_uri != redirect_uri {
        return Err(RedeemRejection::RedirectMismatch);
    }
    Ok(())
}

/// Redeem an authorization code exactly once.
///
/// The row is deleted before anything else, and only the request whose
/// DELETE actually removed it may continue. The OIDC endpoint used to ignore
/// that result, and Clever/ClassLink checked the row before deleting it, so
/// two requests racing on one code (a client retry, or a replay by anyone who
/// saw it in a URL) both read the row, both deleted it, and both got tokens.
pub async fn redeem_authorization_code(
    repo: &dyn ChalkRepository,
    code: &str,
    client_id: &str,
    redirect_uri: &str,
    now: DateTime<Utc>,
) -> Result<std::result::Result<OidcAuthorizationCode, RedeemRejection>> {
    let Some(row) = repo.get_oidc_code(code).await? else {
        return Ok(Err(RedeemRejection::NotFound));
    };
    if !repo.delete_oidc_code(code).await? {
        return Ok(Err(RedeemRejection::NotFound));
    }
    Ok(check_redemption(&row, client_id, redirect_uri, now).map(|()| row))
}

// -- Access tokens --------------------------------------------------------------

/// Issue and store an access token for a redeemed code.
pub async fn issue_access_token(
    repo: &dyn ChalkRepository,
    client_id: &str,
    user_sourced_id: &str,
    scope: &str,
    now: DateTime<Utc>,
) -> Result<AccessToken> {
    let token = AccessToken::issue(
        generate_random_hex(64),
        client_id,
        user_sourced_id,
        scope,
        now,
        ACCESS_TOKEN_TTL_SECS,
    );
    repo.create_access_token(&token).await?;
    Ok(token)
}

/// The bearer token in an `Authorization: Bearer ...` header.
pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

/// Why a protocol API refused a bearer token. All answer 401.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BearerRejection {
    Missing,
    /// Unknown, or issued to a client this API does not serve.
    Invalid,
    /// Expired or revoked.
    Expired,
}

impl BearerRejection {
    pub fn description(&self) -> &'static str {
        match self {
            BearerRejection::Missing => "Bearer token required",
            BearerRejection::Invalid => "invalid access token",
            BearerRejection::Expired => "access token expired",
        }
    }
}

/// Resolve the request's bearer token for an API that serves the clients for
/// which `serves_client` holds (an enabled partner of that API's protocol).
///
/// Authorization codes live in their own table and are never bearer tokens;
/// and a token issued to an OIDC client is not a Clever API credential, nor
/// one issued to a partner that has since been disabled.
pub async fn resolve_bearer(
    repo: &dyn ChalkRepository,
    headers: &HeaderMap,
    now: DateTime<Utc>,
    serves_client: impl Fn(&str) -> bool,
) -> Result<std::result::Result<AccessToken, BearerRejection>> {
    let Some(bearer) = bearer_token(headers) else {
        return Ok(Err(BearerRejection::Missing));
    };
    let Some(token) = repo.get_access_token(bearer).await? else {
        return Ok(Err(BearerRejection::Invalid));
    };
    if !serves_client(&token.client_id) {
        return Ok(Err(BearerRejection::Invalid));
    }
    if !token.is_usable_at(now) {
        return Ok(Err(BearerRejection::Expired));
    }
    Ok(Ok(token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    /// Partner role lists are matched against the serde name of every role,
    /// `relative` included.
    #[test]
    fn role_name_is_the_serde_name_of_every_role() {
        for role in RoleType::ALL {
            assert_eq!(
                serde_json::to_value(&role).unwrap(),
                serde_json::json!(role_name(&role))
            );
        }
    }

    // -- extract_cookie tests --

    #[test]
    fn extract_cookie_parses_correctly() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            "session=abc123; chalk_portal=portal-456; other=val"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            extract_cookie(&headers, "chalk_portal"),
            Some("portal-456".to_string())
        );
        assert_eq!(
            extract_cookie(&headers, "session"),
            Some("abc123".to_string())
        );
        assert_eq!(extract_cookie(&headers, "missing"), None);
    }

    #[test]
    fn extract_cookie_returns_none_for_no_header() {
        let headers = HeaderMap::new();
        assert_eq!(extract_cookie(&headers, "chalk_portal"), None);
    }

    #[test]
    fn extract_cookie_handles_single_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, "chalk_portal=only-one".parse().unwrap());
        assert_eq!(
            extract_cookie(&headers, "chalk_portal"),
            Some("only-one".to_string())
        );
    }

    #[test]
    fn extract_cookie_handles_whitespace() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            "  chalk_portal = spaced-value ; other = x "
                .parse()
                .unwrap(),
        );
        assert_eq!(
            extract_cookie(&headers, "chalk_portal"),
            Some("spaced-value".to_string())
        );
    }

    // -- generate_random_hex tests --

    #[test]
    fn generate_random_hex_correct_length() {
        let hex = generate_random_hex(32);
        assert_eq!(hex.len(), 64); // 32 bytes = 64 hex chars
        let hex2 = generate_random_hex(64);
        assert_eq!(hex2.len(), 128);
    }

    #[test]
    fn generate_random_hex_produces_valid_hex() {
        let hex = generate_random_hex(16);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn generate_random_hex_produces_unique_values() {
        let a = generate_random_hex(32);
        let b = generate_random_hex(32);
        assert_ne!(a, b);
    }

    // -- extract_client_credentials tests --

    #[test]
    fn client_credentials_from_basic_auth() {
        let mut headers = HeaderMap::new();
        let encoded = base64::engine::general_purpose::STANDARD.encode("my-client:my-secret");
        headers.insert(
            header::AUTHORIZATION,
            format!("Basic {encoded}").parse().unwrap(),
        );
        let creds = extract_client_credentials(&headers, None, None);
        assert_eq!(
            creds,
            Some(("my-client".to_string(), "my-secret".to_string()))
        );
    }

    #[test]
    fn client_credentials_from_form_body() {
        let headers = HeaderMap::new();
        let creds = extract_client_credentials(&headers, Some("form-client"), Some("form-secret"));
        assert_eq!(
            creds,
            Some(("form-client".to_string(), "form-secret".to_string()))
        );
    }

    #[test]
    fn client_credentials_basic_auth_takes_precedence() {
        let mut headers = HeaderMap::new();
        let encoded = base64::engine::general_purpose::STANDARD.encode("basic-client:basic-secret");
        headers.insert(
            header::AUTHORIZATION,
            format!("Basic {encoded}").parse().unwrap(),
        );
        let creds = extract_client_credentials(&headers, Some("form-client"), Some("form-secret"));
        assert_eq!(
            creds,
            Some(("basic-client".to_string(), "basic-secret".to_string()))
        );
    }

    #[test]
    fn client_credentials_returns_none_with_no_credentials() {
        let headers = HeaderMap::new();
        let creds = extract_client_credentials(&headers, None, None);
        assert_eq!(creds, None);
    }

    #[test]
    fn client_credentials_returns_none_with_empty_form_values() {
        let headers = HeaderMap::new();
        let creds = extract_client_credentials(&headers, Some(""), Some(""));
        assert_eq!(creds, None);
    }

    #[test]
    fn client_credentials_returns_none_with_partial_form() {
        let headers = HeaderMap::new();
        assert_eq!(extract_client_credentials(&headers, Some("id"), None), None);
        assert_eq!(
            extract_client_credentials(&headers, None, Some("secret")),
            None
        );
    }

    #[test]
    fn client_credentials_ignores_non_basic_auth() {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, "Bearer some-token".parse().unwrap());
        let creds = extract_client_credentials(&headers, Some("form-id"), Some("form-secret"));
        assert_eq!(
            creds,
            Some(("form-id".to_string(), "form-secret".to_string()))
        );
    }

    // -- append_query --

    #[test]
    fn append_query_keeps_an_existing_query_and_skips_empty_values() {
        assert_eq!(
            append_query("https://a/cb", &[("code", "x"), ("state", "")]),
            "https://a/cb?code=x"
        );
        assert_eq!(
            append_query("https://a/cb?t=1", &[("code", "x"), ("state", "s t&u")]),
            "https://a/cb?t=1&code=x&state=s%20t%26u"
        );
    }

    // -- client secrets --

    fn partner(secret: Option<&str>) -> SsoPartner {
        SsoPartner {
            id: "p".into(),
            name: "P".into(),
            logo_url: None,
            protocol: SsoProtocol::Oidc,
            enabled: true,
            source: chalk_core::models::sso::SsoPartnerSource::Toml,
            tenant_id: None,
            roles: vec![],
            audience: None,
            saml_entity_id: None,
            saml_acs_url: None,
            oidc_client_id: Some("c".into()),
            oidc_client_secret: secret.map(str::to_string),
            oidc_redirect_uris: vec![],
            launch_url: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn client_secret_must_match_exactly_and_exist() {
        assert!(client_secret_matches(&partner(Some("s3cret")), "s3cret"));
        assert!(!client_secret_matches(&partner(Some("s3cret")), "s3cre"));
        assert!(!client_secret_matches(&partner(Some("s3cret")), "s3creT"));
        assert!(!client_secret_matches(&partner(None), ""));
    }

    #[test]
    fn find_client_matches_protocol_enabled_and_id() {
        let mut off = partner(Some("x"));
        off.enabled = false;
        let partners = vec![off, partner(Some("y"))];
        let found = find_client(&partners, SsoProtocol::Oidc, "c").unwrap();
        assert_eq!(found.oidc_client_secret.as_deref(), Some("y"));
        assert!(find_client(&partners, SsoProtocol::CleverCompat, "c").is_none());
    }

    // -- redemption checks --

    fn code_row(now: DateTime<Utc>) -> OidcAuthorizationCode {
        OidcAuthorizationCode {
            code: "k".into(),
            client_id: "c".into(),
            user_sourced_id: "u".into(),
            redirect_uri: "https://a/cb".into(),
            scope: "openid".into(),
            nonce: None,
            created_at: now,
            expires_at: now + Duration::minutes(CODE_TTL_MINUTES),
        }
    }

    #[test]
    fn redemption_checks_expiry_client_and_exact_redirect() {
        let now = Utc::now();
        let row = code_row(now);
        assert_eq!(check_redemption(&row, "c", "https://a/cb", now), Ok(()));
        assert_eq!(
            check_redemption(&row, "c", "https://a/cb", row.expires_at),
            Err(RedeemRejection::Expired)
        );
        assert_eq!(
            check_redemption(&row, "other", "https://a/cb", now),
            Err(RedeemRejection::ClientMismatch)
        );
        assert_eq!(
            check_redemption(&row, "c", "https://a/cb/", now),
            Err(RedeemRejection::RedirectMismatch)
        );
        // A row with no redirect_uri was an access token, never a code.
        let mut legacy = code_row(now);
        legacy.redirect_uri.clear();
        assert_eq!(
            check_redemption(&legacy, "c", "", now),
            Err(RedeemRejection::RedirectMismatch)
        );
    }

    #[test]
    fn bearer_token_requires_the_bearer_scheme_and_a_value() {
        let mut headers = HeaderMap::new();
        assert_eq!(bearer_token(&headers), None);
        headers.insert(header::AUTHORIZATION, "Bearer abc".parse().unwrap());
        assert_eq!(bearer_token(&headers), Some("abc"));
        headers.insert(header::AUTHORIZATION, "Bearer ".parse().unwrap());
        assert_eq!(bearer_token(&headers), None);
        headers.insert(header::AUTHORIZATION, "Basic abc".parse().unwrap());
        assert_eq!(bearer_token(&headers), None);
    }

    #[test]
    fn escape_html_escapes_markup() {
        assert_eq!(
            escape_html(r#"<a href="x">'&'</a>"#),
            "&lt;a href=&quot;x&quot;&gt;&#x27;&amp;&#x27;&lt;/a&gt;"
        );
    }
}
