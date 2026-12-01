//! The signed-in person's own security page (SS-3): TOTP enrollment.
//!
//! Enrollment is self-service and per-person: generate a secret, scan the QR,
//! prove possession with one code, and from then on login demands a code.
//! Recovery codes are shown exactly once, stored only as digests.

use std::sync::Arc;

use askama::Template;
use axum::extract::State;
use axum::response::{IntoResponse, Redirect, Response};
use chalk_core::models::console_user::{Actor, TotpState};
use chalk_core::totp;
use chrono::Utc;
use serde::Deserialize;

use crate::auth::hash_token;
use crate::AppState;

pub const SECURITY_PATH: &str = "/account/security";

/// How many one-time recovery codes an enrollment mints.
pub const RECOVERY_CODES: usize = 8;

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "account_security.html")]
pub struct SecurityTemplate {
    pub nav: crate::nav::Nav,
    /// False for the shared-password admin, who has no per-person row to
    /// hang a secret on.
    pub has_account: bool,
    pub enrolled: bool,
    /// Set only in the reply to "start": the QR and codes render once.
    pub qr_svg: String,
    pub recovery_codes: Vec<String>,
    pub pending_confirm: bool,
    pub notice: String,
    pub csrf_token: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct SecurityNoticeQuery {
    pub notice: String,
}

fn notice_message(notice: &str) -> String {
    match notice {
        "enabled" => "Two-factor auth is on. From now on, sign-in asks for a code.".into(),
        "disabled" => "Two-factor auth is off.".into(),
        "bad_code" => "That code did not verify — check the app and try again.".into(),
        "failed" => "That did not work — try again.".into(),
        "already_enrolled" => {
            "Two-factor auth is already on. Turn it off with a current code first.".into()
        }
        _ => String::new(),
    }
}

async fn render(
    state: &Arc<AppState>,
    actor: &Actor,
    csrf: String,
    notice: &str,
    fresh: Option<(String, Vec<String>)>,
) -> Response {
    let (has_account, enrolled, pending_confirm) = match state.console_users.as_ref() {
        Some(users) => match users
            .get_console_user(actor.console_user_id().unwrap_or_default())
            .await
        {
            Ok(Some(u)) => (
                true,
                TotpState::of(&u) == TotpState::On,
                TotpState::of(&u) == TotpState::Pending,
            ),
            _ => (false, false, false),
        },
        None => (false, false, false),
    };
    let (qr_svg, recovery_codes) = fresh.unwrap_or_default();
    SecurityTemplate {
        nav: crate::nav::Nav::new(&state.config, "settings"),
        has_account,
        enrolled,
        qr_svg,
        recovery_codes,
        pending_confirm,
        notice: notice_message(notice),
        csrf_token: csrf,
    }
    .into_response()
}

/// `GET /account/security`
pub async fn security_page(
    State(state): State<Arc<AppState>>,
    axum::Extension(csrf): axum::Extension<crate::csrf::CsrfToken>,
    axum::Extension(actor): axum::Extension<Actor>,
    axum::extract::Query(q): axum::extract::Query<SecurityNoticeQuery>,
) -> Response {
    render(&state, &actor, csrf.0, &q.notice, None).await
}

/// One human-friendly recovery code: `XXXX-XXXX` over an unambiguous
/// alphabet.
fn generate_recovery_code() -> String {
    use rand::RngExt;
    const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    let mut rng = rand::rng();
    let mut pick = |n: usize| {
        (0..n)
            .map(|_| ALPHABET[rng.random_range(0..ALPHABET.len())] as char)
            .collect::<String>()
    };
    format!("{}-{}", pick(4), pick(4))
}

/// The stored form of a recovery code: SHA-256 of the code with dashes
/// removed and letters upper-cased, so `abcd-efgh` and `ABCDEFGH` are the
/// same code. The one definition, used when minting and when spending.
pub(crate) fn recovery_digest(code: &str) -> String {
    hash_token(&code.trim().replace('-', "").to_ascii_uppercase())
}

/// The stored digest list with `code` removed, or `None` when `code` is not
/// one of them (or the list is unreadable). Pure: the caller persists it
/// with a compare-and-swap so a code is spent at most once.
pub(crate) fn without_recovery_code(stored_json: &str, code: &str) -> Option<String> {
    let mut digests: Vec<String> = serde_json::from_str(stored_json).ok()?;
    let wanted = recovery_digest(code);
    let pos = digests.iter().position(|d| *d == wanted)?;
    digests.remove(pos);
    serde_json::to_string(&digests).ok()
}

/// Accept a TOTP code for `user`'s stored secret: it must be valid now AND
/// belong to a time step later than the last code this account had
/// accepted, which this call then records (one conditional UPDATE).
///
/// The single gate every code passes through: sign-in, confirming an
/// enrollment, and turning 2FA off. Stateless verification accepted the same
/// code for its whole ~90-second window, any number of times (RFC 6238 §5.2
/// forbids it; ConsoleSession `TotpCodeAcceptedOnce`).
pub(crate) async fn accept_totp_code(
    users: &dyn chalk_core::db::repository::ConsoleUserRepository,
    user: &chalk_core::models::console_user::ConsoleUser,
    code: &str,
) -> bool {
    let Some(secret) = user.totp_secret.as_deref() else {
        return false;
    };
    let now = Utc::now().timestamp().max(0) as u64;
    let Some(step) = totp::matching_step(secret, code, now) else {
        return false;
    };
    let Ok(step) = i64::try_from(step) else {
        return false;
    };
    match users.claim_totp_step(&user.id, step).await {
        Ok(claimed) => claimed,
        Err(e) => {
            tracing::warn!("could not record an accepted totp step: {e}");
            false
        }
    }
}

/// `POST /account/security/totp/start` — mint the secret and the recovery
/// codes, unconfirmed, and show the QR exactly once.
///
/// Refused while 2FA is confirmed. Starting over resets the enrollment to
/// unconfirmed, which is exactly what disabling does, and disabling demands
/// a current code — so a walked-away-from session could otherwise strip 2FA
/// with one click and no code (ConsoleSession `SecondFactorOnlyRemovedWithCode`).
pub async fn totp_start(
    State(state): State<Arc<AppState>>,
    axum::Extension(actor): axum::Extension<Actor>,
    headers: axum::http::HeaderMap,
) -> Response {
    let Some(users) = state.console_users.clone() else {
        return Redirect::to(&format!("{SECURITY_PATH}?notice=failed")).into_response();
    };
    let Ok(Some(user)) = users
        .get_console_user(actor.console_user_id().unwrap_or_default())
        .await
    else {
        return Redirect::to(&format!("{SECURITY_PATH}?notice=failed")).into_response();
    };
    if !TotpState::of(&user).can_become(TotpState::Pending) {
        return Redirect::to(&format!("{SECURITY_PATH}?notice=already_enrolled")).into_response();
    }

    let secret = totp::generate_secret();
    let codes: Vec<String> = (0..RECOVERY_CODES)
        .map(|_| generate_recovery_code())
        .collect();
    let digests: Vec<String> = codes.iter().map(|c| recovery_digest(c)).collect();
    let recovery_json = serde_json::to_string(&digests).unwrap_or_default();
    if users
        .set_totp(&user.id, &secret, &recovery_json)
        .await
        .is_err()
    {
        return Redirect::to(&format!("{SECURITY_PATH}?notice=failed")).into_response();
    }

    let url = totp::otpauth_url("Chalk", &user.email, &secret);
    let qr_svg = qrcode::QrCode::new(url.as_bytes())
        .map(|code| {
            code.render::<qrcode::render::svg::Color>()
                .quiet_zone(false)
                .build()
        })
        .unwrap_or_default();

    // Render directly (not a redirect): the QR and the plaintext recovery
    // codes exist only in this one response. The echoed CSRF token must be
    // the one the cookie already holds, or the confirm step would 403.
    let csrf = crate::csrf::csrf_from_headers(&headers).unwrap_or_default();
    render(&state, &actor, csrf, "", Some((qr_svg, codes))).await
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct CodeForm {
    pub code: String,
}

/// `POST /account/security/totp/confirm` — prove possession, arm the gate.
pub async fn totp_confirm(
    State(state): State<Arc<AppState>>,
    axum::Extension(actor): axum::Extension<Actor>,
    axum::Form(form): axum::Form<CodeForm>,
) -> Response {
    let Some(users) = state.console_users.clone() else {
        return Redirect::to(&format!("{SECURITY_PATH}?notice=failed")).into_response();
    };
    let Ok(Some(user)) = users
        .get_console_user(actor.console_user_id().unwrap_or_default())
        .await
    else {
        return Redirect::to(&format!("{SECURITY_PATH}?notice=failed")).into_response();
    };
    if !TotpState::of(&user).can_become(TotpState::On) {
        return Redirect::to(&format!("{SECURITY_PATH}?notice=failed")).into_response();
    }
    if !accept_totp_code(users.as_ref(), &user, form.code.trim()).await {
        return Redirect::to(&format!("{SECURITY_PATH}?notice=bad_code")).into_response();
    }
    // Only claim 2FA is on when the write landed: a swallowed failure here
    // told the person they were protected while login still took a password
    // alone.
    match users.confirm_totp(&user.id).await {
        Ok(true) => Redirect::to(&format!("{SECURITY_PATH}?notice=enabled")).into_response(),
        _ => Redirect::to(&format!("{SECURITY_PATH}?notice=failed")).into_response(),
    }
}

/// `POST /account/security/totp/disable` — requires a current code, so a
/// walked-away-from session cannot silently strip the account's 2FA.
pub async fn totp_disable(
    State(state): State<Arc<AppState>>,
    axum::Extension(actor): axum::Extension<Actor>,
    axum::Form(form): axum::Form<CodeForm>,
) -> Response {
    let Some(users) = state.console_users.clone() else {
        return Redirect::to(&format!("{SECURITY_PATH}?notice=failed")).into_response();
    };
    let Ok(Some(user)) = users
        .get_console_user(actor.console_user_id().unwrap_or_default())
        .await
    else {
        return Redirect::to(&format!("{SECURITY_PATH}?notice=failed")).into_response();
    };
    if !TotpState::of(&user).can_become(TotpState::Off) {
        return Redirect::to(&format!("{SECURITY_PATH}?notice=failed")).into_response();
    }
    if !accept_totp_code(users.as_ref(), &user, form.code.trim()).await {
        return Redirect::to(&format!("{SECURITY_PATH}?notice=bad_code")).into_response();
    }
    match users.clear_totp(&user.id).await {
        Ok(true) => Redirect::to(&format!("{SECURITY_PATH}?notice=disabled")).into_response(),
        _ => Redirect::to(&format!("{SECURITY_PATH}?notice=failed")).into_response(),
    }
}

#[cfg(test)]
mod tests;
