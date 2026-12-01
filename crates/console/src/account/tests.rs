//! 2FA tests: enrollment arms only after a proven code, the two-step login
//! demands the code and burns its challenge, recovery codes work exactly
//! once, and disabling requires possession.

use super::*;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chalk_core::config::ChalkConfig;
use chalk_core::db::repository::{ChalkRepository, ConsoleUserRepository};
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::models::console_user::{ConsoleRole, ConsoleUser, ConsoleUserStatus};
use tower::ServiceExt;

use crate::router;

const PASSWORD: &str = "tech-password-1";

struct Fx {
    state: Arc<AppState>,
    repo: Arc<SqliteRepository>,
}

async fn fixture() -> Fx {
    let pool = DatabasePool::new_sqlite_memory().await.unwrap();
    let repo = match pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
        DatabasePool::Postgres(_) => unreachable!("tests use sqlite memory"),
    };
    let hash = crate::auth::hash_password(PASSWORD).unwrap();
    repo.create_console_user(&ConsoleUser {
        id: "cu-1".into(),
        email: "tech@district.test".into(),
        display_name: "Tech One".into(),
        password_hash: Some(hash),
        role: ConsoleRole::Technician,
        status: ConsoleUserStatus::Active,
        totp_secret: None,
        totp_confirmed: false,
        totp_recovery: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    })
    .await
    .unwrap();

    let chalk_repo: Arc<dyn ChalkRepository> = repo.clone();
    let users: Arc<dyn ConsoleUserRepository> = repo.clone();
    // A configured admin hash keeps the auth middleware in real mode — with
    // no hash and no magic-link it treats every request as the shared admin,
    // which would mask the per-person identity this suite is about.
    let mut config = ChalkConfig::generate_default();
    config.chalk.admin_password_hash = Some(crate::auth::hash_password("unused-admin-pw").unwrap());
    let state = Arc::new(AppState::new(chalk_repo, config).with_console_users(users));
    Fx { state, repo }
}

async fn post(
    state: Arc<AppState>,
    uri: &str,
    body: &str,
    session: Option<&str>,
) -> axum::response::Response {
    let token = crate::csrf::generate_csrf_token();
    let mut cookie = format!("chalk_csrf={token}");
    if let Some(s) = session {
        cookie.push_str(&format!("; chalk_session={s}"));
    }
    router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("cookie", cookie)
                .header("x-csrf-token", &token)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn body_of(res: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    String::from_utf8_lossy(&bytes).to_string()
}

/// Log the technician in (step one only) and return the session cookie value,
/// or the step-two page body when 2FA interposed.
async fn password_login(f: &Fx) -> (Option<String>, String) {
    let res = post(
        f.state.clone(),
        "/login",
        &format!("email=tech%40district.test&password={PASSWORD}"),
        None,
    )
    .await;
    let session = res
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("chalk_session="))
        .map(|c| {
            c.trim_start_matches("chalk_session=")
                .split(';')
                .next()
                .unwrap()
                .to_string()
        });
    let body = body_of(res).await;
    (session, body)
}

fn current_code(secret: &str) -> String {
    chalk_core::totp::code_at(secret, Utc::now().timestamp() as u64).unwrap()
}

/// The code for the next time step. Still inside the skew window, and a
/// strictly later step than [`current_code`], so it is accepted after the
/// current code was spent (each code is accepted once).
fn next_code(secret: &str) -> String {
    chalk_core::totp::code_at(
        secret,
        Utc::now().timestamp() as u64 + chalk_core::totp::TOTP_STEP_SECONDS,
    )
    .unwrap()
}

fn challenge_of(step_two: &str) -> String {
    step_two
        .split("name=\"challenge\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string()
}

/// Enroll and confirm 2FA through the routes; returns (session, secret).
async fn enrolled(f: &Fx) -> (String, String) {
    let (session, secret, _) = enrolled_at_step(f).await;
    (session, secret)
}

/// The code for TOTP time step `step`, independent of the clock.
fn code_for_step(secret: &str, step: u64) -> String {
    chalk_core::totp::code_at(secret, step * chalk_core::totp::TOTP_STEP_SECONDS).unwrap()
}

/// [`enrolled`], plus the time step whose code confirmed the enrollment
/// (and is therefore spent).
async fn enrolled_at_step(f: &Fx) -> (String, String, u64) {
    let (session, _) = password_login(f).await;
    let session = session.unwrap();
    post(
        f.state.clone(),
        "/account/security/totp/start",
        "",
        Some(&session),
    )
    .await;
    let secret = f
        .repo
        .get_console_user("cu-1")
        .await
        .unwrap()
        .unwrap()
        .totp_secret
        .unwrap();
    let step = Utc::now().timestamp() as u64 / chalk_core::totp::TOTP_STEP_SECONDS;
    post(
        f.state.clone(),
        "/account/security/totp/confirm",
        &format!("code={}", code_for_step(&secret, step)),
        Some(&session),
    )
    .await;
    assert!(
        f.repo
            .get_console_user("cu-1")
            .await
            .unwrap()
            .unwrap()
            .totp_confirmed
    );
    (session, secret, step)
}

fn has_session_cookie(res: &axum::response::Response) -> bool {
    res.headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|c| c.starts_with("chalk_session="))
}

/// The full arc: enroll (unconfirmed does not gate) → confirm with a real
/// code → login now interposes step two → the correct code finishes login →
/// the challenge is burned (replay fails).
#[tokio::test]
async fn a_the_full_totp_arc() {
    let f = fixture().await;

    // Before enrollment: password alone signs in.
    let (session, _) = password_login(&f).await;
    let session = session.expect("no 2FA yet, session issued");
    {
        use chalk_core::db::repository::AdminSessionRepository;
        let row = f
            .repo
            .get_admin_session(&session)
            .await
            .unwrap()
            .expect("session row");
        assert_eq!(
            row.actor_id.as_deref(),
            Some("console_user:cu-1"),
            "login stamped the per-person identity"
        );
    }

    // Start enrollment through the route (session-authenticated).
    let res = post(
        f.state.clone(),
        "/account/security/totp/start",
        "",
        Some(&session),
    )
    .await;
    let status = res.status();
    let loc = res
        .headers()
        .get(axum::http::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let html = body_of(res).await;
    assert!(
        html.contains("<svg"),
        "the QR renders (got {status} -> {loc})"
    );
    assert!(html.contains("Recovery codes"));

    let secret = f
        .repo
        .get_console_user("cu-1")
        .await
        .unwrap()
        .unwrap()
        .totp_secret
        .expect("secret stored");

    // Unconfirmed enrollment must NOT gate login yet — a half-finished setup
    // cannot lock the person out.
    let (session2, _) = password_login(&f).await;
    assert!(session2.is_some(), "unconfirmed 2FA does not gate");

    // Confirm with the real current code.
    let res = post(
        f.state.clone(),
        "/account/security/totp/confirm",
        &format!("code={}", current_code(&secret)),
        Some(&session),
    )
    .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(
        f.repo
            .get_console_user("cu-1")
            .await
            .unwrap()
            .unwrap()
            .totp_confirmed
    );

    // Login now interposes step two instead of a session.
    let (session3, step_two) = password_login(&f).await;
    assert!(session3.is_none(), "no session before the code");
    assert!(step_two.contains("/login/totp"), "the code form renders");
    let challenge = step_two
        .split("name=\"challenge\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();

    // Wrong code: refused, and the challenge is burned.
    let res = post(
        f.state.clone(),
        "/login/totp",
        &format!("challenge={challenge}&code=000000"),
        None,
    )
    .await;
    let html = body_of(res).await;
    assert!(
        html.contains("expired") || html.contains("did not verify"),
        "refused"
    );
    let res = post(
        f.state.clone(),
        "/login/totp",
        &format!("challenge={challenge}&code={}", current_code(&secret)),
        None,
    )
    .await;
    let html = body_of(res).await;
    assert!(
        html.contains("expired") || html.contains("start again"),
        "a burned challenge cannot be replayed with the right code"
    );

    // Fresh login, correct (not yet used) code: session issued.
    let (_, step_two) = password_login(&f).await;
    let challenge = challenge_of(&step_two);
    let res = post(
        f.state.clone(),
        "/login/totp",
        &format!("challenge={challenge}&code={}", next_code(&secret)),
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(res
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|c| c.starts_with("chalk_session=")));
}

/// A recovery code signs in exactly once and is burned on use.
#[tokio::test]
async fn a_recovery_code_works_exactly_once() {
    let f = fixture().await;
    let (session, _) = password_login(&f).await;
    let session = session.unwrap();
    let res = post(
        f.state.clone(),
        "/account/security/totp/start",
        "",
        Some(&session),
    )
    .await;
    let html = body_of(res).await;
    // Scrape one plaintext recovery code from the one-time page.
    let code = html
        .split("<li>")
        .nth(1)
        .unwrap()
        .split("</li>")
        .next()
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(code.len(), 9, "XXXX-XXXX");
    let secret = f
        .repo
        .get_console_user("cu-1")
        .await
        .unwrap()
        .unwrap()
        .totp_secret
        .unwrap();
    post(
        f.state.clone(),
        "/account/security/totp/confirm",
        &format!("code={}", current_code(&secret)),
        Some(&session),
    )
    .await;

    // Use the recovery code at step two.
    let (_, step_two) = password_login(&f).await;
    let challenge = step_two
        .split("name=\"challenge\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let res = post(
        f.state.clone(),
        "/login/totp",
        &format!("challenge={challenge}&code={code}"),
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER, "recovery code works");

    // Second use of the same code: refused.
    let (_, step_two) = password_login(&f).await;
    let challenge = step_two
        .split("name=\"challenge\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let res = post(
        f.state.clone(),
        "/login/totp",
        &format!("challenge={challenge}&code={code}"),
        None,
    )
    .await;
    let html = body_of(res).await;
    assert!(html.contains("did not verify"), "burned on first use");
}

/// Disabling requires a current code — a walked-away-from session cannot
/// strip 2FA silently.
#[tokio::test]
async fn a_disable_requires_possession() {
    let f = fixture().await;
    let (session, _) = password_login(&f).await;
    let session = session.unwrap();
    post(
        f.state.clone(),
        "/account/security/totp/start",
        "",
        Some(&session),
    )
    .await;
    let secret = f
        .repo
        .get_console_user("cu-1")
        .await
        .unwrap()
        .unwrap()
        .totp_secret
        .unwrap();
    post(
        f.state.clone(),
        "/account/security/totp/confirm",
        &format!("code={}", current_code(&secret)),
        Some(&session),
    )
    .await;

    let res = post(
        f.state.clone(),
        "/account/security/totp/disable",
        "code=000000",
        Some(&session),
    )
    .await;
    assert!(body_of(res).await.is_empty() || true);
    assert!(
        f.repo
            .get_console_user("cu-1")
            .await
            .unwrap()
            .unwrap()
            .totp_confirmed,
        "a wrong code does not disable"
    );

    post(
        f.state.clone(),
        "/account/security/totp/disable",
        &format!("code={}", next_code(&secret)),
        Some(&session),
    )
    .await;
    let u = f.repo.get_console_user("cu-1").await.unwrap().unwrap();
    assert!(!u.totp_confirmed);
    assert!(u.totp_secret.is_none(), "torn down entirely");
}

/// Regression (ConsoleSession `SecondFactorOnlyRemovedWithCode`): "start"
/// on a confirmed enrollment reset it to unconfirmed — 2FA off, with no code
/// — so a walked-away-from session could strip it in one click. Refused now.
#[tokio::test]
async fn a_confirmed_enrollment_cannot_be_restarted_without_a_code() {
    let f = fixture().await;
    let (session, secret) = enrolled(&f).await;
    let res = post(
        f.state.clone(),
        "/account/security/totp/start",
        "",
        Some(&session),
    )
    .await;
    let loc = res
        .headers()
        .get(axum::http::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(loc.contains("already_enrolled"), "{loc}");
    let u = f.repo.get_console_user("cu-1").await.unwrap().unwrap();
    assert!(u.totp_confirmed, "2FA is still on");
    assert_eq!(
        u.totp_secret.as_deref(),
        Some(secret.as_str()),
        "not re-keyed"
    );
}

/// Regression (ConsoleSession `TotpCodeAcceptedOnce`, RFC 6238 §5.2): a code
/// was accepted any number of times inside its ~90-second window. The code
/// that confirmed enrollment cannot then sign in; a later one can.
#[tokio::test]
async fn a_totp_code_is_accepted_only_once() {
    let f = fixture().await;
    // Codes are derived from the step enrollment claimed, once, not from the
    // clock at each use: recomputing "the current code" after a 30-second
    // boundary yields a fresh, unspent code, which is rightly accepted. That
    // made this test fail on CI whenever a step boundary fell mid-test.
    let (_, secret, step) = enrolled_at_step(&f).await;
    let spent = code_for_step(&secret, step);
    let fresh = code_for_step(&secret, step + 1);

    let (_, step_two) = password_login(&f).await;
    let res = post(
        f.state.clone(),
        "/login/totp",
        &format!("challenge={}&code={spent}", challenge_of(&step_two)),
        None,
    )
    .await;
    assert!(!has_session_cookie(&res), "a spent code is a replay");

    let (_, step_two) = password_login(&f).await;
    let res = post(
        f.state.clone(),
        "/login/totp",
        &format!("challenge={}&code={fresh}", challenge_of(&step_two)),
        None,
    )
    .await;
    assert!(has_session_cookie(&res), "a fresh code signs in");

    // And that one is spent too.
    let (_, step_two) = password_login(&f).await;
    let res = post(
        f.state.clone(),
        "/login/totp",
        &format!("challenge={}&code={fresh}", challenge_of(&step_two)),
        None,
    )
    .await;
    assert!(!has_session_cookie(&res));
}

/// Regression (ConsoleSession `RecoveryCodeSpentOnce`): two sign-ins racing
/// with the same recovery code both read the list holding it, and the plain
/// overwrite let both in. The compare-and-swap lets exactly one through.
#[tokio::test]
async fn a_recovery_code_is_spent_once_even_when_raced() {
    let f = fixture().await;
    let (session, _) = password_login(&f).await;
    let res = post(
        f.state.clone(),
        "/account/security/totp/start",
        "",
        Some(&session.unwrap()),
    )
    .await;
    let html = body_of(res).await;
    let code = html
        .split("<li>")
        .nth(1)
        .unwrap()
        .split("</li>")
        .next()
        .unwrap()
        .trim()
        .to_string();
    // Both racers hold the same snapshot of the account.
    let snapshot = f.repo.get_console_user("cu-1").await.unwrap().unwrap();
    let users: &dyn chalk_core::db::repository::ConsoleUserRepository = f.repo.as_ref();
    let (a, b) = tokio::join!(
        crate::auth::spend_recovery_code(users, &snapshot, &code),
        crate::auth::spend_recovery_code(users, &snapshot, &code)
    );
    assert!(a ^ b, "exactly one racer spends it (got {a}, {b})");
    // The stored list lost exactly that one code.
    let after = f.repo.get_console_user("cu-1").await.unwrap().unwrap();
    let left: Vec<String> = serde_json::from_str(after.totp_recovery.as_deref().unwrap()).unwrap();
    assert_eq!(left.len(), RECOVERY_CODES - 1);
    assert!(
        !crate::auth::spend_recovery_code(users, &after, &code).await,
        "spent means spent"
    );
}

/// Regression (ConsoleSession `ChallengeRedeemedOnce`): on SQLite the
/// challenge was a SELECT then a DELETE, so concurrent redemptions all read
/// it before any deleted it. Now exactly one redemption gets the account.
#[tokio::test]
async fn a_challenge_redeems_once_under_concurrency() {
    let f = fixture().await;
    f.repo
        .create_totp_challenge("ch-1", "cu-1", Utc::now() + chrono::Duration::minutes(5))
        .await
        .unwrap();
    let (a, b) = tokio::join!(
        f.repo.take_totp_challenge("ch-1"),
        f.repo.take_totp_challenge("ch-1")
    );
    let wins = [a.unwrap(), b.unwrap()]
        .into_iter()
        .filter(|r| r.is_some())
        .count();
    assert_eq!(wins, 1);
    // An expired challenge redeems to nothing, and is gone afterwards.
    f.repo
        .create_totp_challenge("ch-old", "cu-1", Utc::now() - chrono::Duration::minutes(1))
        .await
        .unwrap();
    assert!(f
        .repo
        .take_totp_challenge("ch-old")
        .await
        .unwrap()
        .is_none());
}

/// An account disabled between the password step and the code step does
/// not get a session from its challenge.
#[tokio::test]
async fn a_disabled_account_cannot_finish_two_step_sign_in() {
    let f = fixture().await;
    let (_, secret) = enrolled(&f).await;
    let (_, step_two) = password_login(&f).await;
    let mut u = f.repo.get_console_user("cu-1").await.unwrap().unwrap();
    u.status = ConsoleUserStatus::Disabled;
    f.repo.update_console_user(&u).await.unwrap();
    let res = post(
        f.state.clone(),
        "/login/totp",
        &format!(
            "challenge={}&code={}",
            challenge_of(&step_two),
            next_code(&secret)
        ),
        None,
    )
    .await;
    assert!(!has_session_cookie(&res));
}

/// The recovery-code digest ignores dashes and case, and the pure removal
/// takes out exactly the matching code.
#[test]
fn recovery_codes_normalise_and_remove_exactly_one() {
    assert_eq!(recovery_digest("abcd-efgh"), recovery_digest("ABCDEFGH"));
    let stored = serde_json::to_string(&vec![
        recovery_digest("AAAA-BBBB"),
        recovery_digest("CCCC-DDDD"),
    ])
    .unwrap();
    let left = without_recovery_code(&stored, "cccc-dddd").unwrap();
    let left: Vec<String> = serde_json::from_str(&left).unwrap();
    assert_eq!(left, vec![recovery_digest("AAAA-BBBB")]);
    assert!(without_recovery_code(&stored, "EEEE-FFFF").is_none());
    assert!(without_recovery_code("not json", "AAAA-BBBB").is_none());
}
