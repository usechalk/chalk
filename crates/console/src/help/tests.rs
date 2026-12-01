//! Staff help portal.
//!
//! Most of this file is about one question: **can a requester see something
//! that is not theirs?** Every other behaviour here is a convenience; that one
//! is a disclosure bug, and the people on the other side of it are children and
//! the staff who teach them.

use super::*;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chalk_core::config::ChalkConfig;
use chalk_core::db::repository::{
    AssetEventRepository, AssetRepository, ChalkRepository, MagicLoginRepository,
    PortalSessionRepository, TicketRepository, UserRepository,
};
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::models::asset::Asset;
use chalk_core::models::common::{RoleType, Status};
use chalk_core::models::ticket::TicketStatus;
use chrono::TimeZone;
use tower::ServiceExt;

use crate::router;

struct Fx {
    state: Arc<AppState>,
    repo: Arc<SqliteRepository>,
}

/// A deployment that can send mail. Most of these tests need one, because
/// without it the sign-in page correctly refuses to promise anything.
async fn fixture() -> Fx {
    let f = fixture_with(ChalkConfig::generate_default()).await;
    with_mailer(f)
}

/// A deployment with no way to deliver email — hosted supplies Postmark, and
/// nothing here does.
async fn fixture_without_mailer() -> Fx {
    fixture_with(ChalkConfig::generate_default()).await
}

fn with_mailer(f: Fx) -> Fx {
    let repo = f.repo.clone();
    let mut config = f.state.config.clone();
    // A mailer alone is not enough: a link with no host cannot be opened, so
    // the portal correctly refuses to promise one without this.
    config.chalk.public_url = Some("https://chalk.example.org".into());
    let state = Arc::new(
        AppState::new(repo.clone() as Arc<dyn ChalkRepository>, config)
            .with_tickets(repo.clone() as Arc<dyn TicketRepository>)
            .with_assets(repo.clone(), repo.clone())
            .with_mailer(Arc::new(chalk_core::mail::LoggingMailer)),
    );
    Fx {
        state,
        repo: f.repo,
    }
}

async fn fixture_with(config: ChalkConfig) -> Fx {
    let pool = DatabasePool::new_sqlite_memory().await.unwrap();
    let repo = match pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
        DatabasePool::Postgres(_) => unreachable!("tests use sqlite memory"),
    };
    for (id, given, family, email) in [
        ("u-lisa", "Lisa", "Nowak", "lisa@example.edu"),
        ("u-omar", "Omar", "Haddad", "omar@example.edu"),
    ] {
        repo.upsert_user(&User {
            sourced_id: id.into(),
            status: Status::Active,
            date_last_modified: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
            metadata: None,
            username: id.into(),
            user_ids: vec![],
            enabled_user: true,
            given_name: given.into(),
            family_name: family.into(),
            middle_name: None,
            role: RoleType::Teacher,
            identifier: None,
            email: Some(email.into()),
            sms: None,
            phone: None,
            agents: vec![],
            orgs: vec![],
            grades: vec![],
        })
        .await
        .unwrap();
    }

    let tickets: Arc<dyn TicketRepository> = repo.clone();
    let assets: Arc<dyn AssetRepository> = repo.clone();
    let events: Arc<dyn AssetEventRepository> = repo.clone();
    let chalk_repo: Arc<dyn ChalkRepository> = repo.clone();
    let state = Arc::new(
        AppState::new(chalk_repo, config)
            .with_tickets(tickets)
            .with_assets(assets, events),
    );
    Fx { state, repo }
}

/// Sign somebody in the way the portal does, and return the cookie value.
async fn session_for(f: &Fx, user: &str) -> String {
    let session = PortalSession {
        id: format!("sess-{user}"),
        user_sourced_id: user.into(),
        created_at: Utc::now(),
        expires_at: Utc::now() + Duration::hours(1),
    };
    f.repo.create_portal_session(&session).await.unwrap();
    session.id
}

async fn get_as(f: &Fx, session: Option<&str>, uri: &str) -> (StatusCode, String, String) {
    let mut req = Request::builder().uri(uri);
    if let Some(s) = session {
        req = req.header("cookie", format!("chalk_portal={s}"));
    }
    let res = router(f.state.clone())
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let location = res
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&body).to_string(), location)
}

async fn post_as(
    f: &Fx,
    session: Option<&str>,
    uri: &str,
    form: &str,
) -> (StatusCode, String, String) {
    let token = crate::csrf::generate_csrf_token();
    let mut cookie = format!("chalk_csrf={token}");
    if let Some(s) = session {
        cookie.push_str(&format!("; chalk_portal={s}"));
    }
    let res = router(f.state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("cookie", cookie)
                .header("x-csrf-token", &token)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let location = res
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&body).to_string(), location)
}

/// POST a multipart body, optionally with a file — the shape the reply form
/// now sends, because a photograph is a first-class reply.
async fn post_multipart(
    f: &Fx,
    session: Option<&str>,
    uri: &str,
    fields: &[(&str, &str)],
    file: Option<(&str, &[u8])>,
) -> (StatusCode, String, String) {
    const BOUNDARY: &str = "----chalktestboundary";
    let mut body: Vec<u8> = Vec::new();
    for (name, value) in fields {
        body.extend_from_slice(
            format!(
                "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            )
            .as_bytes(),
        );
    }
    if let Some((filename, bytes)) = file {
        body.extend_from_slice(
            format!(
                "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"files\"; \
                 filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(bytes);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());

    let token = crate::csrf::generate_csrf_token();
    let mut cookie = format!("chalk_csrf={token}");
    if let Some(s) = session {
        cookie.push_str(&format!("; chalk_portal={s}"));
    }
    let res = router(f.state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("cookie", cookie)
                .header("x-csrf-token", &token)
                .header(
                    "content-type",
                    format!("multipart/form-data; boundary={BOUNDARY}"),
                )
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let location = res
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let out = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&out).to_string(), location)
}

/// A ticket belonging to `requester`, returning its id.
async fn ticket_for(f: &Fx, id: &str, requester: &str, subject: &str) -> String {
    let mut t = Ticket::new(id, subject);
    t.requester_user_sourced_id = Some(requester.into());
    t.body = "It stopped working.".into();
    f.repo.create_ticket(&t).await.unwrap();
    id.to_string()
}

// ---------------------------------------------------------------------------
// The boundary
// ---------------------------------------------------------------------------

/// **The disclosure test.** Someone else's request must not be readable by
/// guessing its id.
///
/// The fixtures here avoid apostrophes deliberately: Askama escapes `'` to
/// `&#x27;`, so `!body.contains("Omar's ticket")` can never match the rendered
/// page and would pass even if the ticket *were* shown. A negative assertion
/// that cannot fail is worse than none, because it looks like coverage.
#[tokio::test]
async fn a_requester_cannot_open_somebody_elses_request() {
    let f = fixture().await;
    ticket_for(&f, "t-omar", "u-omar", "Broken projector in 214").await;
    let lisa = session_for(&f, "u-lisa").await;

    let (status, body, _) = get_as(&f, Some(&lisa), "/help/t-omar").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!body.contains("Broken projector in 214"));
}

/// Not found, never forbidden. "You may not see this" confirms the id exists,
/// which turns the portal into a way to enumerate other people's requests.
#[tokio::test]
async fn a_foreign_request_is_indistinguishable_from_a_missing_one() {
    let f = fixture().await;
    ticket_for(&f, "t-omar", "u-omar", "Omar request about wifi").await;
    let lisa = session_for(&f, "u-lisa").await;

    let (real, _, _) = get_as(&f, Some(&lisa), "/help/t-omar").await;
    let (fake, _, _) = get_as(&f, Some(&lisa), "/help/t-does-not-exist").await;
    assert_eq!(real, fake, "the two must be the same response");
}

#[tokio::test]
async fn the_list_shows_only_your_own_requests() {
    let f = fixture().await;
    ticket_for(&f, "t-lisa", "u-lisa", "Charger for the cart").await;
    ticket_for(&f, "t-omar", "u-omar", "Projector in 214").await;
    let lisa = session_for(&f, "u-lisa").await;

    let (_, body, _) = get_as(&f, Some(&lisa), "/help").await;
    assert!(body.contains("Charger for the cart"));
    assert!(!body.contains("Projector in 214"));
}

/// **The other disclosure test.** An internal note is IT talking among
/// themselves; it must never render here.
#[tokio::test]
async fn internal_notes_never_reach_the_requester() {
    let f = fixture().await;
    ticket_for(&f, "t-lisa", "u-lisa", "Charger").await;
    f.repo
        .append_comment(&NewTicketComment::reply(
            "t-lisa",
            "u-omar",
            "We have ordered you a replacement.",
        ))
        .await
        .unwrap();
    f.repo
        .append_comment(&NewTicketComment::internal_note(
            "t-lisa",
            "u-omar",
            "Third one this term — check whether she is standing on the cable.",
        ))
        .await
        .unwrap();

    let lisa = session_for(&f, "u-lisa").await;
    let (_, body, _) = get_as(&f, Some(&lisa), "/help/t-lisa").await;
    assert!(body.contains("We have ordered you a replacement."));
    assert!(
        !body.contains("standing on the cable"),
        "an internal note reached the requester's page"
    );
}

#[tokio::test]
async fn a_requester_cannot_reply_to_somebody_elses_request() {
    let f = fixture().await;
    ticket_for(&f, "t-omar", "u-omar", "Omar request about wifi").await;
    let lisa = session_for(&f, "u-lisa").await;

    let (status, _, _) = post_multipart(
        &f,
        Some(&lisa),
        "/help/t-omar/reply",
        &[("body", "hello")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(f
        .repo
        .list_comments("t-omar", true)
        .await
        .unwrap()
        .is_empty());
}

// ---------------------------------------------------------------------------
// Sign in
// ---------------------------------------------------------------------------

#[tokio::test]
async fn every_page_needs_a_session() {
    let f = fixture().await;
    ticket_for(&f, "t-lisa", "u-lisa", "Charger").await;
    for uri in ["/help", "/help/new", "/help/t-lisa"] {
        let (status, _, location) = get_as(&f, None, uri).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{uri}");
        assert_eq!(location, "/help/signin", "{uri}");
    }
}

#[tokio::test]
async fn an_expired_session_is_not_a_session() {
    let f = fixture().await;
    f.repo
        .create_portal_session(&PortalSession {
            id: "stale".into(),
            user_sourced_id: "u-lisa".into(),
            created_at: Utc::now() - Duration::hours(48),
            expires_at: Utc::now() - Duration::hours(1),
        })
        .await
        .unwrap();

    let (status, _, location) = get_as(&f, Some("stale"), "/help").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/help/signin");
}

/// The sign-in form must not become a way to test who works at the district.
#[tokio::test]
async fn the_signin_response_is_the_same_whether_or_not_the_address_exists() {
    let f = fixture().await;
    let (known, real, _) = post_as(&f, None, "/help/signin", "email=lisa%40example.edu").await;
    let (unknown, fake, _) = post_as(&f, None, "/help/signin", "email=nobody%40example.edu").await;

    assert_eq!(known, unknown);
    assert_eq!(
        real, fake,
        "the page must not differ by whether the person exists"
    );
    assert!(real.contains("If that address belongs to someone"));
}

#[tokio::test]
async fn a_bad_address_is_refused_before_anything_is_minted() {
    let f = fixture().await;
    let (_, body, _) = post_as(&f, None, "/help/signin", "email=notanemail").await;
    assert!(body.contains("Enter your school email address."));
}

/// A link works once. Redeeming it twice must not produce a second session.
#[tokio::test]
async fn a_signin_link_cannot_be_reused() {
    let f = fixture().await;
    let raw = crate::auth::generate_session_token();
    let hash = crate::auth::hash_token(&raw);
    f.repo
        .create_magic_login_token("u-lisa", &hash, Utc::now() + Duration::minutes(10))
        .await
        .unwrap();

    let (first, _, location) = get_as(&f, None, &format!("/help/verify?token={raw}")).await;
    assert_eq!(first, StatusCode::SEE_OTHER);
    assert_eq!(location, "/help");

    let (second, body, _) = get_as(&f, None, &format!("/help/verify?token={raw}")).await;
    assert_ne!(second, StatusCode::SEE_OTHER);
    assert!(body.contains("expired"));
}

#[tokio::test]
async fn an_unknown_token_does_not_sign_anybody_in() {
    let f = fixture().await;
    let (status, body, _) = get_as(&f, None, "/help/verify?token=made-up").await;
    assert_ne!(status, StatusCode::SEE_OTHER);
    assert!(body.contains("expired"));
}

// ---------------------------------------------------------------------------
// Raising and replying
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_teacher_can_raise_a_request_and_it_is_theirs() {
    let f = fixture().await;
    let lisa = session_for(&f, "u-lisa").await;

    let (status, _, location) = post_as(
        &f,
        Some(&lisa),
        "/help/new",
        "subject=My+Chromebook+will+not+charge&body=No+light+at+all.",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.ends_with("notice=raised"));

    let (_, body, _) = get_as(&f, Some(&lisa), &location).await;
    assert!(body.contains("My Chromebook will not charge"));
    assert!(body.contains("Your request has been sent to IT."));

    // And it is filed under them, not under whoever the form said.
    let page = f
        .repo
        .list_tickets(
            &TicketFilter::default(),
            &TicketScope::Unrestricted,
            PageRequest::from_page_number(1, 10),
        )
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(
        page.items[0].requester_user_sourced_id.as_deref(),
        Some("u-lisa")
    );
}

/// The form has no requester field, so this is really a check that no future
/// one silently starts working: a posted `requester` must be ignored.
#[tokio::test]
async fn the_requester_is_the_signed_in_user_whatever_the_form_says() {
    let f = fixture().await;
    let lisa = session_for(&f, "u-lisa").await;

    post_as(
        &f,
        Some(&lisa),
        "/help/new",
        "subject=Mine&body=x&requester=u-omar&requester_user_sourced_id=u-omar",
    )
    .await;

    let page = f
        .repo
        .list_tickets(
            &TicketFilter::default(),
            &TicketScope::Unrestricted,
            PageRequest::from_page_number(1, 10),
        )
        .await
        .unwrap();
    assert_eq!(
        page.items[0].requester_user_sourced_id.as_deref(),
        Some("u-lisa"),
        "a form field must not be able to raise a ticket as somebody else"
    );
}

#[tokio::test]
async fn the_requesters_device_is_attached_without_them_naming_it() {
    let f = fixture().await;
    let mut a = Asset::new("a-1");
    a.asset_tag = Some("CB-0108".into());
    a.assigned_user_sourced_id = Some("u-lisa".into());
    f.repo.create_asset(&a).await.unwrap();

    let lisa = session_for(&f, "u-lisa").await;
    let (_, form, _) = get_as(&f, Some(&lisa), "/help/new").await;
    assert!(
        form.contains("CB-0108"),
        "the form says which device it will attach"
    );

    let (_, _, location) = post_as(&f, Some(&lisa), "/help/new", "subject=Charge&body=x").await;
    let (_, page, _) = get_as(&f, Some(&lisa), &location).await;
    assert!(page.contains("CB-0108"));
}

#[tokio::test]
async fn an_empty_request_is_refused_with_what_was_typed_kept() {
    let f = fixture().await;
    let lisa = session_for(&f, "u-lisa").await;

    let (status, body, _) = post_as(
        &f,
        Some(&lisa),
        "/help/new",
        "subject=&body=The+screen+flickers+constantly",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Give the ticket a short subject."));
    assert!(body.contains("The screen flickers constantly"));
}

#[tokio::test]
async fn a_reply_lands_on_the_thread_and_is_never_internal() {
    let f = fixture().await;
    ticket_for(&f, "t-lisa", "u-lisa", "Charger").await;
    let lisa = session_for(&f, "u-lisa").await;

    let (status, _, location) = post_multipart(
        &f,
        Some(&lisa),
        "/help/t-lisa/reply",
        &[("body", "It started again this morning.")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.ends_with("notice=replied"));

    let all = f.repo.list_comments("t-lisa", true).await.unwrap();
    assert_eq!(all.len(), 1);
    assert!(
        !all[0].is_internal,
        "a requester cannot post an internal note"
    );
    // And it is visible to them, which is the point of replying.
    assert_eq!(
        f.repo.list_comments("t-lisa", false).await.unwrap().len(),
        1
    );
}

#[tokio::test]
async fn an_empty_reply_is_refused() {
    let f = fixture().await;
    ticket_for(&f, "t-lisa", "u-lisa", "Charger").await;
    let lisa = session_for(&f, "u-lisa").await;

    let (_, _, location) = post_multipart(
        &f,
        Some(&lisa),
        "/help/t-lisa/reply",
        &[("body", "   ")],
        None,
    )
    .await;
    assert!(location.ends_with("notice=empty"));
    assert!(f
        .repo
        .list_comments("t-lisa", true)
        .await
        .unwrap()
        .is_empty());
}

// ---------------------------------------------------------------------------
// What the requester is told
// ---------------------------------------------------------------------------

/// "Waiting" is the one status whose technician-facing label actively misleads
/// the person it describes: they would read it as IT working on it, when it
/// means IT is waiting on them.
#[tokio::test]
async fn statuses_are_worded_for_the_person_waiting() {
    let f = fixture().await;
    let lisa = session_for(&f, "u-lisa").await;

    for (status, expected) in [
        (TicketStatus::Open, "Received"),
        (TicketStatus::InProgress, "Being worked on"),
        (TicketStatus::Waiting, "Waiting for your reply"),
        (TicketStatus::Resolved, "Fixed"),
    ] {
        let id = format!("t-{}", status.as_str());
        let mut t = Ticket::new(&id, "Subject");
        t.requester_user_sourced_id = Some("u-lisa".into());
        t.status = status;
        f.repo.create_ticket(&t).await.unwrap();

        let (_, body, _) = get_as(&f, Some(&lisa), &format!("/help/{id}")).await;
        assert!(body.contains(expected), "{status} should read {expected:?}");
    }
}

/// The portal never shows the internal vocabulary — a requester reading
/// "in_progress" or "sla" is reading our database, not an answer.
#[tokio::test]
async fn the_portal_does_not_leak_internal_vocabulary() {
    let f = fixture().await;
    ticket_for(&f, "t-lisa", "u-lisa", "Charger").await;
    let lisa = session_for(&f, "u-lisa").await;

    let (_, body, _) = get_as(&f, Some(&lisa), "/help/t-lisa").await;
    for jargon in ["in_progress", "sourced_id", "SLA", "sla_due"] {
        assert!(!body.contains(jargon), "{jargon:?} showed on the portal");
    }
}

// ---------------------------------------------------------------------------
// Module gating
// ---------------------------------------------------------------------------

/// The portal belongs to the helpdesk module.
#[tokio::test]
async fn the_portal_is_absent_when_the_helpdesk_is_off() {
    let mut config = ChalkConfig::generate_default();
    config.modules.helpdesk = false;
    let f = fixture_with(config).await;

    for uri in ["/help", "/help/signin", "/help/new"] {
        let (status, _, _) = get_as(&f, None, uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    }
}

/// **The whole reason this portal exists.** The Devices + Helpdesk tier has no
/// identity layer; if the portal went with it, that tier would be sold a help
/// desk with nowhere for staff to use it.
#[tokio::test]
async fn the_portal_survives_the_roster_sso_module_being_off() {
    let mut config = ChalkConfig::generate_default();
    config.modules.roster_sso = false;
    let f = fixture_with(config).await;
    ticket_for(&f, "t-lisa", "u-lisa", "Charger").await;
    let lisa = session_for(&f, "u-lisa").await;

    let (signin, _, _) = get_as(&f, None, "/help/signin").await;
    assert_eq!(signin, StatusCode::OK);

    let (mine, body, _) = get_as(&f, Some(&lisa), "/help").await;
    assert_eq!(mine, StatusCode::OK);
    assert!(body.contains("Charger"));
}

/// The portal must not require an admin session — its audience is precisely
/// the people who do not have one.
#[tokio::test]
async fn the_portal_does_not_demand_an_admin_session() {
    let f = fixture().await;
    let lisa = session_for(&f, "u-lisa").await;
    let (status, body, _) = get_as(&f, Some(&lisa), "/help").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Hello, Lisa"));
    assert!(
        !body.contains("sidebar-link"),
        "a teacher must not be shown the admin console's navigation"
    );
}

/// A photograph with no words is a perfectly good reply, and on a phone it is
/// the easier one to send. Refusing it would push a teacher to type "see
/// attached", which helps nobody.
#[tokio::test]
async fn a_photo_with_no_words_is_a_valid_reply() {
    let f = fixture().await;
    ticket_for(&f, "t-lisa", "u-lisa", "Charger").await;
    let lisa = session_for(&f, "u-lisa").await;

    let (status, _, location) = post_multipart(
        &f,
        Some(&lisa),
        "/help/t-lisa/reply",
        &[("body", "")],
        Some(("screen.png", b"\x89PNG\r\n\x1a\n pixels")),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.ends_with("notice=replied"));

    let comments = f.repo.list_comments("t-lisa", false).await.unwrap();
    assert_eq!(comments.len(), 1);
    assert_eq!(comments[0].body, "Attached a photo.");
}

// ---------------------------------------------------------------------------
// Deployments that cannot send mail
// ---------------------------------------------------------------------------

/// **Chalk does not deliver email.** The trait is here; the implementation
/// comes from whatever runs it — Postmark on hosted. A deployment that
/// supplied none must say so, because the alternative is the neutral "a link
/// is on its way" for a link that can never arrive, leaving somebody
/// refreshing an inbox over a feature that is simply absent.
#[tokio::test]
async fn a_deployment_with_no_mailer_says_so_instead_of_promising_a_link() {
    let f = fixture_without_mailer().await;

    let (status, page, _) = get_as(&f, None, "/help/signin").await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Email sign-in is not set up"));
    assert!(
        !page.contains("on its way"),
        "it must not promise a link it cannot send"
    );

    let (_, submitted, _) = post_as(&f, None, "/help/signin", "email=lisa%40example.edu").await;
    assert!(submitted.contains("Email sign-in is not set up"));
    assert!(!submitted.contains("on its way"));
}

/// And no token is minted, because none could be delivered — a row that only
/// ever expires unused is noise in a table somebody will one day audit.
#[tokio::test]
async fn no_token_is_minted_when_there_is_no_way_to_send_it() {
    let f = fixture_without_mailer().await;
    post_as(&f, None, "/help/signin", "email=lisa%40example.edu").await;

    // The only way to observe it: a token that existed would be redeemable.
    let (status, _, _) = get_as(&f, None, "/help/verify?token=anything").await;
    assert_ne!(status, StatusCode::SEE_OTHER);
}

/// **A mailer is not enough.** Without `public_url` the link in the message is
/// `/help/verify?token=…`, which no mail client can open — so the mail
/// arrives, looks entirely correct, and does nothing. Found by reading a real
/// message off a real SMTP server rather than by any test above.
#[tokio::test]
async fn a_mailer_without_a_public_url_cannot_send_a_usable_link() {
    let f = fixture_without_mailer().await;
    let mut config = ChalkConfig::generate_default();
    config.chalk.public_url = None;
    let state = Arc::new(
        AppState::new(f.repo.clone() as Arc<dyn ChalkRepository>, config)
            .with_tickets(f.repo.clone() as Arc<dyn TicketRepository>)
            .with_mailer(Arc::new(chalk_core::mail::LoggingMailer)),
    );
    let f = Fx {
        state,
        repo: f.repo,
    };

    let (_, page, _) = get_as(&f, None, "/help/signin").await;
    assert!(page.contains("Email sign-in is not set up"));

    let (_, submitted, _) = post_as(&f, None, "/help/signin", "email=lisa%40example.edu").await;
    assert!(
        !submitted.contains("on its way"),
        "it must not promise a link that cannot be opened"
    );
}

/// A `public_url` that is not an absolute http(s) URL is no better than none —
/// a mail client cannot open `yourdistrict.org/help/verify` either.
#[test]
fn only_an_absolute_http_url_counts_as_a_link_base() {
    let mut config = ChalkConfig::generate_default();
    for bad in ["", "  ", "yourdistrict.org", "//example.org", "ftp://x.org"] {
        config.chalk.public_url = Some(bad.into());
        assert!(
            config.chalk.absolute_url_base().is_none(),
            "{bad:?} is not something a mail client can open"
        );
    }
    for good in ["https://chalk.example.org", "http://localhost:8080"] {
        config.chalk.public_url = Some(good.into());
        assert_eq!(config.chalk.absolute_url_base(), Some(good));
    }
    // A trailing slash must not produce `//help/verify`.
    config.chalk.public_url = Some("https://chalk.example.org/".into());
    assert_eq!(
        config.chalk.absolute_url_base(),
        Some("https://chalk.example.org")
    );
}

/// **A refusal must not carry a button.** The page used to say "Email sign-in
/// is not set up" and render a working "Email me a link" form underneath it,
/// because the form was gated on `notice` being empty and a refusal puts its
/// message in `error`. Somebody types their address and presses it.
///
/// Found on hosted, where no Postmark token means no mailer.
#[tokio::test]
async fn a_deployment_that_cannot_send_shows_no_form_to_submit() {
    let f = fixture_without_mailer().await;
    let (_, page, _) = get_as(&f, None, "/help/signin").await;

    assert!(page.contains("Email sign-in is not set up"));
    assert!(
        !page.contains(r#"action="/help/signin""#),
        "a page that refuses must not also offer a form"
    );
    assert!(!page.contains("Email me a link"));
}

/// And where it *can* send, the form is there — or the portal is unusable.
#[tokio::test]
async fn a_deployment_that_can_send_shows_the_form() {
    let f = fixture().await;
    let (_, page, _) = get_as(&f, None, "/help/signin").await;
    assert!(page.contains(r#"action="/help/signin""#));
    assert!(page.contains("Email me a link"));
}

// ---------------------------------------------------------------------------
// HelpPortalAccess (formal/tla/HelpPortalAccess.tla)
// ---------------------------------------------------------------------------

#[test]
fn conforms_to_tla_help_portal_access() {
    use chalk_core::attachments::{
        check, sniff, UploadError, MAX_ATTACHMENTS_PER_MESSAGE, MAX_ATTACHMENT_BYTES,
    };
    let spec = chalk_formal::Spec::load("HelpPortalAccess");
    spec.assert_int("LinkTtlMinutes", LINK_TTL_MINUTES);
    spec.assert_int("SessionHours", SESSION_HOURS);
    spec.assert_int(
        "MaxAttachmentsPerMessage",
        MAX_ATTACHMENTS_PER_MESSAGE as i64,
    );
    spec.assert_int("MaxAttachmentBytes", MAX_ATTACHMENT_BYTES as i64);

    // What sniff identifies, split by whether a browser may render it.
    let samples: [&[u8]; 7] = [
        b"\x89PNG\r\n\x1a\n....",
        b"\xff\xd8\xff\xe0",
        b"GIF89a....",
        b"RIFF\0\0\0\0WEBPVP8 ",
        b"%PDF-1.7",
        b"<svg xmlns='http://www.w3.org/2000/svg'><script/></svg>",
        b"<html><script>alert(1)</script>",
    ];
    let kinds: Vec<_> = samples.iter().map(|b| sniff(b)).collect();
    spec.assert_strings(
        "InlineTypes",
        kinds.iter().filter(|k| k.inline).map(|k| k.content_type),
    );
    spec.assert_strings(
        "DownloadOnlyTypes",
        kinds.iter().filter(|k| !k.inline).map(|k| k.content_type),
    );

    // The refusal codes the upload redirect carries.
    let codes: Vec<String> = [
        UploadError::Empty,
        UploadError::TooLarge,
        UploadError::TooMany,
    ]
    .into_iter()
    .map(|e| {
        let res = crate::ticket_files::upload_refused("t", HELP_PATH, e);
        let loc = res.headers()["location"].to_str().unwrap().to_string();
        loc.split("notice=").nth(1).unwrap().to_string()
    })
    .collect();
    spec.assert_strings("UploadRefusals", codes);

    // The per-message limit is the one check() enforces.
    assert!(check(b"x", MAX_ATTACHMENTS_PER_MESSAGE - 1).is_ok());
    assert_eq!(
        check(b"x", MAX_ATTACHMENTS_PER_MESSAGE),
        Err(UploadError::TooMany)
    );
}

/// Regression: "My requests" listed tickets by roster id only, so a ticket
/// the requester mailed in (address only, no roster id) was hidden from the
/// list while the detail page still opened it.
#[tokio::test]
async fn the_list_shows_a_ticket_the_requester_mailed_in() {
    let f = fixture().await;
    let mut mailed = Ticket::new("t-mailed", "Sent from my phone");
    mailed.requester_email = Some("LISA@example.edu".into());
    f.repo.create_ticket(&mailed).await.unwrap();
    let mut someone_else = Ticket::new("t-other", "Not Lisa's");
    someone_else.requester_email = Some("omar@example.edu".into());
    f.repo.create_ticket(&someone_else).await.unwrap();

    let s = session_for(&f, "u-lisa").await;
    let (status, body, _) = get_as(&f, Some(&s), HELP_PATH).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("Sent from my phone"),
        "the mailed-in ticket is listed"
    );
    assert!(!body.contains("Not Lisa"), "and nobody else's");
    let (status, _, _) = get_as(&f, Some(&s), &format!("{HELP_PATH}/t-mailed")).await;
    assert_eq!(status, StatusCode::OK, "list and detail agree");
}

/// Regression: a reply the requester sent by email was shown back to them
/// in their own thread signed "IT".
#[tokio::test]
async fn the_requesters_emailed_reply_is_shown_as_theirs() {
    let f = fixture().await;
    let mut t = Ticket::new("t-1", "Projector");
    t.requester_user_sourced_id = Some("u-lisa".into());
    f.repo.create_ticket(&t).await.unwrap();
    f.repo
        .append_comment(&NewTicketComment {
            ticket_id: "t-1".into(),
            author_user_sourced_id: None,
            author_email: Some("lisa@example.edu".into()),
            body: "Mailed from my phone".into(),
            is_internal: false,
            source: chalk_core::models::ticket::TicketSource::Email,
            email_message_id: Some("m-1@x".into()),
        })
        .await
        .unwrap();
    let s = session_for(&f, "u-lisa").await;
    let (_, body, _) = get_as(&f, Some(&s), &format!("{HELP_PATH}/t-1")).await;
    // The request itself always renders as theirs; the emailed reply must too.
    assert_eq!(body.matches("message--mine").count(), 2, "{body}");
    assert!(!body.contains("IT <span"), "not signed IT: {body}");
}

/// Regression: the page promised "reply and it will come back to IT", and
/// the reply left the ticket resolved. It now reopens — and on a ticket the
/// requester owns only by address it is still recognised as theirs, so it
/// is not counted as IT's first response.
#[tokio::test]
async fn a_portal_reply_brings_a_finished_ticket_back_to_it() {
    let f = fixture().await;
    let mut t = Ticket::new("t-done", "Wifi");
    t.requester_email = Some("lisa@example.edu".into());
    t.status = TicketStatus::Resolved;
    t.resolved_at = Some(Utc::now());
    f.repo.create_ticket(&t).await.unwrap();

    let s = session_for(&f, "u-lisa").await;
    let (status, _, location) = post_multipart(
        &f,
        Some(&s),
        &format!("{HELP_PATH}/t-done/reply"),
        &[("body", "It is broken again")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.contains("notice=replied"), "{location}");
    let after = f.repo.get_ticket("t-done").await.unwrap().unwrap();
    assert_eq!(after.status, TicketStatus::Open);
    assert!(after.resolved_at.is_none());
    assert!(
        after.first_response_at.is_none(),
        "the requester's own reply is not IT answering"
    );
}
