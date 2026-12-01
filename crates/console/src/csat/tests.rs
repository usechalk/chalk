//! CSAT tests: resolving sends exactly one survey, the rating link records the
//! first answer only, and the analytics page shows the aggregate.

use super::*;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chalk_core::config::ChalkConfig;
use chalk_core::db::repository::{ChalkRepository, CsatRepository, TicketRepository};
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::models::ticket::Ticket;
use tower::ServiceExt;

use crate::router;

#[derive(Default)]
struct CapturingNotifier {
    sent: std::sync::Mutex<Vec<EmailMessage>>,
    /// How many of the next sends the "transport" refuses.
    refuse: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl chalk_core::mail::Notifier for CapturingNotifier {
    async fn send_email(&self, message: &EmailMessage) -> anyhow::Result<()> {
        use std::sync::atomic::Ordering;
        if self
            .refuse
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            anyhow::bail!("relay refused the message");
        }
        self.sent.lock().unwrap().push(message.clone());
        Ok(())
    }
}

struct Fx {
    state: Arc<AppState>,
    repo: Arc<SqliteRepository>,
    notifier: Arc<CapturingNotifier>,
}

async fn fixture() -> Fx {
    let pool = DatabasePool::new_sqlite_memory().await.unwrap();
    let repo = match pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
        DatabasePool::Postgres(_) => unreachable!("tests use sqlite memory"),
    };
    let notifier = Arc::new(CapturingNotifier::default());
    let mut config = ChalkConfig::generate_default();
    config.chalk.public_url = Some("https://help.example.edu".into());

    let tickets: Arc<dyn TicketRepository> = repo.clone();
    let csat: Arc<dyn CsatRepository> = repo.clone();
    let chalk_repo: Arc<dyn ChalkRepository> = repo.clone();
    let state = AppState::new(chalk_repo, config)
        .with_tickets(tickets)
        .with_csat(csat)
        .with_mailer(notifier.clone());
    Fx {
        state: Arc::new(state),
        repo,
        notifier,
    }
}

/// A ticket from an email-only requester, so the survey address needs no
/// roster.
async fn ticket(f: &Fx, id: &str) -> Ticket {
    let mut t = Ticket::new(id, format!("Subject {id}"));
    t.requester_email = Some("parent@family.test".into());
    f.repo.create_ticket(&t).await.unwrap()
}

async fn get(state: Arc<AppState>, uri: &str) -> (StatusCode, String) {
    let res = router(state)
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

async fn post(state: Arc<AppState>, uri: &str, body: &str) -> StatusCode {
    let token = crate::csrf::generate_csrf_token();
    router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("cookie", format!("chalk_csrf={token}"))
                .header("x-csrf-token", &token)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

/// The token from the last survey email — the links carry
/// `/csat/{token}/{score}`.
fn token_from(notifier: &CapturingNotifier) -> String {
    let sent = notifier.sent.lock().unwrap();
    let body = &sent.last().expect("a survey was sent").body;
    let marker = "/csat/";
    let start = body.find(marker).expect("a rating link") + marker.len();
    body[start..]
        .split('/')
        .next()
        .expect("token segment")
        .to_string()
}

/// Resolving sends exactly one survey, however many times it is resolved.
#[tokio::test]
async fn resolving_sends_one_survey_and_only_one() {
    let f = fixture().await;
    let t = ticket(&f, "t-1").await;

    let status = post(
        f.state.clone(),
        &format!("/tickets/{}/status", t.id),
        "status=resolved",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    {
        let sent = f.notifier.sent.lock().unwrap();
        assert_eq!(sent.len(), 1, "one survey");
        assert_eq!(sent[0].to, "parent@family.test");
        assert!(sent[0].subject.contains("How did we do?"));
        assert!(
            sent[0].body.contains("https://help.example.edu/csat/"),
            "carries rating links"
        );
    }

    // Reopen, resolve again: no second ask.
    post(
        f.state.clone(),
        &format!("/tickets/{}/status", t.id),
        "status=open",
    )
    .await;
    post(
        f.state.clone(),
        &format!("/tickets/{}/status", t.id),
        "status=resolved",
    )
    .await;
    assert_eq!(
        f.notifier.sent.lock().unwrap().len(),
        1,
        "a re-resolve is not a second survey"
    );
}

/// The rating link records the first answer only, politely acknowledges the
/// second, and rejects scores off the scale — all without any session.
#[tokio::test]
async fn the_rating_link_records_the_first_answer_only() {
    let f = fixture().await;
    let t = ticket(&f, "t-1").await;
    post(
        f.state.clone(),
        &format!("/tickets/{}/status", t.id),
        "status=resolved",
    )
    .await;
    let token = token_from(&f.notifier);

    let (status, body) = get(f.state.clone(), &format!("/csat/{token}/5")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("your rating was recorded"));

    // A second click does not rewrite the score.
    let (_, body) = get(f.state.clone(), &format!("/csat/{token}/1")).await;
    assert!(body.contains("already recorded"));
    let survey = f.repo.get_csat_by_token(&token).await.unwrap().unwrap();
    assert_eq!(survey.score, Some(5), "the first answer stands");

    // Off the scale and unknown tokens end politely, not with an error page.
    let (status, body) = get(f.state.clone(), &format!("/csat/{token}/9")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("not a valid rating"));
    let (status, body) = get(f.state.clone(), "/csat/nonsense-token/3").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("no longer valid"));
}

/// The analytics page shows the aggregate once a survey exists.
#[tokio::test]
async fn analytics_shows_the_average_once_surveys_exist() {
    let f = fixture().await;
    let t = ticket(&f, "t-1").await;
    post(
        f.state.clone(),
        &format!("/tickets/{}/status", t.id),
        "status=resolved",
    )
    .await;
    let token = token_from(&f.notifier);
    get(f.state.clone(), &format!("/csat/{token}/4")).await;

    let (status, body) = get(f.state.clone(), "/tickets/analytics").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Satisfaction"), "the card appears");
    assert!(body.contains("4.0 / 5"), "the average is shown");
    assert!(body.contains("1</span>"), "responded count");
}

/// With no public URL there is nowhere for the links to point, so no survey is
/// sent — same rule as the reply notification.
#[tokio::test]
async fn no_public_url_means_no_survey() {
    let pool = DatabasePool::new_sqlite_memory().await.unwrap();
    let repo = match pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
        DatabasePool::Postgres(_) => unreachable!(),
    };
    let notifier = Arc::new(CapturingNotifier::default());
    let config = ChalkConfig::generate_default(); // no public_url
    let tickets: Arc<dyn TicketRepository> = repo.clone();
    let csat: Arc<dyn CsatRepository> = repo.clone();
    let chalk_repo: Arc<dyn ChalkRepository> = repo.clone();
    let state = Arc::new(
        AppState::new(chalk_repo, config)
            .with_tickets(tickets)
            .with_csat(csat)
            .with_mailer(notifier.clone()),
    );
    let mut t = Ticket::new("t-1", "Subject");
    t.requester_email = Some("parent@family.test".into());
    repo.create_ticket(&t).await.unwrap();

    post(state.clone(), "/tickets/t-1/status", "status=resolved").await;
    assert!(notifier.sent.lock().unwrap().is_empty(), "nothing sent");
}

// ---------------------------------------------------------------------------
// HelpdeskNotifications (formal/tla/HelpdeskNotifications.tla)
// ---------------------------------------------------------------------------

#[test]
fn conforms_to_tla_helpdesk_notifications() {
    let spec = chalk_formal::Spec::load("HelpdeskNotifications");
    spec.assert_int("CsatMin", CSAT_MIN);
    spec.assert_int("CsatMax", CSAT_MAX);
    // The scale the endpoint accepts is exactly CsatMin..CsatMax.
    for s in (CSAT_MIN - 2)..=(CSAT_MAX + 2) {
        assert_eq!(valid_score(s), (CSAT_MIN..=CSAT_MAX).contains(&s));
    }
}

/// The survey's subject carries the ticket number the inbound side reads
/// back, so "Thanks, all good!" in reply lands on the same ticket.
#[tokio::test]
async fn the_survey_subject_threads_a_reply_back_to_its_ticket() {
    let f = fixture().await;
    let t = ticket(&f, "t-9").await;
    post(
        f.state.clone(),
        &format!("/tickets/{}/status", t.id),
        "status=resolved",
    )
    .await;
    let sent = f.notifier.sent.lock().unwrap();
    let subject = &sent.last().expect("a survey").subject;
    assert_eq!(
        chalk_core::inbound_email::ticket_number_in_subject(subject),
        Some(t.number),
        "{subject}"
    );
}

/// Re-submitting "Resolved" on a resolved ticket writes nothing, so it
/// cannot re-stamp `resolved_at` or ask for a second survey.
#[tokio::test]
async fn resubmitting_resolved_keeps_the_original_resolution_time() {
    let f = fixture().await;
    let t = ticket(&f, "t-10").await;
    let uri = format!("/tickets/{}/status", t.id);
    post(f.state.clone(), &uri, "status=resolved").await;
    let first = f
        .state
        .tickets
        .as_ref()
        .unwrap()
        .get_ticket(&t.id)
        .await
        .unwrap()
        .unwrap()
        .resolved_at;
    assert!(first.is_some());
    post(f.state.clone(), &uri, "status=resolved").await;
    let again = f
        .state
        .tickets
        .as_ref()
        .unwrap()
        .get_ticket(&t.id)
        .await
        .unwrap()
        .unwrap()
        .resolved_at;
    assert_eq!(again, first, "when it was fixed does not move");
    assert_eq!(f.notifier.sent.lock().unwrap().len(), 1);
}

/// Regression: when the transport refused the survey email, the row stayed —
/// counted as sent on the analytics page and blocking every later attempt,
/// with nobody holding its links. Now it is withdrawn and the next resolve
/// asks again, still exactly once.
#[tokio::test]
async fn a_survey_the_transport_refused_is_asked_again_on_the_next_resolve() {
    let f = fixture().await;
    let t = ticket(&f, "t-retry").await;
    let uri = format!("/tickets/{}/status", t.id);
    f.notifier
        .refuse
        .store(1, std::sync::atomic::Ordering::SeqCst);

    post(f.state.clone(), &uri, "status=resolved").await;
    assert!(
        f.notifier.sent.lock().unwrap().is_empty(),
        "the send failed"
    );
    let stats = f
        .repo
        .csat_stats(&chalk_core::models::ticket::TicketScope::Unrestricted)
        .await
        .unwrap();
    assert_eq!(
        stats.sent, 0,
        "an email nobody received is not a survey sent"
    );

    post(f.state.clone(), &uri, "status=open").await;
    post(f.state.clone(), &uri, "status=resolved").await;
    assert_eq!(f.notifier.sent.lock().unwrap().len(), 1, "asked again");
    post(f.state.clone(), &uri, "status=open").await;
    post(f.state.clone(), &uri, "status=resolved").await;
    assert_eq!(
        f.notifier.sent.lock().unwrap().len(),
        1,
        "and once delivered, never a second time"
    );
    let stats = f
        .repo
        .csat_stats(&chalk_core::models::ticket::TicketScope::Unrestricted)
        .await
        .unwrap();
    assert_eq!(stats.sent, 1);
}

/// An answered survey is never withdrawn.
#[tokio::test]
async fn only_an_unanswered_survey_can_be_withdrawn() {
    let f = fixture().await;
    let t = ticket(&f, "t-w").await;
    post(
        f.state.clone(),
        &format!("/tickets/{}/status", t.id),
        "status=resolved",
    )
    .await;
    let token = token_from(&f.notifier);
    assert!(f.repo.record_csat_score(&token, 4).await.unwrap());
    assert!(!f.repo.withdraw_csat(&token).await.unwrap());
    assert!(f.repo.get_csat_by_token(&token).await.unwrap().is_some());
}

/// Regression: the analytics page's CSAT card read the whole district's
/// surveys, so a site-scoped account saw every school's satisfaction. The
/// figures now come from the same boundary as the ticket counts.
#[tokio::test]
async fn csat_figures_are_scoped_to_the_callers_schools() {
    use chalk_core::db::repository::OrgRepository;
    use chalk_core::models::common::{OrgType, Status};
    use chalk_core::models::org::Org;
    use chalk_core::models::ticket::TicketScope;
    use chrono::TimeZone;

    let f = fixture().await;
    for (id, name) in [("org-a", "Alpha"), ("org-b", "Beta")] {
        f.repo
            .upsert_org(&Org {
                sourced_id: id.into(),
                status: Status::Active,
                date_last_modified: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
                metadata: None,
                name: name.into(),
                org_type: OrgType::School,
                identifier: None,
                parent: None,
                children: vec![],
            })
            .await
            .unwrap();
    }
    for (id, school, score) in [("ta", "org-a", 5), ("tb", "org-b", 1)] {
        let mut t = Ticket::new(id, "Subject");
        t.requester_email = Some("parent@family.test".into());
        t.school_org_sourced_id = Some(school.into());
        f.repo.create_ticket(&t).await.unwrap();
        post(
            f.state.clone(),
            &format!("/tickets/{id}/status"),
            "status=resolved",
        )
        .await;
        let token = token_from(&f.notifier);
        assert!(f.repo.record_csat_score(&token, score).await.unwrap());
    }

    let all = f.repo.csat_stats(&TicketScope::Unrestricted).await.unwrap();
    assert_eq!((all.sent, all.responded), (2, 2));
    let alpha = f
        .repo
        .csat_stats(&TicketScope::Schools(vec!["org-a".into()]))
        .await
        .unwrap();
    assert_eq!((alpha.sent, alpha.responded), (1, 1));
    assert_eq!(
        alpha.average,
        Some(5.0),
        "Beta's 1/5 is not Alpha's business"
    );
    let none = f
        .repo
        .csat_stats(&TicketScope::Schools(vec![]))
        .await
        .unwrap();
    assert_eq!(
        (none.sent, none.average),
        (0, None),
        "a grant of nothing sees nothing"
    );
}
