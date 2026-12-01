//! The dashboard through the real router: widgets from saved reports, the
//! tokened share that renders without a session and dies on revocation, and
//! the digest email carrying the same numbers.

use super::*;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use chalk_core::db::repository::{
    AdminSessionRepository, AssetReportRepository, AssetRepository, DashboardShareRepository,
};
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::models::audit::AdminSession;
use chrono::Duration;
use std::sync::Mutex;
use tower::ServiceExt;

struct CapturingNotifier {
    sent: Mutex<Vec<(String, String, String)>>,
}

#[async_trait::async_trait]
impl chalk_core::mail::Notifier for CapturingNotifier {
    async fn send_email(&self, m: &chalk_core::mail::EmailMessage) -> anyhow::Result<()> {
        self.sent
            .lock()
            .unwrap()
            .push((m.to.clone(), m.subject.clone(), m.body.clone()));
        Ok(())
    }
}

struct Fx {
    state: Arc<AppState>,
    repo: Arc<SqliteRepository>,
    mail: Arc<CapturingNotifier>,
}

async fn fixture() -> Fx {
    let pool = DatabasePool::new_sqlite_memory().await.unwrap();
    let repo = match pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
        DatabasePool::Postgres(_) => unreachable!(),
    };
    let mut config = crate::tests::default_config();
    config.chalk.admin_password_hash = Some(crate::auth::hash_password("unused").unwrap());
    config.chalk.alerts_email = Some("ops@district.test".into());
    let mail = Arc::new(CapturingNotifier {
        sent: Mutex::new(Vec::new()),
    });
    let state = Arc::new(crate::tests::wire_all(repo.clone(), config).with_mailer(mail.clone()));
    repo.create_admin_session(&AdminSession {
        token: "adm".into(),
        created_at: Utc::now(),
        expires_at: Utc::now() + Duration::hours(1),
        ip_address: None,
        actor_id: None,
        actor_label: None,
        actor_role: None,
    })
    .await
    .unwrap();
    // Two devices and one saved report so a widget exists.
    for (id, status) in [("d1", "active"), ("d2", "repair")] {
        let mut a = chalk_core::models::asset::Asset::new(id);
        a.asset_tag = Some(format!("CB-{id}"));
        a.status = chalk_core::models::asset::AssetStatus::parse(status).unwrap();
        repo.create_asset(&a).await.unwrap();
    }
    repo.create_asset_report(&chalk_core::models::report::AssetReport {
        id: "rep-1".into(),
        name: "Fleet by status".into(),
        query: String::new(),
        group_by: chalk_core::models::report::ReportDimension::Status,
        actor: "test".into(),
        created_at: Utc::now(),
    })
    .await
    .unwrap();
    Fx { state, repo, mail }
}

async fn get(fx: &Fx, uri: &str, session: bool) -> (StatusCode, String) {
    let mut b = Request::builder().uri(uri);
    if session {
        b = b.header("cookie", "chalk_session=adm");
    }
    let res = crate::router(fx.state.clone())
        .oneshot(b.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&body).to_string())
}

async fn post(fx: &Fx, uri: &str) -> StatusCode {
    let csrf = crate::csrf::generate_csrf_token();
    let res = crate::router(fx.state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("cookie", format!("chalk_session=adm; chalk_csrf={csrf}"))
                .header("x-csrf-token", &csrf)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    res.status()
}

/// Session view: stats and the saved-report widget render.
#[tokio::test]
async fn the_dashboard_composes_stats_and_report_widgets() {
    let fx = fixture().await;
    let (status, html) = get(&fx, "/devices/dashboard", true).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("Fleet by status"),
        "widget from the saved report"
    );
    assert!(html.contains("active") && html.contains("repair"));
    assert!(html.contains("Devices"), "the stat cards render");
    assert!(html.contains("Create a share link"));
}

/// The share loop: mint, open without a session, revoke, gone. The shared
/// page must carry no console links.
#[tokio::test]
async fn a_share_link_is_read_only_and_dies_on_revocation() {
    let fx = fixture().await;
    post(&fx, "/devices/dashboard/share").await;
    let token = fx.repo.list_dashboard_shares().await.unwrap()[0].clone();

    let (status, html) = get(&fx, &format!("/share/dashboard/{token}"), false).await;
    assert_eq!(status, StatusCode::OK, "no session needed");
    assert!(html.contains("Fleet by status"));
    assert!(
        !html.contains("Create a share link") && !html.contains("href=\"/devices\""),
        "the shared view must carry no console affordances"
    );
    assert!(!html.contains("CB-d1"), "counts only — never device rows");

    // A wrong token is a 404, and a revoked one becomes a wrong token.
    let (status, _) = get(&fx, "/share/dashboard/nope", false).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    post(&fx, &format!("/devices/dashboard/share/{token}/revoke")).await;
    let (status, _) = get(&fx, &format!("/share/dashboard/{token}"), false).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// The digest email carries the same numbers the page shows.
#[tokio::test]
async fn the_digest_emails_the_dashboard_numbers() {
    let fx = fixture().await;
    let status = post(&fx, "/devices/dashboard/email").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let sent = fx.mail.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    let (to, subject, body) = &sent[0];
    assert_eq!(to, "ops@district.test");
    assert!(subject.contains("digest"));
    assert!(body.contains("Devices: 2"));
    assert!(body.contains("Fleet by status"));
    assert!(body.contains("active: 1"));
}

/// Regression: "Email the digest now" redirected with `?notice=digest_sent`
/// or `?notice=digest_failed`, and the page rendered neither, so a failed
/// send looked exactly like a sent one. Both outcomes are said now, and only
/// those codes put words on the page.
#[tokio::test]
async fn the_digest_button_says_whether_it_sent() {
    let fx = fixture().await;
    let (_, html) = get(
        &fx,
        &format!("/devices/dashboard?notice={DIGEST_SENT}"),
        true,
    )
    .await;
    assert!(html.contains("The digest was sent"), "{html}");
    assert!(html.contains("alert--success"));

    let (_, html) = get(
        &fx,
        &format!("/devices/dashboard?notice={DIGEST_FAILED}"),
        true,
    )
    .await;
    assert!(html.contains("The digest was not sent"));
    assert!(html.contains("alert--danger"));

    let (_, html) = get(&fx, "/devices/dashboard?notice=%3Cb%3Ehello", true).await;
    assert!(!html.contains("hello"), "never reflected");
    assert!(!html.contains("The digest was"));
}

/// The button's redirect carries a code the page renders: a failure (no
/// mailer wired) lands on the "not sent" notice.
#[tokio::test]
async fn a_failed_digest_redirects_to_the_failure_notice() {
    let fx = fixture().await;
    let mut config = crate::tests::default_config();
    config.chalk.admin_password_hash = Some(crate::auth::hash_password("unused").unwrap());
    // No alerts address: send_digest refuses, the redirect says so.
    let state = Arc::new(crate::tests::wire_all(fx.repo.clone(), config));
    let csrf = crate::csrf::generate_csrf_token();
    let res = crate::router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/devices/dashboard/email")
                .header("cookie", format!("chalk_session=adm; chalk_csrf={csrf}"))
                .header("x-csrf-token", &csrf)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let location = res.headers()["location"].to_str().unwrap().to_string();
    assert_eq!(location, format!("{DASHBOARD_PATH}?notice={DIGEST_FAILED}"));
    let notice = DashboardNoticeQuery {
        notice: location.split_once("notice=").unwrap().1.to_string(),
    };
    assert_eq!(notice.notice().map(|n| n.kind), Some("danger"));
}

// ---------------------------------------------------------------------------
// Conformance and regressions
// ---------------------------------------------------------------------------

fn principal(build: bool, district: bool) -> crate::authz::Principal {
    use chalk_core::models::permission::Permission;
    let mut p = crate::authz::Principal::unrestricted(
        chalk_core::models::console_user::Actor::shared_admin(),
    );
    p.permissions = [Permission::ReportsView]
        .into_iter()
        .chain(build.then_some(Permission::ReportsBuild))
        .collect();
    if !district {
        p.scope = chalk_core::models::site_scope::SiteScope::Schools {
            schools: vec!["org-a".into()],
            include_unscoped: false,
        };
    }
    p
}

#[test]
fn conforms_to_tla_report_sharing() {
    let spec = chalk_formal::Spec::load("ReportSharing");
    spec.assert_int("WarrantySoonDays", WARRANTY_SOON_DAYS);
    spec.assert_mapping(
        "MayManageShares",
        [(true, true), (true, false), (false, true), (false, false)],
        |(build, district)| {
            format!(
                "{}_{}",
                if *build { "build" } else { "view" },
                if *district { "district" } else { "site" }
            )
        },
        |(build, district)| may_manage_shares(&principal(*build, *district)),
    );
    spec.assert_strings(
        "ReportFilterKeys",
        crate::report_builder::REPORT_FILTER_KEYS,
    );
    // Each key the form sets survives into the saved query as the
    // inventory's own filter, so a report counts what its form asked for.
    let form = crate::report_builder::NewReportForm {
        status: "repair".into(),
        school: "org-a".into(),
        source: "manual".into(),
        q: "cart 3".into(),
        ..Default::default()
    };
    let saved = crate::report_builder::saved_query(&form);
    let q: crate::devices::DevicesQuery = serde_urlencoded::from_str(&saved).unwrap();
    let keys: Vec<String> = q.filter_pairs().into_iter().map(|(k, _)| k).collect();
    for key in crate::report_builder::REPORT_FILTER_KEYS {
        assert!(keys.iter().any(|k| k == key), "{key} was lost: {saved}");
    }
}

/// The warranty card counted every warranty that ended before today + 90,
/// so one that lapsed years ago kept the card in alarm forever. It counts
/// warranties ending within the window.
#[tokio::test]
async fn the_warranty_card_counts_only_warranties_ending_soon() {
    let fx = fixture().await;
    let today = Utc::now().date_naive();
    for (id, days) in [("lapsed", -400), ("soon", 30), ("later", 400)] {
        let mut a = chalk_core::models::asset::Asset::new(id);
        a.warranty_expires = Some(today + chrono::Duration::days(days));
        fx.repo.create_asset(&a).await.unwrap();
    }
    let data = collect(&fx.state, None).await;
    let card = data
        .stats
        .iter()
        .find(|s| s.label.starts_with("Warranty ends within"))
        .unwrap();
    assert!(card.label.contains(&WARRANTY_SOON_DAYS.to_string()));
    assert_eq!(card.value, 1, "only the one ending within the window");
}

/// A building technician's dashboard counts their buildings; the share
/// speaks for the district; neither carries a device row.
#[tokio::test]
async fn a_scoped_dashboard_counts_its_schools_and_the_share_the_district() {
    let (state, repo) = crate::physical::tests::wired_fixture().await;
    for (id, school) in [("d-a", "org-a"), ("d-b", "org-b"), ("d-b2", "org-b")] {
        let mut a = chalk_core::models::asset::Asset::new(id);
        a.asset_tag = Some(format!("TAG-{id}"));
        a.school_org_sourced_id = Some(school.into());
        repo.create_asset(&a).await.unwrap();
    }
    repo.create_asset_report(&chalk_core::models::report::AssetReport {
        id: "rep-s".into(),
        name: "By school".into(),
        query: String::new(),
        group_by: chalk_core::models::report::ReportDimension::School,
        actor: "test".into(),
        created_at: Utc::now(),
    })
    .await
    .unwrap();

    let scoped = collect(&state, Some(&principal(true, false))).await;
    assert_eq!(scoped.stats[0].value, 1, "their one device");
    let labels: Vec<&str> = scoped.widgets[0]
        .rows
        .iter()
        .map(|r| r.label.as_str())
        .collect();
    assert_eq!(labels, vec!["Alpha High"], "no bucket for another school");
    assert!(!may_manage_shares(&principal(true, false)));

    let district = collect(&state, None).await;
    assert_eq!(district.stats[0].value, 3);
    let text = digest_text(&district);
    assert!(text.contains("Beta Middle: 2"));
    assert!(!text.contains("TAG-"), "counts only, never device rows");
}

/// The "Create a share link" form used to render for everyone who could open
/// the dashboard, and did nothing for anyone but a share manager. It renders
/// only for a principal the handler will mint for; the digest button only
/// for reports.build, which its route requires.
#[tokio::test]
async fn the_share_form_renders_only_for_share_managers() {
    let (state, repo) = crate::physical::tests::wired_fixture().await;
    let site = crate::physical::tests::scoped_session(&repo, "alpha-tech", &["org-a"], false).await;
    let (status, _, html) =
        crate::physical::tests::as_session(state.clone(), "GET", DASHBOARD_PATH, &site, "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !html.contains("Create a share link"),
        "a scoped builder cannot mint"
    );
    assert!(
        html.contains("Email the digest now"),
        "but may send the digest"
    );

    let district = crate::physical::tests::scoped_session(&repo, "district", &[], false).await;
    let (_, _, html) =
        crate::physical::tests::as_session(state, "GET", DASHBOARD_PATH, &district, "").await;
    assert!(html.contains("Create a share link"));
    assert!(html.contains("Email the digest now"));
}

/// The loans figures are counts of devices, so they obey the site boundary
/// like the device counts beside them.
#[tokio::test]
async fn a_scoped_dashboard_counts_only_loans_at_its_schools() {
    use chalk_core::db::repository::{CustodyRepository, UserRepository};
    let (state, repo) = crate::physical::tests::wired_fixture().await;
    repo.upsert_user(&chalk_core::models::user::User {
        sourced_id: "u-1".into(),
        status: chalk_core::models::common::Status::Active,
        date_last_modified: Utc::now(),
        metadata: None,
        username: "u1".into(),
        user_ids: vec![],
        enabled_user: true,
        given_name: "U".into(),
        family_name: "One".into(),
        middle_name: None,
        role: chalk_core::models::common::RoleType::Student,
        identifier: None,
        email: None,
        sms: None,
        phone: None,
        agents: vec![],
        orgs: vec![],
        grades: vec![],
    })
    .await
    .unwrap();
    for (id, school, overdue) in [("d-a", "org-a", false), ("d-b", "org-b", true)] {
        let mut a = chalk_core::models::asset::Asset::new(id);
        a.school_org_sourced_id = Some(school.into());
        repo.create_asset(&a).await.unwrap();
        repo.create_custody(&chalk_core::models::custody::CustodyRecord {
            id: format!("c-{id}"),
            asset_id: id.into(),
            user_sourced_id: "u-1".into(),
            checked_out_at: Utc::now() - Duration::days(10),
            due_at: Some(Utc::now() + Duration::days(if overdue { -1 } else { 5 })),
            checked_in_at: None,
            condition_out: None,
            condition_in: None,
            agreement_acknowledged: true,
            actor: "test".into(),
            signature_png: None,
            signed_at: None,
            loaner: false,
        })
        .await
        .unwrap();
    }
    let stat =
        |d: &DashboardData, label: &str| d.stats.iter().find(|s| s.label == label).unwrap().value;
    let scoped = collect(&state, Some(&principal(false, false))).await;
    assert_eq!(stat(&scoped, "Devices out"), 1);
    assert_eq!(
        stat(&scoped, "Overdue"),
        0,
        "the overdue loan is another school's"
    );
    let district = collect(&state, None).await;
    assert_eq!(stat(&district, "Devices out"), 2);
    assert_eq!(stat(&district, "Overdue"), 1);
}
