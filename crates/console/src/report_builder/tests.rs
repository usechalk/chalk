//! Report-builder tests: a saved filter counts the same devices the
//! inventory shows, buckets resolve to words, junk is refused, and the CSV
//! is the table.

use super::*;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chalk_core::config::ChalkConfig;
use chalk_core::db::repository::{
    AssetEventRepository, AssetReportRepository, AssetRepository, ChalkRepository, OrgRepository,
};
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::models::asset::{Asset, AssetStatus};
use chalk_core::models::common::{OrgType, Status};
use chalk_core::models::org::Org;
use tower::ServiceExt;

use crate::router;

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
    for (sid, name) in [("org-a", "Alpha High"), ("org-b", "Beta Middle")] {
        repo.upsert_org(&Org {
            sourced_id: sid.into(),
            status: Status::Active,
            date_last_modified: Utc::now(),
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
    // 2 repair at Alpha, 1 repair at Beta, 1 active at Alpha.
    for (id, school, status) in [
        ("d1", "org-a", AssetStatus::Repair),
        ("d2", "org-a", AssetStatus::Repair),
        ("d3", "org-b", AssetStatus::Repair),
        ("d4", "org-a", AssetStatus::Active),
    ] {
        let mut a = Asset::new(id);
        a.asset_tag = Some(format!("CB-{id}"));
        a.school_org_sourced_id = Some(school.into());
        a.status = status;
        repo.create_asset(&a).await.unwrap();
    }
    let chalk_repo: Arc<dyn ChalkRepository> = repo.clone();
    let assets: Arc<dyn AssetRepository> = repo.clone();
    let events: Arc<dyn AssetEventRepository> = repo.clone();
    let reports: Arc<dyn AssetReportRepository> = repo.clone();
    let state = Arc::new(
        AppState::new(chalk_repo, ChalkConfig::generate_default())
            .with_assets(assets, events)
            .with_asset_reports(reports),
    );
    Fx { state, repo }
}

async fn post(state: Arc<AppState>, uri: &str, body: &str) -> (StatusCode, String) {
    let token = crate::csrf::generate_csrf_token();
    let res = router(state)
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
        .unwrap();
    let status = res.status();
    let location = res
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    (status, location)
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

/// "Repairs by school": save, run, drill-down link carries the same filter,
/// CSV matches the table.
#[tokio::test]
async fn a_repairs_by_school_counts_and_exports() {
    let f = fixture().await;
    let (_, loc) = post(
        f.state.clone(),
        "/devices/reports/custom",
        "name=Repairs+by+school&group_by=school&status=repair",
    )
    .await;
    assert!(loc.contains("notice=created"), "got {loc}");
    let report = &f.repo.list_asset_reports().await.unwrap()[0];

    let (status, html) = get(
        f.state.clone(),
        &format!("/devices/reports/custom/{}", report.id),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Alpha High"), "school ids resolve to names");
    assert!(html.contains("Beta Middle"));
    assert!(html.contains("3 devices"), "total counts the filtered set");
    assert!(
        html.contains("/devices?status=repair"),
        "drill-down opens the same filter in the inventory"
    );

    let (_, csv) = get(
        f.state.clone(),
        &format!("/devices/reports/custom/{}/export.csv", report.id),
    )
    .await;
    assert!(csv.contains("\"Alpha High\",2"));
    assert!(csv.contains("\"Beta Middle\",1"));
}

/// Grouping by status with no filter buckets the whole fleet.
#[tokio::test]
async fn a_status_report_over_everything() {
    let f = fixture().await;
    post(
        f.state.clone(),
        "/devices/reports/custom",
        "name=Fleet+by+status&group_by=status",
    )
    .await;
    let report = &f.repo.list_asset_reports().await.unwrap()[0];
    let (_, html) = get(
        f.state.clone(),
        &format!("/devices/reports/custom/{}", report.id),
    )
    .await;
    assert!(html.contains("4 devices"));
    assert!(html.contains("repair"));
    assert!(html.contains("active"));
}

/// Junk group-by and a missing name are refused; deleting removes it.
#[tokio::test]
async fn a_junk_is_refused_and_delete_deletes() {
    let f = fixture().await;
    let (_, loc) = post(
        f.state.clone(),
        "/devices/reports/custom",
        "name=X&group_by=password_hash",
    )
    .await;
    assert!(loc.contains("notice=bad_input"));
    let (_, loc) = post(
        f.state.clone(),
        "/devices/reports/custom",
        "name=&group_by=status",
    )
    .await;
    assert!(loc.contains("notice=bad_input"));

    post(
        f.state.clone(),
        "/devices/reports/custom",
        "name=Temp&group_by=status",
    )
    .await;
    let report_id = f.repo.list_asset_reports().await.unwrap()[0].id.clone();
    let (_, loc) = post(
        f.state.clone(),
        &format!("/devices/reports/custom/{report_id}/delete"),
        "",
    )
    .await;
    assert!(loc.contains("notice=deleted"));
    assert!(f.repo.list_asset_reports().await.unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// What a saved report stores, and who sees which numbers
// ---------------------------------------------------------------------------

/// The saved query is the inventory's canonical filter for what the form
/// asked, so the stored string, the summary and the drill-down all describe
/// the filter that runs. A junk status narrows nothing and is not stored.
#[test]
fn a_saved_query_is_the_canonical_filter() {
    let form = NewReportForm {
        status: " repair ".into(),
        school: "org-a".into(),
        source: "not-a-source".into(),
        q: "cart 3".into(),
        ..Default::default()
    };
    assert_eq!(saved_query(&form), "status=repair&school=org-a&q=cart+3");
    let junk = NewReportForm {
        status: "exploded".into(),
        ..Default::default()
    };
    assert_eq!(saved_query(&junk), "", "a filter that narrows nothing");
}

/// A building technician runs and exports a shared report over their own
/// schools only, and is offered only those schools when building one.
#[tokio::test]
async fn a_scoped_principal_runs_reports_over_their_schools() {
    let (state, repo) = crate::physical::tests::wired_fixture().await;
    for (id, school) in [("d-a", "org-a"), ("d-b", "org-b"), ("d-b2", "org-b")] {
        let mut a = Asset::new(id);
        a.school_org_sourced_id = Some(school.into());
        a.status = AssetStatus::Repair;
        repo.create_asset(&a).await.unwrap();
    }
    repo.create_asset_report(&AssetReport {
        id: "rep-1".into(),
        name: "Repairs by school".into(),
        query: "status=repair".into(),
        group_by: ReportDimension::School,
        actor: "test".into(),
        created_at: Utc::now(),
    })
    .await
    .unwrap();
    let tech = crate::physical::tests::scoped_session(&repo, "alpha-tech", &["org-a"], false).await;
    let run = |uri: &'static str| {
        let (state, tech) = (state.clone(), tech.clone());
        async move { crate::physical::tests::as_session(state, "GET", uri, &tech, "").await }
    };

    let (status, _, html) = run("/devices/reports/custom/rep-1").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Alpha High"));
    assert!(
        !html.contains("Beta Middle"),
        "another school's bucket leaked"
    );
    assert!(html.contains("1 devices") || html.contains("1 device"));

    let (_, _, csv) = run("/devices/reports/custom/rep-1/export.csv").await;
    assert_eq!(csv, "group,count\n\"Alpha High\",1\n");

    let (_, _, html) = run("/devices/reports/custom").await;
    assert!(html.contains("Alpha High"));
    assert!(
        !html.contains("Beta Middle"),
        "only their schools in the picker"
    );
}

/// A school name the SIS sent that starts like a formula opens as text in
/// the report's CSV, the same rule the device export follows.
#[tokio::test]
async fn a_report_csv_cell_never_opens_as_a_formula() {
    let f = fixture().await;
    f.repo
        .upsert_org(&Org {
            sourced_id: "org-x".into(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            name: "=HYPERLINK(\"https://evil.example\")".into(),
            org_type: OrgType::School,
            identifier: None,
            parent: None,
            children: vec![],
        })
        .await
        .unwrap();
    let mut a = Asset::new("dx");
    a.school_org_sourced_id = Some("org-x".into());
    f.repo.create_asset(&a).await.unwrap();
    f.repo
        .create_asset_report(&AssetReport {
            id: "rep-x".into(),
            name: "By school".into(),
            query: String::new(),
            group_by: ReportDimension::School,
            actor: "test".into(),
            created_at: Utc::now(),
        })
        .await
        .unwrap();
    let (_, csv) = get(f.state.clone(), "/devices/reports/custom/rep-x/export.csv").await;
    assert!(
        csv.contains("\"'=HYPERLINK(\"\"https://evil.example\"\")\",1"),
        "{csv}"
    );
}
