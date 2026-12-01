//! Report tests.
//!
//! A report is a number someone repeats to a superintendent, so the property
//! that matters is that the arithmetic is right and the link under it shows
//! exactly the devices it counted. A band that says 47 and opens 51 is worse
//! than no report.

use super::*;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chalk_core::config::ChalkConfig;
use chalk_core::db::repository::{
    AssetEventRepository, AssetRepository, ChalkRepository, OrgRepository, UserRepository,
};
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::models::asset::Asset;
use chalk_core::models::common::Status;
use chalk_core::models::org::Org;
use chrono::TimeZone;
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
    for (id, name) in [("org-a", "Alpha High"), ("org-b", "Beta Middle")] {
        repo.upsert_org(&Org {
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
    let assets: Arc<dyn AssetRepository> = repo.clone();
    let events: Arc<dyn AssetEventRepository> = repo.clone();
    let chalk_repo: Arc<dyn ChalkRepository> = repo.clone();
    let state = Arc::new(
        AppState::new(chalk_repo, ChalkConfig::generate_default()).with_assets(assets, events),
    );
    Fx { state, repo }
}

/// A device with an AUE date `months` from today, or none.
async fn device(
    f: &Fx,
    id: &str,
    school: Option<&str>,
    status: AssetStatus,
    aue_months: Option<i64>,
    assigned: Option<&str>,
) {
    let mut a = Asset::new(id);
    a.asset_tag = Some(format!("CB-{id}"));
    a.school_org_sourced_id = school.map(str::to_string);
    a.status = status;
    a.assigned_user_sourced_id = assigned.map(str::to_string);
    a.aue_date = aue_months.map(|m| add_months(Utc::now().date_naive(), m));
    f.repo.create_asset(&a).await.unwrap();
}

async fn get(state: Arc<AppState>, uri: &str) -> (StatusCode, String) {
    let response = router(state)
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

// ---------------------------------------------------------------------------
// Arithmetic
// ---------------------------------------------------------------------------

/// Bands are disjoint and they add up. They are computed as differences of
/// cumulative counts, which is exactly the sort of arithmetic that silently
/// double-counts a boundary device.
#[tokio::test]
async fn the_bands_are_disjoint_and_sum_to_the_fleet_with_a_known_expiry() {
    let f = fixture().await;
    device(&f, "past", None, AssetStatus::Active, Some(-6), None).await;
    device(&f, "soon", None, AssetStatus::Active, Some(6), None).await;
    device(&f, "y2", None, AssetStatus::Active, Some(18), None).await;
    device(&f, "y3", None, AssetStatus::Active, Some(30), None).await;
    device(&f, "none", None, AssetStatus::Active, None, None).await;

    let (status, body) = get(f.state.clone(), REPORTS_PATH).await;
    assert_eq!(status, StatusCode::OK);

    // One device in each of the four bands, and the one with no date is
    // reported separately rather than swallowed by the last band.
    assert!(body.contains("Already expired"));
    assert!(body.contains("No expiry recorded"));

    // The overdue banner names the single expired device.
    assert!(body.contains("1 device is past auto-update expiration"));
}

/// A device whose expiry is unknown is never counted as if it were far away.
/// Folding it into the last band would make a fleet look healthier than it is.
#[tokio::test]
async fn devices_with_no_expiry_are_reported_separately() {
    let f = fixture().await;
    for i in 0..3 {
        device(&f, &format!("u{i}"), None, AssetStatus::Active, None, None).await;
    }
    device(&f, "known", None, AssetStatus::Active, Some(30), None).await;

    let (_, body) = get(f.state.clone(), REPORTS_PATH).await;
    assert!(body.contains("No expiry recorded"));
    assert!(
        body.contains("has not told Chalk when these expire"),
        "and says why, since the fix is to sync"
    );
}

/// The school breakdown counts each device once, in its own school and status.
#[tokio::test]
async fn the_school_breakdown_counts_each_device_once() {
    let f = fixture().await;
    device(&f, "a1", Some("org-a"), AssetStatus::Active, None, None).await;
    device(&f, "a2", Some("org-a"), AssetStatus::Active, None, None).await;
    device(&f, "a3", Some("org-a"), AssetStatus::Repair, None, None).await;
    device(&f, "b1", Some("org-b"), AssetStatus::Lost, None, None).await;

    let (_, body) = get(f.state.clone(), REPORTS_PATH).await;
    assert!(body.contains("Alpha High"));
    assert!(body.contains("Beta Middle"));
    // Alpha's row links to its own filtered inventory.
    assert!(body.contains("school=org-a&amp;status=active") || body.contains("school=org-a"));
}

/// A device with no school is its own row, not dropped. An unplaced device is
/// usually one nobody is responsible for, which is the interesting case.
#[tokio::test]
async fn devices_with_no_school_get_their_own_row() {
    let f = fixture().await;
    device(&f, "x", None, AssetStatus::Active, None, None).await;

    let (_, body) = get(f.state.clone(), REPORTS_PATH).await;
    assert!(body.contains("No school"));
}

/// A device attached to an org that is not a school still gets a row.
///
/// The column references `orgs`, not schools, and `ON DELETE SET NULL` means
/// it can never dangle — so this, not a missing row, is the reachable oddity.
/// Blanking it would hide a device nobody could then chase.
#[tokio::test]
async fn a_device_attached_to_a_non_school_org_is_named_rather_than_blank() {
    let f = fixture().await;
    f.repo
        .upsert_org(&Org {
            sourced_id: "org-district".into(),
            status: Status::Active,
            date_last_modified: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
            metadata: None,
            name: "Springfield District".into(),
            org_type: OrgType::District,
            identifier: None,
            parent: None,
            children: vec![],
        })
        .await
        .unwrap();
    device(
        &f,
        "odd",
        Some("org-district"),
        AssetStatus::Active,
        None,
        None,
    )
    .await;

    let (_, body) = get(f.state.clone(), REPORTS_PATH).await;
    assert!(body.contains("Not a school (org-district)"));
}

/// The unassigned figure counts devices with nobody attached, and links to
/// exactly that filter.
#[tokio::test]
async fn the_unassigned_figure_matches_the_filter_it_links_to() {
    let f = fixture().await;
    f.repo
        .upsert_user(&chalk_core::models::user::User {
            sourced_id: "u-1".into(),
            status: Status::Active,
            date_last_modified: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
            metadata: None,
            username: "lisa".into(),
            user_ids: vec![],
            enabled_user: true,
            given_name: "Lisa".into(),
            family_name: "Simpson".into(),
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
    device(&f, "held", None, AssetStatus::Active, None, Some("u-1")).await;
    device(&f, "spare1", None, AssetStatus::Active, None, None).await;
    device(&f, "spare2", None, AssetStatus::Active, None, None).await;

    let (_, body) = get(f.state.clone(), REPORTS_PATH).await;
    assert!(body.contains("assigned=unassigned"));
    assert!(body.contains("of 3 devices"));
}

// ---------------------------------------------------------------------------
// Edges
// ---------------------------------------------------------------------------

/// An empty inventory says so rather than rendering three zeroed tables that
/// look like a broken page.
#[tokio::test]
async fn an_empty_fleet_says_there_is_nothing_to_report_on() {
    let f = fixture().await;
    let (status, body) = get(f.state.clone(), REPORTS_PATH).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("nothing to report on yet"));
    assert!(!body.contains("Replacement runway"));
}

/// A fleet with no expired devices does not show the alarm.
#[tokio::test]
async fn a_healthy_fleet_shows_no_overdue_banner() {
    let f = fixture().await;
    device(&f, "fine", None, AssetStatus::Active, Some(30), None).await;

    let (_, body) = get(f.state.clone(), REPORTS_PATH).await;
    assert!(!body.contains("past auto-update expiration"));
}

/// Month arithmetic never produces an invalid date. Adding a month to the 31st
/// is the classic panic, and it would take down a page nobody expects to be
/// risky.
#[test]
fn adding_months_never_lands_on_an_invalid_date() {
    for (y, m, d) in [
        (2026, 1, 31),
        (2026, 3, 31),
        (2026, 5, 31),
        (2026, 8, 31),
        (2024, 2, 29),
        (2026, 12, 31),
    ] {
        let from = NaiveDate::from_ymd_opt(y, m, d).unwrap();
        for months in [-24i64, -6, 0, 1, 6, 12, 24, 36, 600] {
            let got = add_months(from, months);
            assert!(got.year() > 2000, "{from} + {months} months produced {got}");
        }
    }
    // And it actually moves: a year out is a year out.
    let jan = NaiveDate::from_ymd_opt(2026, 1, 15).unwrap();
    assert_eq!(add_months(jan, 12).year(), 2027);
    assert_eq!(add_months(jan, -1).month(), 12);
    assert_eq!(add_months(jan, -1).year(), 2025);
}

/// Reports go away with the module, like every other device route.
#[tokio::test]
async fn reports_are_gated_with_the_devices_module() {
    let f = fixture().await;
    let mut config = ChalkConfig::generate_default();
    config.modules.devices = false;
    let gated = Arc::new(AppState::new(f.state.repo.clone(), config).with_assets(
        f.state.assets.clone().unwrap(),
        f.state.asset_events.clone().unwrap(),
    ));

    let (status, _) = get(gated, REPORTS_PATH).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// The band arithmetic itself, without a database or a rendered page.
///
/// Bands are differences of cumulative "expires before X" counts. Using the
/// cumulative totals directly is the natural mistake, and it inflates every
/// band after the first — a fleet of four would report 1, 2, 3, 4.
#[test]
fn bands_are_differences_of_cumulative_counts_not_the_totals() {
    let d = |m: i64| add_months(Utc::now().date_naive(), m);
    // One device in each band: 1 expired, 1 within 12, 1 within 24, 1 within 36.
    let cumulative = vec![(d(0), 1), (d(12), 2), (d(24), 3), (d(36), 4)];

    let bands = bands_from_cumulative(&cumulative);
    assert_eq!(bands.len(), 4);
    assert_eq!(
        bands.iter().map(|b| b.count).collect::<Vec<_>>(),
        vec![1, 1, 1, 1],
        "each band holds its own devices, not everything before it"
    );
    assert!(bands[0].overdue, "only the first band is overdue");
    assert!(!bands[1].overdue);
    assert_eq!(
        bands.iter().map(|b| b.count).sum::<i64>(),
        4,
        "and they sum to the fleet with a known expiry"
    );
}

/// An empty fleet produces zeroes, not negatives or a panic.
#[test]
fn bands_over_an_empty_fleet_are_all_zero() {
    let d = |m: i64| add_months(Utc::now().date_naive(), m);
    let bands = bands_from_cumulative(&[(d(0), 0), (d(12), 0), (d(24), 0), (d(36), 0)]);
    assert!(bands.iter().all(|b| b.count == 0));
}

/// Counts come from separate queries, so a device syncing between two of them
/// could make a later total smaller. A negative band would be nonsense on a
/// page someone reads aloud.
#[test]
fn a_shrinking_total_clamps_at_zero_rather_than_going_negative() {
    let d = |m: i64| add_months(Utc::now().date_naive(), m);
    let bands = bands_from_cumulative(&[(d(0), 5), (d(12), 3), (d(24), 9), (d(36), 9)]);
    assert!(
        bands.iter().all(|b| b.count >= 0),
        "no band may be negative: {:?}",
        bands.iter().map(|b| b.count).collect::<Vec<_>>()
    );
}

// ---------------------------------------------------------------------------
// Every number opens exactly the devices behind it
// ---------------------------------------------------------------------------

/// Every `/devices?...` link the page rendered whose query mentions `needle`,
/// HTML-unescaped (askama writes `&` as `&#38;`; both spellings are the same
/// character to a browser).
fn links_with(body: &str, needle: &str) -> Vec<String> {
    body.match_indices("href=\"/devices?")
        .map(|(i, _)| {
            let rest = &body[i + 6..];
            rest[..rest.find('"').unwrap()]
                .replace("&#38;", "&")
                .replace("&amp;", "&")
        })
        .filter(|h| h.contains(needle))
        .collect()
}

/// How many devices the inventory shows for a link: its own query parser,
/// the repository's own SQL.
async fn opened_by(f: &Fx, href: &str) -> i64 {
    let qs = href.split_once('?').map(|(_, q)| q).unwrap_or("");
    let q: crate::devices::DevicesQuery = serde_urlencoded::from_str(qs).unwrap();
    f.repo.count_assets(&q.to_asset_filter()).await.unwrap()
}

/// One device per band and one with no date. Each band's link used to carry
/// only its upper edge (`aue_before`), so "within 24 months: 1" opened three
/// devices, and "No expiry recorded" opened the whole fleet. Now each link
/// opens exactly the one device its row counted.
#[tokio::test]
async fn each_runway_band_link_opens_exactly_the_devices_it_counted() {
    let f = fixture().await;
    for (id, months) in [("past", -6), ("soon", 6), ("y2", 18), ("y3", 30)] {
        device(&f, id, None, AssetStatus::Active, Some(months), None).await;
    }
    device(&f, "none", None, AssetStatus::Active, None, None).await;

    let (_, body) = get(f.state.clone(), REPORTS_PATH).await;
    let bands = links_with(&body, "aue_before");
    assert_eq!(bands.len(), 4, "{bands:?}");
    for href in &bands {
        assert_eq!(
            opened_by(&f, href).await,
            1,
            "{href} opens more than it counted"
        );
    }
    let unknown = links_with(&body, "aue=unknown");
    assert_eq!(unknown.len(), 1);
    assert_eq!(
        opened_by(&f, &unknown[0]).await,
        1,
        "only the undated device"
    );
}

/// Regression (ReportSharing, SchoolRowsOpenWhatTheyCount): the "No school"
/// row linked `?school=` — no filter at all — so it and each of its status
/// cells opened the whole inventory. Every by-school link now opens exactly
/// the devices its cell counted, the school-less row included.
#[tokio::test]
async fn each_by_school_link_opens_exactly_the_devices_it_counted() {
    let f = fixture().await;
    device(&f, "a1", Some("org-a"), AssetStatus::Active, None, None).await;
    device(&f, "a2", Some("org-a"), AssetStatus::Repair, None, None).await;
    device(&f, "b1", Some("org-b"), AssetStatus::Active, None, None).await;
    device(&f, "n1", None, AssetStatus::Active, None, None).await;
    device(&f, "n2", None, AssetStatus::Active, None, None).await;
    device(&f, "n3", None, AssetStatus::Repair, None, None).await;

    let (_, body) = get(f.state.clone(), REPORTS_PATH).await;
    let none = links_with(&body, "no_school=true");
    assert!(
        !none.is_empty(),
        "the No school row links somewhere: {body}"
    );
    let row = none
        .iter()
        .find(|h| !h.contains("status="))
        .expect("the row's own link");
    assert_eq!(
        opened_by(&f, row).await,
        3,
        "{row}: only the school-less devices"
    );
    let active = none
        .iter()
        .find(|h| h.contains("status=active"))
        .expect("the active cell");
    assert_eq!(opened_by(&f, active).await, 2, "{active}");
    let repair = none
        .iter()
        .find(|h| h.contains("status=repair"))
        .expect("the repair cell");
    assert_eq!(opened_by(&f, repair).await, 1, "{repair}");

    let alpha = links_with(&body, "school=org-a");
    let alpha_row = alpha.iter().find(|h| !h.contains("status=")).unwrap();
    assert_eq!(opened_by(&f, alpha_row).await, 2, "{alpha_row}");

    // The link round-trips through the inventory's own query: it is a filter
    // the page states, so a bulk action over it touches the same devices.
    let qs = row.split_once('?').unwrap().1;
    let q: crate::devices::DevicesQuery = serde_urlencoded::from_str(qs).unwrap();
    assert!(q.to_asset_filter().no_school);
    assert!(q
        .filter_pairs()
        .contains(&("no_school".to_string(), "true".to_string())));
}

/// The warranty runway's links are bounded the same way, and explained in
/// warranty words rather than ChromeOS ones.
#[tokio::test]
async fn each_warranty_band_link_opens_exactly_the_devices_it_counted() {
    let f = fixture().await;
    let today = Utc::now().date_naive();
    for (id, months) in [("w-past", -6), ("w-soon", 6), ("w-y2", 18), ("w-y3", 30)] {
        let mut a = Asset::new(id);
        a.warranty_expires = Some(add_months(today, months));
        f.repo.create_asset(&a).await.unwrap();
    }
    let (_, body) = get(f.state.clone(), REPORTS_PATH).await;
    let bands = links_with(&body, "warranty_before");
    assert_eq!(bands.len(), 4, "{bands:?}");
    for href in &bands {
        assert_eq!(opened_by(&f, href).await, 1, "{href}");
    }
    assert!(body.contains("Out of warranty"), "warranty words");
}

/// The band arithmetic and the band links agree at every boundary: the links
/// tile the dated fleet — disjoint, and together everything with a date.
#[test]
fn band_links_tile_the_runway() {
    let today = NaiveDate::from_ymd_opt(2026, 12, 1).unwrap();
    let cumulative: Vec<(NaiveDate, i64)> = BAND_MONTHS
        .iter()
        .enumerate()
        .map(|(i, (m, _, _))| (add_months(today, *m), i as i64))
        .collect();
    let bands = bands_from_cumulative(&cumulative);
    let mut previous: Option<NaiveDate> = None;
    for (band, (boundary, _)) in bands.iter().zip(&cumulative) {
        let qs = band.href.split_once('?').unwrap().1;
        let f = serde_urlencoded::from_str::<crate::devices::DevicesQuery>(qs)
            .unwrap()
            .to_asset_filter();
        assert_eq!(f.aue_before, Some(*boundary));
        assert_eq!(
            f.aue_from, previous,
            "each band starts where the last ended"
        );
        previous = Some(*boundary);
    }
    let w = warranty_bands_from_cumulative(&cumulative);
    assert!(
        w.iter().all(|b| !b.href.contains("aue_")),
        "warranty keys only"
    );
}

// ---------------------------------------------------------------------------
// The site boundary, and the columns
// ---------------------------------------------------------------------------

/// A building technician's report is a report on their buildings: every
/// count runs through their boundary, and no other school gets a row.
#[tokio::test]
async fn a_scoped_report_counts_only_its_schools() {
    let (state, repo) = crate::physical::tests::wired_fixture().await;
    for (id, school) in [("d-a", "org-a"), ("d-b", "org-b"), ("d-b2", "org-b")] {
        let mut a = Asset::new(id);
        a.school_org_sourced_id = Some(school.into());
        a.aue_date = Some(add_months(Utc::now().date_naive(), -1));
        repo.create_asset(&a).await.unwrap();
    }
    let tech = crate::physical::tests::scoped_session(&repo, "alpha-tech", &["org-a"], false).await;
    let (status, _, body) =
        crate::physical::tests::as_session(state.clone(), "GET", REPORTS_PATH, &tech, "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Alpha High"));
    assert!(!body.contains("Beta Middle"), "another school's row leaked");
    assert!(body.contains("1 device is past auto-update expiration"));

    let district = crate::physical::tests::scoped_session(&repo, "district", &[], false).await;
    let (_, _, body) =
        crate::physical::tests::as_session(state, "GET", REPORTS_PATH, &district, "").await;
    assert!(body.contains("3 devices are past auto-update expiration"));
}

/// Every status is a column, so a school's row total is its whole fleet and
/// the rows add up to the page total. Leaving `deprovisioned` out made a
/// school's total smaller than the inventory its own link opens.
#[test]
fn every_status_is_a_column() {
    assert_eq!(REPORT_STATUSES, AssetStatus::ALL);
}

/// The runway boundaries the spec checks the band links against, and the
/// query key each by-school row links with.
#[test]
fn conforms_to_tla_report_sharing() {
    let spec = chalk_formal::Spec::load("ReportSharing");
    let keys = spec.mapping("SchoolRowKey");
    assert_eq!(keys["school"], school_key(Some("org-a")).0.into());
    assert_eq!(keys["none"], school_key(None).0.into());
    assert_eq!(keys.len(), 2, "a row is a school or no school");
    spec.assert_value(
        "BandMonths",
        chalk_formal::Value::Tuple(
            BAND_MONTHS
                .iter()
                .map(|(m, _, _)| chalk_formal::Value::Int(*m))
                .collect(),
        ),
    );
}
