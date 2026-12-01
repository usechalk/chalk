//! Physical-inventory tests: the scan lookup resolves tag-then-serial, the
//! label sheet prints what the filter matched and says when it was cut, and
//! the audit reconciles a scope into found / missing / stray with nothing
//! held server-side between scans.

use super::*;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chalk_core::config::ChalkConfig;
use chalk_core::db::repository::{
    AssetEventRepository, AssetRepository, ChalkRepository, OrgRepository,
};
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::models::common::Status;
use chalk_core::models::org::Org;
use chrono::{TimeZone, Utc};
use tower::ServiceExt;

use crate::router;

struct Fx {
    state: Arc<AppState>,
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

    // Alpha High holds two devices; Beta Middle holds one; one device has a
    // serial but no tag.
    for (id, tag, serial, school) in [
        ("d-1", Some("CB-0001"), Some("SER-1"), "org-a"),
        ("d-2", None, Some("SER-2"), "org-a"),
        ("d-3", Some("CB-0003"), Some("SER-3"), "org-b"),
    ] {
        let mut a = Asset::new(id);
        a.asset_tag = tag.map(str::to_string);
        a.serial_number = serial.map(str::to_string);
        a.model = Some("Spin 511".into());
        a.school_org_sourced_id = Some(school.into());
        repo.create_asset(&a).await.unwrap();
    }

    let assets: Arc<dyn AssetRepository> = repo.clone();
    let events: Arc<dyn AssetEventRepository> = repo.clone();
    let chalk_repo: Arc<dyn ChalkRepository> = repo.clone();
    let state = Arc::new(
        AppState::new(chalk_repo, ChalkConfig::generate_default()).with_assets(assets, events),
    );
    Fx { state }
}

async fn get(state: Arc<AppState>, uri: &str) -> (StatusCode, String, String) {
    let res = router(state)
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let location = res
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        location,
        String::from_utf8_lossy(&bytes).to_string(),
    )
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
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

// ---------------------------------------------------------------------------
// Scan lookup
// ---------------------------------------------------------------------------

/// A scanned tag goes straight to the device page; a serial works when there
/// is no tag; junk lands on the searched inventory rather than an error.
#[tokio::test]
async fn a_scan_resolves_tag_then_serial_and_degrades_to_search() {
    let f = fixture().await;

    let (status, location, _) = get(f.state.clone(), "/devices/scan?code=CB-0001").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/devices/d-1", "tag hit goes to the device");

    let (_, location, _) = get(f.state.clone(), "/devices/scan?code=SER-2").await;
    assert_eq!(
        location, "/devices/d-2",
        "serial works when there is no tag"
    );

    let (status, location, _) = get(f.state.clone(), "/devices/scan?code=NOPE-99").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location, "/devices?q=NOPE-99",
        "an unknown code lands on the searched inventory"
    );
}

/// A duplicated tag is ambiguity, and ambiguity goes to the list — jumping to
/// one of two devices would silently pick a side.
#[tokio::test]
async fn a_duplicate_tag_scans_to_the_list_not_a_coin_flip() {
    let f = fixture().await;
    let assets = f.state.assets.clone().unwrap();
    let mut dup = Asset::new("d-dup");
    dup.asset_tag = Some("CB-0001".into());
    assets.create_asset(&dup).await.unwrap();

    let (_, location, _) = get(f.state.clone(), "/devices/scan?code=CB-0001").await;
    assert_eq!(location, "/devices?q=CB-0001");
}

// ---------------------------------------------------------------------------
// Labels
// ---------------------------------------------------------------------------

/// The sheet renders one QR per device the filter matched, encoding the same
/// string the scan lookup resolves (tag first, serial when tagless).
#[tokio::test]
async fn a_label_sheet_prints_the_filtered_view() {
    let f = fixture().await;

    let (status, _, html) = get(f.state.clone(), "/devices/labels?school=org-a").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(html.matches("<svg").count(), 2, "one QR per device");
    assert!(html.contains("CB-0001"));
    assert!(
        html.contains("SER-2"),
        "the tagless device is labeled by serial"
    );
    assert!(
        !html.contains("CB-0003"),
        "the other school is not on the sheet"
    );

    // One-device sheet, for the replacement sticker.
    let (status, _, html) = get(f.state.clone(), "/devices/labels/d-3").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(html.matches("<svg").count(), 1);
    assert!(html.contains("CB-0003"));
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

/// The whole walk: pick a school, scan one of its devices, then a device from
/// another school, then junk. Found / missing / stray all land where they
/// should, and every previously scanned code survives the round trip in the
/// re-rendered form.
#[tokio::test]
async fn a_an_audit_reconciles_found_missing_and_strays() {
    let f = fixture().await;

    // First scan: one of Alpha High's two devices.
    let (status, html) = post(
        f.state.clone(),
        "/devices/audit",
        "school=org-a&code=CB-0001&csrf_token=t",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("<h2>2</h2>"), "two expected in scope");
    assert!(html.contains("<h2>1</h2>"), "one accounted for");
    assert!(
        html.contains("SER-2"),
        "the unscanned device is listed missing"
    );

    // Second scan: Beta Middle's device — in the inventory, not in scope.
    let (_, html) = post(
        f.state.clone(),
        "/devices/audit",
        "school=org-a&scanned=CB-0001&code=CB-0003&csrf_token=t",
    )
    .await;
    assert!(
        html.contains("not in this scope"),
        "misplaced device is a stray"
    );
    assert!(
        html.contains("/devices/d-3"),
        "and it links to what it actually is"
    );

    // Third scan: a code the inventory has never seen.
    let (_, html) = post(
        f.state.clone(),
        "/devices/audit",
        "school=org-a&scanned=CB-0001%0ACB-0003&code=GHOST-1&csrf_token=t",
    )
    .await;
    assert!(html.contains("Not in the inventory at all"));
    // The hidden field carries the full walk for the next round trip.
    assert!(html.contains("CB-0001"));
    assert!(html.contains("GHOST-1"));
}

/// Scanning the same device twice means nothing — the walk's state
/// deduplicates, so the counts do not drift.
#[tokio::test]
async fn a_rescanning_a_device_changes_nothing() {
    let form = AuditForm {
        school: "org-a".into(),
        scanned: "CB-0001\nCB-0001".into(),
        code: "CB-0001".into(),
        ..AuditForm::default()
    };
    assert_eq!(form.all_codes(), vec!["CB-0001".to_string()]);
}

/// GET renders the scope picker with no reconciliation — an audit that has
/// not started must not display "0 missing" as though a walk found everything.
#[tokio::test]
async fn a_the_audit_page_starts_blank() {
    let f = fixture().await;
    let (status, _, html) = get(f.state.clone(), "/devices/audit").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Choose a scope"));
    assert!(!html.contains("Accounted for"), "no counts before a scope");
}

// ---------------------------------------------------------------------------
// Past one repository page
// ---------------------------------------------------------------------------

/// `n` devices at `school`, tagged `{prefix}-0000`.. so they sort in order.
async fn many(state: &Arc<AppState>, prefix: &str, n: usize, school: &str) {
    let assets = state.assets.clone().unwrap();
    for i in 0..n {
        let mut a = Asset::new(format!("{prefix}-{i:04}"));
        a.asset_tag = Some(format!("{prefix}-{i:04}"));
        a.serial_number = Some(format!("{prefix}-SER-{i:04}"));
        a.school_org_sourced_id = Some(school.into());
        assets.create_asset(&a).await.unwrap();
    }
}

/// A sheet for 501-1,000 devices printed the first 500 and said nothing: one
/// listing is clamped to 500 rows, and the truncation notice only compares
/// against MAX_LABELS. Every device the filter matched must get its label.
#[tokio::test]
async fn a_label_sheet_past_one_page_prints_every_device() {
    let f = fixture().await;
    many(&f.state, "BIG", 620, "org-b").await;

    let (status, _, html) = get(f.state.clone(), "/devices/labels?school=org-b").await;
    assert_eq!(status, StatusCode::OK);
    // 620 new devices plus Beta Middle's fixture device.
    assert_eq!(html.matches("<svg").count(), 621, "one label per device");
    assert!(html.contains("BIG-0619"), "the last device is on the sheet");
    assert!(
        !html.contains("Only the first"),
        "a complete sheet must not claim truncation"
    );
}

/// The audit loaded the first 500 devices of a larger scope, never said it
/// was partial, and called device 501 "not in this scope" when it was
/// scanned — inventing a misplaced device in the auditor's own building.
#[tokio::test]
async fn an_audit_past_one_page_expects_every_device_in_scope() {
    let f = fixture().await;
    many(&f.state, "BIG", 620, "org-b").await;

    let (status, html) = post(
        f.state.clone(),
        "/devices/audit",
        "school=org-b&code=BIG-0619&csrf_token=t",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("<h2>621</h2>"), "every device is expected");
    assert!(html.contains("<h2>1</h2>"), "the scan is accounted for");
    assert!(
        !html.contains("not in this scope"),
        "a device in the scope is not a stray"
    );
    assert!(!html.contains("only the"), "the scope is not truncated");
}

// ---------------------------------------------------------------------------
// What a code means
// ---------------------------------------------------------------------------

fn asset(id: &str, tag: Option<&str>, serial: Option<&str>) -> Asset {
    let mut a = Asset::new(id);
    a.asset_tag = tag.map(str::to_string);
    a.serial_number = serial.map(str::to_string);
    a
}

/// A tag stored as an empty string used to win over a real serial, leaving
/// the device with no label at all.
#[test]
fn a_blank_tag_does_not_hide_the_serial_from_the_label() {
    assert_eq!(
        qr_payload(&asset("a", Some(""), Some("SER-9"))).as_deref(),
        Some("SER-9")
    );
    assert_eq!(
        qr_payload(&asset("a", Some("  "), Some("SER-9"))).as_deref(),
        Some("SER-9")
    );
    assert_eq!(qr_payload(&asset("a", Some(""), None)), None);
    assert_eq!(
        qr_payload(&asset("a", Some("CB-1"), Some("SER-1"))).as_deref(),
        Some("CB-1"),
        "tag first"
    );
}

/// Scanning one device's sticker must not tick off a different device whose
/// serial reads the same: the code means what the scan box says it means,
/// tag first.
#[test]
fn a_code_that_is_one_tag_and_another_serial_finds_the_tag() {
    let expected = vec![
        asset("labelled", Some("X-100"), Some("SER-A")),
        asset("other", Some("CB-2"), Some("X-100")),
    ];
    let codes = vec!["X-100".to_string()];
    let rec = reconcile(&expected, &codes);
    let found: Vec<&str> = rec.found.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(found, vec!["labelled"]);
    assert_eq!(rec.missing.len(), 1, "the other device is still missing");
    assert!(rec.unmatched_codes.is_empty());
}

/// A tag on two expected devices says one of them is here, not which.
/// Ticking both hid the one that was actually missing; ticking neither keeps
/// the code on the list until the serial settles it.
#[test]
fn a_duplicated_tag_finds_neither_until_the_serial_settles_it() {
    let expected = vec![
        asset("old", Some("CB-7"), Some("SER-OLD")),
        asset("new", Some("CB-7"), Some("SER-NEW")),
    ];
    let codes = vec!["CB-7".to_string()];
    let rec = reconcile(&expected, &codes);
    assert!(rec.found.is_empty());
    assert_eq!(rec.missing.len(), 2);
    assert_eq!(rec.unmatched_codes, vec!["CB-7"], "listed, not swallowed");

    let codes = vec!["CB-7".to_string(), "SER-NEW".to_string()];
    let rec = reconcile(&expected, &codes);
    let found: Vec<&str> = rec.found.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(found, vec!["new"]);
    let missing: Vec<&str> = rec.missing.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(missing, vec!["old"], "the stale record is the finding");
    assert!(
        rec.unmatched_codes.is_empty(),
        "the tag is accounted for once one of its devices is found"
    );
}

/// The in-memory index answers what the database lookup answers.
#[tokio::test]
async fn the_scan_index_agrees_with_the_scan_lookup() {
    let f = fixture().await;
    let assets = f.state.assets.clone().unwrap();
    let all = assets
        .list_assets_window(&AssetFilter::default(), 0, 100)
        .await
        .unwrap()
        .items;
    let index = ScanIndex::new(&all);
    for code in ["CB-0001", "SER-1", "SER-2", "CB-0003", "NOPE", " CB-0001 "] {
        let mut db: Vec<String> = resolve_scan(&assets, code)
            .await
            .into_iter()
            .map(|a| a.id)
            .collect();
        let mut mem: Vec<String> = index.resolve(code).iter().map(|a| a.id.clone()).collect();
        db.sort();
        mem.sort();
        assert_eq!(db, mem, "{code:?}");
    }
}

// ---------------------------------------------------------------------------
// The site boundary
// ---------------------------------------------------------------------------

/// A state that enforces sessions, with every repository wired, plus the
/// Alpha / Beta fixture devices.
pub(crate) async fn wired_fixture() -> (Arc<AppState>, Arc<SqliteRepository>) {
    let pool = DatabasePool::new_sqlite_memory().await.unwrap();
    let repo = match pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
        DatabasePool::Postgres(_) => unreachable!("tests use sqlite memory"),
    };
    for (sid, name) in [("org-a", "Alpha High"), ("org-b", "Beta Middle")] {
        repo.upsert_org(&Org {
            sourced_id: sid.into(),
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
    let mut config = crate::tests::default_config();
    config.chalk.admin_password_hash = Some(crate::auth::hash_password("unused").unwrap());
    let state = Arc::new(crate::tests::wire_all(repo.clone(), config));
    (state, repo)
}

/// A technician session whose grant is `sites` (and the unassigned pool when
/// `pool`), for driving the real router as a site-scoped operator.
pub(crate) async fn scoped_session(
    repo: &SqliteRepository,
    id: &str,
    sites: &[&str],
    pool: bool,
) -> String {
    use chalk_core::db::repository::{
        AdminSessionRepository, ConsoleUserRepository, PermissionSetRepository,
    };
    use chalk_core::models::audit::AdminSession;
    use chalk_core::models::console_user::{ConsoleRole, ConsoleUser, ConsoleUserStatus};
    use chalk_core::models::permission::ConsoleAuthz;

    repo.create_console_user(&ConsoleUser {
        id: id.into(),
        email: format!("{id}@district.test"),
        display_name: id.into(),
        password_hash: None,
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
    let token = format!("tok-{id}");
    repo.create_admin_session(&AdminSession {
        token: token.clone(),
        created_at: Utc::now(),
        expires_at: Utc::now() + chrono::Duration::hours(1),
        ip_address: None,
        actor_id: Some(format!("console_user:{id}")),
        actor_label: Some(id.into()),
        actor_role: Some(ConsoleRole::Technician.as_str().into()),
    })
    .await
    .unwrap();
    repo.set_console_authz(
        id,
        &ConsoleAuthz {
            permission_set_id: None,
            include_unscoped: pool,
            sites: sites.iter().map(|s| s.to_string()).collect(),
        },
    )
    .await
    .unwrap();
    token
}

/// GET or POST through the real router as the session `token`.
pub(crate) async fn as_session(
    state: Arc<AppState>,
    method: &str,
    uri: &str,
    token: &str,
    body: &str,
) -> (StatusCode, String, String) {
    let csrf = crate::csrf::generate_csrf_token();
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(
            "cookie",
            format!("chalk_session={token}; chalk_csrf={csrf}"),
        )
        .header("x-csrf-token", &csrf);
    if method == "POST" {
        b = b.header("content-type", "application/x-www-form-urlencoded");
    }
    let res = router(state)
        .oneshot(b.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let location = res
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        location,
        String::from_utf8_lossy(&bytes).to_string(),
    )
}

/// A building technician is offered only their own buildings to audit.
/// Picking another school produced an audit with nothing expected, in which
/// every device they scanned read as misplaced.
#[tokio::test]
async fn the_audit_picker_offers_only_schools_inside_the_boundary() {
    let (state, repo) = wired_fixture().await;
    let tech = scoped_session(&repo, "alpha-tech", &["org-a"], false).await;
    let (status, _, html) = as_session(state.clone(), "GET", "/devices/audit", &tech, "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Alpha High"));
    assert!(
        !html.contains("Beta Middle"),
        "another school is not offered"
    );

    // And a console user with no site grant is the district: every school.
    let district = scoped_session(&repo, "district", &[], false).await;
    let (_, _, html) = as_session(state, "GET", "/devices/audit", &district, "").await;
    assert!(html.contains("Alpha High") && html.contains("Beta Middle"));
}

/// The scan box, the label pages and the audit never disclose another
/// school's device: a scan of its tag lands on the (scoped) search, its
/// label page is not found, and as an audit stray it is named but not linked.
#[tokio::test]
async fn physical_inventory_never_discloses_another_schools_device() {
    let (state, repo) = wired_fixture().await;
    for (id, tag, school) in [("d-a", "CB-A", "org-a"), ("d-b", "CB-B", "org-b")] {
        let mut a = Asset::new(id);
        a.asset_tag = Some(tag.into());
        a.school_org_sourced_id = Some(school.into());
        repo.create_asset(&a).await.unwrap();
    }
    let tech = scoped_session(&repo, "alpha-tech", &["org-a"], false).await;

    let (_, location, _) =
        as_session(state.clone(), "GET", "/devices/scan?code=CB-B", &tech, "").await;
    assert_eq!(location, "/devices?q=CB-B", "no jump to the other device");
    let (_, location, _) =
        as_session(state.clone(), "GET", "/devices/scan?code=CB-A", &tech, "").await;
    assert_eq!(location, "/devices/d-a");

    let (status, _, _) = as_session(state.clone(), "GET", "/devices/labels/d-b", &tech, "").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "not-found, never 403");
    let (_, _, html) = as_session(state.clone(), "GET", "/devices/labels", &tech, "").await;
    assert!(html.contains("CB-A") && !html.contains("CB-B"));

    let (status, _, html) = as_session(
        state.clone(),
        "POST",
        "/devices/audit",
        &tech,
        "school=org-a&code=CB-B&csrf_token=t",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("not in this scope"), "misplaced is reported");
    assert!(!html.contains("/devices/d-b"), "but not linked");

    // Asking for the other school's audit expects nothing of it.
    let (_, _, html) = as_session(
        state,
        "POST",
        "/devices/audit",
        &tech,
        "school=org-b&code=&csrf_token=t",
    )
    .await;
    assert!(html.contains("<h2>0</h2>"));
    assert!(!html.contains("CB-B"));
}

/// Regression: the truncation warning said the scope "holds more than
/// {total} devices" — false (it holds exactly that many) and silent about the
/// cap that actually truncated it. It now states the total and names
/// MAX_AUDIT_SCOPE.
#[test]
fn a_truncated_audit_states_its_total_and_the_cap() {
    let page = AuditTemplate {
        nav: crate::nav::Nav::new(&crate::tests::default_config(), "devices"),
        form: AuditForm {
            school: "org-a".into(),
            ..Default::default()
        },
        schools: Vec::new(),
        scanned_joined: String::new(),
        scanned_count: 0,
        expected_total: MAX_AUDIT_SCOPE + 1_200,
        found: Vec::new(),
        missing: Vec::new(),
        strays: Vec::new(),
        scope_truncated: true,
        csrf_token: String::new(),
    };
    let html = page.render().unwrap();
    let cap = crate::table::thousands(MAX_AUDIT_SCOPE);
    let total = crate::table::thousands(MAX_AUDIT_SCOPE + 1_200);
    assert!(html.contains(&format!("holds {total} devices")), "{html}");
    assert!(
        html.contains(&format!("only the first {cap}")),
        "names the cap"
    );
    assert!(!html.contains("holds more than"));
}

// ---------------------------------------------------------------------------
// Conformance
// ---------------------------------------------------------------------------

#[test]
fn conforms_to_tla_physical_audit() {
    let spec = chalk_formal::Spec::load("PhysicalAudit");
    spec.assert_value(
        "ScanOrder",
        chalk_formal::Value::Tuple(ScanKey::ORDER.iter().map(|k| k.as_str().into()).collect()),
    );
    spec.assert_int("MaxLabels", MAX_LABELS);
    spec.assert_int("MaxAuditScope", MAX_AUDIT_SCOPE);
    spec.assert_strings("StrayKinds", (0..3).map(|n| stray_kind(n).0));

    // The order is what the code does, not just what it declares: a code
    // that is one device's tag and another's serial resolves to the tag
    // holder, and a label encodes the first identifier in the order.
    let devices = vec![
        asset("by-tag", Some("X"), Some("S-1")),
        asset("by-serial", Some("T-2"), Some("X")),
        asset("tagless", None, Some("S-3")),
    ];
    let index = ScanIndex::new(&devices);
    let first = |code: &str| index.resolve(code)[0].id.clone();
    assert_eq!(first("X"), "by-tag");
    assert_eq!(first("S-3"), "tagless");
    assert_eq!(qr_payload(&devices[0]).as_deref(), Some("X"));
    assert_eq!(qr_payload(&devices[2]).as_deref(), Some("S-3"));
    // LabelsScanBack: every label resolves to a set holding its device.
    for d in &devices {
        let payload = qr_payload(d).unwrap();
        assert!(index.resolve(&payload).iter().any(|a| a.id == d.id));
    }
}

/// Scanning a device's tag sticker and the serial on its underside is one
/// device found, not one found plus a "not in this scope" stray.
#[test]
fn a_devices_tag_and_serial_are_one_find() {
    let expected = vec![
        asset("d", Some("CB-9"), Some("SER-9")),
        asset("e", Some("CB-8"), None),
    ];
    let codes = vec!["CB-9".to_string(), "SER-9".to_string()];
    let rec = reconcile(&expected, &codes);
    assert_eq!(rec.found.len(), 1);
    assert_eq!(rec.missing.len(), 1);
    assert!(rec.unmatched_codes.is_empty(), "neither code is a stray");
}
