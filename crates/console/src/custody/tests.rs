//! Circulation-desk tests: check-out assigns the device through the audited
//! path, check-in reverses it, and the boundaries hold (double checkout, no
//! such person, bad date).

use super::*;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chalk_core::config::ChalkConfig;
use chalk_core::db::repository::{
    AssetEventRepository, AssetRepository, ChalkRepository, CustodyRepository, OrgRepository,
    UserRepository,
};
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::models::asset::{ActorKind, Asset, AssetEventFilter};
use chalk_core::models::common::{OrgType, RoleType, Status};
use chalk_core::models::org::Org;
use chalk_core::models::page::PageRequest;
use chalk_core::models::user::User;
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
    repo.upsert_org(&Org {
        sourced_id: "org-a".into(),
        status: Status::Active,
        date_last_modified: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        metadata: None,
        name: "Alpha High".into(),
        org_type: OrgType::School,
        identifier: None,
        parent: None,
        children: vec![],
    })
    .await
    .unwrap();
    repo.upsert_user(&User {
        sourced_id: "u-lisa".into(),
        status: Status::Active,
        date_last_modified: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        metadata: None,
        username: "lisa.nowak".into(),
        user_ids: vec![],
        enabled_user: true,
        given_name: "Lisa".into(),
        family_name: "Nowak".into(),
        middle_name: None,
        role: RoleType::Student,
        identifier: None,
        email: Some("lisa.nowak@example.edu".into()),
        sms: None,
        phone: None,
        agents: vec![],
        orgs: vec![],
        grades: vec![],
    })
    .await
    .unwrap();
    let mut a = Asset::new("dev-1");
    a.asset_tag = Some("CB-0001".into());
    repo.create_asset(&a).await.unwrap();

    let assets: Arc<dyn AssetRepository> = repo.clone();
    let events: Arc<dyn AssetEventRepository> = repo.clone();
    let custody: Arc<dyn CustodyRepository> = repo.clone();
    let chalk_repo: Arc<dyn ChalkRepository> = repo.clone();
    let state = Arc::new(
        AppState::new(chalk_repo, ChalkConfig::generate_default())
            .with_assets(assets, events)
            .with_custody(custody),
    );
    Fx { state, repo }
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

/// The full loop: check out by email → custody open, device assigned via the
/// audited path → circulation lists it → check in → custody closed with the
/// return condition, device unassigned, history has both events.
#[tokio::test]
async fn the_desk_checks_a_device_out_and_back_in() {
    let f = fixture().await;

    let (status, location) = post(
        f.state.clone(),
        "/devices/dev-1/checkout",
        "user=lisa.nowak@example.edu&due=2027-06-05&condition=good&agreement=1",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.contains("checked_out"), "got {location}");

    // Custody is open, with the agreement recorded and the due date set.
    let open = f
        .repo
        .open_custody_for_asset("dev-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(open.user_sourced_id, "u-lisa", "resolved by exact email");
    assert!(open.agreement_acknowledged);
    assert!(open.due_at.is_some());

    // The device itself is assigned, manually — a sync must not undo the desk.
    let asset = f.repo.get_asset("dev-1").await.unwrap().unwrap();
    assert_eq!(asset.assigned_user_sourced_id.as_deref(), Some("u-lisa"));
    assert_eq!(
        asset.match_state,
        chalk_core::models::asset::MatchState::Manual
    );

    // The device page shows the loan; circulation lists it.
    let (_, page) = get(f.state.clone(), "/devices/dev-1").await;
    assert!(page.contains("Checked out to"));
    assert!(page.contains("Nowak, Lisa"));
    let (_, circ) = get(f.state.clone(), "/devices/circulation").await;
    assert!(circ.contains("CB-0001"));
    assert!(circ.contains("Nowak, Lisa"));

    // Check it back in with a condition note.
    let (status, location) = post(
        f.state.clone(),
        "/devices/dev-1/checkin",
        "condition=one+new+scratch",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.contains("checked_in"), "got {location}");

    assert!(f
        .repo
        .open_custody_for_asset("dev-1")
        .await
        .unwrap()
        .is_none());
    let asset = f.repo.get_asset("dev-1").await.unwrap().unwrap();
    assert_eq!(asset.assigned_user_sourced_id, None, "unassigned at return");
    let history = f.repo.custody_history_for_asset("dev-1").await.unwrap();
    assert_eq!(history[0].condition_in.as_deref(), Some("one new scratch"));

    // Both movements are in the device's audit history.
    let events = f
        .repo
        .list_events(
            &AssetEventFilter::for_asset("dev-1"),
            PageRequest::new(10, 0),
        )
        .await
        .unwrap();
    let kinds: Vec<_> = events
        .items
        .iter()
        .map(|e| e.event_type.as_str().to_string())
        .collect();
    assert!(kinds.contains(&"assigned".to_string()), "checkout audited");
    assert!(kinds.contains(&"unassigned".to_string()), "checkin audited");
}

/// The boundaries: a second checkout is refused in words, an unknown person is
/// refused, a bad date is refused, and checking in an idle device says so.
#[tokio::test]
async fn the_desk_refuses_what_it_must() {
    let f = fixture().await;

    // Unknown person.
    let (_, location) = post(
        f.state.clone(),
        "/devices/dev-1/checkout",
        "user=nobody@example.edu",
    )
    .await;
    assert!(location.contains("custody_no_user"));

    // Bad date.
    let (_, location) = post(
        f.state.clone(),
        "/devices/dev-1/checkout",
        "user=u-lisa&due=tomorrow",
    )
    .await;
    assert!(location.contains("custody_bad_date"));

    // Check in with nothing out.
    let (_, location) = post(f.state.clone(), "/devices/dev-1/checkin", "").await;
    assert!(location.contains("custody_none"));

    // Real checkout by roster id, then a second is refused.
    let (_, location) = post(f.state.clone(), "/devices/dev-1/checkout", "user=u-lisa").await;
    assert!(location.contains("checked_out"));
    let (_, location) = post(f.state.clone(), "/devices/dev-1/checkout", "user=u-lisa").await;
    assert!(
        location.contains("custody_open"),
        "one open loan per device"
    );
}

/// A loaner checkout is flagged as temporary: the circulation list says so,
/// and the loan round-trips with the flag.
#[tokio::test]
async fn a_loaner_checkout_is_flagged_and_listed() {
    let f = fixture().await;
    let (_, location) = post(
        f.state.clone(),
        "/devices/dev-1/checkout",
        "user=u-lisa&loaner=1",
    )
    .await;
    assert!(location.contains("checked_out"));

    let open = f
        .repo
        .open_custody_for_asset("dev-1")
        .await
        .unwrap()
        .unwrap();
    assert!(open.loaner, "the flag round-trips");

    let (_, circ) = get(f.state.clone(), "/devices/circulation").await;
    assert!(circ.contains("Loaner"), "said in words on the list");
}

// ---------------------------------------------------------------------------
// E-signatures (SS-1)
// ---------------------------------------------------------------------------

/// A tiny but real PNG data URL (1×1 transparent pixel).
const TINY_PNG: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==";

/// A checkout with a drawn signature stores it with the custody row and the
/// device page shows the Signed badge and the image.
#[tokio::test]
async fn a_signed_checkout_stores_and_shows_the_signature() {
    let f = fixture().await;
    let body = format!(
        "user=lisa.nowak@example.edu&condition=good&agreement=1&signature={}",
        urlencoding::encode(TINY_PNG)
    );
    let (status, _) = post(f.state.clone(), "/devices/dev-1/checkout", &body).await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let open = f
        .repo
        .open_custody_for_asset("dev-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(open.signature_png.as_deref(), Some(TINY_PNG));
    assert!(
        open.signed_at.is_some(),
        "the moment of signing is recorded"
    );

    let (_, page) = get(f.state.clone(), "/devices/dev-1").await;
    assert!(page.contains("Signed"), "the badge renders");
    assert!(
        page.contains("Signature captured at checkout"),
        "the image renders with its alt text"
    );
}

/// No pad, no signature: the plain checkout still works and the page does not
/// pretend anything was signed.
#[tokio::test]
async fn a_checkout_without_a_signature_still_works() {
    let f = fixture().await;
    let (status, _) = post(
        f.state.clone(),
        "/devices/dev-1/checkout",
        "user=lisa.nowak@example.edu&agreement=1",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let open = f
        .repo
        .open_custody_for_asset("dev-1")
        .await
        .unwrap()
        .unwrap();
    assert!(open.signature_png.is_none());
    assert!(open.signed_at.is_none());
    let (_, page) = get(f.state.clone(), "/devices/dev-1").await;
    assert!(!page.contains(">Signed<"), "no phantom Signed badge");
}

/// Not a PNG data URL, or too big — refused with the notice, and no custody
/// row is opened (a refused signature must not half-complete the checkout).
#[tokio::test]
async fn a_bad_signature_refuses_the_checkout_whole() {
    let f = fixture().await;
    for bad in [
        "data:text/html;base64,PHNjcmlwdD4=".to_string(),
        format!("data:image/png;base64,{}", "A".repeat(MAX_SIGNATURE_BYTES)),
    ] {
        let body = format!(
            "user=lisa.nowak@example.edu&signature={}",
            urlencoding::encode(&bad)
        );
        let (status, location) = post(f.state.clone(), "/devices/dev-1/checkout", &body).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert!(
            location.contains("custody_bad_signature"),
            "refused with the notice, got {location}"
        );
        assert!(
            f.repo
                .open_custody_for_asset("dev-1")
                .await
                .unwrap()
                .is_none(),
            "no half-open loan"
        );
    }
}

#[test]
fn conforms_to_tla_custody_circulation() {
    use chalk_core::models::asset::AssetStatus;
    let spec = chalk_formal::Spec::load("CustodyCirculation");
    spec.assert_strings("Statuses", AssetStatus::ALL.iter().map(|s| s.as_str()));
    spec.assert_predicate(
        "CheckoutStatuses",
        AssetStatus::ALL.iter().copied(),
        |s| s.as_str(),
        |s| can_check_out(*s),
    );
    let now = Utc::now();
    let day = chrono::Duration::days(1);
    let cases = [
        ("open_past_due", true, Some(now - day)),
        ("open_future_due", true, Some(now + day)),
        ("open_no_due", true, None),
        ("closed_past_due", false, Some(now - day)),
        ("closed_future_due", false, Some(now + day)),
        ("closed_no_due", false, None),
    ];
    spec.assert_mapping(
        "OverdueTable",
        cases,
        |(name, _, _)| *name,
        |(_, open, due)| loan("case", "u-lisa", *open, *due).is_overdue(now),
    );
}

fn loan(id: &str, user: &str, open: bool, due_at: Option<chrono::DateTime<Utc>>) -> CustodyRecord {
    CustodyRecord {
        id: id.into(),
        asset_id: "dev-1".into(),
        user_sourced_id: user.into(),
        checked_out_at: Utc::now(),
        due_at,
        checked_in_at: (!open).then(Utc::now),
        condition_out: None,
        condition_in: None,
        agreement_acknowledged: false,
        actor: "test".into(),
        signature_png: None,
        signed_at: None,
        loaner: false,
    }
}

fn assign_to(user: &str) -> AssetPatch {
    AssetPatch {
        assigned_user_sourced_id: Patch::Set(user.into()),
        match_state: Some(MatchState::Manual),
        require_status: CHECKOUT_STATUSES.to_vec(),
        ..Default::default()
    }
}

fn desk_event(kind: chalk_core::models::asset::AssetEventType) -> NewAssetEvent {
    NewAssetEvent::simple("dev-1", "test", ActorKind::Technician, kind)
}

/// A lost, retired or in-repair device is not on the desk to hand out — and
/// the refusal happens before any loan is written.
#[tokio::test]
async fn a_lost_device_cannot_be_checked_out() {
    let f = fixture().await;
    let lost = AssetPatch {
        status: Some(chalk_core::models::asset::AssetStatus::Lost),
        ..Default::default()
    };
    f.repo.update_asset("dev-1", &lost).await.unwrap();
    let (_, location) = post(
        f.state.clone(),
        "/devices/dev-1/checkout",
        "user=u-lisa&agreement=1",
    )
    .await;
    assert!(location.contains("notice=wrong_status"), "got {location}");
    assert!(f
        .repo
        .open_custody_for_asset("dev-1")
        .await
        .unwrap()
        .is_none());
    // The transaction re-checks too, for a status that moves after the check.
    let record = loan("c-x", "u-lisa", true, None);
    assert!(!f
        .repo
        .check_out_custody(
            &record,
            &assign_to("u-lisa"),
            &desk_event(chalk_core::models::asset::AssetEventType::Assigned)
        )
        .await
        .unwrap());
    assert!(f
        .repo
        .open_custody_for_asset("dev-1")
        .await
        .unwrap()
        .is_none());
}

/// The race the two-write check-out/check-in had: desk A reads the open loan,
/// desk B checks it in and checks the device out to someone else, then desk
/// A's check-in lands. It must change nothing — before, it cleared the new
/// holder's assignment while their loan stayed open.
#[tokio::test]
async fn a_stale_check_in_cannot_clear_the_next_holders_assignment() {
    use chalk_core::models::asset::AssetEventType;
    let f = fixture().await;
    let mut other = User::clone(&f.repo.get_user("u-lisa").await.unwrap().unwrap());
    other.sourced_id = "u-omar".into();
    other.email = None;
    f.repo.upsert_user(&other).await.unwrap();

    let first = loan("c-1", "u-lisa", true, None);
    assert!(f
        .repo
        .check_out_custody(
            &first,
            &assign_to("u-lisa"),
            &desk_event(AssetEventType::Assigned)
        )
        .await
        .unwrap());
    // A second check-out while the loan is open writes nothing.
    assert!(!f
        .repo
        .check_out_custody(
            &loan("c-dup", "u-omar", true, None),
            &assign_to("u-omar"),
            &desk_event(AssetEventType::Assigned)
        )
        .await
        .unwrap());

    let unassign = AssetPatch {
        assigned_user_sourced_id: Patch::Clear,
        ..Default::default()
    };
    // Desk B: check in, then out to u-omar.
    assert!(f
        .repo
        .check_in_custody(
            "c-1",
            "dev-1",
            Some("ok"),
            &unassign,
            &desk_event(AssetEventType::Unassigned)
        )
        .await
        .unwrap());
    assert!(f
        .repo
        .check_out_custody(
            &loan("c-2", "u-omar", true, None),
            &assign_to("u-omar"),
            &desk_event(AssetEventType::Assigned)
        )
        .await
        .unwrap());
    // Desk A's stale check-in of c-1.
    assert!(!f
        .repo
        .check_in_custody(
            "c-1",
            "dev-1",
            None,
            &unassign,
            &desk_event(AssetEventType::Unassigned)
        )
        .await
        .unwrap());
    let asset = f.repo.get_asset("dev-1").await.unwrap().unwrap();
    assert_eq!(asset.assigned_user_sourced_id.as_deref(), Some("u-omar"));
    let open = f
        .repo
        .open_custody_for_asset("dev-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(open.id, "c-2");
    // Exactly the three writes that happened are in the history.
    let history = f
        .repo
        .list_events(
            &AssetEventFilter::for_asset("dev-1"),
            PageRequest::new(50, 0),
        )
        .await
        .unwrap();
    assert_eq!(history.total, 3, "refused transactions append no event");
}

/// A second desk's check-in of the same loan lands on "not checked out",
/// not on a failure page, and writes nothing.
#[tokio::test]
async fn a_double_check_in_is_refused_cleanly() {
    let f = fixture().await;
    post(f.state.clone(), "/devices/dev-1/checkout", "user=u-lisa").await;
    let (_, first) = post(f.state.clone(), "/devices/dev-1/checkin", "condition=ok").await;
    assert!(first.contains("notice=checked_in"), "got {first}");
    let (_, second) = post(f.state.clone(), "/devices/dev-1/checkin", "condition=ok").await;
    assert!(second.contains("notice=custody_none"), "got {second}");
}
