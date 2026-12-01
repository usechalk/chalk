//! Regression tests for the SQLite driver diverging from Postgres:
//! `INSERT OR REPLACE` upserts, cross-format time comparisons, the empty
//! roster count and the org-unit prefix filter. `DriverParity.tla` models
//! the first two; each test here names the user-visible symptom.

use chrono::{Duration, NaiveDate, Utc};

use crate::db::sqlite::SqliteRepository;
use crate::db::DatabasePool;
use chalk_model::models::academic_session::AcademicSession;
use chalk_model::models::asset::{ActorKind, Asset, AssetEventType, AssetFilter, NewAssetEvent};
use chalk_model::models::class::Class;
use chalk_model::models::common::{ClassType, OrgType, RoleType, SessionType, Status};
use chalk_model::models::course::Course;
use chalk_model::models::custody::CustodyRecord;
use chalk_model::models::google_sync::{GoogleSyncStatus, GoogleSyncUserState};
use chalk_model::models::org::Org;
use chalk_model::models::page::PageRequest;
use chalk_model::models::sso::{OidcAuthorizationCode, PortalSession};
use chalk_model::models::ticket::Ticket;
use chalk_model::models::user::User;
use chalk_model::repository::{
    AcademicSessionRepository, AssetEventRepository, AssetRepository, ClassRepository,
    CourseRepository, CustodyRepository, GoogleSyncStateRepository, OidcCodeRepository,
    OrgRepository, PortalSessionRepository, TicketRepository, UserRepository,
};

async fn repo() -> SqliteRepository {
    match DatabasePool::new_sqlite_memory().await.unwrap() {
        DatabasePool::Sqlite(p) => SqliteRepository::new(p),
        DatabasePool::Postgres(_) => unreachable!("tests use sqlite"),
    }
}

fn org(id: &str, name: &str) -> Org {
    Org {
        sourced_id: id.into(),
        status: Status::Active,
        date_last_modified: Utc::now(),
        metadata: None,
        name: name.into(),
        org_type: OrgType::School,
        identifier: None,
        parent: None,
        children: vec![],
    }
}

fn user(id: &str, orgs: &[&str], agents: &[&str]) -> User {
    User {
        sourced_id: id.into(),
        status: Status::Active,
        date_last_modified: Utc::now(),
        metadata: None,
        username: id.into(),
        enabled_user: true,
        given_name: "Given".into(),
        family_name: "Family".into(),
        middle_name: None,
        role: RoleType::Student,
        identifier: None,
        email: None,
        sms: None,
        phone: None,
        agents: agents.iter().map(|s| s.to_string()).collect(),
        orgs: orgs.iter().map(|s| s.to_string()).collect(),
        user_ids: vec![],
        grades: vec![],
    }
}

fn session(title: &str) -> AcademicSession {
    AcademicSession {
        sourced_id: "term-1".into(),
        status: Status::Active,
        date_last_modified: Utc::now(),
        metadata: None,
        title: title.into(),
        start_date: NaiveDate::from_ymd_opt(2026, 8, 15).unwrap(),
        end_date: NaiveDate::from_ymd_opt(2026, 12, 20).unwrap(),
        session_type: SessionType::Term,
        parent: None,
        school_year: "2026".into(),
        children: vec![],
    }
}

/// A roster sync re-upserts every org. With `INSERT OR REPLACE` that deleted
/// and re-inserted the org row, and the delete cascaded away every
/// membership (`user_orgs`) and nulled the school on every device and
/// ticket there (`ON DELETE SET NULL`).
#[tokio::test]
async fn resyncing_an_org_keeps_its_members_devices_and_tickets() {
    let repo = repo().await;
    repo.upsert_org(&org("school-1", "Lincoln")).await.unwrap();
    repo.upsert_user(&user("u-1", &["school-1"], &[]))
        .await
        .unwrap();
    let mut device = Asset::new("dev-1");
    device.school_org_sourced_id = Some("school-1".into());
    repo.create_asset(&device).await.unwrap();
    let mut ticket = Ticket::new("t-1", "screen");
    ticket.school_org_sourced_id = Some("school-1".into());
    repo.create_ticket(&ticket).await.unwrap();

    repo.upsert_org(&org("school-1", "Lincoln Elementary"))
        .await
        .unwrap();

    assert_eq!(
        repo.get_org("school-1").await.unwrap().unwrap().name,
        "Lincoln Elementary",
        "the upsert still updates the row"
    );
    assert_eq!(
        repo.get_user("u-1").await.unwrap().unwrap().orgs,
        vec!["school-1".to_string()],
        "membership survives"
    );
    assert_eq!(
        repo.get_asset("dev-1")
            .await
            .unwrap()
            .unwrap()
            .school_org_sourced_id
            .as_deref(),
        Some("school-1"),
        "the device keeps its school"
    );
    assert_eq!(
        repo.get_ticket("t-1")
            .await
            .unwrap()
            .unwrap()
            .school_org_sourced_id
            .as_deref(),
        Some("school-1"),
        "the ticket keeps its school"
    );
}

/// The device sync upserts every device it sees and then appends an
/// `imported` event. On the next run the asset has history, and
/// `asset_events.asset_id` is ON DELETE RESTRICT, so REPLACE's delete failed:
/// every second sync of a device errored. With no history yet, the delete
/// instead cascaded away the device's custody records.
#[tokio::test]
async fn upserting_a_device_with_history_and_a_loan_keeps_both() {
    let repo = repo().await;
    repo.upsert_org(&org("school-1", "Lincoln")).await.unwrap();
    repo.upsert_user(&user("u-1", &["school-1"], &[]))
        .await
        .unwrap();
    let mut device = Asset::new("dev-1");
    device.serial_number = Some("SN-1".into());
    repo.upsert_asset(&device).await.unwrap();
    repo.create_custody(&CustodyRecord {
        id: "loan-1".into(),
        asset_id: "dev-1".into(),
        user_sourced_id: "u-1".into(),
        checked_out_at: Utc::now(),
        due_at: None,
        checked_in_at: None,
        condition_out: None,
        condition_in: None,
        agreement_acknowledged: true,
        actor: "desk".into(),
        signature_png: None,
        signed_at: None,
        loaner: false,
    })
    .await
    .unwrap();
    repo.append_event(&NewAssetEvent::simple(
        "dev-1",
        "sync",
        ActorKind::System,
        AssetEventType::Imported,
    ))
    .await
    .unwrap();

    device.os_version = Some("124.0".into());
    repo.upsert_asset(&device)
        .await
        .expect("a second sync of a device with history must succeed");

    assert_eq!(
        repo.get_asset("dev-1")
            .await
            .unwrap()
            .unwrap()
            .os_version
            .as_deref(),
        Some("124.0")
    );
    assert!(
        repo.open_custody_for_asset("dev-1")
            .await
            .unwrap()
            .is_some(),
        "the open loan survives"
    );
}

/// Re-upserting an academic session used to cascade away `class_terms`, so
/// every class in that term lost its term.
#[tokio::test]
async fn resyncing_a_term_keeps_the_classes_in_it() {
    let repo = repo().await;
    repo.upsert_org(&org("school-1", "Lincoln")).await.unwrap();
    repo.upsert_academic_session(&session("Fall"))
        .await
        .unwrap();
    repo.upsert_course(&Course {
        sourced_id: "course-1".into(),
        status: Status::Active,
        date_last_modified: Utc::now(),
        metadata: None,
        title: "Algebra".into(),
        school_year: None,
        course_code: None,
        grades: vec![],
        subjects: vec![],
        org: "school-1".into(),
    })
    .await
    .unwrap();
    repo.upsert_class(&Class {
        sourced_id: "class-1".into(),
        status: Status::Active,
        date_last_modified: Utc::now(),
        metadata: None,
        title: "Algebra P1".into(),
        class_code: None,
        class_type: ClassType::Scheduled,
        location: None,
        grades: vec![],
        subjects: vec![],
        course: "course-1".into(),
        school: "school-1".into(),
        terms: vec!["term-1".into()],
        periods: vec![],
    })
    .await
    .unwrap();

    repo.upsert_academic_session(&session("Fall semester"))
        .await
        .unwrap();

    assert_eq!(
        repo.get_class("class-1").await.unwrap().unwrap().terms,
        vec!["term-1".to_string()]
    );
}

/// Postgres keeps `created_at` on conflict; REPLACE overwrote it with the
/// caller's value, so "first synced" moved on every sync.
#[tokio::test]
async fn google_sync_state_keeps_its_first_sync_time() {
    let repo = repo().await;
    repo.upsert_org(&org("school-1", "Lincoln")).await.unwrap();
    repo.upsert_user(&user("u-1", &["school-1"], &[]))
        .await
        .unwrap();
    let first = Utc::now() - Duration::days(30);
    let mut state = GoogleSyncUserState {
        user_sourced_id: "u-1".into(),
        google_id: Some("g-1".into()),
        google_email: None,
        google_ou: None,
        field_hash: "a".into(),
        sync_status: GoogleSyncStatus::Synced,
        status_reason: None,
        last_synced_at: Some(first),
        created_at: first,
        updated_at: first,
    };
    repo.upsert_sync_state(&state).await.unwrap();
    state.field_hash = "b".into();
    state.created_at = Utc::now();
    state.updated_at = Utc::now();
    repo.upsert_sync_state(&state).await.unwrap();

    let got = repo.get_sync_state("u-1").await.unwrap().unwrap();
    assert_eq!(got.field_hash, "b");
    assert_eq!(got.created_at.timestamp(), first.timestamp());
}

/// `SUM` over an empty table is NULL, which decoding as an integer turned
/// into a panic: `chalk status` and the console dashboard crashed on every
/// fresh install.
#[tokio::test]
async fn user_counts_on_an_empty_roster_are_zero() {
    let repo = repo().await;
    let counts = repo.get_user_counts().await.unwrap();
    assert_eq!(
        (
            counts.total,
            counts.students,
            counts.teachers,
            counts.administrators,
            counts.other
        ),
        (0, 0, 0, 0, 0)
    );
}

/// A portal session that expired earlier today must not come back.
/// `expires_at` is RFC 3339 and was compared with `datetime('now')`, whose
/// space sorts below the `T`: the session stayed valid until midnight UTC.
#[tokio::test]
async fn an_expired_portal_session_is_not_returned_later_the_same_day() {
    let repo = repo().await;
    repo.upsert_org(&org("school-1", "Lincoln")).await.unwrap();
    repo.upsert_user(&user("u-1", &["school-1"], &[]))
        .await
        .unwrap();
    let now = Utc::now();
    repo.create_portal_session(&PortalSession {
        id: "ps-1".into(),
        user_sourced_id: "u-1".into(),
        created_at: now - Duration::hours(1),
        expires_at: now - Duration::seconds(1),
    })
    .await
    .unwrap();

    assert!(repo.get_portal_session("ps-1").await.unwrap().is_none());
    assert_eq!(repo.delete_expired_portal_sessions().await.unwrap(), 1);
}

/// The same comparison bug delayed garbage collection of authorization
/// codes until the next UTC day.
#[tokio::test]
async fn an_expired_oidc_code_is_collected_the_same_day() {
    let repo = repo().await;
    repo.upsert_org(&org("school-1", "Lincoln")).await.unwrap();
    repo.upsert_user(&user("u-1", &["school-1"], &[]))
        .await
        .unwrap();
    let now = Utc::now();
    repo.create_oidc_code(&OidcAuthorizationCode {
        code: "code-1".into(),
        client_id: "client".into(),
        user_sourced_id: "u-1".into(),
        redirect_uri: "https://example.test/cb".into(),
        scope: "openid".into(),
        nonce: None,
        created_at: now - Duration::minutes(10),
        expires_at: now - Duration::seconds(1),
    })
    .await
    .unwrap();

    assert_eq!(repo.delete_expired_oidc_codes().await.unwrap(), 1);
}

/// The org-unit prefix filter normalises a trailing `/` the way Postgres
/// does: `/` matches the whole fleet (SQLite used to match only devices at
/// the root, via the pattern `//%`) and `/Students/` means `/Students`.
#[tokio::test]
async fn the_ou_filter_treats_a_trailing_slash_and_the_root_like_postgres() {
    let repo = repo().await;
    for (id, ou) in [
        ("root", "/"),
        ("students", "/Students"),
        ("grade5", "/Students/Grade5"),
        ("archive", "/StudentsArchive"),
    ] {
        let mut a = Asset::new(id);
        a.org_unit_path = Some(ou.into());
        repo.create_asset(&a).await.unwrap();
    }
    let ids = |prefix: &str| {
        let filter = AssetFilter {
            org_unit_path_prefix: Some(prefix.into()),
            ..Default::default()
        };
        let repo = &repo;
        async move {
            let mut ids: Vec<String> = repo
                .list_assets(&filter, PageRequest::new(50, 0))
                .await
                .unwrap()
                .items
                .into_iter()
                .map(|a| a.id)
                .collect();
            ids.sort();
            ids
        }
    };
    assert_eq!(ids("/").await, ["archive", "grade5", "root", "students"]);
    assert_eq!(ids("/Students/").await, ["grade5", "students"]);
    assert_eq!(ids("/Students").await, ["grade5", "students"]);
}

#[test]
fn ou_prefix_patterns_normalise_and_escape() {
    use crate::db::ou_prefix_patterns;
    assert_eq!(ou_prefix_patterns("/"), ("/".into(), "/%".into()));
    assert_eq!(
        ou_prefix_patterns("/Students/"),
        ("/Students".into(), "/Students/%".into())
    );
    assert_eq!(
        ou_prefix_patterns("/100%_done"),
        ("/100%_done".into(), "/100\\%\\_done/%".into())
    );
}
