//! The absence-marking repository operations against the SQLite driver:
//! `claim_roster_records` and `mark_absent_records` (`RosterAbsenceSweep.tla`;
//! `mark_absent_records` is a locked read in `RepositoryAtomicity.tla`).

use std::collections::HashSet;
use std::sync::Arc;

use chrono::{TimeZone, Utc};

use crate::db::sqlite::SqliteRepository;
use crate::db::DatabasePool;
use chalk_model::models::common::{OrgType, RoleType, Status};
use chalk_model::models::org::Org;
use chalk_model::models::sync::{AbsenceRequest, AbsenceSweep};
use chalk_model::models::user::User;
use chalk_model::repository::{OrgRepository, SyncRepository, UserRepository};
use chalk_model::webhooks::models::EntityType;

async fn repo() -> SqliteRepository {
    match DatabasePool::new_sqlite_memory().await.unwrap() {
        DatabasePool::Sqlite(p) => SqliteRepository::new(p),
        DatabasePool::Postgres(_) => unreachable!("tests use sqlite"),
    }
}

fn user(id: &str, status: Status) -> User {
    User {
        sourced_id: id.into(),
        status,
        date_last_modified: Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap(),
        metadata: None,
        username: id.into(),
        user_ids: vec![],
        enabled_user: true,
        given_name: "A".into(),
        family_name: "B".into(),
        middle_name: None,
        role: RoleType::Student,
        identifier: None,
        email: None,
        sms: None,
        phone: None,
        agents: vec![],
        orgs: vec![],
        grades: vec![],
    }
}

async fn seed(repo: &SqliteRepository, ids: &[&str]) {
    repo.upsert_org(&Org {
        sourced_id: "org".into(),
        status: Status::Active,
        date_last_modified: Utc::now(),
        metadata: None,
        name: "District".into(),
        org_type: OrgType::District,
        identifier: None,
        parent: None,
        children: vec![],
    })
    .await
    .unwrap();
    for id in ids {
        repo.upsert_user(&user(id, Status::Active)).await.unwrap();
    }
}

fn listed(ids: &[&str]) -> HashSet<String> {
    ids.iter().map(|s| s.to_string()).collect()
}

async fn sweep(
    repo: &SqliteRepository,
    source: &str,
    listed: &HashSet<String>,
    apply: bool,
) -> AbsenceSweep {
    repo.mark_absent_records(&AbsenceRequest {
        collection: EntityType::User,
        source,
        listed,
        kept_active: listed.len() as u64,
        max_deletion_fraction: 1.0,
        apply,
        now: Utc::now(),
    })
    .await
    .unwrap()
}

async fn status(repo: &SqliteRepository, id: &str) -> Status {
    repo.get_user(id).await.unwrap().unwrap().status
}

/// Only active rows the source claimed, or nobody did, and the snapshot
/// does not list are marked -- with a fresh dateLastModified.
#[tokio::test]
async fn marks_only_the_sources_active_unlisted_rows() {
    let repo = repo().await;
    seed(&repo, &["mine", "kept", "unclaimed", "theirs", "gone"]).await;
    repo.upsert_user(&user("gone", Status::ToBeDeleted))
        .await
        .unwrap();
    repo.claim_roster_records(&EntityType::User, "sis", &["mine", "kept"])
        .await
        .unwrap();
    repo.claim_roster_records(&EntityType::User, "csv", &["theirs"])
        .await
        .unwrap();

    let swept = sweep(&repo, "sis", &listed(&["kept"]), true).await;

    assert_eq!((swept.absent, swept.marked, swept.active), (2, 2, 3));
    assert_eq!(status(&repo, "mine").await, Status::ToBeDeleted);
    assert_eq!(status(&repo, "unclaimed").await, Status::ToBeDeleted);
    assert_eq!(status(&repo, "kept").await, Status::Active);
    assert_eq!(status(&repo, "theirs").await, Status::Active);
    let mine = repo.get_user("mine").await.unwrap().unwrap();
    assert!(mine.date_last_modified > Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap());
}

/// A later claim moves a record to the new source; claiming twice is fine.
#[tokio::test]
async fn the_last_claim_wins() {
    let repo = repo().await;
    seed(&repo, &["u"]).await;
    for source in ["csv", "sis", "sis"] {
        repo.claim_roster_records(&EntityType::User, source, &["u", "u"])
            .await
            .unwrap();
    }
    assert_eq!(sweep(&repo, "csv", &listed(&[]), true).await.absent, 0);
    assert_eq!(sweep(&repo, "sis", &listed(&[]), true).await.marked, 1);
}

/// Planning writes nothing, and plans exactly what applying then does.
#[tokio::test]
async fn a_plan_writes_nothing() {
    let repo = repo().await;
    seed(&repo, &["a", "b", "c"]).await;
    let planned = sweep(&repo, "sis", &listed(&["a"]), false).await;
    assert_eq!((planned.absent, planned.marked), (2, 0));
    assert_eq!(status(&repo, "b").await, Status::Active);
    let applied = sweep(&repo, "sis", &listed(&["a"]), true).await;
    assert_eq!(applied.marked, planned.would_mark());
}

/// A refused sweep changes nothing.
#[tokio::test]
async fn a_refused_sweep_changes_nothing() {
    let repo = repo().await;
    seed(&repo, &["a", "b", "c"]).await;
    let none = listed(&[]);
    let refused = repo
        .mark_absent_records(&AbsenceRequest {
            collection: EntityType::User,
            source: "sis",
            listed: &none,
            kept_active: 0,
            max_deletion_fraction: 0.2,
            apply: true,
            now: Utc::now(),
        })
        .await
        .unwrap();
    assert!(refused.refused);
    assert_eq!(refused.marked, 0);
    assert_eq!(status(&repo, "a").await, Status::Active);
}

/// More absent rows than one statement names are all marked.
#[tokio::test]
async fn marks_more_rows_than_one_statement_holds() {
    let repo = repo().await;
    let ids: Vec<String> = (0..super::super::MARK_CHUNK * 2 + 7)
        .map(|i| format!("u{i}"))
        .collect();
    let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    seed(&repo, &refs).await;
    let swept = sweep(&repo, "sis", &listed(&[]), true).await;
    assert_eq!(swept.marked, ids.len() as u64);
}

/// Two sweeps at once on a real multi-connection database: the locked
/// read (BEGIN IMMEDIATE) serialises them, so neither fails with "database
/// is locked" and each record is marked once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_sweeps_neither_abort_nor_double_mark() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        dir.path().join("sweep.db").display()
    );
    let repo = match DatabasePool::new_sqlite(&url).await.unwrap() {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
        DatabasePool::Postgres(_) => unreachable!("tests use sqlite"),
    };
    let ids: Vec<String> = (0..50).map(|i| format!("u{i}")).collect();
    let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    seed(&repo, &refs).await;

    let run = |repo: Arc<SqliteRepository>| async move {
        let none = HashSet::new();
        repo.mark_absent_records(&AbsenceRequest {
            collection: EntityType::User,
            source: "sis",
            listed: &none,
            kept_active: 0,
            max_deletion_fraction: 1.0,
            apply: true,
            now: Utc::now(),
        })
        .await
    };
    let (a, b) = tokio::join!(
        tokio::spawn(run(repo.clone())),
        tokio::spawn(run(repo.clone()))
    );
    let (a, b) = (a.unwrap().unwrap(), b.unwrap().unwrap());
    assert_eq!(a.marked + b.marked, 50);
}

/// A run's warning is stored and read back with the run.
#[tokio::test]
async fn a_runs_warning_reads_back() {
    let repo = repo().await;
    let run = repo.create_sync_run("sis").await.unwrap();
    assert_eq!(run.warning, None);
    repo.set_sync_warning(run.id, "guard tripped")
        .await
        .unwrap();
    let back = repo.get_sync_run(run.id).await.unwrap().unwrap();
    assert_eq!(back.warning.as_deref(), Some("guard tripped"));
    let latest = repo.get_latest_sync_run("sis").await.unwrap().unwrap();
    assert_eq!(latest.warning.as_deref(), Some("guard tripped"));
}
