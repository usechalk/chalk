//! `formal/tla/RepositoryAtomicity.tla` against the drivers, and regression
//! tests for the races it found.

use std::collections::BTreeSet;
use std::sync::Arc;

use chalk_formal::{Spec, Value};
use chrono::{Duration, Utc};

use super::{first_statement, fn_body, production, statement_calls};
use crate::db::sqlite::SqliteRepository;
use crate::db::DatabasePool;
use chalk_model::models::change_set::{
    ChangeSet, ChangeSetKind, ChangeSetOp, ChangeSetStatus, CommitClaim, NewChangeSetItem,
    RemoteTarget,
};
use chalk_model::models::ticket::Ticket;
use chalk_model::repository::{
    AtomicStrategy, ChangeSetRepository, TicketRepository, ATOMIC_OPERATIONS, CHANGE_SET_MOVES,
};

const SQLITE: &str = include_str!("../sqlite.rs");
const POSTGRES: &str = include_str!("../postgres.rs");

#[test]
fn conforms_to_tla_repository_atomicity() {
    let spec = Spec::load("RepositoryAtomicity");
    spec.assert_mapping(
        "Strategy",
        ATOMIC_OPERATIONS,
        |(op, _, _)| *op,
        |(_, strategy, _)| strategy.as_str(),
    );
    spec.assert_mapping(
        "Shape",
        ATOMIC_OPERATIONS,
        |(op, _, _)| *op,
        |(_, _, shape)| shape.as_str(),
    );
    let moves: BTreeSet<Value> = CHANGE_SET_MOVES
        .iter()
        .map(|m| {
            let from = if m.interrupted_only {
                format!("{}*", m.from.as_str())
            } else {
                m.from.as_str().to_string()
            };
            Value::Tuple(vec![m.op.into(), from.into(), m.to.as_str().into()])
        })
        .collect();
    spec.assert_value("CommitTransitions", Value::Set(moves));
}

/// Each declared strategy, read back out of both drivers' method bodies, so
/// the table cannot claim an atomicity a method body does not have.
#[test]
fn every_atomic_operation_is_implemented_as_declared_in_both_drivers() {
    for (driver, src) in [
        ("sqlite", production(SQLITE)),
        ("postgres", production(POSTGRES)),
    ] {
        for (op, strategy, _) in ATOMIC_OPERATIONS {
            let body = fn_body(src, op);
            let ctx = format!("{driver}::{op} (declared {})", strategy.as_str());
            let opens_tx = body.contains(".begin()") || body.contains("begin_write()");
            let first = first_statement(src, op).unwrap_or_default();
            match strategy {
                AtomicStrategy::SingleStatement => {
                    assert!(!opens_tx, "{ctx}: opens a transaction");
                    assert_eq!(statement_calls(body), 1, "{ctx}: not exactly one statement");
                }
                AtomicStrategy::WriteFirst => {
                    assert!(opens_tx, "{ctx}: runs outside a transaction");
                    assert!(
                        ["UPDATE", "INSERT", "DELETE"]
                            .iter()
                            .any(|w| first.starts_with(w)),
                        "{ctx}: the first statement must take the row lock, but is `{first}`"
                    );
                }
                AtomicStrategy::LockedRead => {
                    assert!(
                        first.starts_with("SELECT"),
                        "{ctx}: first statement `{first}`"
                    );
                    if driver == "postgres" {
                        assert!(
                            body.contains(".begin()") && first.contains("FOR UPDATE"),
                            "{ctx}: Postgres must read the row FOR UPDATE inside a transaction"
                        );
                    } else {
                        assert!(
                            body.contains("begin_write()"),
                            "{ctx}: SQLite must take the write lock first (BEGIN IMMEDIATE)"
                        );
                    }
                }
            }
        }
    }
}

async fn memory_repo() -> SqliteRepository {
    match DatabasePool::new_sqlite_memory().await.unwrap() {
        DatabasePool::Sqlite(p) => SqliteRepository::new(p),
        DatabasePool::Postgres(_) => unreachable!("tests use sqlite"),
    }
}

/// A file-backed database with a real multi-connection pool: in-memory
/// SQLite uses a shared cache whose table locks behave differently from the
/// file locking production sees.
async fn file_repo(dir: &tempfile::TempDir) -> Arc<SqliteRepository> {
    let url = format!("sqlite://{}?mode=rwc", dir.path().join("race.db").display());
    match DatabasePool::new_sqlite(&url).await.unwrap() {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
        DatabasePool::Postgres(_) => unreachable!("tests use sqlite"),
    }
}

fn item(tag: &str) -> NewChangeSetItem {
    NewChangeSetItem {
        asset_id: None,
        target_ref: Some(tag.into()),
        google_device_id: Some(format!("g-{tag}")),
        op: ChangeSetOp::MoveOu,
        field: Some("org_unit_path".into()),
        old_value: Some("/Students".into()),
        new_value: Some("/Students/HS".into()),
        remote_target: RemoteTarget::Google,
    }
}

async fn planned_set(repo: &SqliteRepository, id: &str) {
    let set = ChangeSet::planned(id, ChangeSetKind::GoogleWriteback, "admin", "h", 1);
    repo.create_change_set(&set, &[item(id)]).await.unwrap();
}

async fn status_of(repo: &SqliteRepository, id: &str) -> ChangeSetStatus {
    repo.get_change_set(id).await.unwrap().unwrap().status
}

/// Pretend the commit claimed `minutes_ago` minutes ago.
async fn backdate_claim(repo: &SqliteRepository, id: &str, minutes_ago: i64) {
    let then = (Utc::now() - Duration::minutes(minutes_ago)).to_rfc3339();
    sqlx::query("UPDATE change_sets SET created_at = ?1, claimed_at = ?1 WHERE id = ?2")
        .bind(then)
        .bind(id)
        .execute(repo.pool())
        .await
        .unwrap();
}

/// Re-arming while the commit loop is still running used to put the set back
/// to `planned`, so a second worker could claim it and apply the same items
/// alongside the first.
#[tokio::test]
async fn rearm_refuses_a_set_whose_commit_is_still_running() {
    let repo = memory_repo().await;
    planned_set(&repo, "cs-live").await;
    assert!(matches!(
        repo.claim_for_commit("cs-live", "h", 1).await.unwrap(),
        CommitClaim::Claimed
    ));

    assert_eq!(repo.rearm_failed_items("cs-live").await.unwrap(), 0);
    assert_eq!(
        status_of(&repo, "cs-live").await,
        ChangeSetStatus::Committing
    );
    assert!(
        matches!(
            repo.claim_for_commit("cs-live", "h", 1).await.unwrap(),
            CommitClaim::NotPlanned { .. }
        ),
        "a second worker must not be able to claim a set that is still committing"
    );
}

/// An interrupted commit (claimed longer ago than the liveness window) is
/// exactly what re-arm exists for.
#[tokio::test]
async fn rearm_recovers_an_interrupted_commit() {
    let repo = memory_repo().await;
    planned_set(&repo, "cs-dead").await;
    repo.claim_for_commit("cs-dead", "h", 1).await.unwrap();
    backdate_claim(&repo, "cs-dead", 120).await;

    assert_eq!(repo.rearm_failed_items("cs-dead").await.unwrap(), 1);
    assert_eq!(status_of(&repo, "cs-dead").await, ChangeSetStatus::Planned);
}

/// A discarded plan stays discarded: re-arm used to move it back to
/// `planned`, ready to commit.
#[tokio::test]
async fn rearm_never_resurrects_a_discarded_set() {
    let repo = memory_repo().await;
    planned_set(&repo, "cs-gone").await;
    assert!(repo.discard_change_set("cs-gone").await.unwrap());

    assert_eq!(repo.rearm_failed_items("cs-gone").await.unwrap(), 0);
    assert_eq!(
        status_of(&repo, "cs-gone").await,
        ChangeSetStatus::Discarded
    );
}

/// `finish_commit` used to stamp `committed` whatever the status, so a slow
/// loop finishing after an interrupted-set re-arm overwrote the new run.
#[tokio::test]
async fn finish_commit_refuses_a_set_that_is_not_committing() {
    let repo = memory_repo().await;
    planned_set(&repo, "cs-p").await;
    assert!(repo.finish_commit("cs-p").await.is_err());
    assert_eq!(status_of(&repo, "cs-p").await, ChangeSetStatus::Planned);
    assert!(repo.finish_commit("missing").await.is_err());

    repo.claim_for_commit("cs-p", "h", 1).await.unwrap();
    repo.finish_commit("cs-p").await.unwrap();
    assert_eq!(status_of(&repo, "cs-p").await, ChangeSetStatus::Committed);
}

/// Two simultaneous claims of one set: exactly one wins and the other is
/// told why — never "database is locked", which a deferred transaction
/// produced when both read `planned` before either wrote.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_commit_claims_get_an_answer_not_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let repo = file_repo(&dir).await;
    for n in 0..12 {
        let id = format!("cs-race-{n}");
        planned_set(&repo, &id).await;
        let (a, b) = tokio::join!(
            {
                let (repo, id) = (repo.clone(), id.clone());
                tokio::spawn(async move { repo.claim_for_commit(&id, "h", 1).await })
            },
            {
                let (repo, id) = (repo.clone(), id.clone());
                tokio::spawn(async move { repo.claim_for_commit(&id, "h", 1).await })
            }
        );
        let outcomes = [a.unwrap().unwrap(), b.unwrap().unwrap()];
        let wins = outcomes
            .iter()
            .filter(|c| matches!(c, CommitClaim::Claimed))
            .count();
        assert_eq!(wins, 1, "exactly one claim wins: {outcomes:?}");
    }
}

/// Simultaneous submissions never share a ticket number.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_ticket_submissions_get_distinct_numbers() {
    let dir = tempfile::tempdir().unwrap();
    let repo = file_repo(&dir).await;
    let handles: Vec<_> = (0..8)
        .map(|n| {
            let repo = repo.clone();
            tokio::spawn(async move {
                repo.create_ticket(&Ticket::new(format!("t-{n}"), "help"))
                    .await
                    .map(|t| t.number)
            })
        })
        .collect();
    let mut numbers = BTreeSet::new();
    for h in handles {
        assert!(
            numbers.insert(h.await.unwrap().unwrap()),
            "a number was shared"
        );
    }
    assert_eq!(numbers.len(), 8);
}
