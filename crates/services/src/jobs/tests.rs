//! Runner tests.
//!
//! `tick()` is deliberately separate from the loop so the whole protocol can be
//! driven without a clock or a spawned task. Every test here is a single tick
//! against a real SQLite repository — the claim protocol is SQL, so a mock of
//! it would be testing the mock.

use super::*;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use chalk_db::db::sqlite::SqliteRepository;
use chalk_db::db::DatabasePool;
use chalk_model::error::ChalkError;
use chalk_model::models::job::NewJob;

async fn repo() -> Arc<SqliteRepository> {
    let pool = DatabasePool::new_sqlite_memory().await.unwrap();
    match pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
        DatabasePool::Postgres(_) => unreachable!("tests use sqlite memory"),
    }
}

/// Records every job it is handed, and fails on demand.
struct SpyHandler {
    kind: JobKind,
    calls: Mutex<Vec<(String, i64)>>,
    /// Number of leading calls that should fail.
    fail_first: AtomicUsize,
}

impl SpyHandler {
    fn new(kind: JobKind) -> Arc<Self> {
        Arc::new(Self {
            kind,
            calls: Mutex::new(Vec::new()),
            fail_first: AtomicUsize::new(0),
        })
    }

    fn failing(kind: JobKind, times: usize) -> Arc<Self> {
        let h = Self::new(kind);
        h.fail_first.store(times, Ordering::SeqCst);
        h
    }

    /// `(job id, attempt)` for every call, in order.
    fn calls(&self) -> Vec<(String, i64)> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl JobHandler for SpyHandler {
    fn kind(&self) -> JobKind {
        self.kind
    }

    async fn run(&self, job: &Job) -> Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push((job.id.clone(), job.attempt));
        let remaining = self.fail_first.load(Ordering::SeqCst);
        if remaining > 0 {
            self.fail_first.store(remaining - 1, Ordering::SeqCst);
            return Err(ChalkError::Sync("handler failed".into()));
        }
        Ok(())
    }
}

#[tokio::test]
async fn an_empty_queue_is_idle() {
    let repo = repo().await;
    let runner = JobRunner::new(repo.clone());
    assert_eq!(runner.tick().await.unwrap(), Tick::Idle);
}

#[tokio::test]
async fn a_job_is_claimed_run_and_marked_succeeded() {
    let repo = repo().await;
    let handler = SpyHandler::new(JobKind::GoogleDeviceSync);
    let runner = JobRunner::new(repo.clone()).register(handler.clone());

    let job = repo
        .enqueue(&NewJob::now(JobKind::GoogleDeviceSync))
        .await
        .unwrap();
    assert_eq!(runner.tick().await.unwrap(), Tick::Succeeded);

    assert_eq!(handler.calls().len(), 1);
    let done = repo.get_job(&job.id).await.unwrap().unwrap();
    assert_eq!(done.status, JobStatus::Succeeded);
    assert_eq!(done.attempt, 1);
    assert!(done.finished_at.is_some());
    assert_eq!(done.last_error, None);

    // And the queue is empty again.
    assert_eq!(runner.tick().await.unwrap(), Tick::Idle);
}

/// The handler sees the attempt number *after* the claim spent it, so a retry
/// can behave differently from a first try.
#[tokio::test]
async fn the_handler_sees_the_attempt_it_is_actually_on() {
    let repo = repo().await;
    let handler = SpyHandler::new(JobKind::GoogleDeviceSync);
    let runner = JobRunner::new(repo.clone()).register(handler.clone());

    repo.enqueue(&NewJob::now(JobKind::GoogleDeviceSync))
        .await
        .unwrap();
    runner.tick().await.unwrap();

    assert_eq!(handler.calls()[0].1, 1, "first run is attempt 1, not 0");
}

/// A failure with budget left goes back on the queue, delayed, and runs again.
#[tokio::test]
async fn a_retryable_failure_is_requeued_and_eventually_succeeds() {
    let repo = repo().await;
    let handler = SpyHandler::failing(JobKind::GoogleDeviceSync, 1);
    let runner = JobRunner::new(repo.clone())
        .register(handler.clone())
        // Zero delay so the second tick can claim it immediately.
        .with_retry_delay(Duration::zero());

    let job = repo
        .enqueue(&NewJob::now(JobKind::GoogleDeviceSync))
        .await
        .unwrap();
    assert_eq!(job.max_attempts, 3, "a read-only kind retries");

    assert_eq!(runner.tick().await.unwrap(), Tick::Requeued);
    let after_fail = repo.get_job(&job.id).await.unwrap().unwrap();
    assert_eq!(after_fail.status, JobStatus::Queued);
    assert_eq!(after_fail.attempt, 1, "the attempt is not refunded");
    assert!(
        after_fail
            .last_error
            .as_deref()
            .unwrap()
            .contains("handler failed"),
        "the handler's own message must survive into the row an operator reads"
    );

    assert_eq!(runner.tick().await.unwrap(), Tick::Succeeded);
    assert_eq!(handler.calls().len(), 2);
    assert_eq!(
        handler.calls()[1].1,
        2,
        "the second run knows it is a retry"
    );
    assert_eq!(
        repo.get_job(&job.id).await.unwrap().unwrap().status,
        JobStatus::Succeeded
    );
}

/// The property that makes at-most-once real: a Google-writing job gets one
/// attempt, and a failure is terminal rather than retried.
#[tokio::test]
async fn a_google_writing_job_is_never_retried_after_failing() {
    let repo = repo().await;
    let handler = SpyHandler::failing(JobKind::ChangeSetCommit, 5);
    let runner = JobRunner::new(repo.clone())
        .register(handler.clone())
        .with_retry_delay(Duration::zero());

    let job = repo
        .enqueue(&NewJob::now(JobKind::ChangeSetCommit))
        .await
        .unwrap();
    assert_eq!(job.max_attempts, 1);

    assert_eq!(runner.tick().await.unwrap(), Tick::Failed);
    assert_eq!(
        runner.tick().await.unwrap(),
        Tick::Idle,
        "a failed commit must not come back on its own — a human re-arms it"
    );
    assert_eq!(
        handler.calls().len(),
        1,
        "running a partially-applied fleet mutation twice is the whole thing \
         at-most-once exists to prevent"
    );

    let failed = repo.get_job(&job.id).await.unwrap().unwrap();
    assert_eq!(failed.status, JobStatus::Failed);
    assert!(failed
        .last_error
        .as_deref()
        .unwrap()
        .contains("handler failed"));
}

/// A job whose kind has no handler fails loudly rather than being claimed and
/// dropped, which would leave it `running` forever.
#[tokio::test]
async fn a_job_with_no_handler_fails_instead_of_stalling() {
    let repo = repo().await;
    let runner = JobRunner::new(repo.clone());

    let job = repo
        .enqueue(&NewJob::now(JobKind::GoogleDeviceSync))
        .await
        .unwrap();
    assert_eq!(runner.tick().await.unwrap(), Tick::Unhandled);

    let failed = repo.get_job(&job.id).await.unwrap().unwrap();
    assert_eq!(failed.status, JobStatus::Failed);
    assert!(failed.last_error.as_deref().unwrap().contains("no handler"));
}

/// Every kind should have a handler in a real binary. This is what turns
/// "someone added a JobKind and forgot the handler" from a stalled queue into
/// a startup warning.
#[tokio::test]
async fn unhandled_kinds_are_reportable() {
    let repo = repo().await;

    let none = JobRunner::new(repo.clone());
    assert_eq!(none.unhandled_kinds().len(), JobKind::ALL.len());

    let partial = JobRunner::new(repo.clone()).register(SpyHandler::new(JobKind::GoogleDeviceSync));
    assert_eq!(
        partial.unhandled_kinds(),
        vec![JobKind::ChangeSetCommit, JobKind::MdmSync],
        "the ones without a handler are named"
    );

    let full = JobRunner::new(repo.clone())
        .register(SpyHandler::new(JobKind::GoogleDeviceSync))
        .register(SpyHandler::new(JobKind::ChangeSetCommit))
        .register(SpyHandler::new(JobKind::MdmSync));
    assert!(full.unhandled_kinds().is_empty());
}

/// Registering twice for one kind replaces rather than accumulating. Running
/// two handlers for one job would be worse than the last-wins surprise.
#[tokio::test]
async fn registering_a_second_handler_for_a_kind_replaces_the_first() {
    let repo = repo().await;
    let first = SpyHandler::new(JobKind::GoogleDeviceSync);
    let second = SpyHandler::new(JobKind::GoogleDeviceSync);
    let runner = JobRunner::new(repo.clone())
        .register(first.clone())
        .register(second.clone());

    repo.enqueue(&NewJob::now(JobKind::GoogleDeviceSync))
        .await
        .unwrap();
    runner.tick().await.unwrap();

    assert!(first.calls().is_empty());
    assert_eq!(second.calls().len(), 1);
}

/// Startup recovery fails jobs a dead process left claimed, and leaves live
/// ones alone.
#[tokio::test]
async fn recovery_sweeps_only_jobs_older_than_the_liveness_window() {
    let repo = repo().await;
    let runner = JobRunner::new(repo.clone()).with_liveness(Duration::minutes(30));

    let stale = repo
        .enqueue(&NewJob::now(JobKind::ChangeSetCommit))
        .await
        .unwrap();
    repo.claim(&stale.id, Utc::now() - Duration::hours(2))
        .await
        .unwrap();

    let fresh = repo
        .enqueue(&NewJob::now(JobKind::GoogleDeviceSync))
        .await
        .unwrap();
    repo.claim(&fresh.id, Utc::now()).await.unwrap();

    assert_eq!(runner.recover_abandoned().await.unwrap(), 1);
    assert_eq!(
        repo.get_job(&stale.id).await.unwrap().unwrap().status,
        JobStatus::Failed
    );
    assert_eq!(
        repo.get_job(&fresh.id).await.unwrap().unwrap().status,
        JobStatus::Running,
        "a worker inside the window is alive, not abandoned"
    );
}

/// A delayed retry is not picked up before its time — otherwise the backoff
/// does nothing and a failing job spins.
#[tokio::test]
async fn a_requeued_job_waits_out_its_delay() {
    let repo = repo().await;
    let handler = SpyHandler::failing(JobKind::GoogleDeviceSync, 1);
    let runner = JobRunner::new(repo.clone())
        .register(handler.clone())
        .with_retry_delay(Duration::hours(1));

    repo.enqueue(&NewJob::now(JobKind::GoogleDeviceSync))
        .await
        .unwrap();
    assert_eq!(runner.tick().await.unwrap(), Tick::Requeued);
    assert_eq!(
        runner.tick().await.unwrap(),
        Tick::Idle,
        "still inside the retry delay"
    );
    assert_eq!(handler.calls().len(), 1);
}

/// Jobs are taken oldest first, so a backlog drains in the order it was asked
/// for.
#[tokio::test]
async fn the_runner_drains_the_queue_in_order() {
    let repo = repo().await;
    let handler = SpyHandler::new(JobKind::GoogleDeviceSync);
    let runner = JobRunner::new(repo.clone()).register(handler.clone());

    let mut ids = Vec::new();
    for i in 0..3 {
        ids.push(
            repo.enqueue(
                &NewJob::now(JobKind::GoogleDeviceSync).with_payload(serde_json::json!({"seq": i})),
            )
            .await
            .unwrap()
            .id,
        );
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    }

    for _ in 0..3 {
        assert_eq!(runner.tick().await.unwrap(), Tick::Succeeded);
    }
    assert_eq!(runner.tick().await.unwrap(), Tick::Idle);

    let ran: Vec<String> = handler.calls().into_iter().map(|(id, _)| id).collect();
    assert_eq!(ran, ids);
}

// ---------------------------------------------------------------------------
// The TLA+ model (formal/tla/JobQueue.tla) and the lease protocol
// ---------------------------------------------------------------------------

#[test]
fn conforms_to_tla_job_queue() {
    let spec = chalk_formal::Spec::load("JobQueue");
    spec.assert_strings("JobStatuses", JobStatus::ALL.iter().map(|s| s.as_str()));
    spec.assert_predicate(
        "TerminalStatuses",
        JobStatus::ALL.iter().copied(),
        |s| s.as_str(),
        |s| s.is_terminal(),
    );
    spec.assert_relation(
        "Transitions",
        JobStatus::ALL.iter().copied(),
        |s| s.as_str(),
        |from, to| from.can_transition_to(*to),
    );
    spec.assert_mapping(
        "MaxAttempts",
        JobKind::ALL.iter().copied(),
        |k| k.as_str(),
        |k| k.default_max_attempts(),
    );
    spec.assert_int("LivenessMinutes", DEFAULT_LIVENESS.num_minutes());
    spec.assert_int("HeartbeatMinutes", DEFAULT_HEARTBEAT.num_minutes());
}

/// The model's time discipline: a live worker renews inside every heartbeat
/// period, and the window is several periods long, so a live lease is never
/// older than the window when the sweep looks.
#[test]
fn the_heartbeat_fits_well_inside_the_liveness_window() {
    assert!(DEFAULT_HEARTBEAT * 3 <= DEFAULT_LIVENESS);
    assert!(DEFAULT_SWEEP_INTERVAL < DEFAULT_HEARTBEAT.to_std().unwrap());
}

/// Every status the repository writes is an edge of the table the spec
/// checks — claim, requeue, both settlements, and the sweep.
#[tokio::test]
async fn every_repository_write_follows_the_transition_table() {
    let repo = repo().await;
    let mut seen = Vec::new();
    let mut step = |from: JobStatus, to: JobStatus| seen.push((from, to));

    let job = repo
        .enqueue(&NewJob::now(JobKind::GoogleDeviceSync))
        .await
        .unwrap();
    assert!(repo.claim(&job.id, Utc::now()).await.unwrap());
    step(JobStatus::Queued, JobStatus::Running);
    assert!(repo.requeue(&job.id, None, "transient").await.unwrap());
    step(JobStatus::Running, JobStatus::Queued);
    assert!(repo.claim(&job.id, Utc::now()).await.unwrap());
    step(JobStatus::Queued, JobStatus::Running);
    assert!(repo
        .finish(&job.id, JobStatus::Succeeded, None)
        .await
        .unwrap());
    step(JobStatus::Running, JobStatus::Succeeded);

    let swept = repo
        .enqueue(&NewJob::now(JobKind::ChangeSetCommit))
        .await
        .unwrap();
    repo.claim(&swept.id, Utc::now() - Duration::hours(1))
        .await
        .unwrap();
    assert_eq!(
        repo.fail_abandoned(Utc::now() - DEFAULT_LIVENESS)
            .await
            .unwrap(),
        1
    );
    step(JobStatus::Running, JobStatus::Failed);

    for (from, to) in seen {
        assert!(from.can_transition_to(to), "{from:?} -> {to:?}");
    }
}

/// `finish` settles; it does not re-queue. Finishing as `queued` would put a
/// job back without the requeue path's delay and bookkeeping.
#[tokio::test]
async fn finishing_a_job_into_a_non_terminal_status_is_refused() {
    let repo = repo().await;
    let job = repo
        .enqueue(&NewJob::now(JobKind::GoogleDeviceSync))
        .await
        .unwrap();
    repo.claim(&job.id, Utc::now()).await.unwrap();
    for status in [JobStatus::Queued, JobStatus::Running, JobStatus::Cancelled] {
        assert!(
            repo.finish(&job.id, status, None).await.is_err(),
            "{status:?} is not a settlement of a running job"
        );
    }
    assert_eq!(
        repo.get_job(&job.id).await.unwrap().unwrap().status,
        JobStatus::Running
    );
}

/// A heartbeat renews the lease, so a job that has run for two hours but
/// whose worker is alive is not swept. Sweeping by `started_at` failed it.
#[tokio::test]
async fn a_heartbeat_keeps_a_long_running_job_out_of_the_sweep() {
    let repo = repo().await;
    let runner = JobRunner::new(repo.clone());
    let job = repo
        .enqueue(&NewJob::now(JobKind::GoogleDeviceSync))
        .await
        .unwrap();
    repo.claim(&job.id, Utc::now() - Duration::hours(2))
        .await
        .unwrap();
    assert!(repo.heartbeat(&job.id, Utc::now()).await.unwrap());

    assert_eq!(runner.recover_abandoned().await.unwrap(), 0);
    assert_eq!(
        repo.get_job(&job.id).await.unwrap().unwrap().status,
        JobStatus::Running
    );

    // A heartbeat for a job that is no longer running changes nothing.
    repo.finish(&job.id, JobStatus::Succeeded, None)
        .await
        .unwrap();
    assert!(!repo.heartbeat(&job.id, Utc::now()).await.unwrap());
}

/// Records how the job's lease moved while it ran.
struct SlowHandler {
    repo: Arc<SqliteRepository>,
    leases: Mutex<Vec<chrono::DateTime<Utc>>>,
}

#[async_trait]
impl JobHandler for SlowHandler {
    fn kind(&self) -> JobKind {
        JobKind::GoogleDeviceSync
    }

    async fn run(&self, job: &Job) -> Result<()> {
        for _ in 0..2 {
            let row = self.repo.get_job(&job.id).await?.unwrap();
            self.leases.lock().unwrap().push(row.updated_at);
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        Ok(())
    }
}

/// The runner renews the lease while the handler works.
#[tokio::test]
async fn the_runner_renews_the_lease_while_a_handler_works() {
    let repo = repo().await;
    let handler = Arc::new(SlowHandler {
        repo: repo.clone(),
        leases: Mutex::new(Vec::new()),
    });
    let runner = JobRunner::new(repo.clone())
        .register(handler.clone())
        .with_heartbeat(std::time::Duration::from_millis(50));
    repo.enqueue(&NewJob::now(JobKind::GoogleDeviceSync))
        .await
        .unwrap();

    assert_eq!(runner.tick().await.unwrap(), Tick::Succeeded);
    let leases = handler.leases.lock().unwrap().clone();
    assert_eq!(leases.len(), 2);
    assert!(
        leases[1] > leases[0],
        "the lease must be renewed mid-run: {leases:?}"
    );
}

#[test]
fn the_sweep_runs_at_startup_and_then_every_interval() {
    let every = std::time::Duration::from_secs(60);
    let now = Instant::now();
    assert!(sweep_due(None, now, every), "startup sweeps");
    assert!(!sweep_due(Some(now), now, every));
    assert!(sweep_due(
        Some(now),
        now + std::time::Duration::from_secs(61),
        every
    ));
}

/// The regression: a job claimed moments before a restart is too fresh for
/// the startup sweep, and the old runner never swept again — it sat
/// `running` forever, and every "is a sync already pending?" check said yes.
/// The loop now sweeps periodically, so it is failed once its lease lapses.
#[tokio::test]
async fn a_job_stranded_just_before_a_restart_is_swept_once_its_lease_lapses() {
    let repo = repo().await;
    let stranded = repo
        .enqueue(&NewJob::now(JobKind::ChangeSetCommit))
        .await
        .unwrap();
    // Claimed by a worker that then died: nobody will heartbeat it.
    repo.claim(&stranded.id, Utc::now()).await.unwrap();

    let runner = JobRunner::new(repo.clone())
        .with_liveness(Duration::milliseconds(300))
        .with_sweep_interval(std::time::Duration::from_millis(50))
        .with_poll_interval(std::time::Duration::from_millis(20));
    let worker = tokio::spawn(runner.run_forever());

    let mut status = JobStatus::Running;
    for _ in 0..100 {
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        status = repo.get_job(&stranded.id).await.unwrap().unwrap().status;
        if status != JobStatus::Running {
            break;
        }
    }
    worker.abort();
    assert_eq!(
        status,
        JobStatus::Failed,
        "a lapsed lease must be swept after startup too"
    );
}

/// The regression: the claim re-checked only `status = 'queued'`. A worker
/// whose selection went stale — the job ran, failed and was re-queued with a
/// retry delay in the meantime — claimed it at once, skipping the delay.
#[tokio::test]
async fn a_stale_selection_cannot_claim_a_job_inside_its_retry_delay() {
    let repo = repo().await;
    let job = repo
        .enqueue(&NewJob::now(JobKind::GoogleDeviceSync))
        .await
        .unwrap();
    // Worker A selects it ...
    let selected = repo.next_claimable(Utc::now()).await.unwrap().unwrap();
    assert_eq!(selected.id, job.id);
    // ... worker B claims, runs, fails, and re-queues it for later.
    assert!(repo.claim(&job.id, Utc::now()).await.unwrap());
    let later = Utc::now() + Duration::minutes(5);
    assert!(repo
        .requeue(&job.id, Some(later), "transient")
        .await
        .unwrap());

    assert!(
        !repo.claim(&selected.id, Utc::now()).await.unwrap(),
        "worker A's stale selection must not skip the retry delay"
    );
    assert_eq!(
        repo.get_job(&job.id).await.unwrap().unwrap().status,
        JobStatus::Queued
    );
    assert!(
        repo.claim(&job.id, later + Duration::seconds(1))
            .await
            .unwrap(),
        "once the delay has passed it is claimable"
    );
}

/// Says when its handler starts, then holds the job until released.
struct GatedHandler {
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
    calls: AtomicUsize,
}

#[async_trait]
impl JobHandler for GatedHandler {
    fn kind(&self) -> JobKind {
        JobKind::GoogleDeviceSync
    }

    async fn run(&self, _job: &Job) -> Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.started.notify_one();
        self.release.notified().await;
        Ok(())
    }
}

/// Regression: the runner had no stop hook, so shutdown cancelled a job
/// mid-run; it kept its lease and the next start's sweep failed it. Now a
/// stop lets the job in hand finish and settle, and nothing more is claimed.
#[tokio::test]
async fn a_stop_lets_the_running_job_finish_and_claims_nothing_more() {
    let repo = repo().await;
    let handler = Arc::new(GatedHandler {
        started: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        calls: AtomicUsize::new(0),
    });
    let first = repo
        .enqueue(&NewJob::now(JobKind::GoogleDeviceSync))
        .await
        .unwrap();
    let runner = JobRunner::new(repo.clone())
        .register(handler.clone())
        .with_poll_interval(std::time::Duration::from_millis(5));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let worker = tokio::spawn(runner.run_until(async move {
        let _ = stop_rx.await;
    }));

    handler.started.notified().await;
    // A second job arrives while the first runs, then the stop.
    let second = repo
        .enqueue(&NewJob::now(JobKind::GoogleDeviceSync))
        .await
        .unwrap();
    stop_tx.send(()).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(
        !worker.is_finished(),
        "the runner must wait for the job in hand, not abandon it"
    );

    handler.release.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(5), worker)
        .await
        .expect("the runner returns once the job is settled")
        .unwrap();

    let first = repo.get_job(&first.id).await.unwrap().unwrap();
    assert_eq!(
        first.status,
        JobStatus::Succeeded,
        "settled, not left running"
    );
    let second = repo.get_job(&second.id).await.unwrap().unwrap();
    assert_eq!(
        second.status,
        JobStatus::Queued,
        "nothing claimed after the stop"
    );
    assert_eq!(handler.calls.load(Ordering::SeqCst), 1);
}

/// An idle runner stops promptly instead of finishing its poll sleep.
#[tokio::test]
async fn an_idle_runner_stops_without_waiting_out_its_poll_interval() {
    let repo = repo().await;
    let runner = JobRunner::new(repo.clone())
        .register(SpyHandler::new(JobKind::GoogleDeviceSync))
        .with_poll_interval(std::time::Duration::from_secs(3600));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let worker = tokio::spawn(runner.run_until(async move {
        let _ = stop_rx.await;
    }));
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    stop_tx.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), worker)
        .await
        .expect("an idle runner must stop at once")
        .unwrap();
}

/// A stop that is already in effect claims nothing at all.
#[tokio::test]
async fn a_runner_started_after_the_stop_claims_nothing() {
    let repo = repo().await;
    let handler = SpyHandler::new(JobKind::GoogleDeviceSync);
    let job = repo
        .enqueue(&NewJob::now(JobKind::GoogleDeviceSync))
        .await
        .unwrap();
    JobRunner::new(repo.clone())
        .register(handler.clone())
        .run_until(std::future::ready(()))
        .await;
    assert!(handler.calls().is_empty());
    let job = repo.get_job(&job.id).await.unwrap().unwrap();
    assert_eq!(job.status, JobStatus::Queued);
}
