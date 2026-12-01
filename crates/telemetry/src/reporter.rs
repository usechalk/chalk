//! Telemetry reporting: sends anonymous reports via HTTP POST, on a schedule.
//!
//! Nothing here sends anything unless the operator opted in:
//! [`TelemetryReporter::opted_in`] is the reporter's only public constructor,
//! and it returns `None` when telemetry is off (formal/tla/Telemetry.tla).

use crate::models::TelemetryReport;
use std::future::Future;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::time::Instant;

/// Default telemetry endpoint.
const DEFAULT_ENDPOINT: &str = "https://telemetry.chalk.dev/v1/report";

/// HTTP timeout for telemetry submissions.
const REPORT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long after startup the first report goes out. Long enough that a
/// server which fails to come up, or is restarted in a loop, sends nothing.
pub const FIRST_REPORT_DELAY: Duration = Duration::from_secs(10 * 60);

/// How often reports go out after the first.
pub const REPORT_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Sends telemetry reports to a configured endpoint.
/// Fire-and-forget: errors are logged but never propagated to callers.
pub struct TelemetryReporter {
    endpoint: String,
    client: reqwest::Client,
}

impl TelemetryReporter {
    /// The reporter for an operator who opted in, or `None` when telemetry
    /// is off. This is the only way to get one, so no caller can send
    /// without passing the switch. `endpoint` replaces the default, e.g. with
    /// a collector the district runs itself.
    ///
    /// Also `None` if no HTTP client can be built: telemetry is never worth
    /// failing startup over.
    pub fn opted_in(enabled: bool, endpoint: Option<String>) -> Option<Self> {
        if !enabled {
            return None;
        }
        let endpoint = endpoint.unwrap_or_else(|| DEFAULT_ENDPOINT.to_string());
        match Self::build(endpoint) {
            Ok(reporter) => Some(reporter),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "telemetry is enabled but no HTTP client could be built; nothing will be sent"
                );
                None
            }
        }
    }

    fn build(endpoint: String) -> reqwest::Result<Self> {
        let client = reqwest::Client::builder().timeout(REPORT_TIMEOUT).build()?;
        Ok(Self { endpoint, client })
    }

    /// Submit a telemetry report via HTTP POST.
    ///
    /// The JSON body is serialized once, logged at debug level
    /// (`RUST_LOG=chalk_telemetry=debug`), and that same text is what is
    /// sent, so an operator can see exactly what leaves the server.
    ///
    /// This is fire-and-forget: errors are logged via `tracing::warn` but
    /// never returned to the caller. Telemetry failures must not affect
    /// normal application operation.
    pub async fn report(&self, report: &TelemetryReport) {
        let body = match serde_json::to_string(report) {
            Ok(body) => body,
            Err(err) => {
                tracing::warn!(error = %err, "could not serialize the telemetry report");
                return;
            }
        };
        tracing::debug!(endpoint = %self.endpoint, %body, "sending anonymous telemetry report");
        let request = self
            .client
            .post(&self.endpoint)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body);
        match request.send().await {
            Ok(response) => {
                if !response.status().is_success() {
                    tracing::warn!(
                        status = %response.status(),
                        "telemetry report rejected by server"
                    );
                } else {
                    tracing::debug!("telemetry report submitted successfully");
                }
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "failed to submit telemetry report"
                );
            }
        }
    }

    /// Returns the configured endpoint URL.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

/// When reports go out: the first `first` after the schedule is built, then
/// one every `every`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cadence {
    pub first: Duration,
    pub every: Duration,
}

impl Cadence {
    /// What `chalk serve` uses: shortly after startup, then once a day.
    pub const DAILY: Self = Self {
        first: FIRST_REPORT_DELAY,
        every: REPORT_INTERVAL,
    };
}

/// A reporter on a [`Cadence`], for a long-running task to drive with
/// [`run`](Self::run).
///
/// The time of the last attempt lives here rather than in that task. `chalk
/// serve` builds this once and its supervisor restarts the task after a
/// panic; a restarted task that started its own schedule would report again
/// after the first delay, a second report inside the day.
pub struct ScheduledReports {
    reporter: TelemetryReporter,
    every: Duration,
    first_due: Instant,
    last_attempt: Mutex<Option<Instant>>,
}

impl ScheduledReports {
    /// Start the schedule now: the first report falls due `cadence.first`
    /// from this moment.
    pub fn new(reporter: TelemetryReporter, cadence: Cadence) -> Self {
        Self {
            reporter,
            every: cadence.every,
            first_due: Instant::now() + cadence.first,
            last_attempt: Mutex::new(None),
        }
    }

    /// Where the reports go.
    pub fn endpoint(&self) -> &str {
        self.reporter.endpoint()
    }

    /// Send reports on the cadence until the task running this is dropped.
    ///
    /// When a report falls due the attempt is recorded first, so whatever
    /// happens next (`collect` returning `None` because the numbers could
    /// not be read, a panic, the POST failing) the next one is a full
    /// interval away. One POST per report, never retried.
    pub async fn run<F, Fut>(&self, mut collect: F)
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Option<TelemetryReport>>,
    {
        loop {
            tokio::time::sleep_until(self.next_due()).await;
            *self.last_attempt() = Some(Instant::now());
            if let Some(report) = collect().await {
                self.reporter.report(&report).await;
            }
        }
    }

    fn next_due(&self) -> Instant {
        match *self.last_attempt() {
            Some(last) => last + self.every,
            None => self.first_due,
        }
    }

    fn last_attempt(&self) -> MutexGuard<'_, Option<Instant>> {
        // Nothing that can panic runs under this lock, but a poisoned
        // `Option<Instant>` would still be a valid one.
        self.last_attempt
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use uuid::Uuid;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn sample_report() -> TelemetryReport {
        TelemetryReport {
            chalk_version: "0.1.0".to_string(),
            report_id: Uuid::new_v4(),
            sis_provider: "powerschool".to_string(),
            student_count_bucket: "101-500".to_string(),
            db_driver: "sqlite".to_string(),
            features_enabled: vec!["idp".to_string()],
            sync_count_24h: 3,
            uptime_hours: 24,
            reported_at: Utc::now(),
        }
    }

    /// An opted-in reporter aimed at `endpoint`.
    fn reporter_at(endpoint: String) -> TelemetryReporter {
        TelemetryReporter::opted_in(true, Some(endpoint)).expect("opted in")
    }

    #[test]
    fn nothing_is_built_without_opting_in() {
        assert!(TelemetryReporter::opted_in(false, None).is_none());
        assert!(
            TelemetryReporter::opted_in(false, Some("https://district.example/t".into())).is_none(),
            "an endpoint alone is not an opt-in"
        );
    }

    #[tokio::test]
    async fn reporter_sends_http_post() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/report"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let reporter = reporter_at(format!("{}/v1/report", server.uri()));
        reporter.report(&sample_report()).await;

        // wiremock will verify the expectation on drop
    }

    /// The body is the report's JSON and nothing else: the same text the
    /// debug log shows.
    #[tokio::test]
    async fn reporter_sends_exactly_the_serialized_report() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(header("content-type", "application/json"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let report = sample_report();
        reporter_at(server.uri()).report(&report).await;

        let received = server.received_requests().await.unwrap();
        assert_eq!(received[0].body, serde_json::to_vec(&report).unwrap());
    }

    #[tokio::test]
    async fn reporter_handles_server_error_gracefully() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/report"))
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount(&server)
            .await;

        let reporter = reporter_at(format!("{}/v1/report", server.uri()));

        // Should not panic on server error
        reporter.report(&sample_report()).await;
    }

    #[tokio::test]
    async fn reporter_handles_connection_refused() {
        // Point to a port that nothing is listening on
        let reporter = reporter_at("http://127.0.0.1:1/v1/report".to_string());

        // Should not panic on connection failure
        reporter.report(&sample_report()).await;
    }

    #[tokio::test]
    async fn reporter_respects_timeout() {
        let server = MockServer::start().await;

        // Respond with a 10-second delay (longer than our 5s timeout)
        Mock::given(method("POST"))
            .and(path("/v1/report"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("ok")
                    .set_delay(Duration::from_secs(10)),
            )
            .mount(&server)
            .await;

        let reporter = reporter_at(format!("{}/v1/report", server.uri()));

        let start = std::time::Instant::now();
        reporter.report(&sample_report()).await;
        let elapsed = start.elapsed();

        // Should have timed out around 5s, definitely less than 10s
        assert!(
            elapsed < Duration::from_secs(8),
            "reporter should have timed out, but took {:?}",
            elapsed
        );
    }

    #[test]
    fn reporter_default_endpoint() {
        let reporter = TelemetryReporter::opted_in(true, None).unwrap();
        assert_eq!(reporter.endpoint(), "https://telemetry.chalk.dev/v1/report");
    }

    #[test]
    fn reporter_custom_endpoint() {
        let reporter = reporter_at("https://custom.example.com/tel".to_string());
        assert_eq!(reporter.endpoint(), "https://custom.example.com/tel");
    }

    /// Run `schedule` in a task whose `collect` counts the attempts and
    /// returns `None` (nothing is POSTed), panicking on the attempt numbered
    /// `panic_on`, if any.
    fn count_attempts(
        schedule: &Arc<ScheduledReports>,
        attempts: &Arc<AtomicUsize>,
        panic_on: Option<usize>,
    ) -> tokio::task::JoinHandle<()> {
        let (schedule, attempts) = (schedule.clone(), attempts.clone());
        tokio::spawn(async move {
            schedule
                .run(|| {
                    let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                    assert_ne!(Some(n), panic_on, "collect panics");
                    async { None }
                })
                .await
        })
    }

    /// Move the paused clock and let the scheduled task act on it.
    async fn elapse(by: Duration) {
        tokio::time::advance(by).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
    }

    fn unreachable_schedule() -> Arc<ScheduledReports> {
        let reporter = reporter_at("http://127.0.0.1:1/v1/report".to_string());
        Arc::new(ScheduledReports::new(reporter, Cadence::DAILY))
    }

    /// One report shortly after startup, then exactly one a day.
    #[tokio::test(start_paused = true)]
    async fn reports_go_out_after_the_first_delay_then_daily() {
        let schedule = unreachable_schedule();
        let attempts = Arc::new(AtomicUsize::new(0));
        let task = count_attempts(&schedule, &attempts, None);
        let second = Duration::from_secs(1);

        elapse(FIRST_REPORT_DELAY - second).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 0, "not before the delay");
        elapse(second).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1, "first report");
        elapse(REPORT_INTERVAL - second).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1, "one a day");
        elapse(second).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2, "the next day's");
        elapse(REPORT_INTERVAL).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        task.abort();
    }

    /// A task that panics right after its attempt and is started again (what
    /// serve's supervisor does) waits out the day: the schedule outlives it.
    #[tokio::test(start_paused = true)]
    async fn a_restarted_task_keeps_the_schedule() {
        let schedule = unreachable_schedule();
        let attempts = Arc::new(AtomicUsize::new(0));
        let crashed = count_attempts(&schedule, &attempts, Some(1));

        elapse(FIRST_REPORT_DELAY).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert!(crashed.await.unwrap_err().is_panic());

        let restarted = count_attempts(&schedule, &attempts, None);
        elapse(FIRST_REPORT_DELAY + Duration::from_secs(60 * 60)).await;
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "no second report after a restart"
        );
        elapse(REPORT_INTERVAL - FIRST_REPORT_DELAY - Duration::from_secs(60 * 60)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2, "the next day's");
        restarted.abort();

        let spec = chalk_formal::Spec::load("Telemetry");
        spec.assert_value("ScheduleSurvivesRestart", true);
    }

    /// Non-test source files outside this crate that use it: the only way
    /// anything gets sent. Derived from the tree, so a new call site shows
    /// up here (and in the spec) without anyone listing it.
    fn shipped_callers() -> Vec<(String, String)> {
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut found = Vec::new();
        let mut stack = vec![crates.clone()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().filter_map(Result::ok) {
                let path = entry.path();
                let rel = path
                    .strip_prefix(&crates)
                    .unwrap()
                    .to_string_lossy()
                    .to_string();
                if rel.starts_with("telemetry")
                    || rel.split('/').any(|c| c == "tests" || c == "target")
                {
                    continue;
                }
                if path.is_dir() {
                    stack.push(path);
                } else if rel.ends_with(".rs")
                    && rel.contains("/src/")
                    && !rel.ends_with("tests.rs")
                {
                    let src = std::fs::read_to_string(&path).unwrap_or_default();
                    let shipped = src.split("#[cfg(test)]").next().unwrap_or_default();
                    if shipped.contains("chalk_telemetry") {
                        found.push((format!("crates/{rel}"), shipped.to_string()));
                    }
                }
            }
        }
        found
    }

    #[tokio::test]
    async fn conforms_to_tla_telemetry_reporter() {
        let spec = chalk_formal::Spec::load("Telemetry");

        // Exactly the spec's callers, and each builds its reporter only
        // through the opt-in gate, passing the config's `enabled` switch.
        let callers = shipped_callers();
        spec.assert_strings("ShippedCallers", callers.iter().map(|(p, _)| p.clone()));
        for (path, shipped) in &callers {
            let flat: String = shipped.split_whitespace().collect();
            let gates = flat.matches("::opted_in(").count();
            let gated = flat
                .matches("::opted_in(config.chalk.telemetry.enabled,")
                .count();
            assert!(
                gates > 0 && gates == gated,
                "{path}: every reporter must come from \
                 TelemetryReporter::opted_in(config.chalk.telemetry.enabled, ..)"
            );
        }

        spec.assert_int(
            "TimeoutSecs",
            i64::try_from(REPORT_TIMEOUT.as_secs()).unwrap(),
        );
        spec.assert_value("DefaultEndpoint", DEFAULT_ENDPOINT);
        spec.assert_int(
            "FirstReportDelaySecs",
            i64::try_from(Cadence::DAILY.first.as_secs()).unwrap(),
        );
        spec.assert_int(
            "ReportIntervalSecs",
            i64::try_from(Cadence::DAILY.every.as_secs()).unwrap(),
        );

        // One POST per report, however the endpoint answers.
        let server = MockServer::start().await;
        let attempts = u64::try_from(spec.int("MaxAttempts")).unwrap();
        Mock::given(method("POST"))
            .and(path("/v1/report"))
            .respond_with(ResponseTemplate::new(503))
            .expect(attempts)
            .mount(&server)
            .await;
        let reporter = reporter_at(format!("{}/v1/report", server.uri()));
        // report() resolves to (): there is no error for a caller to
        // receive, and this stops compiling if it ever returns a Result.
        fn resolves_to_unit<F: std::future::Future<Output = ()>>(f: F) -> F {
            f
        }
        resolves_to_unit(reporter.report(&sample_report())).await;
        spec.assert_value("ErrorsPropagate", false);
        server.verify().await;
    }
}
