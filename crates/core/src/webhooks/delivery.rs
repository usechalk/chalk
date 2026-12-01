//! Webhook delivery engine with retry logic.
//!
//! Delivery is an outbox: [`WebhookDeliveryEngine::deliver`] writes the
//! delivery row — carrying the event JSON — *before* the first request, so
//! nothing is sent that is not recorded, and a crash after the write leaves
//! a row the retry worker will finish. Every attempt, first or retry, sends
//! the same event through the same request builder, so a retry is a real
//! redelivery: same envelope, same headers, signed or encrypted under the
//! endpoint's current secret.
//!
//! Concurrency: `chalk serve` runs a retry worker and an operator can run
//! `chalk webhook retry-pending` beside it. A worker must *claim* a due row
//! (one guarded UPDATE, see
//! [`chalk_model::repository::WebhookDeliveryRepository::claim_delivery_attempt`])
//! before sending, and records the outcome with a compare-and-set on the
//! attempt count, so two workers never make the same attempt and a terminal
//! outcome is never overwritten. Modelled in `formal/tla/WebhookDelivery.tla`.

use chrono::{Duration, Utc};
use reqwest::Client;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use chalk_model::config::WebhookConfig;
use chalk_model::error::{ChalkError, Result};
use chalk_model::repository::ChalkRepository;

use super::crypto::{encrypt_payload, signature_header};
use super::models::{
    DeliveryOutcome, DeliveryStatus, EntityChange, SyncChangeset, WebhookDelivery, WebhookEndpoint,
    WebhookEvent, WebhookEventData, WebhookMode, WebhookSource,
};
use super::scoping::apply_scoping;

/// Maximum number of delivery attempts (the first send plus retries) before
/// a delivery is permanently failed.
pub const MAX_ATTEMPTS: i32 = 5;

/// Default wait, in seconds, after each failed attempt: the i-th entry is
/// the delay before attempt `i + 2`. Four waits for five attempts — 1 min,
/// 5 min, 30 min, 2 h — exactly the schedule the partner docs publish.
pub const DEFAULT_BACKOFF_SECONDS: [i64; 4] = [60, 300, 1800, 7200];

/// Env var that, when set to a comma-separated list of integer seconds
/// (e.g. `1,2,4`), overrides the default exponential-backoff schedule used
/// by `WebhookDeliveryEngine::new()`. Intended for E2E tests that need to
/// observe retries without waiting minutes between attempts. The default
/// production schedule is unaffected when the var is unset or malformed.
pub const BACKOFF_OVERRIDE_ENV: &str = "CHALK_WEBHOOK_BACKOFF_SECS";

/// `event_type` of a batched delivery (one event per sync run).
pub const BATCH_EVENT_TYPE: &str = "sync.completed";

/// Due deliveries fetched per worker tick.
pub const RETRY_BATCH_SIZE: i64 = 50;

/// Longest response body kept on a delivery row. A receiver's error page
/// is diagnostic; storing an arbitrarily large one in every row is not.
const MAX_STORED_RESPONSE_CHARS: usize = 2048;

/// Bounds on how often a background worker polls the retry queue.
const MIN_POLL_SECS: i64 = 1;
const MAX_POLL_SECS: i64 = 30;

/// What an HTTP outcome means for the delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptClass {
    /// 2xx: the receiver has it.
    Success,
    /// 4xx: the receiver rejected it; resending the same request cannot help.
    Permanent,
    /// 5xx, any other status, or no response at all: try again later.
    Transient,
}

impl AttemptClass {
    pub const ALL: [AttemptClass; 3] = [
        AttemptClass::Success,
        AttemptClass::Permanent,
        AttemptClass::Transient,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Permanent => "permanent",
            Self::Transient => "transient",
        }
    }

    /// Classify an HTTP status code; `None` is a transport failure
    /// (refused, reset, timed out).
    pub fn of(http_status: Option<i32>) -> Self {
        match http_status {
            Some(code) if (200..300).contains(&code) => Self::Success,
            Some(code) if (400..500).contains(&code) => Self::Permanent,
            _ => Self::Transient,
        }
    }
}

/// The status a delivery takes once its `attempt`-th attempt (1-based)
/// ended as `class`. A transient failure of the last allowed attempt is
/// terminal: there will be no further attempt, so the row must not sit in
/// `retrying` promising one.
pub fn status_after_attempt(class: AttemptClass, attempt: i32) -> DeliveryStatus {
    match class {
        AttemptClass::Success => DeliveryStatus::Delivered,
        AttemptClass::Permanent => DeliveryStatus::Failed,
        AttemptClass::Transient if attempt >= MAX_ATTEMPTS => DeliveryStatus::Failed,
        AttemptClass::Transient => DeliveryStatus::Retrying,
    }
}

/// Seconds to wait after attempt `attempt` (1-based) fails, from
/// `schedule`; clamps to the last entry. It is also the lease a worker
/// holds while making that attempt: if the worker dies, the delivery is
/// due again when a retry would have been.
pub fn retry_delay_secs(schedule: &[i64], attempt: i32) -> i64 {
    let last = schedule.len().saturating_sub(1);
    let idx = usize::try_from(attempt.max(1) - 1).unwrap_or(0).min(last);
    schedule
        .get(idx)
        .copied()
        .unwrap_or(DEFAULT_BACKOFF_SECONDS[0])
}

/// `event_type` of a per-entity delivery: `<entity_type>.<action>`, e.g.
/// `user.created`, as the partner docs specify.
pub fn entity_event_type(change: &EntityChange) -> String {
    format!("{}.{}", change.entity_type.as_str(), change.action.as_str())
}

/// The body bytes for an endpoint's security mode, and the
/// `X-Chalk-Signature` value when the mode signs.
pub fn seal_body(
    endpoint: &WebhookEndpoint,
    event_json: &[u8],
) -> Result<(Vec<u8>, Option<String>)> {
    if endpoint.security_mode.is_signed() {
        return Ok((
            event_json.to_vec(),
            Some(signature_header(&endpoint.secret, event_json)),
        ));
    }
    let encrypted = encrypt_payload(&endpoint.secret, event_json)?;
    let body = serde_json::to_vec(&encrypted)
        .map_err(|e| ChalkError::Webhook(format!("failed to serialize encrypted payload: {e}")))?;
    Ok((body, None))
}

fn truncate_response(body: String) -> String {
    match body.char_indices().nth(MAX_STORED_RESPONSE_CHARS) {
        Some((cut, _)) => body[..cut].to_string(),
        None => body,
    }
}

/// A delivery given up without sending (endpoint gone or disabled, payload
/// unusable, attempts exhausted). No attempt is counted.
fn abandoned(reason: &str) -> DeliveryOutcome {
    DeliveryOutcome {
        status: DeliveryStatus::Failed,
        http_status: None,
        response_body: Some(reason.to_string()),
        next_retry_at: None,
        attempted: false,
    }
}

/// Why a due delivery will not be attempted, if it will not.
pub fn retry_refusal(
    delivery: &WebhookDelivery,
    endpoint: Option<&WebhookEndpoint>,
) -> Option<&'static str> {
    if delivery.attempt_count >= MAX_ATTEMPTS {
        return Some("max attempts reached");
    }
    match endpoint {
        None => Some("endpoint not found"),
        Some(ep) if !ep.enabled => Some("endpoint disabled"),
        Some(_) if delivery.payload.is_none() => {
            Some("no stored payload (recorded before payloads were kept); cannot redeliver")
        }
        Some(_) => None,
    }
}

/// Webhook delivery engine.
pub struct WebhookDeliveryEngine {
    client: Client,
    backoff: Vec<i64>,
}

impl WebhookDeliveryEngine {
    /// Create a new delivery engine with a 30-second HTTP timeout.
    ///
    /// Honors `CHALK_WEBHOOK_BACKOFF_SECS` (see `BACKOFF_OVERRIDE_ENV`) so
    /// E2E tests can shrink the schedule without recompiling.
    pub fn new() -> Self {
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .user_agent("Chalk-Webhook/1.0")
            .build()
            .expect("failed to build HTTP client");
        Self {
            client,
            backoff: backoff_from_env(),
        }
    }

    /// Create a delivery engine with a custom reqwest client (for testing).
    pub fn with_client(client: Client) -> Self {
        Self {
            client,
            backoff: backoff_from_env(),
        }
    }

    /// Replace the retry-backoff schedule. The slice's i-th entry is the
    /// delay (in seconds) before retry attempt `i+2`. Empty or negative
    /// input leaves the current schedule in place.
    pub fn with_backoff(mut self, schedule: Vec<i64>) -> Self {
        if !schedule.is_empty() && schedule.iter().all(|s| *s >= 0) {
            self.backoff = schedule;
        }
        self
    }

    /// Currently active backoff schedule. Public so test drivers can
    /// inspect what they configured.
    pub fn backoff(&self) -> &[i64] {
        &self.backoff
    }

    /// How often a background worker should poll the retry queue: the
    /// shortest backoff, clamped to 1..=30 seconds, so no delivery waits
    /// much longer than its schedule says.
    pub fn poll_interval(&self) -> std::time::Duration {
        let shortest = self.backoff.iter().copied().min().unwrap_or(MAX_POLL_SECS);
        let secs = shortest.clamp(MIN_POLL_SECS, MAX_POLL_SECS);
        std::time::Duration::from_secs(u64::try_from(secs).unwrap_or(1))
    }

    fn lease_until(&self, attempt: i32) -> chrono::DateTime<Utc> {
        Utc::now() + Duration::seconds(retry_delay_secs(&self.backoff, attempt))
    }

    /// Deliver a single webhook event to an endpoint.
    ///
    /// Records the delivery (with the event) first, then makes attempt 1,
    /// then records the outcome. The row is written already leased until
    /// the first retry time, so the retry worker leaves it alone while this
    /// call is in flight and picks it up if this process dies mid-attempt.
    pub async fn deliver(
        &self,
        endpoint: &WebhookEndpoint,
        event: &WebhookEvent,
        repo: &(dyn ChalkRepository + Send + Sync),
    ) -> Result<()> {
        let payload = serde_json::to_string(event)
            .map_err(|e| ChalkError::Webhook(format!("failed to serialize event: {e}")))?;
        let now = Utc::now();
        let delivery = WebhookDelivery {
            id: 0,
            webhook_endpoint_id: endpoint.id.clone(),
            event_id: event.event_id.clone(),
            sync_run_id: event.sync_run_id,
            status: DeliveryStatus::Pending,
            http_status: None,
            response_body: None,
            attempt_count: 0,
            next_retry_at: Some(self.lease_until(1)),
            payload: Some(payload.clone()),
            created_at: now,
            updated_at: now,
        };
        let id = repo.create_webhook_delivery(&delivery).await?;
        let outcome = self.attempt(endpoint, event, payload.as_bytes(), 1).await;
        self.record(repo, id, 0, endpoint, &event.event_id, &outcome)
            .await
    }

    /// Make attempt number `attempt` and say what it means.
    async fn attempt(
        &self,
        endpoint: &WebhookEndpoint,
        event: &WebhookEvent,
        event_json: &[u8],
        attempt: i32,
    ) -> DeliveryOutcome {
        let request = match self.build_request(endpoint, event, event_json, attempt) {
            Ok(r) => r,
            Err(e) => return abandoned(&format!("could not build request: {e}")),
        };
        let (http_status, response_body) = match request.send().await {
            Ok(resp) => {
                let code = i32::from(resp.status().as_u16());
                (Some(code), resp.text().await.unwrap_or_default())
            }
            Err(e) => (None, format!("request failed: {e}")),
        };
        let status = status_after_attempt(AttemptClass::of(http_status), attempt);
        let next_retry_at = (status == DeliveryStatus::Retrying).then(|| self.lease_until(attempt));
        DeliveryOutcome {
            status,
            http_status,
            response_body: Some(truncate_response(response_body)),
            next_retry_at,
            attempted: true,
        }
    }

    /// The one request builder: every attempt carries the documented
    /// headers, and retries add `X-Chalk-Retry-Attempt` with the number of
    /// the attempt being made.
    fn build_request(
        &self,
        endpoint: &WebhookEndpoint,
        event: &WebhookEvent,
        event_json: &[u8],
        attempt: i32,
    ) -> Result<reqwest::RequestBuilder> {
        let (body, signature) = seal_body(endpoint, event_json)?;
        let mut request = self
            .client
            .post(&endpoint.url)
            .header("Content-Type", "application/json")
            .header("X-Chalk-Event-Id", &event.event_id)
            .header("X-Chalk-Webhook-Id", &endpoint.id)
            .header("X-Chalk-Timestamp", event.timestamp.to_rfc3339())
            .header("X-Chalk-Security-Mode", endpoint.security_mode.as_str());
        if let Some(sig) = signature {
            request = request.header("X-Chalk-Signature", sig);
        }
        if attempt > 1 {
            request = request.header("X-Chalk-Retry-Attempt", attempt.to_string());
        }
        Ok(request.body(body))
    }

    async fn record(
        &self,
        repo: &(dyn ChalkRepository + Send + Sync),
        id: i64,
        expected_attempts: i32,
        endpoint: &WebhookEndpoint,
        event_id: &str,
        outcome: &DeliveryOutcome,
    ) -> Result<()> {
        if !repo
            .record_delivery_outcome(id, expected_attempts, outcome)
            .await?
        {
            debug!(
                delivery_id = id,
                "delivery outcome superseded by a concurrent worker"
            );
            return Ok(());
        }
        match outcome.status {
            DeliveryStatus::Delivered => info!(
                webhook_id = %endpoint.id,
                event_id = %event_id,
                "Webhook delivered successfully"
            ),
            DeliveryStatus::Failed => error!(
                webhook_id = %endpoint.id,
                event_id = %event_id,
                http_status = ?outcome.http_status,
                reason = ?outcome.response_body,
                "Webhook delivery permanently failed"
            ),
            DeliveryStatus::Retrying | DeliveryStatus::Pending => warn!(
                webhook_id = %endpoint.id,
                event_id = %event_id,
                http_status = ?outcome.http_status,
                "Webhook delivery failed, will retry"
            ),
        }
        Ok(())
    }

    /// Deliver a changeset to all configured endpoints.
    ///
    /// For each enabled endpoint, applies its scoping filters, builds events
    /// according to its mode (batched or per-entity), and delivers them.
    pub async fn deliver_all(
        &self,
        endpoints: &[WebhookEndpoint],
        changeset: &SyncChangeset,
        repo: &(dyn ChalkRepository + Send + Sync),
    ) -> Result<()> {
        for endpoint in endpoints {
            if !endpoint.enabled {
                continue;
            }

            let scoped_changes = apply_scoping(&endpoint.scoping, &changeset.changes);
            if scoped_changes.is_empty() {
                continue;
            }

            let event = |event_type: String, data: WebhookEventData| WebhookEvent {
                webhook_id: endpoint.id.clone(),
                event_id: Uuid::new_v4().to_string(),
                event_type,
                timestamp: Utc::now(),
                tenant_id: endpoint.tenant_id.clone(),
                sync_run_id: changeset.sync_run_id,
                data,
            };
            let events: Vec<WebhookEvent> = match endpoint.mode {
                WebhookMode::Batched => vec![event(
                    BATCH_EVENT_TYPE.to_string(),
                    WebhookEventData::Batch {
                        changes: scoped_changes,
                    },
                )],
                WebhookMode::PerEntity => scoped_changes
                    .into_iter()
                    .map(|change| {
                        event(entity_event_type(&change), WebhookEventData::Single(change))
                    })
                    .collect(),
            };
            for event in &events {
                if let Err(e) = self.deliver(endpoint, event, repo).await {
                    error!(
                        webhook_id = %endpoint.id,
                        event_id = %event.event_id,
                        error = %e,
                        "Failed to deliver webhook"
                    );
                }
            }
        }
        Ok(())
    }

    /// Process due webhook retries.
    ///
    /// Each due delivery is claimed, re-checked (endpoint still there and
    /// enabled, payload present, attempts left), redelivered, and recorded.
    /// One delivery's database error is logged and does not stop the rest.
    pub async fn process_pending_retries(
        &self,
        repo: &(dyn ChalkRepository + Send + Sync),
    ) -> Result<()> {
        let due = repo.list_pending_retries(RETRY_BATCH_SIZE).await?;
        for delivery in &due {
            if let Err(e) = self.retry_one(delivery, repo).await {
                error!(delivery_id = delivery.id, error = %e, "webhook retry failed");
            }
        }
        Ok(())
    }

    async fn retry_one(
        &self,
        delivery: &WebhookDelivery,
        repo: &(dyn ChalkRepository + Send + Sync),
    ) -> Result<()> {
        let attempt = delivery.attempt_count + 1;
        if !repo
            .claim_delivery_attempt(
                delivery.id,
                delivery.attempt_count,
                self.lease_until(attempt),
            )
            .await?
        {
            return Ok(()); // another worker holds it
        }
        let endpoint = repo
            .get_webhook_endpoint(&delivery.webhook_endpoint_id)
            .await?;
        let event = delivery
            .payload
            .as_deref()
            .map(serde_json::from_str::<WebhookEvent>);
        let outcome = match (retry_refusal(delivery, endpoint.as_ref()), &endpoint, event) {
            (Some(reason), _, _) => abandoned(reason),
            (None, Some(ep), Some(Ok(event))) => {
                let json = delivery.payload.as_deref().unwrap_or_default();
                self.attempt(ep, &event, json.as_bytes(), attempt).await
            }
            (None, _, _) => abandoned("stored payload is unreadable; cannot redeliver"),
        };
        let shown = endpoint.unwrap_or_else(|| placeholder_endpoint(delivery));
        self.record(
            repo,
            delivery.id,
            delivery.attempt_count,
            &shown,
            &delivery.event_id,
            &outcome,
        )
        .await
    }
}

/// Stand-in used only to label log lines for a delivery whose endpoint no
/// longer exists.
fn placeholder_endpoint(delivery: &WebhookDelivery) -> WebhookEndpoint {
    WebhookEndpoint {
        id: delivery.webhook_endpoint_id.clone(),
        name: String::new(),
        url: String::new(),
        secret: String::new(),
        enabled: false,
        mode: WebhookMode::Batched,
        security_mode: super::models::WebhookSecurityMode::SignOnly,
        source: WebhookSource::Database,
        tenant_id: None,
        scoping: Default::default(),
        created_at: delivery.created_at,
        updated_at: delivery.updated_at,
    }
}

/// Parse `CHALK_WEBHOOK_BACKOFF_SECS` into a vec of seconds, falling back
/// to the production default if the env var is unset, empty, or malformed.
fn backoff_from_env() -> Vec<i64> {
    let Ok(raw) = std::env::var(BACKOFF_OVERRIDE_ENV) else {
        return DEFAULT_BACKOFF_SECONDS.to_vec();
    };
    parse_backoff(&raw).unwrap_or_else(|| {
        tracing::warn!(
            env = BACKOFF_OVERRIDE_ENV,
            value = %raw,
            "ignoring malformed webhook backoff override; using default schedule",
        );
        DEFAULT_BACKOFF_SECONDS.to_vec()
    })
}

/// A comma-separated list of non-negative seconds, or `None`.
fn parse_backoff(raw: &str) -> Option<Vec<i64>> {
    let parsed: std::result::Result<Vec<i64>, _> =
        raw.split(',').map(|s| s.trim().parse::<i64>()).collect();
    parsed
        .ok()
        .filter(|v| !v.is_empty() && v.iter().all(|n| *n >= 0))
}

impl Default for WebhookDeliveryEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// Load all webhook endpoints from both TOML config and the database.
///
/// The config is the source of truth for TOML endpoints: each block is
/// upserted (source `toml`), and a TOML-sourced row whose block has been
/// removed from `chalk.toml` is deleted. Without that, removing a block —
/// say, when a vendor contract ends — left the row in place and the vendor
/// kept receiving roster data, and the console refuses to delete TOML rows.
/// A block whose scoping is invalid is skipped (never widened to "all").
pub async fn load_all_endpoints(
    config_endpoints: &[WebhookConfig],
    repo: &(dyn ChalkRepository + Send + Sync),
) -> Result<Vec<WebhookEndpoint>> {
    let mut configured = std::collections::BTreeSet::new();
    for wc in config_endpoints {
        let id = wc.endpoint_id();
        configured.insert(id.clone());
        let scoping = match wc.scoping() {
            Ok(s) => s,
            Err(e) => {
                error!(webhook = %wc.name, error = %e, "skipping webhook with invalid scoping");
                continue;
            }
        };
        let now = Utc::now();
        let endpoint = WebhookEndpoint {
            id,
            name: wc.name.clone(),
            url: wc.url.clone(),
            secret: wc.secret.clone(),
            enabled: wc.enabled,
            mode: wc.mode.clone(),
            security_mode: wc.security.clone(),
            source: WebhookSource::Toml,
            tenant_id: None,
            scoping,
            created_at: now,
            updated_at: now,
        };
        repo.upsert_webhook_endpoint(&endpoint).await?;
    }
    for stale in repo
        .list_webhook_endpoints_by_source(WebhookSource::Toml.as_str())
        .await?
        .into_iter()
        .filter(|ep| !configured.contains(&ep.id))
    {
        info!(webhook_id = %stale.id, "removing webhook no longer in chalk.toml");
        repo.delete_webhook_endpoint(&stale.id).await?;
    }

    repo.list_webhook_endpoints().await
}

/// Compute the next retry time after `attempt` attempts have been made,
/// using the default production backoff schedule.
pub fn next_retry_at(attempt: i32) -> chrono::DateTime<Utc> {
    Utc::now()
        + Duration::seconds(retry_delay_secs(
            &DEFAULT_BACKOFF_SECONDS,
            attempt.saturating_add(1),
        ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chalk_db::db::sqlite::SqliteRepository;
    use chalk_db::db::DatabasePool;
    use chalk_model::repository::{WebhookDeliveryRepository, WebhookEndpointRepository};
    use chalk_model::webhooks::models::{
        ChangeAction, EntityChange, EntityType, WebhookMode, WebhookScoping, WebhookSecurityMode,
        WebhookSource,
    };
    use wiremock::matchers::{header, header_exists, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn setup() -> (SqliteRepository, MockServer) {
        let pool = DatabasePool::new_sqlite_memory().await.unwrap();
        let repo = match pool {
            DatabasePool::Sqlite(p) => SqliteRepository::new(p),

            DatabasePool::Postgres(_) => unreachable!("test setup uses sqlite memory"),
        };
        let mock_server = MockServer::start().await;
        (repo, mock_server)
    }

    fn sample_endpoint(url: &str) -> WebhookEndpoint {
        WebhookEndpoint {
            id: "wh-test".to_string(),
            name: "Test".to_string(),
            url: url.to_string(),
            secret: "test-secret".to_string(),
            enabled: true,
            mode: WebhookMode::Batched,
            security_mode: WebhookSecurityMode::SignOnly,
            source: WebhookSource::Database,
            tenant_id: None,
            scoping: WebhookScoping::default(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn sample_event() -> WebhookEvent {
        WebhookEvent {
            webhook_id: "wh-test".to_string(),
            event_id: "evt-001".to_string(),
            event_type: "sync.changes".to_string(),
            timestamp: Utc::now(),
            tenant_id: None,
            sync_run_id: 1,
            data: WebhookEventData::Batch {
                changes: vec![EntityChange {
                    entity_type: EntityType::User,
                    action: ChangeAction::Created,
                    sourced_id: "user-1".to_string(),
                    entity: serde_json::json!({"givenName": "Alice"}),
                }],
            },
        }
    }

    fn sample_changeset() -> SyncChangeset {
        SyncChangeset {
            changes: vec![EntityChange {
                entity_type: EntityType::User,
                action: ChangeAction::Created,
                sourced_id: "user-1".to_string(),
                entity: serde_json::json!({"givenName": "Alice", "role": "student"}),
            }],
            sync_run_id: 1,
        }
    }

    #[tokio::test]
    async fn successful_delivery_records_success() {
        let (repo, mock_server) = setup().await;
        let endpoint = sample_endpoint(&format!("{}/webhook", mock_server.uri()));
        repo.upsert_webhook_endpoint(&endpoint).await.unwrap();

        Mock::given(method("POST"))
            .and(path("/webhook"))
            .respond_with(ResponseTemplate::new(200).set_body_string("OK"))
            .mount(&mock_server)
            .await;

        let engine = WebhookDeliveryEngine::new();
        engine
            .deliver(&endpoint, &sample_event(), &repo)
            .await
            .unwrap();

        let deliveries = repo
            .list_deliveries_by_webhook("wh-test", 10)
            .await
            .unwrap();
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].status, DeliveryStatus::Delivered);
        assert_eq!(deliveries[0].http_status, Some(200));
    }

    #[tokio::test]
    async fn server_error_schedules_retry() {
        let (repo, mock_server) = setup().await;
        let endpoint = sample_endpoint(&format!("{}/webhook", mock_server.uri()));
        repo.upsert_webhook_endpoint(&endpoint).await.unwrap();

        Mock::given(method("POST"))
            .and(path("/webhook"))
            .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
            .mount(&mock_server)
            .await;

        let engine = WebhookDeliveryEngine::new();
        engine
            .deliver(&endpoint, &sample_event(), &repo)
            .await
            .unwrap();

        let deliveries = repo
            .list_deliveries_by_webhook("wh-test", 10)
            .await
            .unwrap();
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].status, DeliveryStatus::Retrying);
        assert_eq!(deliveries[0].http_status, Some(500));
    }

    #[tokio::test]
    async fn client_error_marks_permanent_failure() {
        let (repo, mock_server) = setup().await;
        let endpoint = sample_endpoint(&format!("{}/webhook", mock_server.uri()));
        repo.upsert_webhook_endpoint(&endpoint).await.unwrap();

        Mock::given(method("POST"))
            .and(path("/webhook"))
            .respond_with(ResponseTemplate::new(400).set_body_string("Bad Request"))
            .mount(&mock_server)
            .await;

        let engine = WebhookDeliveryEngine::new();
        engine
            .deliver(&endpoint, &sample_event(), &repo)
            .await
            .unwrap();

        let deliveries = repo
            .list_deliveries_by_webhook("wh-test", 10)
            .await
            .unwrap();
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].status, DeliveryStatus::Failed);
        assert_eq!(deliveries[0].http_status, Some(400));
    }

    #[tokio::test]
    async fn sign_only_sends_correct_headers() {
        let (repo, mock_server) = setup().await;
        let endpoint = sample_endpoint(&format!("{}/webhook", mock_server.uri()));
        repo.upsert_webhook_endpoint(&endpoint).await.unwrap();

        Mock::given(method("POST"))
            .and(path("/webhook"))
            .and(header("X-Chalk-Security-Mode", "sign_only"))
            .and(header("X-Chalk-Event-Id", "evt-001"))
            .and(header("X-Chalk-Webhook-Id", "wh-test"))
            .and(header("Content-Type", "application/json"))
            .and(header_exists("X-Chalk-Signature"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&mock_server)
            .await;

        let engine = WebhookDeliveryEngine::new();
        engine
            .deliver(&endpoint, &sample_event(), &repo)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn encrypted_mode_sends_encrypted_body() {
        let (repo, mock_server) = setup().await;
        let mut endpoint = sample_endpoint(&format!("{}/webhook", mock_server.uri()));
        endpoint.security_mode = WebhookSecurityMode::Encrypted;
        repo.upsert_webhook_endpoint(&endpoint).await.unwrap();

        Mock::given(method("POST"))
            .and(path("/webhook"))
            .and(header("X-Chalk-Security-Mode", "encrypted"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&mock_server)
            .await;

        let engine = WebhookDeliveryEngine::new();
        engine
            .deliver(&endpoint, &sample_event(), &repo)
            .await
            .unwrap();

        let deliveries = repo
            .list_deliveries_by_webhook("wh-test", 10)
            .await
            .unwrap();
        assert_eq!(deliveries[0].status, DeliveryStatus::Delivered);
    }

    #[tokio::test]
    async fn deliver_all_batched_mode() {
        let (repo, mock_server) = setup().await;
        let endpoint = sample_endpoint(&format!("{}/webhook", mock_server.uri()));
        repo.upsert_webhook_endpoint(&endpoint).await.unwrap();

        Mock::given(method("POST"))
            .and(path("/webhook"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&mock_server)
            .await;

        let engine = WebhookDeliveryEngine::new();
        engine
            .deliver_all(&[endpoint], &sample_changeset(), &repo)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn deliver_all_per_entity_mode() {
        let (repo, mock_server) = setup().await;
        let mut endpoint = sample_endpoint(&format!("{}/webhook", mock_server.uri()));
        endpoint.mode = WebhookMode::PerEntity;
        repo.upsert_webhook_endpoint(&endpoint).await.unwrap();

        let changeset = SyncChangeset {
            changes: vec![
                EntityChange {
                    entity_type: EntityType::User,
                    action: ChangeAction::Created,
                    sourced_id: "user-1".to_string(),
                    entity: serde_json::json!({"givenName": "Alice"}),
                },
                EntityChange {
                    entity_type: EntityType::User,
                    action: ChangeAction::Updated,
                    sourced_id: "user-2".to_string(),
                    entity: serde_json::json!({"givenName": "Bob"}),
                },
            ],
            sync_run_id: 1,
        };

        Mock::given(method("POST"))
            .and(path("/webhook"))
            .respond_with(ResponseTemplate::new(200))
            .expect(2) // one per entity
            .mount(&mock_server)
            .await;

        let engine = WebhookDeliveryEngine::new();
        engine
            .deliver_all(&[endpoint], &changeset, &repo)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn deliver_all_skips_disabled_endpoints() {
        let (repo, mock_server) = setup().await;
        let mut endpoint = sample_endpoint(&format!("{}/webhook", mock_server.uri()));
        endpoint.enabled = false;
        repo.upsert_webhook_endpoint(&endpoint).await.unwrap();

        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock_server)
            .await;

        let engine = WebhookDeliveryEngine::new();
        engine
            .deliver_all(&[endpoint], &sample_changeset(), &repo)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn deliver_all_skips_empty_after_scoping() {
        let (repo, mock_server) = setup().await;
        let mut endpoint = sample_endpoint(&format!("{}/webhook", mock_server.uri()));
        endpoint.scoping = WebhookScoping {
            entity_types: vec![EntityType::Org], // won't match User changes
            ..WebhookScoping::default()
        };
        repo.upsert_webhook_endpoint(&endpoint).await.unwrap();

        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock_server)
            .await;

        let engine = WebhookDeliveryEngine::new();
        engine
            .deliver_all(&[endpoint], &sample_changeset(), &repo)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn process_pending_retries_succeeds() {
        let (repo, mock_server) = setup().await;
        let endpoint = sample_endpoint(&format!("{}/webhook", mock_server.uri()));
        repo.upsert_webhook_endpoint(&endpoint).await.unwrap();

        // Create a pending delivery
        let delivery = WebhookDelivery {
            id: 0,
            webhook_endpoint_id: "wh-test".to_string(),
            event_id: "evt-retry".to_string(),
            sync_run_id: 1,
            status: DeliveryStatus::Pending,
            http_status: None,
            response_body: None,
            attempt_count: 0,
            next_retry_at: None,
            payload: Some(serde_json::to_string(&sample_event()).unwrap()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        repo.create_webhook_delivery(&delivery).await.unwrap();

        Mock::given(method("POST"))
            .and(path("/webhook"))
            .respond_with(ResponseTemplate::new(200).set_body_string("OK"))
            .mount(&mock_server)
            .await;

        let engine = WebhookDeliveryEngine::new();
        engine.process_pending_retries(&repo).await.unwrap();

        let deliveries = repo
            .list_deliveries_by_webhook("wh-test", 10)
            .await
            .unwrap();
        assert_eq!(deliveries[0].status, DeliveryStatus::Delivered);
    }

    #[tokio::test]
    async fn load_all_endpoints_merges_toml_and_db() {
        let (repo, _mock_server) = setup().await;

        // Add a DB endpoint directly
        let db_ep = sample_endpoint("https://db-endpoint.example.com/webhook");
        repo.upsert_webhook_endpoint(&db_ep).await.unwrap();

        // Load with TOML config
        let toml_configs = vec![WebhookConfig {
            name: "TOML Hook".to_string(),
            url: "https://toml-endpoint.example.com/webhook".to_string(),
            secret: "toml-secret".to_string(),
            security: WebhookSecurityMode::SignOnly,
            mode: WebhookMode::Batched,
            enabled: true,
            entity_types: vec![],
            roles: vec![],
            excluded_fields: vec![],
            org_sourced_ids: vec![],
            scoping: None,
        }];

        let all = load_all_endpoints(&toml_configs, &repo).await.unwrap();
        assert_eq!(all.len(), 2);
    }

    #[tokio::test]
    async fn with_backoff_overrides_schedule_and_retries_succeed() {
        // Verifies the exponential-backoff machinery end-to-end with a
        // 1s/1s/1s schedule. Receiver returns 500 for the first two
        // requests (via `up_to_n_times(2)` priority-1 mock) then 200
        // afterwards (lower-priority catch-all mock).
        let (repo, mock_server) = setup().await;
        let endpoint = sample_endpoint(&format!("{}/webhook", mock_server.uri()));
        repo.upsert_webhook_endpoint(&endpoint).await.unwrap();

        Mock::given(method("POST"))
            .and(path("/webhook"))
            .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
            .up_to_n_times(2)
            .with_priority(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/webhook"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .with_priority(2)
            .mount(&mock_server)
            .await;

        let engine = WebhookDeliveryEngine::new().with_backoff(vec![1, 1, 1]);
        assert_eq!(engine.backoff(), &[1, 1, 1]);

        // Initial deliver: should fail with 500, schedule retry ~1s out.
        engine
            .deliver(&endpoint, &sample_event(), &repo)
            .await
            .unwrap();

        let after_first = repo
            .list_deliveries_by_webhook("wh-test", 10)
            .await
            .unwrap();
        assert_eq!(after_first.len(), 1);
        assert_eq!(after_first[0].status, DeliveryStatus::Retrying);
        assert_eq!(after_first[0].attempt_count, 1);
        assert!(after_first[0].next_retry_at.is_some());

        // Drive retries until done or until a small attempt cap. Each
        // tick sleeps just past the 1-sec next_retry_at gate so the
        // delivery is eligible for re-dispatch.
        for _ in 0..6 {
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
            engine.process_pending_retries(&repo).await.unwrap();
            let cur = repo
                .list_deliveries_by_webhook("wh-test", 10)
                .await
                .unwrap();
            if cur[0].status == DeliveryStatus::Delivered {
                break;
            }
        }

        let final_state = repo
            .list_deliveries_by_webhook("wh-test", 10)
            .await
            .unwrap();
        assert_eq!(final_state.len(), 1);
        assert_eq!(final_state[0].status, DeliveryStatus::Delivered);
        // Initial deliver counts as 1; one retry failure = 2; success = 3.
        assert!(
            final_state[0].attempt_count >= 3,
            "expected at least 3 attempts, got {}",
            final_state[0].attempt_count
        );
    }

    #[test]
    fn with_backoff_rejects_empty_schedule() {
        let engine = WebhookDeliveryEngine::new().with_backoff(vec![]);
        assert_eq!(engine.backoff(), DEFAULT_BACKOFF_SECONDS.as_slice());
    }

    #[test]
    fn next_retry_at_uses_backoff() {
        let before = Utc::now();
        let retry = next_retry_at(0);
        assert!(retry >= before + Duration::seconds(59));
        assert!(retry <= before + Duration::seconds(61));

        let retry2 = next_retry_at(1);
        assert!(retry2 >= before + Duration::seconds(299));

        // Clamps at the last entry of the schedule.
        let retry_max = next_retry_at(100);
        assert!(retry_max >= before + Duration::seconds(7199));
        assert!(retry_max <= before + Duration::seconds(7201));
    }

    // ---- Regression tests for the outbox / retry protocol ----------------

    /// A due delivery row carrying `sample_event()`, already `attempts` in.
    async fn due_delivery(repo: &SqliteRepository, attempts: i32) -> i64 {
        let delivery = WebhookDelivery {
            id: 0,
            webhook_endpoint_id: "wh-test".to_string(),
            event_id: "evt-001".to_string(),
            sync_run_id: 1,
            status: if attempts == 0 {
                DeliveryStatus::Pending
            } else {
                DeliveryStatus::Retrying
            },
            http_status: None,
            response_body: None,
            attempt_count: attempts,
            next_retry_at: Some(Utc::now() - Duration::seconds(5)),
            payload: Some(serde_json::to_string(&sample_event()).unwrap()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        repo.create_webhook_delivery(&delivery).await.unwrap()
    }

    async fn only_delivery(repo: &SqliteRepository) -> WebhookDelivery {
        let mut all = repo
            .list_deliveries_by_webhook("wh-test", 10)
            .await
            .unwrap();
        assert_eq!(all.len(), 1, "expected exactly one delivery row");
        all.remove(0)
    }

    #[test]
    fn conforms_to_tla_webhook_delivery() {
        let spec = chalk_formal::Spec::load("WebhookDelivery");
        spec.assert_strings("Statuses", DeliveryStatus::ALL.iter().map(|s| s.as_str()));
        spec.assert_predicate(
            "Terminal",
            DeliveryStatus::ALL,
            |s| s.as_str(),
            |s| s.is_terminal(),
        );
        spec.assert_relation(
            "Transitions",
            DeliveryStatus::ALL,
            |s| s.as_str(),
            |a, b| a.can_transition_to(b),
        );
        spec.assert_int("MaxAttempts", MAX_ATTEMPTS);
        spec.assert_strings("Classes", AttemptClass::ALL.iter().map(|c| c.as_str()));
        for attempt in 1..MAX_ATTEMPTS {
            spec.assert_mapping(
                "AfterAttempt",
                AttemptClass::ALL,
                |c| c.as_str(),
                |c| status_after_attempt(*c, attempt).as_str(),
            );
        }
        spec.assert_mapping(
            "AfterLastAttempt",
            AttemptClass::ALL,
            |c| c.as_str(),
            |c| status_after_attempt(*c, MAX_ATTEMPTS).as_str(),
        );
        spec.assert_value(
            "BackoffSeconds",
            chalk_formal::Value::Tuple(
                DEFAULT_BACKOFF_SECONDS
                    .iter()
                    .map(|s| chalk_formal::Value::Int(*s))
                    .collect(),
            ),
        );
        // One wait between each pair of attempts, no more and no fewer.
        assert_eq!(DEFAULT_BACKOFF_SECONDS.len() as i32, MAX_ATTEMPTS - 1);
    }

    #[test]
    fn attempt_classes_follow_the_documented_status_codes() {
        assert_eq!(AttemptClass::of(Some(200)), AttemptClass::Success);
        assert_eq!(AttemptClass::of(Some(299)), AttemptClass::Success);
        assert_eq!(AttemptClass::of(Some(400)), AttemptClass::Permanent);
        assert_eq!(AttemptClass::of(Some(499)), AttemptClass::Permanent);
        assert_eq!(AttemptClass::of(Some(500)), AttemptClass::Transient);
        assert_eq!(AttemptClass::of(Some(302)), AttemptClass::Transient);
        assert_eq!(AttemptClass::of(None), AttemptClass::Transient);
    }

    #[test]
    fn retry_delays_walk_the_schedule_and_clamp() {
        let s = [10, 20, 30];
        assert_eq!(retry_delay_secs(&s, 1), 10);
        assert_eq!(retry_delay_secs(&s, 2), 20);
        assert_eq!(retry_delay_secs(&s, 3), 30);
        assert_eq!(retry_delay_secs(&s, 9), 30);
        assert_eq!(retry_delay_secs(&s, 0), 10);
        assert_eq!(retry_delay_secs(&s, -4), 10);
        assert_eq!(retry_delay_secs(&[], 1), DEFAULT_BACKOFF_SECONDS[0]);
    }

    #[test]
    fn backoff_overrides_are_parsed_strictly() {
        assert_eq!(parse_backoff("1, 2,4"), Some(vec![1, 2, 4]));
        assert_eq!(parse_backoff(""), None);
        assert_eq!(parse_backoff("1,x"), None);
        assert_eq!(parse_backoff("-1"), None);
        let engine = WebhookDeliveryEngine::new().with_backoff(vec![5, -1]);
        assert_ne!(engine.backoff(), &[5, -1], "a negative wait is refused");
    }

    #[test]
    fn the_worker_polls_about_as_often_as_the_shortest_wait() {
        let poll = |b: Vec<i64>| WebhookDeliveryEngine::new().with_backoff(b).poll_interval();
        assert_eq!(poll(vec![1, 1, 1]).as_secs(), 1);
        assert_eq!(poll(vec![0]).as_secs(), 1, "never a busy loop");
        assert_eq!(poll(vec![60, 300]).as_secs(), 30, "never slower than 30s");
        assert_eq!(poll(vec![12, 300]).as_secs(), 12);
    }

    #[test]
    fn per_entity_event_types_follow_the_documented_pattern() {
        let change = EntityChange {
            entity_type: EntityType::AcademicSession,
            action: ChangeAction::Deleted,
            sourced_id: "t1".into(),
            entity: serde_json::json!({}),
        };
        assert_eq!(entity_event_type(&change), "academic_session.deleted");
        assert_eq!(BATCH_EVENT_TYPE, "sync.completed");
    }

    #[test]
    fn stored_response_bodies_are_bounded() {
        let long = "é".repeat(MAX_STORED_RESPONSE_CHARS + 10);
        assert_eq!(
            truncate_response(long).chars().count(),
            MAX_STORED_RESPONSE_CHARS
        );
        assert_eq!(truncate_response("ok".into()), "ok");
    }

    /// Retries used to send `{"retry": true, "event_id": …}` — not the
    /// documented envelope — so the data in a failed first attempt never
    /// reached the receiver, while the row ended up "delivered".
    #[tokio::test]
    async fn a_retry_redelivers_the_original_event() {
        let (repo, server) = setup().await;
        let endpoint = sample_endpoint(&format!("{}/webhook", server.uri()));
        repo.upsert_webhook_endpoint(&endpoint).await.unwrap();
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .with_priority(2)
            .mount(&server)
            .await;

        let engine = WebhookDeliveryEngine::new().with_backoff(vec![0]);
        engine
            .deliver(&endpoint, &sample_event(), &repo)
            .await
            .unwrap();
        assert_eq!(only_delivery(&repo).await.status, DeliveryStatus::Retrying);
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        engine.process_pending_retries(&repo).await.unwrap();

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        let (first, retry) = (&requests[0], &requests[1]);
        assert_eq!(
            first.body, retry.body,
            "the retry must carry the same event"
        );
        let event: WebhookEvent = serde_json::from_slice(&retry.body).unwrap();
        assert_eq!(event, sample_event_with_timestamp(event.timestamp));
        let header = |name: &str| {
            retry
                .headers
                .get(name)
                .map(|v| v.to_str().unwrap().to_string())
        };
        assert!(super::super::crypto::verify_signature(
            "test-secret",
            &retry.body,
            &header("X-Chalk-Signature").unwrap()
        ));
        assert_eq!(header("X-Chalk-Retry-Attempt").as_deref(), Some("2"));
        assert!(header("X-Chalk-Timestamp").is_some());
        assert_eq!(
            header("X-Chalk-Security-Mode").as_deref(),
            Some("sign_only")
        );
        assert!(first.headers.get("X-Chalk-Retry-Attempt").is_none());

        let row = only_delivery(&repo).await;
        assert_eq!(row.status, DeliveryStatus::Delivered);
        assert_eq!(row.attempt_count, 2);
        assert_eq!(row.next_retry_at, None);
    }

    fn sample_event_with_timestamp(ts: chrono::DateTime<Utc>) -> WebhookEvent {
        WebhookEvent {
            timestamp: ts,
            ..sample_event()
        }
    }

    /// The retry ping was always signed plaintext, so a receiver expecting
    /// the encrypted envelope could never accept a retry.
    #[tokio::test]
    async fn a_retry_to_an_encrypted_endpoint_is_encrypted() {
        let (repo, server) = setup().await;
        let mut endpoint = sample_endpoint(&format!("{}/webhook", server.uri()));
        endpoint.security_mode = super::super::models::WebhookSecurityMode::Encrypted;
        repo.upsert_webhook_endpoint(&endpoint).await.unwrap();
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        due_delivery(&repo, 1).await;

        WebhookDeliveryEngine::new()
            .process_pending_retries(&repo)
            .await
            .unwrap();

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].headers.get("X-Chalk-Signature").is_none());
        let sealed: super::super::models::EncryptedPayload =
            serde_json::from_slice(&requests[0].body).unwrap();
        let plain = super::super::crypto::decrypt_payload("test-secret", &sealed).unwrap();
        let event: WebhookEvent = serde_json::from_slice(&plain).unwrap();
        assert_eq!(event.event_id, "evt-001");
    }

    /// The fifth failure used to leave the row `retrying` for a 12-hour wait
    /// after which it was failed without another attempt.
    #[tokio::test]
    async fn the_last_allowed_attempt_failing_fails_the_delivery_at_once() {
        let (repo, server) = setup().await;
        let endpoint = sample_endpoint(&format!("{}/webhook", server.uri()));
        repo.upsert_webhook_endpoint(&endpoint).await.unwrap();
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount(&server)
            .await;
        due_delivery(&repo, MAX_ATTEMPTS - 1).await;

        WebhookDeliveryEngine::new()
            .process_pending_retries(&repo)
            .await
            .unwrap();

        let row = only_delivery(&repo).await;
        assert_eq!(row.status, DeliveryStatus::Failed);
        assert_eq!(row.attempt_count, MAX_ATTEMPTS);
        assert_eq!(row.next_retry_at, None);
    }

    #[tokio::test]
    async fn retries_never_go_to_a_disabled_endpoint() {
        let (repo, server) = setup().await;
        let mut endpoint = sample_endpoint(&format!("{}/webhook", server.uri()));
        endpoint.enabled = false;
        repo.upsert_webhook_endpoint(&endpoint).await.unwrap();
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        due_delivery(&repo, 1).await;

        WebhookDeliveryEngine::new()
            .process_pending_retries(&repo)
            .await
            .unwrap();

        let row = only_delivery(&repo).await;
        assert_eq!(row.status, DeliveryStatus::Failed);
        assert_eq!(row.response_body.as_deref(), Some("endpoint disabled"));
        assert_eq!(
            row.attempt_count, 1,
            "no attempt was made, so none is counted"
        );
    }

    #[tokio::test]
    async fn a_row_without_a_stored_payload_is_failed_not_pinged() {
        let (repo, server) = setup().await;
        let endpoint = sample_endpoint(&format!("{}/webhook", server.uri()));
        repo.upsert_webhook_endpoint(&endpoint).await.unwrap();
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let id = due_delivery(&repo, 1).await;
        sqlx::query("UPDATE webhook_deliveries SET payload = NULL WHERE id = ?1")
            .bind(id)
            .execute(repo.pool())
            .await
            .unwrap();

        WebhookDeliveryEngine::new()
            .process_pending_retries(&repo)
            .await
            .unwrap();
        assert_eq!(only_delivery(&repo).await.status, DeliveryStatus::Failed);
    }

    /// Two workers (`chalk serve` and `chalk webhook retry-pending`) used to
    /// be able to overwrite each other: a slow worker's 5xx turned a
    /// delivered row back into `retrying` and it was sent again.
    #[tokio::test]
    async fn a_recorded_outcome_is_never_overwritten() {
        let (repo, _server) = setup().await;
        repo.upsert_webhook_endpoint(&sample_endpoint("http://127.0.0.1:1/x"))
            .await
            .unwrap();
        let id = due_delivery(&repo, 1).await;
        let delivered = DeliveryOutcome {
            status: DeliveryStatus::Delivered,
            http_status: Some(200),
            response_body: None,
            next_retry_at: None,
            attempted: true,
        };
        assert!(repo
            .record_delivery_outcome(id, 1, &delivered)
            .await
            .unwrap());

        let stale = DeliveryOutcome {
            status: DeliveryStatus::Retrying,
            http_status: Some(503),
            response_body: None,
            next_retry_at: Some(Utc::now()),
            attempted: true,
        };
        assert!(!repo.record_delivery_outcome(id, 1, &stale).await.unwrap());
        repo.update_delivery_status(id, DeliveryStatus::Failed, Some(500), None)
            .await
            .unwrap();

        let row = only_delivery(&repo).await;
        assert_eq!(row.status, DeliveryStatus::Delivered);
        assert_eq!(row.attempt_count, 2);
    }

    #[tokio::test]
    async fn only_one_worker_can_claim_an_attempt() {
        let (repo, _server) = setup().await;
        repo.upsert_webhook_endpoint(&sample_endpoint("http://127.0.0.1:1/x"))
            .await
            .unwrap();
        let id = due_delivery(&repo, 1).await;
        let lease = Utc::now() + Duration::seconds(60);
        assert!(repo.claim_delivery_attempt(id, 1, lease).await.unwrap());
        assert!(
            !repo.claim_delivery_attempt(id, 1, lease).await.unwrap(),
            "a leased row is not due"
        );
        assert!(
            repo.list_pending_retries(10).await.unwrap().is_empty(),
            "a claimed row is not listed as due"
        );
    }

    #[tokio::test]
    async fn a_stale_claim_on_an_advanced_row_is_refused() {
        let (repo, _server) = setup().await;
        repo.upsert_webhook_endpoint(&sample_endpoint("http://127.0.0.1:1/x"))
            .await
            .unwrap();
        let id = due_delivery(&repo, 2).await;
        let lease = Utc::now() + Duration::seconds(60);
        assert!(!repo.claim_delivery_attempt(id, 1, lease).await.unwrap());
    }

    /// The row is written before the request: if the process dies after
    /// that, the retry worker finishes the delivery once the lease lapses.
    #[tokio::test]
    async fn deliver_writes_the_row_leased_before_sending() {
        let (repo, _server) = setup().await;
        // Nothing listens here, so the attempt fails as a network error.
        let endpoint = sample_endpoint("http://127.0.0.1:1/webhook");
        repo.upsert_webhook_endpoint(&endpoint).await.unwrap();
        let engine = WebhookDeliveryEngine::new().with_backoff(vec![60]);
        engine
            .deliver(&endpoint, &sample_event(), &repo)
            .await
            .unwrap();

        let row = only_delivery(&repo).await;
        assert_eq!(row.status, DeliveryStatus::Retrying);
        assert_eq!(row.attempt_count, 1);
        assert!(row.payload.is_some());
        assert!(row.next_retry_at.unwrap() > Utc::now() + Duration::seconds(30));
        assert!(row.response_body.unwrap().starts_with("request failed"));
    }

    #[tokio::test]
    async fn deliver_all_uses_documented_event_types() {
        let (repo, server) = setup().await;
        let mut endpoint = sample_endpoint(&format!("{}/webhook", server.uri()));
        repo.upsert_webhook_endpoint(&endpoint).await.unwrap();
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let engine = WebhookDeliveryEngine::new();
        engine
            .deliver_all(&[endpoint.clone()], &sample_changeset(), &repo)
            .await
            .unwrap();
        endpoint.mode = WebhookMode::PerEntity;
        engine
            .deliver_all(&[endpoint], &sample_changeset(), &repo)
            .await
            .unwrap();

        let types: Vec<String> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| {
                serde_json::from_slice::<WebhookEvent>(&r.body)
                    .unwrap()
                    .event_type
            })
            .collect();
        assert_eq!(types, vec!["sync.completed", "user.created"]);
    }

    fn toml_hook(name: &str) -> WebhookConfig {
        WebhookConfig {
            name: name.to_string(),
            url: "https://hook.example.com/in".to_string(),
            secret: "toml-secret".to_string(),
            security: WebhookSecurityMode::SignOnly,
            mode: WebhookMode::Batched,
            enabled: true,
            entity_types: vec![],
            roles: vec![],
            excluded_fields: vec![],
            org_sourced_ids: vec![],
            scoping: None,
        }
    }

    /// Removing a `[[webhooks]]` block used to leave its row in place, and
    /// the endpoint kept receiving roster data — while the console refuses
    /// to delete TOML-managed endpoints.
    #[tokio::test]
    async fn load_all_endpoints_removes_webhooks_dropped_from_the_config() {
        let (repo, _server) = setup().await;
        let db_ep = sample_endpoint("https://db.example.com/hook");
        repo.upsert_webhook_endpoint(&db_ep).await.unwrap();

        let both = [toml_hook("Vendor A"), toml_hook("Vendor B")];
        assert_eq!(load_all_endpoints(&both, &repo).await.unwrap().len(), 3);

        let ids: Vec<String> = load_all_endpoints(&both[..1], &repo)
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert!(ids.contains(&"toml-vendor-a".to_string()));
        assert!(!ids.contains(&"toml-vendor-b".to_string()));
        assert!(
            ids.contains(&"wh-test".to_string()),
            "console endpoints are untouched"
        );
    }

    #[tokio::test]
    async fn load_all_endpoints_never_widens_an_invalid_scoping() {
        let (repo, _server) = setup().await;
        let mut hook = toml_hook("Typo");
        hook.entity_types = vec!["users".to_string()];
        let loaded = load_all_endpoints(&[hook], &repo).await.unwrap();
        assert!(
            loaded.is_empty(),
            "an unknown entity type must not become 'all types'"
        );
    }
}
