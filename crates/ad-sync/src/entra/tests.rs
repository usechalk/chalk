//! Entra provisioning tests against a mocked Graph API and a real
//! sqlite-memory repository. The discipline under test is the AD sync's:
//! a run row around every sync, hash-gated deltas, adoption before creation,
//! departures disabled once, and a secret that never reaches an error.

use super::*;

use chalk_core::db::repository::{
    EntraSyncRunRepository, EntraSyncStateRepository, UserRepository,
};
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::models::common::RoleType;
use chrono::TimeZone;
use wiremock::matchers::{body_string_contains, method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn repo() -> Arc<SqliteRepository> {
    match DatabasePool::new_sqlite_memory().await.unwrap() {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
        DatabasePool::Postgres(_) => unreachable!("tests use sqlite memory"),
    }
}

fn config(server: &MockServer) -> EntraConfig {
    EntraConfig {
        enabled: true,
        tenant_id: "t-1".into(),
        client_id: "app-1".into(),
        client_secret: "app-secret".into(),
        domain: "district.org".into(),
        base_url: Some(server.uri()),
    }
}

fn roster_user(sourced_id: &str, username: &str, given: &str, family: &str) -> User {
    User {
        sourced_id: sourced_id.into(),
        status: Status::Active,
        date_last_modified: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        metadata: None,
        username: username.into(),
        user_ids: vec![],
        enabled_user: true,
        given_name: given.into(),
        family_name: family.into(),
        middle_name: None,
        role: RoleType::Student,
        identifier: None,
        email: Some(format!("{username}@district.org")),
        sms: None,
        phone: None,
        agents: vec![],
        orgs: vec![],
        grades: vec![],
    }
}

async fn mount_token(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/t-1/oauth2/v2.0/token"))
        .and(body_string_contains("client_credentials"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "graph-token", "expires_in": 3599
        })))
        .mount(server)
        .await;
}

fn engine(repo: &Arc<SqliteRepository>, server: &MockServer) -> EntraSyncEngine<SqliteRepository> {
    let cfg = config(server);
    EntraSyncEngine::new(repo.clone(), GraphClient::new(cfg.clone()), cfg)
}

/// First contact: an unknown roster user with no existing Graph account is
/// created, state lands with the object id, and the run row records it.
#[tokio::test]
async fn a_first_sync_creates_and_records_state() {
    let repo = repo().await;
    repo.upsert_user(&roster_user("u-1", "Maya.Chen", "Maya", "Chen"))
        .await
        .unwrap();
    let server = MockServer::start().await;
    mount_token(&server).await;
    Mock::given(method("GET"))
        .and(path("/v1.0/users/maya.chen@district.org"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1.0/users"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "id": "obj-1", "accountEnabled": true
        })))
        .mount(&server)
        .await;

    let summary = engine(&repo, &server).run_sync(false).await.unwrap();
    assert_eq!(summary.users_created, 1);
    assert_eq!(summary.errors, 0);

    let state = repo.get_entra_sync_state("u-1").await.unwrap().unwrap();
    assert_eq!(state.entra_object_id, "obj-1");
    assert_eq!(state.upn, "maya.chen@district.org", "UPN is lowercased");
    assert_eq!(state.sync_status, EntraSyncStatus::Synced);

    let run = repo.get_latest_entra_sync_run().await.unwrap().unwrap();
    assert_eq!(run.status, EntraRunStatus::Completed);
    assert_eq!(run.users_created, 1);

    // The create body carried the essentials.
    let create = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.method == wiremock::http::Method::POST && r.url.path() == "/v1.0/users")
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&create.body).unwrap();
    assert_eq!(body["userPrincipalName"], "maya.chen@district.org");
    assert_eq!(body["accountEnabled"], true);
    assert_eq!(
        body["passwordProfile"]["forceChangePasswordNextSignIn"],
        true
    );
}

/// An account that already exists under the UPN is adopted and updated in
/// place — never a colliding create.
#[tokio::test]
async fn a_preexisting_account_is_adopted_not_duplicated() {
    let repo = repo().await;
    repo.upsert_user(&roster_user("u-1", "maya.chen", "Maya", "Chen"))
        .await
        .unwrap();
    let server = MockServer::start().await;
    mount_token(&server).await;
    Mock::given(method("GET"))
        .and(path("/v1.0/users/maya.chen@district.org"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "obj-existing", "accountEnabled": true
        })))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/v1.0/users/obj-existing"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    let summary = engine(&repo, &server).run_sync(false).await.unwrap();
    assert_eq!(summary.users_created, 1, "adoption counts as provisioning");
    let state = repo.get_entra_sync_state("u-1").await.unwrap().unwrap();
    assert_eq!(state.entra_object_id, "obj-existing");
    assert!(
        !server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|r| r.method == wiremock::http::Method::POST && r.url.path() == "/v1.0/users"),
        "no create was attempted"
    );
}

/// The hash gate: an unchanged user is skipped without a single Graph call;
/// a renamed user is patched.
#[tokio::test]
async fn a_second_sync_skips_unchanged_and_patches_changed() {
    let repo = repo().await;
    repo.upsert_user(&roster_user("u-1", "maya.chen", "Maya", "Chen"))
        .await
        .unwrap();
    let server = MockServer::start().await;
    mount_token(&server).await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v1.0/users/maya\.chen@district\.org$"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1.0/users"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "id": "obj-1"
        })))
        .mount(&server)
        .await;
    let eng = engine(&repo, &server);
    eng.run_sync(false).await.unwrap();

    // Unchanged: skipped, and the only new request is the token.
    let before = server.received_requests().await.unwrap().len();
    let summary = eng.run_sync(false).await.unwrap();
    assert_eq!(summary.users_skipped, 1);
    assert_eq!(summary.users_updated, 0);
    let after = server.received_requests().await.unwrap().len();
    assert_eq!(after - before, 1, "only the token call");

    // Renamed: patched.
    repo.upsert_user(&roster_user("u-1", "maya.chen", "Maya", "Chen-Lopez"))
        .await
        .unwrap();
    Mock::given(method("PATCH"))
        .and(path("/v1.0/users/obj-1"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let summary = eng.run_sync(false).await.unwrap();
    assert_eq!(summary.users_updated, 1);
}

/// A departure is disabled exactly once: the PATCH flips accountEnabled off,
/// the state records Disabled, and the next run does not touch it again.
#[tokio::test]
async fn a_departed_user_is_disabled_once() {
    let repo = repo().await;
    let mut u = roster_user("u-1", "maya.chen", "Maya", "Chen");
    repo.upsert_user(&u).await.unwrap();
    let now = Utc::now();
    repo.upsert_entra_sync_state(&EntraUserState {
        user_sourced_id: "u-1".into(),
        entra_object_id: "obj-1".into(),
        upn: "maya.chen@district.org".into(),
        field_hash: compute_field_hash(&u),
        sync_status: EntraSyncStatus::Synced,
        last_synced_at: Some(now),
        created_at: now,
        updated_at: now,
    })
    .await
    .unwrap();
    // She leaves the district.
    u.status = Status::ToBeDeleted;
    repo.upsert_user(&u).await.unwrap();

    let server = MockServer::start().await;
    mount_token(&server).await;
    Mock::given(method("PATCH"))
        .and(path("/v1.0/users/obj-1"))
        .and(body_string_contains("false"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    let eng = engine(&repo, &server);
    let summary = eng.run_sync(false).await.unwrap();
    assert_eq!(summary.users_disabled, 1);
    let state = repo.get_entra_sync_state("u-1").await.unwrap().unwrap();
    assert_eq!(state.sync_status, EntraSyncStatus::Disabled);

    let before = server.received_requests().await.unwrap().len();
    let summary = eng.run_sync(false).await.unwrap();
    assert_eq!(summary.users_disabled, 0, "not disabled twice");
    let after = server.received_requests().await.unwrap().len();
    assert_eq!(after - before, 1, "only the token call");
}

/// A dry run counts the work and contacts nothing — not even the token
/// endpoint.
#[tokio::test]
async fn a_dry_run_counts_and_contacts_nothing() {
    let repo = repo().await;
    repo.upsert_user(&roster_user("u-1", "maya.chen", "Maya", "Chen"))
        .await
        .unwrap();
    let server = MockServer::start().await;

    let summary = engine(&repo, &server).run_sync(true).await.unwrap();
    assert_eq!(summary.users_created, 1, "counted");
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "nothing was sent"
    );
    assert!(
        repo.get_entra_sync_state("u-1").await.unwrap().is_none(),
        "nothing was recorded"
    );
    let run = repo.get_latest_entra_sync_run().await.unwrap().unwrap();
    assert!(run.dry_run, "except the run row, which says dry run");
}

/// A refused token fails the run without echoing the client secret, and the
/// run row records the failure.
#[tokio::test]
async fn a_refused_token_does_not_echo_the_secret() {
    let repo = repo().await;
    repo.upsert_user(&roster_user("u-1", "maya.chen", "Maya", "Chen"))
        .await
        .unwrap();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/t-1/oauth2/v2.0/token"))
        .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
            "error": "invalid_client", "error_description": "secret app-secret is wrong"
        })))
        .mount(&server)
        .await;

    let err = engine(&repo, &server).run_sync(false).await.unwrap_err();
    assert!(
        !err.to_string().contains("app-secret"),
        "no secret in errors"
    );
    let run = repo.get_latest_entra_sync_run().await.unwrap().unwrap();
    assert_eq!(run.status, EntraRunStatus::Failed);
    assert!(!run.error_details.unwrap_or_default().contains("app-secret"));
}

/// One user failing does not sink the run: the error is counted with its
/// detail, the state marks Error with an empty hash so the next run retries,
/// and the other users still provision.
#[tokio::test]
async fn a_per_user_failure_is_isolated_and_retried() {
    let repo = repo().await;
    repo.upsert_user(&roster_user("u-ok", "devon.price", "Devon", "Price"))
        .await
        .unwrap();
    repo.upsert_user(&roster_user("u-bad", "bad.upn", "Bad", "Upn"))
        .await
        .unwrap();
    let server = MockServer::start().await;
    mount_token(&server).await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v1.0/users/.*@district\.org$"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1.0/users"))
        .and(body_string_contains("devon.price"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({"id": "obj-ok"})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1.0/users"))
        .and(body_string_contains("bad.upn"))
        .respond_with(ResponseTemplate::new(400))
        .mount(&server)
        .await;

    let summary = engine(&repo, &server).run_sync(false).await.unwrap();
    assert_eq!(summary.users_created, 1, "the good one landed");
    assert_eq!(summary.errors, 1);
    assert!(summary
        .error_details
        .as_deref()
        .unwrap_or_default()
        .contains("u-bad"));

    let bad = repo.get_entra_sync_state("u-bad").await.unwrap().unwrap();
    assert_eq!(bad.sync_status, EntraSyncStatus::Error);
    assert!(bad.field_hash.is_empty(), "an empty hash forces a retry");
}

// ---------------------------------------------------------------------------
// formal/tla/EntraProvisioning.tla: conformance and the traces it found
// ---------------------------------------------------------------------------

fn requests_to(requests: &[wiremock::Request], verb: &str, p: &str) -> usize {
    requests
        .iter()
        .filter(|r| r.method.as_str() == verb && r.url.path() == p)
        .count()
}

fn seeded_state(id: &str, object_id: &str, status: EntraSyncStatus, hash: &str) -> EntraUserState {
    let now = Utc::now();
    EntraUserState {
        user_sourced_id: id.into(),
        entra_object_id: object_id.into(),
        upn: "maya.chen@district.org".into(),
        field_hash: hash.into(),
        sync_status: status,
        last_synced_at: Some(now),
        created_at: now,
        updated_at: now,
    }
}

#[test]
fn conforms_to_tla_entra_provisioning() {
    use chalk_formal::Value;
    let spec = chalk_formal::Spec::load("EntraProvisioning");
    spec.assert_strings("Situations", EntraSituation::ALL.map(|s| s.as_str()));
    spec.assert_mapping(
        "Calls",
        EntraSituation::ALL,
        |s| s.as_str(),
        |s| Value::Tuple(s.calls().iter().map(|c| Value::from(c.as_str())).collect()),
    );
    spec.assert_mapping(
        "StatusOnError",
        EntraSituation::ALL,
        |s| s.as_str(),
        |s| s.status_on_error().map_or("keep", |st| st.as_str()),
    );
}

#[test]
fn classification_matches_the_model() {
    use EntraSituation::*;
    let known = seeded_state("u", "obj", EntraSyncStatus::Synced, "h");
    let errored_create = seeded_state("u", "", EntraSyncStatus::Error, "");
    let disabled = seeded_state("u", "obj", EntraSyncStatus::Disabled, "h");
    let errored = seeded_state("u", "obj", EntraSyncStatus::Error, "");
    assert_eq!(entra_situation(None, true, "h"), Provision);
    assert_eq!(entra_situation(Some(&errored_create), true, "h"), Provision);
    assert_eq!(entra_situation(Some(&known), true, "h"), Skip);
    assert_eq!(entra_situation(Some(&known), true, "other"), Update);
    assert_eq!(entra_situation(Some(&errored), true, "h"), Update);
    assert_eq!(entra_situation(Some(&disabled), true, "h"), Reenable);
    assert_eq!(entra_situation(Some(&known), false, ""), Disable);
    assert_eq!(
        entra_situation(Some(&errored_create), false, ""),
        DisableUnknown
    );
    assert_eq!(entra_situation(Some(&disabled), false, ""), Retired);
    assert_eq!(entra_situation(None, false, ""), Retired);
}

/// Regression (TLC counterexample): a refused create left an Error state
/// with an empty object id, and every later run "updated" it with a PATCH to
/// `/v1.0/users/` that could never succeed. The retry provisions again.
#[tokio::test]
async fn a_failed_create_is_retried_as_a_create_not_an_empty_patch() {
    let repo = repo().await;
    repo.upsert_user(&roster_user("u-1", "maya.chen", "Maya", "Chen"))
        .await
        .unwrap();
    let server = MockServer::start().await;
    mount_token(&server).await;
    Mock::given(method("GET"))
        .and(path("/v1.0/users/maya.chen@district.org"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1.0/users"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1.0/users"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({"id": "obj-1"})))
        .mount(&server)
        .await;
    let eng = engine(&repo, &server);

    let first = eng.run_sync(false).await.unwrap();
    assert_eq!(first.errors, 1);
    let state = repo.get_entra_sync_state("u-1").await.unwrap().unwrap();
    assert_eq!(state.entra_object_id, "");

    let second = eng.run_sync(false).await.unwrap();
    assert_eq!(second.errors, 0, "{:?}", second.error_details);
    assert_eq!(second.users_created, 1);
    let state = repo.get_entra_sync_state("u-1").await.unwrap().unwrap();
    assert_eq!(state.entra_object_id, "obj-1");
    assert_eq!(state.sync_status, EntraSyncStatus::Synced);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests_to(&requests, "PATCH", "/v1.0/users/"), 0);
    assert_eq!(requests_to(&requests, "PATCH", "/v1.0/users"), 0);
}

/// A create that landed but whose response was lost is found by the UPN
/// lookup on the retry and adopted, never created twice.
#[tokio::test]
async fn a_lost_create_response_is_adopted_on_the_retry() {
    let repo = repo().await;
    repo.upsert_user(&roster_user("u-1", "maya.chen", "Maya", "Chen"))
        .await
        .unwrap();
    repo.upsert_entra_sync_state(&seeded_state("u-1", "", EntraSyncStatus::Error, ""))
        .await
        .unwrap();
    let server = MockServer::start().await;
    mount_token(&server).await;
    Mock::given(method("GET"))
        .and(path("/v1.0/users/maya.chen@district.org"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"id": "obj-7"})))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/v1.0/users/obj-7"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let summary = engine(&repo, &server).run_sync(false).await.unwrap();
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    let state = repo.get_entra_sync_state("u-1").await.unwrap().unwrap();
    assert_eq!(state.entra_object_id, "obj-7");
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests_to(&requests, "POST", "/v1.0/users"),
        0,
        "not created twice"
    );
}

/// Regression: a user who came back after Chalk disabled them had their
/// names patched and was marked synced with sign-in still off.
#[tokio::test]
async fn a_returning_user_is_re_enabled() {
    let repo = repo().await;
    let u = roster_user("u-1", "maya.chen", "Maya", "Chen");
    repo.upsert_user(&u).await.unwrap();
    repo.upsert_entra_sync_state(&seeded_state(
        "u-1",
        "obj-1",
        EntraSyncStatus::Disabled,
        &compute_field_hash(&u),
    ))
    .await
    .unwrap();
    let server = MockServer::start().await;
    mount_token(&server).await;
    Mock::given(method("PATCH"))
        .and(path("/v1.0/users/obj-1"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let summary = engine(&repo, &server).run_sync(false).await.unwrap();
    assert_eq!(summary.users_updated, 1);
    let state = repo.get_entra_sync_state("u-1").await.unwrap().unwrap();
    assert_eq!(state.sync_status, EntraSyncStatus::Synced);
    let patch = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.method.as_str() == "PATCH")
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&patch.body).unwrap();
    assert_eq!(body["accountEnabled"], true);
    assert_eq!(body["surname"], "Chen");
}

/// A failed re-enable stays Disabled, so the retry re-enables (an Error
/// state would be "updated" with names only and left switched off).
#[tokio::test]
async fn a_failed_re_enable_is_retried_as_a_re_enable() {
    let repo = repo().await;
    let u = roster_user("u-1", "maya.chen", "Maya", "Chen");
    repo.upsert_user(&u).await.unwrap();
    repo.upsert_entra_sync_state(&seeded_state(
        "u-1",
        "obj-1",
        EntraSyncStatus::Disabled,
        "h",
    ))
    .await
    .unwrap();
    let server = MockServer::start().await;
    mount_token(&server).await;
    Mock::given(method("PATCH"))
        .and(path("/v1.0/users/obj-1"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let summary = engine(&repo, &server).run_sync(false).await.unwrap();
    assert_eq!(summary.errors, 1);
    let state = repo.get_entra_sync_state("u-1").await.unwrap().unwrap();
    assert_eq!(state.sync_status, EntraSyncStatus::Disabled);
    assert!(state.field_hash.is_empty());
    assert_eq!(
        entra_situation(Some(&state), true, &compute_field_hash(&u)),
        EntraSituation::Reenable
    );
}

/// Regression: a departure whose create had failed (empty object id) sent
/// a PATCH to `/v1.0/users/` on every run. It now looks the UPN up and
/// disables only what is actually there.
#[tokio::test]
async fn a_departure_with_no_object_id_looks_the_upn_up_first() {
    let repo = repo().await;
    let mut u = roster_user("u-1", "maya.chen", "Maya", "Chen");
    u.status = Status::ToBeDeleted;
    repo.upsert_user(&u).await.unwrap();
    let mut gone = roster_user("u-2", "devon.price", "Devon", "Price");
    gone.status = Status::ToBeDeleted;
    repo.upsert_user(&gone).await.unwrap();
    repo.upsert_entra_sync_state(&seeded_state("u-1", "", EntraSyncStatus::Error, ""))
        .await
        .unwrap();
    let mut never = seeded_state("u-2", "", EntraSyncStatus::Error, "");
    never.upn = "devon.price@district.org".into();
    repo.upsert_entra_sync_state(&never).await.unwrap();
    let server = MockServer::start().await;
    mount_token(&server).await;
    Mock::given(method("GET"))
        .and(path("/v1.0/users/maya.chen@district.org"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"id": "obj-9"})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1.0/users/devon.price@district.org"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/v1.0/users/obj-9"))
        .and(body_string_contains("false"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    let summary = engine(&repo, &server).run_sync(false).await.unwrap();
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    assert_eq!(summary.users_disabled, 2);
    let maya = repo.get_entra_sync_state("u-1").await.unwrap().unwrap();
    assert_eq!(maya.sync_status, EntraSyncStatus::Disabled);
    assert_eq!(maya.entra_object_id, "obj-9");
    let devon = repo.get_entra_sync_state("u-2").await.unwrap().unwrap();
    assert_eq!(
        devon.sync_status,
        EntraSyncStatus::Disabled,
        "nothing to disable"
    );
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests_to(&requests, "PATCH", "/v1.0/users/"), 0);
}

/// A username that is not URL-safe stays one path segment.
#[tokio::test]
async fn a_upn_is_sent_as_one_encoded_path_segment() {
    let repo = repo().await;
    repo.upsert_user(&roster_user("u-1", "o#neil?x", "Pat", "O'Neil"))
        .await
        .unwrap();
    let server = MockServer::start().await;
    mount_token(&server).await;
    Mock::given(method("GET"))
        .and(path("/v1.0/users/o%23neil%3Fx@district.org"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1.0/users"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({"id": "obj-1"})))
        .mount(&server)
        .await;
    let summary = engine(&repo, &server).run_sync(false).await.unwrap();
    assert_eq!(summary.errors, 0, "{:?}", summary.error_details);
    assert_eq!(summary.users_created, 1);
}

/// DirectorySyncRun: a second Entra sync is refused while one is running.
#[tokio::test]
async fn a_second_sync_is_refused_while_one_is_running() {
    let repo = repo().await;
    let server = MockServer::start().await;
    repo.claim_entra_sync_run(false, Utc::now() - chrono::Duration::hours(1))
        .await
        .unwrap()
        .expect("first claim");
    let err = engine(&repo, &server).run_sync(false).await.unwrap_err();
    assert!(err.to_string().contains("already running"), "{err}");
    assert!(server.received_requests().await.unwrap().is_empty());
    assert_eq!(repo.list_entra_sync_runs(10).await.unwrap().len(), 1);
}
