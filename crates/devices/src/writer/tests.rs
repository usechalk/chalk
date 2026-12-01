//! Writer tests.
//!
//! One property carries this module: a chunk's verdict must reach **every**
//! device in that chunk, unchanged. Fifty devices share one answer from Google,
//! and narrowing or widening that answer on the way out is how an operator ends
//! up told a device did not move when it may have.

use super::*;

use chalk_core::models::device_action::DeprovisionReason;
use chalk_google_sync::backoff::{RateLimiter, RetryPolicy};
use chalk_google_sync::chromeos::{ChunkOutcome, ChunkResult};
use chalk_google_sync::token::StaticTokenProvider;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

fn ids(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("g-{i:03}")).collect()
}

async fn writer_against(server: &MockServer) -> ChromeOsWriter {
    let client = ChromeOsClient::new(
        Arc::new(StaticTokenProvider::new("test-token")),
        "my_customer",
    )
    .with_base_url(&server.uri())
    .with_retry_policy(RetryPolicy::test_fast())
    .with_rate_limiter(RateLimiter::unlimited());
    ChromeOsWriter::new(Arc::new(client))
}

/// The mapping itself, without a server: one chunk verdict, every device.
#[test]
fn a_chunk_verdict_reaches_every_device_it_covered() {
    let outcome = BatchOutcome {
        chunks: vec![
            ChunkOutcome {
                device_ids: vec!["a".into(), "b".into()],
                result: ChunkResult::Applied,
            },
            ChunkOutcome {
                device_ids: vec!["c".into(), "d".into()],
                result: ChunkResult::Indeterminate {
                    detail: "timed out".into(),
                },
            },
            ChunkOutcome {
                device_ids: vec!["e".into()],
                result: ChunkResult::Failed {
                    reason: "forbidden".into(),
                    message: "not authorized".into(),
                },
            },
        ],
    };

    let per = per_device(outcome);
    assert_eq!(per.len(), 5, "one answer per device, none dropped");

    assert_eq!(per[0].result, RemoteResult::Applied);
    assert_eq!(per[1].result, RemoteResult::Applied);
    assert!(matches!(per[2].result, RemoteResult::Indeterminate { .. }));
    assert!(matches!(per[3].result, RemoteResult::Indeterminate { .. }));

    // The reason and the message answer different questions and both survive:
    // "forbidden" says delegation is wrong, the message says what Google said.
    match &per[4].result {
        RemoteResult::Failed { message } => {
            assert!(message.contains("forbidden"), "{message}");
            assert!(message.contains("not authorized"), "{message}");
        }
        other => panic!("expected Failed, got {other:?}"),
    }
    assert_eq!(
        per.iter().map(|o| o.device_id.as_str()).collect::<Vec<_>>(),
        vec!["a", "b", "c", "d", "e"]
    );
}

/// An unknown outcome must never narrow to a failure on the way through. This
/// is the one-line mistake that turns "verify these fifty" into "these fifty
/// did not move".
#[test]
fn an_unknown_chunk_never_narrows_to_a_failure() {
    let per = per_device(BatchOutcome {
        chunks: vec![ChunkOutcome {
            device_ids: ids(50),
            result: ChunkResult::Indeterminate {
                detail: "chunk timed out".into(),
            },
        }],
    });
    assert_eq!(per.len(), 50);
    for o in &per {
        match &o.result {
            RemoteResult::Indeterminate { detail } => assert_eq!(detail, "chunk timed out"),
            other => panic!("{} was narrowed to {other:?}", o.device_id),
        }
    }
}

/// End to end through the real client: 120 devices, three chunks, and every
/// device comes back answered.
#[tokio::test]
async fn a_move_over_the_chunk_limit_answers_for_every_device() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .mount(&server)
        .await;

    let outcomes = writer_against(&server)
        .await
        .move_to_ou("/Students/HS", &ids(120))
        .await;
    assert_eq!(outcomes.len(), 120);
    assert!(outcomes.iter().all(|o| o.result == RemoteResult::Applied));
}

/// A permission failure is definite, so every device in the chunk is failed
/// rather than left unknown — those items are safe to re-arm once delegation
/// is fixed.
#[tokio::test]
async fn a_forbidden_response_fails_every_device_definitely() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "error": {"code": 403, "errors": [{"reason": "forbidden", "message": "denied"}]}
        })))
        .mount(&server)
        .await;

    let outcomes = writer_against(&server)
        .await
        .change_status(
            ChangeStatusAction::Deprovision(DeprovisionReason::RetiringDevice),
            &ids(3),
        )
        .await;
    assert_eq!(outcomes.len(), 3);
    for o in &outcomes {
        match &o.result {
            RemoteResult::Failed { message } => assert!(message.contains("forbidden"), "{message}"),
            other => panic!("expected a definite failure, got {other:?}"),
        }
    }
}

/// Asking for nothing answers for nothing, and makes no request.
#[tokio::test]
async fn an_empty_request_answers_nothing() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let w = writer_against(&server).await;
    assert!(w.move_to_ou("/Students", &[]).await.is_empty());
    assert!(w
        .change_status(ChangeStatusAction::Disable, &[])
        .await
        .is_empty());
}

// ---------------------------------------------------------------------------
// Annotated-field write-back
// ---------------------------------------------------------------------------

/// One PATCH per device with exactly the requested field in the body; each
/// device answers for itself, and a failed one does not cancel the rest.
#[tokio::test]
async fn a_field_write_patches_each_device_and_isolates_failures() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(wiremock::matchers::path_regex(r"/devices/chromeos/g-ok$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(wiremock::matchers::path_regex(r"/devices/chromeos/g-bad$"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "error": {"errors": [{"reason": "forbidden"}], "message": "not authorized"}
        })))
        .mount(&server)
        .await;

    let writer = writer_against(&server).await;
    let out = writer
        .write_field(
            "annotated_user",
            "maya.chen@district.org",
            &["g-ok".into(), "g-bad".into()],
        )
        .await;
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].device_id, "g-ok");
    assert_eq!(out[0].result, RemoteResult::Applied);
    // A refused PATCH comes back from the client as a bare error, the same
    // shape a timeout after sending has, so it is reported "may have applied"
    // with Google's words kept — never "failed", which promises no change.
    match &out[1].result {
        RemoteResult::Indeterminate { detail } => {
            assert!(
                detail.contains("forbidden") || detail.contains("403"),
                "{detail}"
            )
        }
        other => panic!("expected indeterminate, got {other:?}"),
    }

    // The body carried the camelCase field Google expects, and only it.
    let requests = server.received_requests().await.unwrap();
    let patch = requests
        .iter()
        .find(|r| r.url.path().ends_with("/g-ok"))
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&patch.body).unwrap();
    assert_eq!(body["annotatedUser"], "maya.chen@district.org");
    assert!(body.get("annotatedAssetId").is_none());
}

/// An unknown field or an oversize value fails every device locally — nothing
/// is sent, and the message names the problem.
#[tokio::test]
async fn a_bad_field_or_oversize_value_fails_before_sending() {
    let server = MockServer::start().await;
    let writer = writer_against(&server).await;

    let out = writer
        .write_field("serial_number", "X", &["g-1".into()])
        .await;
    assert!(
        matches!(&out[0].result, RemoteResult::Failed { message } if message.contains("not a field")),
        "unknown fields are refused"
    );

    let long = "x".repeat(101);
    let out = writer
        .write_field("annotated_user", &long, &["g-1".into()])
        .await;
    assert!(
        matches!(&out[0].result, RemoteResult::Failed { message } if message.contains("101")),
        "oversize is refused with the length"
    );
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "nothing reached Google"
    );
}

/// Regression: a PATCH that timed out after it was sent used to be reported
/// `failed` ("provably unchanged, safe to re-arm") although Google may well
/// have applied it. Any error that came back from Google is `indeterminate`.
#[tokio::test]
async fn a_field_write_that_times_out_is_never_reported_failed() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .respond_with(ResponseTemplate::new(503).set_body_string("backend error"))
        .mount(&server)
        .await;
    let out = writer_against(&server)
        .await
        .write_field("notes", "cart 3", &["g-1".into()])
        .await;
    assert_eq!(out.len(), 1);
    assert!(
        matches!(out[0].result, RemoteResult::Indeterminate { .. }),
        "got {:?}",
        out[0].result
    );
}

#[test]
fn conforms_to_tla_device_remote_actions() {
    use chalk_core::models::device_action::{ChangeStatusAction, DeprovisionReason};
    use chalk_formal::Value;

    let spec = chalk_formal::Spec::load("DeviceRemoteActions");

    // The action vocabulary and the stored item encoding, exhaustively.
    let mut actions: Vec<ChangeStatusAction> = DeprovisionReason::ALL
        .iter()
        .map(|r| ChangeStatusAction::Deprovision(*r))
        .collect();
    actions.push(ChangeStatusAction::Disable);
    actions.push(ChangeStatusAction::Reenable);
    let kind = |a: &ChangeStatusAction| match a {
        ChangeStatusAction::Deprovision(_) => "deprovision",
        ChangeStatusAction::Disable => "disable",
        ChangeStatusAction::Reenable => "reenable",
    };
    spec.assert_strings("ActionKinds", actions.iter().map(kind));
    spec.assert_strings(
        "Destructive",
        actions.iter().filter(|a| a.is_destructive()).map(kind),
    );
    spec.assert_strings(
        "DeprovisionReasons",
        DeprovisionReason::ALL.iter().map(|r| r.as_str()),
    );
    let encoded: std::collections::BTreeSet<Value> = actions
        .iter()
        .map(|a| {
            let reason = match a {
                ChangeStatusAction::Deprovision(r) => r.as_str(),
                _ => "",
            };
            // Round trip, as the commit path re-reads every stored item.
            assert_eq!(
                ChangeStatusAction::parse_item_value(&a.as_item_value()).unwrap(),
                *a
            );
            Value::Tuple(vec![
                kind(a).into(),
                reason.into(),
                a.as_item_value().into(),
            ])
        })
        .collect();
    spec.assert_value("ItemValues", Value::Set(encoded));

    // The fields write_field sends; anything else is refused before sending.
    spec.assert_strings(
        "WritableFields",
        [
            "annotated_user",
            "annotated_asset_id",
            "annotated_location",
            "notes",
        ],
    );

    // Verdicts: a chunk's answer reaches its devices unchanged, and a PATCH
    // error from Google is never a promise that nothing changed.
    let outcome = |r: &RemoteResult| match r {
        RemoteResult::Applied => "applied",
        RemoteResult::Failed { .. } => "failed",
        RemoteResult::Indeterminate { .. } => "indeterminate",
    };
    let answers = ["confirmed", "refused", "lost"];
    spec.assert_mapping(
        "ChunkVerdict",
        answers,
        |a| *a,
        |a| {
            let chunk = match *a {
                "confirmed" => ChunkResult::Applied,
                "refused" => ChunkResult::Failed {
                    reason: "forbidden".into(),
                    message: "denied".into(),
                },
                _ => ChunkResult::Indeterminate {
                    detail: "timed out".into(),
                },
            };
            outcome(&chunk_verdict(&chunk))
        },
    );
    spec.assert_mapping(
        "FieldVerdict",
        answers,
        |a| *a,
        |a| {
            let result = match *a {
                "confirmed" => Ok(()),
                // The client returns the same error type for both.
                _ => Err(chalk_core::error::ChalkError::GoogleSync(format!(
                    "annotated-field write refused: {a}"
                ))),
            };
            outcome(&field_verdict(result))
        },
    );
}
