//! End-to-end REST sync tests: a wiremock OneRoster 1.1 server speaking the
//! standard JSON binding (GUIDRefs, string booleans, X-Total-Count), driven
//! through the real connectors.

use super::*;
use crate::config::SisConfig;
use crate::connectors::infinite_campus::InfiniteCampusConnector;
use crate::connectors::powerschool::PowerSchoolConnector;
use crate::connectors::skyward::SkywardConnector;
use serde_json::{json, Value};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const STAMP: &str = "2025-01-15T12:00:00Z";

fn guid(id: &str, kind: &str) -> Value {
    json!({"href": format!("https://sis.example/{kind}s/{id}"), "sourcedId": id, "type": kind})
}

fn user(id: &str, given: &str) -> Value {
    json!({
        "sourcedId": id, "status": "active", "dateLastModified": STAMP,
        "username": id, "enabledUser": "true", "givenName": given,
        "familyName": "Doe", "role": "student", "identifier": "",
        "orgs": [guid("school-1", "org")], "agents": [], "grades": ["09"]
    })
}

/// One collection per endpoint, all on a single page with X-Total-Count.
fn standard_roster(users: Vec<Value>, enrollment_users: &[&str]) -> Vec<(&'static str, Value)> {
    let enrollments: Vec<Value> = enrollment_users
        .iter()
        .map(|u| {
            json!({
                "sourcedId": format!("enr-{u}"), "status": "active",
                "dateLastModified": STAMP, "user": guid(u, "user"),
                "class": guid("class-1", "class"), "school": guid("school-1", "org"),
                "role": "student", "primary": "false"
            })
        })
        .collect();
    vec![
        (
            "orgs",
            json!([
                {"sourcedId": "district-1", "status": "active", "dateLastModified": STAMP,
                 "name": "District", "type": "district", "children": [guid("school-1", "org")]},
                {"sourcedId": "school-1", "status": "active", "dateLastModified": STAMP,
                 "name": "St. Mary's", "type": "school", "parent": guid("district-1", "org")}
            ]),
        ),
        (
            "academicSessions",
            json!([{"sourcedId": "term-1", "status": "active", "dateLastModified": STAMP,
                    "title": "Fall", "startDate": "2025-08-15", "endDate": "2025-12-20",
                    "type": "term", "schoolYear": "2026", "parent": null}]),
        ),
        ("users", Value::Array(users)),
        (
            "courses",
            json!([{"sourcedId": "course-1", "status": "active", "dateLastModified": STAMP,
                    "title": "Algebra", "org": guid("school-1", "org"),
                    "schoolYear": guid("term-1", "academicSession")}]),
        ),
        (
            "classes",
            json!([{"sourcedId": "class-1", "status": "active", "dateLastModified": STAMP,
                    "title": "Algebra P1", "classType": "scheduled",
                    "course": guid("course-1", "course"), "school": guid("school-1", "org"),
                    "terms": [guid("term-1", "academicSession")]}]),
        ),
        ("enrollments", Value::Array(enrollments)),
        (
            "demographics",
            json!([{"sourcedId": "stu-1", "status": "active", "dateLastModified": STAMP,
                    "birthDate": "2010-05-01", "white": "true"}]),
        ),
    ]
}

async fn serve(server: &MockServer, api_prefix: &str, roster: Vec<(&'static str, Value)>) {
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"access_token": "tok", "token_type": "Bearer"})),
        )
        .mount(server)
        .await;
    for (key, records) in roster {
        let count = records.as_array().map_or(0, Vec::len);
        Mock::given(method("GET"))
            .and(path(format!("{api_prefix}/{key}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("X-Total-Count", count.to_string())
                    .set_body_json(json!({ key: records })),
            )
            .mount(server)
            .await;
    }
}

fn config(server: &MockServer, base: &str) -> SisConfig {
    SisConfig {
        base_url: base.to_string(),
        token_url: Some(format!("{}/oauth/token", server.uri())),
        client_id: "id".into(),
        client_secret: "secret".into(),
        ..Default::default()
    }
}

/// Regression: no REST connector could read a standard OneRoster 1.1
/// response (GUIDRef references, "true"/"false" strings) -- every sync
/// failed deserializing the first org with a parent.
#[tokio::test]
async fn powerschool_full_sync_reads_a_standard_oneroster_server() {
    let server = MockServer::start().await;
    let prefix = "/api/ims/oneroster/v1p1";
    serve(
        &server,
        prefix,
        standard_roster(vec![user("stu-1", "Ann")], &["stu-1"]),
    )
    .await;
    let connector = PowerSchoolConnector::new(&config(&server, &server.uri()));

    let payload = connector.full_sync().await.unwrap();
    assert_eq!(payload.orgs.len(), 2);
    assert_eq!(payload.orgs[1].parent.as_deref(), Some("district-1"));
    assert_eq!(payload.users[0].orgs, vec!["school-1"]);
    assert!(payload.users[0].enabled_user);
    assert_eq!(payload.courses[0].school_year.as_deref(), Some("term-1"));
    assert_eq!(payload.classes[0].terms, vec!["term-1"]);
    assert_eq!(payload.enrollments[0].user, "stu-1");
    assert_eq!(payload.enrollments[0].primary, Some(false));
    assert_eq!(payload.demographics[0].white, Some(true));
    // Every page of every collection, or an error: the payload vouches for
    // all seven as complete, so absent records may be marked.
    for collection in crate::webhooks::models::EntityType::ALL {
        assert!(
            payload.snapshot.scope(&collection).marks_absences(),
            "{collection:?}"
        );
    }
}

#[tokio::test]
async fn skyward_full_sync_keeps_the_payload_referentially_intact() {
    let server = MockServer::start().await;
    serve(
        &server,
        "",
        standard_roster(
            vec![user("stu-1", "Ann"), user("ghost", "")],
            &["stu-1", "ghost"],
        ),
    )
    .await;
    // standard_roster's user() always sets familyName; make "ghost" nameless.
    let connector = SkywardConnector::new(&config(&server, &server.uri())).unwrap();
    let payload = connector.full_sync().await.unwrap();
    // familyName "Doe" keeps ghost named, so nothing is dropped here...
    assert_eq!(payload.users.len(), 2);

    // ...and with no name at all it goes, taking its enrollment with it.
    let server = MockServer::start().await;
    let mut ghost = user("ghost", "");
    ghost["familyName"] = json!("");
    serve(
        &server,
        "",
        standard_roster(vec![user("stu-1", "Ann"), ghost], &["stu-1", "ghost"]),
    )
    .await;
    let connector = SkywardConnector::new(&config(&server, &server.uri())).unwrap();
    let payload = connector.full_sync().await.unwrap();
    let users: Vec<&str> = payload
        .users
        .iter()
        .map(|u| u.sourced_id.as_str())
        .collect();
    let enrolled: Vec<&str> = payload
        .enrollments
        .iter()
        .map(|e| e.user.as_str())
        .collect();
    assert_eq!(users, vec!["stu-1"]);
    assert_eq!(enrolled, vec!["stu-1"]);
}

#[tokio::test]
async fn infinite_campus_full_sync_refuses_colliding_ids() {
    let server = MockServer::start().await;
    serve(
        &server,
        "",
        standard_roster(vec![user("a:1", "Ann"), user("a?1", "Bob")], &[]),
    )
    .await;
    let connector = InfiniteCampusConnector::new(&config(&server, &server.uri())).unwrap();
    let err = connector.full_sync().await.unwrap_err();
    assert!(err.to_string().contains("refusing to merge"), "{err}");
}

/// SisConnectorFetch OkMeansComplete: one failing collection fails the sync;
/// no payload with the earlier collections is returned.
#[tokio::test]
async fn a_failing_collection_fails_the_whole_sync() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/classes"))
        .respond_with(ResponseTemplate::new(503))
        .with_priority(1)
        .mount(&server)
        .await;
    serve(
        &server,
        "",
        standard_roster(vec![user("stu-1", "Ann")], &["stu-1"]),
    )
    .await;
    let connector = SkywardConnector::new(&config(&server, &server.uri())).unwrap();
    let err = connector.full_sync().await.unwrap_err();
    assert!(err.to_string().contains("/classes"), "{err}");
}

#[test]
fn without_users_removes_dependents_and_nothing_else() {
    let raw: SyncPayload = SyncPayload {
        users: ["a", "b"]
            .iter()
            .map(|id| serde_json::from_value(user(id, "X")).unwrap())
            .collect(),
        ..Default::default()
    };
    let mut raw = raw;
    raw.users[1].agents = vec!["a".into()];
    let dropped: BTreeSet<String> = ["a".to_string()].into();
    let out = raw.without_users(&dropped);
    assert_eq!(out.users.len(), 1);
    assert!(out.users[0].agents.is_empty());

    let untouched = SyncPayload::default().without_users(&BTreeSet::new());
    assert!(untouched.users.is_empty());
}

/// What a normalizer drops is withheld, not gone: it stays listed, so the
/// absence sweep never marks it.
#[test]
fn without_users_withholds_what_it_drops() {
    use crate::webhooks::models::EntityType;
    let raw = SyncPayload {
        users: ["a", "b"]
            .iter()
            .map(|id| serde_json::from_value(user(id, "X")).unwrap())
            .collect(),
        ..Default::default()
    };
    let dropped: BTreeSet<String> = ["a".to_string(), "gone-already".to_string()].into();
    let out = raw.without_users(&dropped);
    let listed = out.listed(&EntityType::User);
    assert!(listed.contains("a") && listed.contains("gone-already") && listed.contains("b"));
    assert_eq!(out.kept_active(&EntityType::User), 1);
    assert!(out.listed(&EntityType::Org).is_empty());
}
