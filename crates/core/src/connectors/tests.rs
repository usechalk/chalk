//! End-to-end REST sync tests: a wiremock OneRoster 1.1 server speaking the
//! standard JSON binding (GUIDRefs, string booleans, X-Total-Count), driven
//! through the real connectors.

use super::*;
use crate::connectors::infinite_campus::InfiniteCampusConnector;
use crate::connectors::powerschool::PowerSchoolConnector;
use crate::connectors::skyward::SkywardConnector;
use chalk_model::config::SisConfig;
use serde_json::{json, Value};
use std::collections::BTreeSet;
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
    for collection in chalk_model::webhooks::models::EntityType::ALL {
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
    use chalk_model::webhooks::models::EntityType;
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

/// The bug this guards: `tenant_config_sis` used to store only
/// `powerschool_token_url`, so a Skyward or Infinite Campus tenant had
/// nowhere to put the OAuth token endpoint and `SkywardConnector::new` /
/// `InfiniteCampusConnector::new` failed forever with
/// "token_url is required". This walks the whole chain: persist the
/// per-provider column, read it back, materialize it into `SisConfig` the
/// way the hosted loader does, and construct the connector.
#[tokio::test]
async fn per_provider_token_urls_round_trip_and_build_connectors() {
    use chalk_model::repository::TenantConfigRepo;

    let chalk_db::db::DatabasePool::Sqlite(pool) = chalk_db::db::DatabasePool::new_sqlite_memory()
        .await
        .unwrap()
    else {
        unreachable!("an in-memory pool is SQLite")
    };
    let repo = chalk_db::db::sqlite::SqliteRepository::new(pool);
    let record = chalk_model::repository::SisConfigRecord {
        enabled: true,
        provider: Some("skyward".into()),
        skyward_base_url: Some("https://skyward.example.org/API/v1".into()),
        skyward_token_url: Some("https://skyward.example.org/API/oauth/token".into()),
        skyward_client_id: Some("sky-client".into()),
        skyward_client_secret: Some(b"sky-secret".to_vec()),
        infinite_campus_base_url: Some("https://campus.example.org/campus/api".into()),
        infinite_campus_token_url: Some("https://campus.example.org/campus/oauth2/token".into()),
        infinite_campus_client_id: Some("ic-client".into()),
        infinite_campus_client_secret: Some(b"ic-secret".to_vec()),
        ..Default::default()
    };
    repo.put_sis_config(record.clone(), "ops@example.com")
        .await
        .unwrap();

    let got = repo.get_sis_config().await.unwrap().expect("row exists");
    assert_eq!(got.skyward_token_url, record.skyward_token_url);
    assert_eq!(
        got.infinite_campus_token_url,
        record.infinite_campus_token_url
    );

    let skyward_cfg = SisConfig {
        enabled: true,
        base_url: got.skyward_base_url.clone().unwrap(),
        token_url: got.skyward_token_url.clone(),
        client_id: got.skyward_client_id.clone().unwrap(),
        client_secret: String::from_utf8(got.skyward_client_secret.clone().unwrap()).unwrap(),
        ..Default::default()
    };
    assert!(SkywardConnector::new(&skyward_cfg).is_ok());

    let ic_cfg = SisConfig {
        enabled: true,
        base_url: got.infinite_campus_base_url.clone().unwrap(),
        token_url: got.infinite_campus_token_url.clone(),
        client_id: got.infinite_campus_client_id.clone().unwrap(),
        client_secret: String::from_utf8(got.infinite_campus_client_secret.clone().unwrap())
            .unwrap(),
        ..Default::default()
    };
    assert!(InfiniteCampusConnector::new(&ic_cfg).is_ok());

    // Without the column there is nothing to carry, which is exactly the
    // failure a hosted tenant hit on every sync tick.
    let no_token = SisConfig {
        token_url: None,
        ..skyward_cfg
    };
    assert!(SkywardConnector::new(&no_token).is_err());
}

/// The normalizer half of `RosterMapping.tla` (the wire half is checked
/// beside the readers, in `models/common.rs`): every provider's mapper on
/// the spec's rules and samples.
mod roster_mapping {
    use crate::connectors::{
        infinite_campus::{mapper::InfiniteCampusMapper, PROVIDER_NAME as IC},
        powerschool::{mapper::PowerSchoolMapper, PROVIDER_NAME as PS},
        skyward::{mapper::SkywardMapper, PROVIDER_NAME as SKY},
        RosterNormalizer, SyncPayload,
    };
    use chalk_model::models::common::{RoleType, Status};
    use chalk_model::models::user::User;
    use chrono::TimeZone;

    const PROVIDERS: [&str; 3] = [PS, IC, SKY];

    fn mapping_user(id: &str, given: &str, role: RoleType, identifier: Option<&str>) -> User {
        User {
            sourced_id: id.to_string(),
            status: Status::Active,
            date_last_modified: chrono::Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap(),
            metadata: None,
            username: "u".to_string(),
            user_ids: vec![],
            enabled_user: true,
            given_name: given.to_string(),
            family_name: String::new(),
            middle_name: None,
            role,
            identifier: identifier.map(str::to_string),
            email: None,
            sms: None,
            phone: None,
            agents: vec![],
            orgs: vec![],
            grades: vec![],
        }
    }

    fn normalize_with(provider: &str, users: Vec<User>) -> chalk_model::error::Result<SyncPayload> {
        let raw = SyncPayload {
            users,
            ..Default::default()
        };
        match provider {
            PS => PowerSchoolMapper::normalize(raw),
            IC => InfiniteCampusMapper::normalize(raw),
            SKY => SkywardMapper::normalize(raw),
            other => panic!("unknown provider {other}"),
        }
    }

    #[test]
    fn conforms_to_tla_roster_mapping_normalizers() {
        let spec = chalk_formal::Spec::load("RosterMapping");
        spec.assert_strings("Providers", PROVIDERS);
        spec.assert_predicate(
            "DropsNamelessUsers",
            PROVIDERS,
            |p| *p,
            |p| {
                normalize_with(p, vec![mapping_user("u1", " ", RoleType::Student, None)])
                    .unwrap()
                    .users
                    .is_empty()
            },
        );
        spec.assert_predicate(
            "SanitizesIds",
            PROVIDERS,
            |p| *p,
            |p| {
                normalize_with(p, vec![mapping_user("u:2", "Jo", RoleType::Student, None)])
                    .unwrap()
                    .users[0]
                    .sourced_id
                    == "u_2"
            },
        );
        spec.assert_predicate(
            "TeacherIdentifierFallback",
            PROVIDERS,
            |p| *p,
            |p| {
                ["absent", "empty"].iter().all(|form| {
                    let ident = (*form == "empty").then_some("");
                    let out =
                        normalize_with(p, vec![mapping_user("t1", "T", RoleType::Teacher, ident)])
                            .unwrap();
                    out.users[0].identifier.as_deref() == Some("t1")
                })
            },
        );

        // The id rules on the spec's samples.
        for (raw, want) in spec.pairs("TrimSamples") {
            let out = normalize_with(PS, vec![mapping_user(&raw, "Jo", RoleType::Student, None)]);
            assert_eq!(
                out.unwrap().users[0].sourced_id,
                want,
                "trim rule on {raw:?}"
            );
        }
        for (raw, want) in spec.pairs("SanitizeSamples") {
            assert_eq!(
                InfiniteCampusMapper::sanitize_string(&raw),
                want,
                "sanitize on {raw:?}"
            );
        }
    }

    /// Regression (NoMerge): two distinct Infinite Campus sourcedIds that
    /// sanitize to one id used to be merged into a single record.
    #[test]
    fn infinite_campus_refuses_ids_that_sanitize_to_the_same_id() {
        let err = normalize_with(
            IC,
            vec![
                mapping_user("u:2", "A", RoleType::Student, None),
                mapping_user("u?2", "B", RoleType::Student, None),
            ],
        )
        .unwrap_err();
        assert!(err.to_string().contains("refusing to merge"), "{err}");
        // A whitespace-only difference is the same id, not a collision.
        let ok = normalize_with(
            IC,
            vec![
                mapping_user(" u1 ", "A", RoleType::Student, None),
                mapping_user("u1", "A", RoleType::Student, None),
            ],
        );
        assert!(ok.is_ok());
    }
}
