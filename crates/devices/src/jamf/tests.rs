//! Jamf connector tests against a realistic mocked Jamf Pro API: the real
//! client-credentials token path, count-based pagination, and honest field
//! mapping.

use super::*;

use wiremock::matchers::{body_string_contains, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn config(base: &str) -> JamfConfig {
    JamfConfig {
        enabled: true,
        url: base.to_string(),
        client_id: "api-client".into(),
        client_secret: "api-secret".into(),
    }
}

#[tokio::test]
async fn mobile_devices_page_by_count_and_map_faithfully() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path(TOKEN_PATH))
        .and(body_string_contains("client_credentials"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "tok-jamf", "expires_in": 1200
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/v2/mobile-devices"))
        .and(query_param("page", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "totalCount": 2,
            "results": [{
                "id": "jamf-1",
                "serialNumber": "DMPX100",
                "model": "iPad (9th generation)",
                "username": "devon.price@district.test",
                "osVersion": "17.5"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/mobile-devices"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "totalCount": 2,
            "results": [{
                "id": "jamf-2",
                "serialNumber": "DMPX200",
                // A bare username is not an email and must not match anyone.
                "username": "cart3-ipad-12"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let devices = JamfConnector::new(config(&server.uri()))
        .fetch_devices()
        .await
        .unwrap();
    assert_eq!(devices.len(), 2);

    assert_eq!(devices[0].external_id, "jamf-1");
    assert_eq!(devices[0].serial_number.as_deref(), Some("DMPX100"));
    assert_eq!(devices[0].make.as_deref(), Some("Apple"));
    assert_eq!(devices[0].asset_type, AssetType::Tablet);
    assert_eq!(
        devices[0].user_email.as_deref(),
        Some("devon.price@district.test")
    );
    assert_eq!(devices[1].user_email, None, "bare usernames never match");
}

/// A total that lies high must not loop forever: an empty page ends the walk.
#[tokio::test]
async fn an_empty_page_ends_the_walk_despite_a_lying_total() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(TOKEN_PATH))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "tok", "expires_in": 1200
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/mobile-devices"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "totalCount": 999,
            "results": []
        })))
        .mount(&server)
        .await;

    let devices = JamfConnector::new(config(&server.uri()))
        .fetch_devices()
        .await
        .unwrap();
    assert!(devices.is_empty());
}

/// Regression (MdmInventoryPaging, CompleteWhenDone): a response without
/// `totalCount` used to read as total 0 and end the walk after page one,
/// silently dropping the rest of the fleet.
#[tokio::test]
async fn a_missing_total_does_not_end_the_walk() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(TOKEN_PATH))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "tok", "expires_in": 1200
        })))
        .mount(&server)
        .await;
    for (page, ids) in [("0", vec!["j-1", "j-2"]), ("1", vec!["j-3"]), ("2", vec![])] {
        let results: Vec<_> = ids
            .iter()
            .map(|id| serde_json::json!({"id": id, "serialNumber": format!("S-{id}")}))
            .collect();
        Mock::given(method("GET"))
            .and(path("/api/v2/mobile-devices"))
            .and(query_param("page", page))
            .and(query_param("sort", "id:asc"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results })),
            )
            .expect(1)
            .mount(&server)
            .await;
    }
    let devices = JamfConnector::new(config(&server.uri()))
        .fetch_devices()
        .await
        .unwrap();
    assert_eq!(
        devices.len(),
        3,
        "every page walked, though no total was given"
    );
}

/// The real client-credentials path. `/api/v1/oauth/token` does not exist on
/// a Jamf Pro server, so a sync against one failed at its first request.
#[test]
fn the_token_path_is_jamfs_client_credentials_endpoint() {
    assert_eq!(TOKEN_PATH, "/api/oauth/token");
}

#[test]
fn conforms_to_tla_mdm_inventory_paging() {
    let spec = chalk_formal::Spec::load("MdmInventoryPaging");
    spec.assert_value("JamfTokenPath", TOKEN_PATH);
    spec.assert_int("JamfPageSize", PAGE_SIZE as i64);
    spec.assert_int("IntunePageSize", crate::intune::PAGE_SIZE as i64);

    // JamfStopsOn: exactly an empty page or a reported total reached.
    let stops = spec.strings("JamfStopsOn");
    assert_eq!(stops.contains("empty_page"), walk_is_done(0, 5, None));
    assert_eq!(stops.contains("total_reached"), walk_is_done(3, 9, Some(9)));
    assert!(!walk_is_done(3, 3, None), "a missing total ends nothing");
    assert!(!walk_is_done(1, 4, Some(9)), "a short page ends nothing");
    assert!(!walk_is_done(3, 6, Some(9)));

    // FollowedLinks: Graph links are followed iff they stay on the host.
    let graph = "https://graph.microsoft.com";
    let link = |kind: &str| match kind {
        "onwards" => format!("{graph}/v1.0/deviceManagement/managedDevices?$skiptoken=2"),
        "repeat" => format!("{graph}/v1.0/deviceManagement/managedDevices?$top=200"),
        _ => "https://graph.microsoft.com.evil.test/v1.0/x".to_string(),
    };
    spec.assert_predicate(
        "FollowedLinks",
        ["onwards", "repeat", "off_host"],
        |k| *k,
        |k| crate::intune::follows_from(&link(k), graph),
    );
}
