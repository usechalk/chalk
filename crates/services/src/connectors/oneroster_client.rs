use reqwest::{Client, Response, StatusCode};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use tokio::sync::RwLock;
use tracing::{debug, warn};

use chalk_model::error::{ChalkError, Result};

/// The `limit` requested on every page of a OneRoster collection.
pub const PAGE_LIMIT: u64 = 100;

/// Pages fetched from one endpoint before the client gives up. A server that
/// ignores `offset` and sends no `X-Total-Count` would otherwise be paged
/// forever; a million records per collection is far beyond any district.
pub const MAX_PAGES: u64 = 10_000;

/// Times one request is retried after re-authenticating on a 401. Tokens are
/// issued once per sync and a large district's sync can outlive them.
pub const MAX_REAUTH_PER_PAGE: u32 = 1;

/// Whether a response status means "your token is no longer good": the
/// request is retried once with a fresh token instead of failing the sync.
pub fn should_reauthenticate(status: StatusCode) -> bool {
    status == StatusCode::UNAUTHORIZED
}

/// What `get_all` does after a page arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageStep {
    /// Fetch the page at this offset next.
    Continue(u64),
    /// The collection has been read in full.
    Done,
}

/// Decide whether pagination is finished after a page of `received` records
/// at `offset`, given the server's `X-Total-Count` if it sent one.
///
/// A page shorter than [`PAGE_LIMIT`] is deliberately *not* the end: servers
/// cap page sizes below what was asked for (50 is common), and treating the
/// first capped page as the last one silently drops the rest of the roster.
/// Without a total, only an empty page ends the collection. The next offset
/// advances by what the page actually carried, so a capped page never skips
/// the records between its end and `offset + limit`.
pub fn next_page(offset: u64, received: u64, total: Option<u64>) -> PageStep {
    if received == 0 {
        return PageStep::Done;
    }
    let next = offset.saturating_add(received);
    match total {
        Some(total) if next >= total => PageStep::Done,
        _ => PageStep::Continue(next),
    }
}

/// The number of records in a page body, or an error when the body has no
/// `wrapper_key` array. A 200 carrying an error envelope or a proxy page must
/// fail the sync: read as "no more records" it ends the collection early and
/// passes a partial roster off as a complete one.
pub fn page_len(body: &serde_json::Value, endpoint: &str, wrapper_key: &str) -> Result<u64> {
    body.get(wrapper_key)
        .and_then(serde_json::Value::as_array)
        .map(|records| records.len() as u64)
        .ok_or_else(|| {
            ChalkError::Sync(format!(
                "OneRoster response from {endpoint} has no `{wrapper_key}` array"
            ))
        })
}

/// The `X-Total-Count` header, when the server sent a parsable one.
fn total_count(response: &Response) -> Option<u64> {
    response
        .headers()
        .get("x-total-count")?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// OAuth token response from a OneRoster-compliant SIS.
#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    #[serde(default)]
    pub expires_in: Option<u64>,
}

/// Shared HTTP client for OneRoster 1.1 APIs with OAuth 2.0 client credentials authentication.
///
/// This client handles authentication and paginated data fetching for any SIS
/// that implements the OneRoster 1.1 REST API standard.
pub struct OneRosterClient {
    base_url: String,
    token_url: String,
    client_id: String,
    client_secret: String,
    http: Client,
    access_token: RwLock<Option<String>>,
}

impl OneRosterClient {
    pub fn new(base_url: &str, token_url: &str, client_id: &str, client_secret: &str) -> Self {
        Self::with_http_client(base_url, token_url, client_id, client_secret, Client::new())
    }

    /// Create a client with a custom reqwest::Client (useful for testing).
    pub fn with_http_client(
        base_url: &str,
        token_url: &str,
        client_id: &str,
        client_secret: &str,
        http: Client,
    ) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            token_url: token_url.to_string(),
            client_id: client_id.to_string(),
            client_secret: client_secret.to_string(),
            http,
            access_token: RwLock::new(None),
        }
    }

    /// Authenticate with the OAuth 2.0 endpoint using client credentials.
    pub async fn authenticate(&self) -> Result<()> {
        debug!(url = %self.token_url, "Authenticating with OneRoster API");

        let response = self
            .http
            .post(&self.token_url)
            .basic_auth(&self.client_id, Some(&self.client_secret))
            .form(&[("grant_type", "client_credentials")])
            .send()
            .await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            warn!(status = %status, body = %body, "Authentication failed");
            return Err(ChalkError::Sync(format!(
                "OneRoster authentication failed with status {status}: {body}"
            )));
        }

        let token_response: TokenResponse = response
            .json()
            .await
            .map_err(|e| ChalkError::Sync(format!("Failed to parse token response: {e}")))?;

        let mut token = self.access_token.write().await;
        *token = Some(token_response.access_token);
        debug!("OneRoster authentication successful");

        Ok(())
    }

    /// The `Authorization` header value for the current token.
    async fn bearer(&self) -> Result<String> {
        let token = self.access_token.read().await;
        token
            .as_ref()
            .map(|t| format!("Bearer {t}"))
            .ok_or_else(|| {
                ChalkError::Sync("Not authenticated. Call authenticate() first.".to_string())
            })
    }

    /// GET `url` with the current token. A 401 re-authenticates and retries,
    /// at most [`MAX_REAUTH_PER_PAGE`] times; any other non-success status is
    /// an error naming the endpoint.
    async fn get_authorized(&self, url: &str, endpoint: &str) -> Result<Response> {
        let mut reauths = 0;
        loop {
            let bearer = self.bearer().await?;
            debug!(url = %url, "Fetching page");
            let response = self
                .http
                .get(url)
                .header("Authorization", &bearer)
                .send()
                .await?;
            let status = response.status();
            if status.is_success() {
                return Ok(response);
            }
            if should_reauthenticate(status) && reauths < MAX_REAUTH_PER_PAGE {
                reauths += 1;
                warn!(endpoint = %endpoint, "Token rejected mid-sync, re-authenticating");
                self.authenticate().await?;
                continue;
            }
            let body = response.text().await.unwrap_or_default();
            warn!(status = %status, endpoint = %endpoint, "API request failed");
            return Err(ChalkError::Sync(format!(
                "OneRoster API request to {endpoint} failed with status {status}: {body}"
            )));
        }
    }

    /// Fetch all pages of a paginated OneRoster endpoint.
    ///
    /// The `endpoint` is the relative path (e.g., "/orgs").
    /// The `wrapper_key` is the JSON key that wraps the results (e.g., "orgs").
    /// Returns a Vec of the deserialized response type for each non-empty
    /// page. Any failed or malformed page fails the whole call: a partial
    /// collection is never returned as if it were complete.
    pub async fn get_all<T: DeserializeOwned>(
        &self,
        endpoint: &str,
        wrapper_key: &str,
    ) -> Result<Vec<T>> {
        let mut results: Vec<T> = Vec::new();
        let mut offset: u64 = 0;

        for _ in 0..MAX_PAGES {
            let url = format!(
                "{}{endpoint}?limit={PAGE_LIMIT}&offset={offset}",
                self.base_url
            );
            let response = self.get_authorized(&url, endpoint).await?;
            let total = total_count(&response);
            let body = response.text().await?;

            let value: serde_json::Value = serde_json::from_str(&body)
                .map_err(|e| ChalkError::Sync(format!("Failed to parse API response: {e}")))?;
            let received = page_len(&value, endpoint, wrapper_key)?;

            if received > 0 {
                let page: T = serde_json::from_value(value).map_err(|e| {
                    ChalkError::Sync(format!(
                        "Failed to deserialize response for {endpoint}: {e}"
                    ))
                })?;
                results.push(page);
            }

            match next_page(offset, received, total) {
                PageStep::Done => {
                    debug!(endpoint = %endpoint, "Pagination complete");
                    return Ok(results);
                }
                PageStep::Continue(next) => offset = next,
            }
        }

        Err(ChalkError::Sync(format!(
            "OneRoster endpoint {endpoint} did not finish within {MAX_PAGES} pages"
        )))
    }

    /// Test the connection by authenticating and fetching the first page of orgs.
    pub async fn test_connection(&self) -> Result<()> {
        self.authenticate().await?;
        // Fetch first page of orgs with limit=1 to validate API access
        let url = format!("{}/orgs?limit=1", self.base_url);
        self.get_authorized(&url, "/orgs").await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn authenticate_success() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "test-token-123",
                "token_type": "Bearer",
                "expires_in": 3600
            })))
            .mount(&mock_server)
            .await;

        let token_url = format!("{}/oauth/token", mock_server.uri());
        let client =
            OneRosterClient::new(&mock_server.uri(), &token_url, "client_id", "client_secret");
        client.authenticate().await.unwrap();

        let token = client.access_token.read().await;
        assert_eq!(token.as_deref(), Some("test-token-123"));
    }

    #[tokio::test]
    async fn authenticate_failure() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(401).set_body_string("Unauthorized"))
            .mount(&mock_server)
            .await;

        let token_url = format!("{}/oauth/token", mock_server.uri());
        let client = OneRosterClient::new(&mock_server.uri(), &token_url, "bad_id", "bad_secret");
        let result = client.authenticate().await;
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("authentication failed"));
    }

    #[tokio::test]
    async fn get_all_single_page() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "test-token",
                "token_type": "Bearer"
            })))
            .mount(&mock_server)
            .await;

        Mock::given(method("GET"))
            .and(path("/orgs"))
            .and(query_param("offset", "0"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("X-Total-Count", "1")
                    .set_body_json(serde_json::json!({
                        "orgs": [
                            {
                                "sourcedId": "org-001",
                                "status": "active",
                                "dateLastModified": "2025-01-15T12:00:00Z",
                                "name": "Test District",
                                "type": "district"
                            }
                        ]
                    })),
            )
            .mount(&mock_server)
            .await;

        let token_url = format!("{}/oauth/token", mock_server.uri());
        let client = OneRosterClient::new(&mock_server.uri(), &token_url, "id", "secret");
        client.authenticate().await.unwrap();

        use crate::connectors::powerschool::models::OrgsResponse;
        let pages: Vec<OrgsResponse> = client.get_all("/orgs", "orgs").await.unwrap();

        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].orgs.len(), 1);
        assert_eq!(pages[0].orgs[0].sourced_id, "org-001");
    }

    #[tokio::test]
    async fn get_all_without_auth_fails() {
        let client = OneRosterClient::new(
            "http://localhost:1234",
            "http://localhost:1234/oauth/token",
            "id",
            "secret",
        );

        use crate::connectors::powerschool::models::OrgsResponse;
        let result: Result<Vec<OrgsResponse>> = client.get_all("/orgs", "orgs").await;
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Not authenticated"));
    }

    #[tokio::test]
    async fn test_connection_success() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "test-token",
                "token_type": "Bearer"
            })))
            .mount(&mock_server)
            .await;

        Mock::given(method("GET"))
            .and(path("/orgs"))
            .and(query_param("limit", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "orgs": [{"sourcedId": "org-001", "status": "active", "dateLastModified": "2025-01-15T12:00:00Z", "name": "Test", "type": "district"}]
            })))
            .mount(&mock_server)
            .await;

        let token_url = format!("{}/oauth/token", mock_server.uri());
        let client = OneRosterClient::new(&mock_server.uri(), &token_url, "id", "secret");
        client.test_connection().await.unwrap();
    }

    #[tokio::test]
    async fn token_response_deserialize() {
        let json = r#"{"access_token":"abc123","token_type":"Bearer","expires_in":3600}"#;
        let token: TokenResponse = serde_json::from_str(json).unwrap();
        assert_eq!(token.access_token, "abc123");
        assert_eq!(token.token_type, "Bearer");
        assert_eq!(token.expires_in, Some(3600));
    }

    #[tokio::test]
    async fn token_response_without_expires() {
        let json = r#"{"access_token":"abc123","token_type":"Bearer"}"#;
        let token: TokenResponse = serde_json::from_str(json).unwrap();
        assert_eq!(token.access_token, "abc123");
        assert_eq!(token.expires_in, None);
    }

    fn org_json(id: &str) -> serde_json::Value {
        serde_json::json!({
            "sourcedId": id,
            "status": "active",
            "dateLastModified": "2025-01-15T12:00:00Z",
            "name": id,
            "type": "school"
        })
    }

    async fn authed_client(server: &MockServer) -> OneRosterClient {
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "test-token",
                "token_type": "Bearer"
            })))
            .mount(server)
            .await;
        let token_url = format!("{}/oauth/token", server.uri());
        let client = OneRosterClient::new(&server.uri(), &token_url, "id", "secret");
        client.authenticate().await.unwrap();
        client
    }

    async fn mount_orgs_page(server: &MockServer, offset: &str, ids: &[&str]) {
        let orgs: Vec<serde_json::Value> = ids.iter().map(|id| org_json(id)).collect();
        Mock::given(method("GET"))
            .and(path("/orgs"))
            .and(query_param("offset", offset))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "orgs": orgs })),
            )
            .mount(server)
            .await;
    }

    fn org_ids(pages: &[crate::connectors::powerschool::models::OrgsResponse]) -> Vec<String> {
        pages
            .iter()
            .flat_map(|p| p.orgs.iter().map(|o| o.sourced_id.clone()))
            .collect()
    }

    /// Regression: a server that caps pages below `limit` (here at 2) used to
    /// have its first page read as the last one, so a sync silently returned
    /// the first two records as the whole roster. SisConnectorFetch's
    /// OkMeansComplete.
    #[tokio::test]
    async fn get_all_follows_a_server_that_caps_page_size() {
        let server = MockServer::start().await;
        let client = authed_client(&server).await;
        mount_orgs_page(&server, "0", &["o1", "o2"]).await;
        mount_orgs_page(&server, "2", &["o3", "o4"]).await;
        mount_orgs_page(&server, "4", &["o5"]).await;
        mount_orgs_page(&server, "5", &[]).await;

        use crate::connectors::powerschool::models::OrgsResponse;
        let pages: Vec<OrgsResponse> = client.get_all("/orgs", "orgs").await.unwrap();
        assert_eq!(org_ids(&pages), vec!["o1", "o2", "o3", "o4", "o5"]);
    }

    #[tokio::test]
    async fn get_all_stops_once_x_total_count_is_reached() {
        let server = MockServer::start().await;
        let client = authed_client(&server).await;
        for (offset, ids) in [("0", vec!["o1", "o2"]), ("2", vec!["o3"])] {
            let orgs: Vec<serde_json::Value> = ids.iter().map(|id| org_json(id)).collect();
            Mock::given(method("GET"))
                .and(path("/orgs"))
                .and(query_param("offset", offset))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("X-Total-Count", "3")
                        .set_body_json(serde_json::json!({ "orgs": orgs })),
                )
                .expect(1)
                .mount(&server)
                .await;
        }

        use crate::connectors::powerschool::models::OrgsResponse;
        let pages: Vec<OrgsResponse> = client.get_all("/orgs", "orgs").await.unwrap();
        assert_eq!(org_ids(&pages), vec!["o1", "o2", "o3"]);
        // `expect(1)` on each page, verified on drop: no probe past the total.
    }

    /// Regression: a 200 whose body lacks the wrapper array (an error
    /// envelope) used to read as "no more records" and end the collection.
    #[tokio::test]
    async fn get_all_fails_on_a_body_without_the_wrapper_array() {
        let server = MockServer::start().await;
        let client = authed_client(&server).await;
        mount_orgs_page(&server, "0", &["o1", "o2"]).await;
        Mock::given(method("GET"))
            .and(path("/orgs"))
            .and(query_param("offset", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "imsx_codeMajor": "failure",
                "imsx_description": "server busy"
            })))
            .mount(&server)
            .await;

        use crate::connectors::powerschool::models::OrgsResponse;
        let err = client
            .get_all::<OrgsResponse>("/orgs", "orgs")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no `orgs` array"), "{err}");
    }

    #[tokio::test]
    async fn get_all_fails_whole_when_a_later_page_errors() {
        let server = MockServer::start().await;
        let client = authed_client(&server).await;
        mount_orgs_page(&server, "0", &["o1", "o2"]).await;
        Mock::given(method("GET"))
            .and(path("/orgs"))
            .and(query_param("offset", "2"))
            .respond_with(ResponseTemplate::new(429).set_body_string("slow down"))
            .mount(&server)
            .await;

        use crate::connectors::powerschool::models::OrgsResponse;
        let err = client
            .get_all::<OrgsResponse>("/orgs", "orgs")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("429"), "{err}");
    }

    /// A token that expires mid-sync is refreshed once and the page retried,
    /// instead of failing a long sync on its last endpoint.
    #[tokio::test]
    async fn get_all_reauthenticates_once_on_401() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "test-token",
                "token_type": "Bearer"
            })))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/orgs"))
            .respond_with(ResponseTemplate::new(401))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        mount_orgs_page(&server, "0", &["o1"]).await;
        mount_orgs_page(&server, "1", &[]).await;

        let token_url = format!("{}/oauth/token", server.uri());
        let client = OneRosterClient::new(&server.uri(), &token_url, "id", "secret");
        client.authenticate().await.unwrap();

        use crate::connectors::powerschool::models::OrgsResponse;
        let pages: Vec<OrgsResponse> = client.get_all("/orgs", "orgs").await.unwrap();
        assert_eq!(org_ids(&pages), vec!["o1"]);
    }

    #[tokio::test]
    async fn get_all_gives_up_when_the_fresh_token_is_also_refused() {
        let server = MockServer::start().await;
        let client = authed_client(&server).await;
        Mock::given(method("GET"))
            .and(path("/orgs"))
            .respond_with(ResponseTemplate::new(401).set_body_string("revoked"))
            .expect(u64::from(MAX_REAUTH_PER_PAGE) + 1)
            .mount(&server)
            .await;

        use crate::connectors::powerschool::models::OrgsResponse;
        let err = client
            .get_all::<OrgsResponse>("/orgs", "orgs")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("401"), "{err}");
    }

    #[test]
    fn next_page_rules() {
        assert_eq!(next_page(0, 0, None), PageStep::Done);
        assert_eq!(next_page(0, 50, None), PageStep::Continue(50));
        assert_eq!(next_page(0, 100, Some(250)), PageStep::Continue(100));
        assert_eq!(next_page(200, 50, Some(250)), PageStep::Done);
        assert_eq!(next_page(u64::MAX, 1, None), PageStep::Continue(u64::MAX));
    }

    #[test]
    fn conforms_to_tla_sis_connector_fetch() {
        let spec = chalk_formal::Spec::load("SisConnectorFetch");
        spec.assert_int("PageLimit", PAGE_LIMIT as i64);
        spec.assert_int("MaxReauthPerPage", MAX_REAUTH_PER_PAGE);
        spec.assert_value(
            "Endpoints",
            chalk_formal::Value::Tuple(
                crate::connectors::ONEROSTER_COLLECTIONS
                    .iter()
                    .map(|(path, _)| chalk_formal::Value::from(*path))
                    .collect(),
            ),
        );

        // StopWhen: each observation, fed to the real next_page.
        let stops = |step: PageStep| step == PageStep::Done;
        let observed = [
            ("emptyPage", stops(next_page(0, 0, None))),
            ("totalReached", stops(next_page(0, 50, Some(50)))),
            ("shortPage", stops(next_page(0, PAGE_LIMIT / 2, None))),
        ];
        spec.assert_mapping("StopWhen", observed, |(k, _)| *k, |(_, v)| *v);

        let advance = match next_page(0, PAGE_LIMIT / 2, None) {
            PageStep::Continue(n) if n == PAGE_LIMIT / 2 => "received",
            PageStep::Continue(n) if n == PAGE_LIMIT => "limit",
            other => panic!("unexpected step {other:?}"),
        };
        spec.assert_value("AdvanceBy", advance);

        let missing = match page_len(&serde_json::json!({}), "/orgs", "orgs") {
            Ok(_) => "end",
            Err(_) => "error",
        };
        spec.assert_value("MissingWrapperKey", missing);

        let reauth: std::collections::BTreeSet<chalk_formal::Value> = (100u16..600)
            .filter_map(|code| StatusCode::from_u16(code).ok())
            .filter(|s| should_reauthenticate(*s))
            .map(|s| chalk_formal::Value::from(u32::from(s.as_u16())))
            .collect();
        spec.assert_value("ReauthStatuses", chalk_formal::Value::Set(reauth));
    }
}
