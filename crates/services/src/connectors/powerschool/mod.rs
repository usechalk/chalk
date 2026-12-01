pub mod mapper;
pub mod models;

use async_trait::async_trait;
use tracing::info;

use crate::connectors::oneroster_client::OneRosterClient;
use crate::connectors::{fetch_oneroster_payload, SisConnector, SyncPayload};
use chalk_model::config::SisConfig;
use chalk_model::error::Result;

use self::mapper::PowerSchoolMapper;

pub const PROVIDER_NAME: &str = "powerschool";

/// PowerSchool SIS connector implementing the OneRoster 1.1 API.
pub struct PowerSchoolConnector {
    client: OneRosterClient,
}

impl PowerSchoolConnector {
    pub fn new(config: &SisConfig) -> Self {
        let (api_base, token_url) = Self::endpoints(config);
        let client = OneRosterClient::new(
            &api_base,
            &token_url,
            &config.client_id,
            &config.client_secret,
        );
        Self { client }
    }

    /// `(OneRoster API base, OAuth token URL)` for a PowerSchool server.
    ///
    /// The token URL is derived from `base_url` unless the operator configured
    /// one explicitly (`token_url` is documented as optional for PowerSchool,
    /// so a configured value must win). A trailing slash on `base_url` is
    /// dropped first so neither URL gets a `//` in its path.
    pub fn endpoints(config: &SisConfig) -> (String, String) {
        let base = config.base_url.trim_end_matches('/');
        let token_url = config
            .token_url
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("{base}/oauth/access_token"));
        (format!("{base}/api/ims/oneroster/v1p1"), token_url)
    }

    /// Create from a pre-built client (useful for testing).
    pub fn from_client(client: OneRosterClient) -> Self {
        Self { client }
    }
}

#[async_trait]
impl SisConnector for PowerSchoolConnector {
    async fn full_sync(&self) -> Result<SyncPayload> {
        fetch_oneroster_payload::<PowerSchoolMapper>(&self.client, PROVIDER_NAME).await
    }

    async fn test_connection(&self) -> Result<()> {
        info!("Testing PowerSchool connection");
        self.client.test_connection().await?;
        info!("PowerSchool connection test successful");
        Ok(())
    }

    fn provider_name(&self) -> &str {
        PROVIDER_NAME
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(base_url: &str, token_url: Option<&str>) -> SisConfig {
        SisConfig {
            base_url: base_url.to_string(),
            token_url: token_url.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn endpoints_derive_the_token_url_from_base_url() {
        let (api, token) = PowerSchoolConnector::endpoints(&config("https://ps.example.com", None));
        assert_eq!(api, "https://ps.example.com/api/ims/oneroster/v1p1");
        assert_eq!(token, "https://ps.example.com/oauth/access_token");
    }

    /// Regression: a trailing slash on base_url produced
    /// `https://ps.example.com//oauth/access_token`.
    #[test]
    fn endpoints_ignore_a_trailing_slash_on_base_url() {
        let (api, token) =
            PowerSchoolConnector::endpoints(&config("https://ps.example.com/", None));
        assert_eq!(api, "https://ps.example.com/api/ims/oneroster/v1p1");
        assert_eq!(token, "https://ps.example.com/oauth/access_token");
    }

    /// Regression: a configured PowerSchool `token_url` was silently ignored.
    #[test]
    fn endpoints_prefer_a_configured_token_url() {
        let (_, token) = PowerSchoolConnector::endpoints(&config(
            "https://ps.example.com",
            Some("https://auth.example.com/token"),
        ));
        assert_eq!(token, "https://auth.example.com/token");
        let (_, blank) =
            PowerSchoolConnector::endpoints(&config("https://ps.example.com", Some("  ")));
        assert_eq!(blank, "https://ps.example.com/oauth/access_token");
    }

    #[test]
    fn provider_name_is_stable() {
        let connector = PowerSchoolConnector::new(&config("https://ps.example.com", None));
        assert_eq!(connector.provider_name(), "powerschool");
    }
}
