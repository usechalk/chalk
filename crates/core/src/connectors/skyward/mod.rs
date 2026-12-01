pub mod mapper;

use async_trait::async_trait;
use tracing::info;

use crate::connectors::oneroster_client::OneRosterClient;
use crate::connectors::{fetch_oneroster_payload, SisConnector, SyncPayload};
use chalk_model::config::SisConfig;
use chalk_model::error::{ChalkError, Result};

use self::mapper::SkywardMapper;

pub const PROVIDER_NAME: &str = "skyward";

/// Skyward SIS connector implementing the OneRoster 1.1 API.
pub struct SkywardConnector {
    client: OneRosterClient,
}

impl SkywardConnector {
    pub fn new(config: &SisConfig) -> Result<Self> {
        let token_url = config
            .token_url
            .as_ref()
            .ok_or_else(|| ChalkError::Config("token_url is required for Skyward".into()))?;
        let client = OneRosterClient::new(
            &config.base_url,
            token_url,
            &config.client_id,
            &config.client_secret,
        );
        Ok(Self { client })
    }
}

#[async_trait]
impl SisConnector for SkywardConnector {
    async fn full_sync(&self) -> Result<SyncPayload> {
        fetch_oneroster_payload::<SkywardMapper>(&self.client, PROVIDER_NAME).await
    }

    async fn test_connection(&self) -> Result<()> {
        info!("Testing Skyward connection");
        self.client.test_connection().await?;
        info!("Skyward connection test successful");
        Ok(())
    }

    fn provider_name(&self) -> &str {
        PROVIDER_NAME
    }
}
