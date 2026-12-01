pub mod mapper;

use async_trait::async_trait;
use tracing::info;

use crate::connectors::oneroster_client::OneRosterClient;
use crate::connectors::{fetch_oneroster_payload, SisConnector, SyncPayload};
use chalk_model::config::SisConfig;
use chalk_model::error::{ChalkError, Result};

use self::mapper::InfiniteCampusMapper;

pub const PROVIDER_NAME: &str = "infinite_campus";

/// Infinite Campus SIS connector implementing the OneRoster 1.1 API.
pub struct InfiniteCampusConnector {
    client: OneRosterClient,
}

impl InfiniteCampusConnector {
    pub fn new(config: &SisConfig) -> Result<Self> {
        let token_url = config.token_url.as_ref().ok_or_else(|| {
            ChalkError::Config("token_url is required for Infinite Campus".into())
        })?;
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
impl SisConnector for InfiniteCampusConnector {
    async fn full_sync(&self) -> Result<SyncPayload> {
        fetch_oneroster_payload::<InfiniteCampusMapper>(&self.client, PROVIDER_NAME).await
    }

    async fn test_connection(&self) -> Result<()> {
        info!("Testing Infinite Campus connection");
        self.client.test_connection().await?;
        info!("Infinite Campus connection test successful");
        Ok(())
    }

    fn provider_name(&self) -> &str {
        PROVIDER_NAME
    }
}
