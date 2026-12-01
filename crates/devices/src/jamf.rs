//! Jamf Pro connector — iPads (mobile devices) via the Jamf Pro API.
//!
//! Read-only: an OAuth client-credentials token from `/api/v1/oauth/token`, then
//! a paged walk of `/api/v2/mobile-devices`, normalized into [`MdmDevice`]s.
//! A school creates an API client with the Mobile Devices read privilege and
//! pastes its server URL, client id and client secret into `chalk.toml`.
//!
//! This now targets Jamf Pro's real OAuth and inventory endpoints; CI still
//! exercises it against realistic mocked payloads until somebody reports a
//! live-tenant run.

use std::sync::Arc;

use async_trait::async_trait;
use chalk_core::config::JamfConfig;
use chalk_core::error::{ChalkError, Result};
use chalk_core::models::asset::AssetType;
use serde::Deserialize;

use crate::mdm::{MdmConnector, MdmDevice, MdmSource};

pub struct JamfConnector {
    config: JamfConfig,
    http: reqwest::Client,
}

impl JamfConnector {
    pub fn new(config: JamfConfig) -> Self {
        Self {
            config,
            http: reqwest::Client::new(),
        }
    }

    fn base(&self) -> String {
        self.config.url.trim().trim_end_matches('/').to_string()
    }

    async fn token(&self) -> Result<String> {
        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: String,
        }
        let response = self
            .http
            .post(format!("{}{TOKEN_PATH}", self.base()))
            .form(&[
                ("client_id", self.config.client_id.trim()),
                ("client_secret", self.config.client_secret.trim()),
                ("grant_type", "client_credentials"),
            ])
            .send()
            .await
            .map_err(|e| ChalkError::Sync(format!("Jamf token request failed: {e}")))?;
        if !response.status().is_success() {
            return Err(ChalkError::Sync(format!(
                "Jamf token request was refused ({})",
                response.status()
            )));
        }
        let token: TokenResponse = response
            .json()
            .await
            .map_err(|e| ChalkError::Sync(format!("Jamf token response unreadable: {e}")))?;
        Ok(token.access_token)
    }
}

/// One row of `/api/v2/mobile-devices`, only the fields Chalk reads.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JamfMobileDevice {
    id: String,
    #[serde(default)]
    serial_number: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    os_version: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JamfPage {
    /// Absent on some proxies and older servers — never read as zero.
    #[serde(default)]
    total_count: Option<i64>,
    #[serde(default)]
    results: Vec<JamfMobileDevice>,
}

/// Jamf Pro's client-credentials endpoint. Not `/api/v1/oauth/token`: that
/// path does not exist, and `/api/v1/auth/token` is the basic-auth flow.
pub const TOKEN_PATH: &str = "/api/oauth/token";

/// Devices asked for per page.
pub const PAGE_SIZE: usize = 200;

/// Whether the walk is over after a page of `got` devices, `seen` so far.
///
/// Ends on an empty page (a total that lies high must not loop forever) or
/// once a reported total is reached. A short page ends nothing — a server
/// that caps `page-size` below what was asked returns short pages that are
/// not the last — and neither does a *missing* total: reading it as zero used
/// to stop after page one and silently drop the rest of the fleet.
pub fn walk_is_done(got: usize, seen: usize, total: Option<i64>) -> bool {
    got == 0 || total.is_some_and(|t| seen as i64 >= t)
}

fn to_mdm_device(d: JamfMobileDevice) -> MdmDevice {
    MdmDevice {
        external_id: d.id,
        serial_number: d.serial_number.filter(|s| !s.trim().is_empty()),
        asset_tag: None,
        make: Some("Apple".to_string()),
        model: d.model.filter(|s| !s.trim().is_empty()),
        os_version: d.os_version.filter(|s| !s.trim().is_empty()),
        // Jamf's `username` is only usable when it is actually an email — the
        // engine matches exact roster addresses and nothing else.
        user_email: d.username.filter(|u| u.contains('@')),
        asset_type: AssetType::Tablet,
    }
}

#[async_trait]
impl MdmConnector for JamfConnector {
    fn source(&self) -> MdmSource {
        MdmSource::Jamf
    }

    async fn fetch_devices(&self) -> Result<Vec<MdmDevice>> {
        let token = self.token().await?;
        let mut out = Vec::new();
        let mut page = 0usize;
        loop {
            // Sorted by id so the pages are a stable partition of the fleet:
            // unsorted, a device can shift between pages mid-walk and be
            // seen twice or not at all.
            let url = format!(
                "{}/api/v2/mobile-devices?page={page}&page-size={PAGE_SIZE}&sort=id%3Aasc",
                self.base(),
            );
            let response = self
                .http
                .get(&url)
                .bearer_auth(&token)
                .send()
                .await
                .map_err(|e| ChalkError::Sync(format!("Jamf device list failed: {e}")))?;
            if !response.status().is_success() {
                return Err(ChalkError::Sync(format!(
                    "Jamf device list was refused ({})",
                    response.status()
                )));
            }
            let body: JamfPage = response
                .json()
                .await
                .map_err(|e| ChalkError::Sync(format!("Jamf device page unreadable: {e}")))?;
            let got = body.results.len();
            out.extend(body.results.into_iter().map(to_mdm_device));
            if walk_is_done(got, out.len(), body.total_count) {
                break;
            }
            page += 1;
        }
        Ok(out)
    }
}

/// Build the connector the CLI and job handler share.
pub fn connector(config: JamfConfig) -> Arc<dyn MdmConnector> {
    Arc::new(JamfConnector::new(config))
}

#[cfg(test)]
mod tests;
