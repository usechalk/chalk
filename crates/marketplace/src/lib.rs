//! Chalk Marketplace — Client-side marketplace integration for vendor connections.
//!
//! Planned for Phase 2. This crate will handle vendor discovery, data sharing
//! consent, and peer-to-peer roster data exchange.

/// Returns whether the marketplace feature is enabled.
pub fn is_enabled() -> bool {
    false
}

/// Placeholder: Sync webhook endpoints from the marketplace.
///
/// In a future version, this will fetch webhook endpoint configurations
/// from partner marketplace subscriptions and return them for registration.
pub async fn sync_webhook_endpoints() -> Vec<()> {
    // TODO: Phase 2 — fetch partner webhook subscriptions from marketplace API
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Poll a future that never waits (the stub is ready at once).
    fn ready<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match f.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(out) => out,
            std::task::Poll::Pending => panic!("sync_webhook_endpoints waited on something"),
        }
    }

    #[test]
    fn conforms_to_tla_platform_seams_marketplace() {
        let spec = chalk_formal::Spec::load("PlatformSeams");
        spec.assert_value("MarketplaceEnabled", is_enabled());
        let endpoints: Vec<String> = ready(sync_webhook_endpoints())
            .iter()
            .map(|()| "endpoint".to_string())
            .collect();
        spec.assert_strings("MarketplaceEndpoints", endpoints);
    }
}
