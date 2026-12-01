//! Error types for the Chalk core crate.

use thiserror::Error;

/// Top-level error type for all Chalk core operations.
#[derive(Debug, Error)]
pub enum ChalkError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("sync error: {0}")]
    Sync(String),

    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),

    #[error("IDP error: {0}")]
    Idp(String),

    #[error("Google Sync error: {0}")]
    GoogleSync(String),

    #[error("authentication error: {0}")]
    Auth(String),

    #[error("SAML error: {0}")]
    Saml(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("platform migration error: {0}")]
    PlatformMigration(String),

    #[error("webhook error: {0}")]
    Webhook(String),

    /// Input a person supplied that cannot be accepted.
    ///
    /// Distinct from `Config` because the message is written for the person
    /// who typed it and is safe to show them — a handler can render this
    /// straight into a form, which it must never do with a database or
    /// upstream-API error.
    #[error("{0}")]
    Validation(String),

    #[error("OIDC error: {0}")]
    Oidc(String),

    #[error("AD Sync error: {0}")]
    AdSync(String),
}

/// A convenience Result alias that defaults to [`ChalkError`].
pub type Result<T> = std::result::Result<T, ChalkError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_error_display() {
        let err = ChalkError::Config("missing field".into());
        assert_eq!(err.to_string(), "configuration error: missing field");
    }

    #[test]
    fn io_error_from() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file not found");
        let err = ChalkError::from(io_err);
        assert!(matches!(err, ChalkError::Io(_)));
        assert!(err.to_string().contains("file not found"));
    }

    #[test]
    fn serialization_error_display() {
        let err = ChalkError::Serialization("invalid JSON".into());
        assert_eq!(err.to_string(), "serialization error: invalid JSON");
    }

    #[test]
    fn sync_error_display() {
        let err = ChalkError::Sync("timeout".into());
        assert_eq!(err.to_string(), "sync error: timeout");
    }

    #[test]
    fn result_alias_works() {
        let ok: Result<i32> = Ok(42);
        assert!(ok.is_ok());

        let err: Result<i32> = Err(ChalkError::Config("bad".into()));
        assert!(err.is_err());
    }

    #[test]
    fn idp_error_display() {
        let err = ChalkError::Idp("session expired".into());
        assert_eq!(err.to_string(), "IDP error: session expired");
    }

    #[test]
    fn google_sync_error_display() {
        let err = ChalkError::GoogleSync("rate limited".into());
        assert_eq!(err.to_string(), "Google Sync error: rate limited");
    }

    #[test]
    fn auth_error_display() {
        let err = ChalkError::Auth("invalid credentials".into());
        assert_eq!(err.to_string(), "authentication error: invalid credentials");
    }

    #[test]
    fn saml_error_display() {
        let err = ChalkError::Saml("invalid assertion".into());
        assert_eq!(err.to_string(), "SAML error: invalid assertion");
    }

    #[test]
    fn crypto_error_display() {
        let err = ChalkError::Crypto("decryption failed".into());
        assert_eq!(err.to_string(), "crypto error: decryption failed");
    }

    #[test]
    fn webhook_error_display() {
        let err = ChalkError::Webhook("delivery failed".into());
        assert_eq!(err.to_string(), "webhook error: delivery failed");
    }

    #[test]
    fn platform_migration_error_display() {
        let err = ChalkError::PlatformMigration("unsupported format".into());
        assert_eq!(
            err.to_string(),
            "platform migration error: unsupported format"
        );
    }

    #[test]
    fn oidc_error_display() {
        let err = ChalkError::Oidc("invalid grant".into());
        assert_eq!(err.to_string(), "OIDC error: invalid grant");
    }

    #[test]
    fn ad_sync_error_display() {
        let err = ChalkError::AdSync("LDAP connection timeout".into());
        assert_eq!(err.to_string(), "AD Sync error: LDAP connection timeout");
    }

    /// The name PlatformSeams gives each kind. Exhaustive on purpose: a new
    /// variant does not compile until it is named here, and then the spec's
    /// DisplayPrefix must name it too.
    fn kind(e: &ChalkError) -> &'static str {
        match e {
            ChalkError::Config(_) => "config",
            ChalkError::Database(_) => "database",
            ChalkError::Io(_) => "io",
            ChalkError::Serialization(_) => "serialization",
            ChalkError::Sync(_) => "sync",
            ChalkError::Http(_) => "http",
            ChalkError::Migration(_) => "migration",
            ChalkError::Idp(_) => "idp",
            ChalkError::GoogleSync(_) => "google_sync",
            ChalkError::Auth(_) => "auth",
            ChalkError::Saml(_) => "saml",
            ChalkError::Crypto(_) => "crypto",
            ChalkError::PlatformMigration(_) => "platform_migration",
            ChalkError::Webhook(_) => "webhook",
            ChalkError::Validation(_) => "validation",
            ChalkError::Oidc(_) => "oidc",
            ChalkError::AdSync(_) => "ad_sync",
        }
    }

    /// The wrapped message or error, as its own Display renders it.
    fn detail(e: &ChalkError) -> String {
        match e {
            ChalkError::Database(inner) => inner.to_string(),
            ChalkError::Io(inner) => inner.to_string(),
            ChalkError::Http(inner) => inner.to_string(),
            ChalkError::Migration(inner) => inner.to_string(),
            ChalkError::Config(m)
            | ChalkError::Serialization(m)
            | ChalkError::Sync(m)
            | ChalkError::Idp(m)
            | ChalkError::GoogleSync(m)
            | ChalkError::Auth(m)
            | ChalkError::Saml(m)
            | ChalkError::Crypto(m)
            | ChalkError::PlatformMigration(m)
            | ChalkError::Webhook(m)
            | ChalkError::Validation(m)
            | ChalkError::Oidc(m)
            | ChalkError::AdSync(m) => m.clone(),
        }
    }

    fn one_of_each() -> Vec<ChalkError> {
        let m = || "detail".to_string();
        let http = reqwest::Client::new()
            .get("not a url")
            .build()
            .expect_err("an unparseable URL is a reqwest error");
        vec![
            ChalkError::Config(m()),
            ChalkError::Database(sqlx::Error::RowNotFound),
            ChalkError::Io(std::io::Error::other("detail")),
            ChalkError::Serialization(m()),
            ChalkError::Sync(m()),
            ChalkError::Http(http),
            ChalkError::Migration(sqlx::migrate::MigrateError::VersionMissing(7)),
            ChalkError::Idp(m()),
            ChalkError::GoogleSync(m()),
            ChalkError::Auth(m()),
            ChalkError::Saml(m()),
            ChalkError::Crypto(m()),
            ChalkError::PlatformMigration(m()),
            ChalkError::Webhook(m()),
            ChalkError::Validation(m()),
            ChalkError::Oidc(m()),
            ChalkError::AdSync(m()),
        ]
    }

    #[test]
    fn conforms_to_tla_platform_seams_errors() {
        let spec = chalk_formal::Spec::load("PlatformSeams");
        let errors = one_of_each();
        let kinds: std::collections::BTreeSet<&str> = errors.iter().map(kind).collect();
        assert_eq!(kinds.len(), errors.len(), "one sample per kind");
        // Every kind displays as its prefix followed by its own detail.
        spec.assert_mapping(
            "DisplayPrefix",
            &errors,
            |e| kind(e),
            |e| {
                let shown = e.to_string();
                let detail = detail(e);
                shown
                    .strip_suffix(detail.as_str())
                    .unwrap_or_else(|| panic!("{shown:?} does not end with {detail:?}"))
                    .to_string()
            },
        );
        // Only a kind whose Display is the bare message is user-facing.
        spec.assert_predicate(
            "UserFacingKinds",
            &errors,
            |e| kind(e),
            |e| e.to_string() == detail(e),
        );
    }
}
