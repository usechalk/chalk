use std::path::Path;
use std::time::Instant;

use chalk_core::config::{ChalkConfig, SisProvider};
use chalk_core::connectors::infinite_campus::InfiniteCampusConnector;
use chalk_core::connectors::oneroster_csv::OneRosterCsvConnector;
use chalk_core::connectors::powerschool::PowerSchoolConnector;
use chalk_core::connectors::skyward::SkywardConnector;
use chalk_core::connectors::SisConnector;
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::models::sync::{SyncRun, SyncStatus};
use chalk_core::sync::{PasswordGenConfig, SyncEngine};
use chalk_core::webhooks::delivery::{load_all_endpoints, WebhookDeliveryEngine};
use chalk_idp::auth::hash_password;
use tracing::{error, info, warn};

use super::common;

/// Run the `sync` command: connect to the configured SIS and sync data.
pub async fn run(config_path: &str, dry_run: bool) -> anyhow::Result<()> {
    let config = ChalkConfig::load(Path::new(config_path))?;
    config.validate()?;

    info!("Loaded configuration from {}", config_path);

    if !config.sis.enabled {
        warn!("SIS integration is not enabled in the configuration");
        println!("SIS integration is disabled. Enable it in your config file first.");
        return Ok(());
    }

    common::assert_sqlite_only(&config.chalk.database.driver)?;

    // Connect to the database
    let path = config
        .chalk
        .database
        .path
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("SQLite path not configured"))?;
    let connect_str = format!("sqlite:{}?mode=rwc", path);
    let pool = DatabasePool::new_sqlite(&connect_str).await?;

    info!("Connected to database");

    // Create the connector based on the configured provider. Pre-1.4 a
    // missing `provider` silently meant PowerSchool; the implicit default was
    // removed in 1.4, so refuse to run rather than guess.
    let provider = config.sis.provider.clone().ok_or_else(|| {
        anyhow::anyhow!(
            "sis.provider is not set. Set `provider = \"powerschool\"` (or another supported \
             provider) under [sis] in your config, then re-run."
        )
    })?;
    let connector: Box<dyn SisConnector> = match provider {
        SisProvider::PowerSchool => Box::new(PowerSchoolConnector::new(&config.sis)),
        SisProvider::InfiniteCampus => Box::new(InfiniteCampusConnector::new(&config.sis)?),
        SisProvider::Skyward => Box::new(SkywardConnector::new(&config.sis)?),
        SisProvider::OneRosterCsv => Box::new(OneRosterCsvConnector::new(&config.sis)?),
    };

    if dry_run {
        println!("Dry run mode - testing connection only");
        println!("Provider: {}", connector.provider_name());
        println!("Base URL: {}", config.sis.base_url);

        return dry_run_verdict(connector.test_connection().await);
    }

    // Full sync
    println!("Starting sync with {}...", connector.provider_name());
    let start = Instant::now();

    let repo = SqliteRepository::new(common::unwrap_sqlite_pool(pool)?);
    let engine = SyncEngine::new(repo);

    // Build password generation config if pattern is set
    let pw_config = config
        .idp
        .default_password_pattern
        .as_ref()
        .filter(|_| !config.idp.default_password_roles.is_empty())
        .map(|pattern| PasswordGenConfig {
            pattern: pattern.clone(),
            roles: config.idp.default_password_roles.clone(),
            hash_fn: Box::new(|password: &str| hash_password(password)),
        });

    match engine
        .run_with_webhooks(connector.as_ref(), pw_config.as_ref())
        .await
    {
        // A failed sync comes back as `Ok` with a failed run. It used to be
        // printed as "Sync completed successfully" and exit 0, so a cron job
        // never noticed a sync that had stopped working.
        Ok((sync_run, _)) if failure_of(&sync_run).is_some() => {
            let reason = failure_of(&sync_run).unwrap_or_default();
            error!("Sync failed: {reason}");
            println!("Sync failed: {reason}");
            return Err(anyhow::anyhow!("sync run {} failed: {reason}", sync_run.id));
        }
        Ok((sync_run, changeset)) => {
            let duration = start.elapsed();
            println!(
                "Sync completed successfully in {:.1}s",
                duration.as_secs_f64()
            );
            println!("  Provider:    {}", sync_run.provider);
            println!("  Orgs:        {}", sync_run.orgs_synced);
            println!("  Users:       {}", sync_run.users_synced);
            println!("  Courses:     {}", sync_run.courses_synced);
            println!("  Classes:     {}", sync_run.classes_synced);
            println!("  Enrollments: {}", sync_run.enrollments_synced);
            println!("  Changes:     {}", changeset.changes.len());

            // Deliver webhooks if any endpoints are configured
            if !changeset.changes.is_empty() {
                match load_all_endpoints(&config.webhooks, &engine.repo).await {
                    Ok(endpoints) if !endpoints.is_empty() => {
                        println!("Delivering webhooks to {} endpoint(s)...", endpoints.len());
                        let delivery_engine = WebhookDeliveryEngine::new();
                        if let Err(e) = delivery_engine
                            .deliver_all(&endpoints, &changeset, &engine.repo)
                            .await
                        {
                            error!("Webhook delivery failed: {e}");
                            println!("  Webhook delivery error: {e}");
                        } else {
                            println!("  Webhooks delivered successfully");
                        }
                    }
                    Ok(_) => {
                        info!("No webhook endpoints configured, skipping delivery");
                    }
                    Err(e) => {
                        warn!("Failed to load webhook endpoints: {e}");
                    }
                }
            }
        }
        Err(e) => {
            error!("Sync failed: {e}");
            println!("Sync failed: {e}");
            return Err(e.into());
        }
    }

    Ok(())
}

/// The dry run's verdict. A failed connection test exits non-zero, like a
/// failed sync — it used to print FAILED and exit 0, so a script checking
/// credentials with `chalk sync --dry-run` never saw the failure.
fn dry_run_verdict(test: chalk_core::error::Result<()>) -> anyhow::Result<()> {
    match test {
        Ok(()) => {
            println!("Connection test: SUCCESS");
            info!("Dry run connection test passed");
            Ok(())
        }
        Err(e) => {
            println!("Connection test: FAILED - {e}");
            error!("Dry run connection test failed: {e}");
            Err(anyhow::anyhow!("SIS connection test failed: {e}"))
        }
    }
}

/// Why a returned run is not a success, or `None` when it completed. Anything
/// but `completed` is a failure to report: a run still `running` here means
/// the engine could not settle it.
fn failure_of(run: &SyncRun) -> Option<String> {
    (run.status != SyncStatus::Completed).then(|| {
        run.error_message
            .clone()
            .unwrap_or_else(|| format!("the run ended {}", run.status.as_str()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn run(status: SyncStatus, error: Option<&str>) -> SyncRun {
        SyncRun {
            id: 7,
            provider: "powerschool".into(),
            status,
            started_at: Utc::now(),
            completed_at: None,
            error_message: error.map(str::to_string),
            users_synced: 0,
            orgs_synced: 0,
            courses_synced: 0,
            classes_synced: 0,
            enrollments_synced: 0,
        }
    }

    /// The regression: a failed run was reported as a success (exit 0).
    #[test]
    fn only_a_completed_run_is_a_success() {
        assert_eq!(failure_of(&run(SyncStatus::Completed, None)), None);
        assert_eq!(
            failure_of(&run(SyncStatus::Failed, Some("401 from PowerSchool"))).as_deref(),
            Some("401 from PowerSchool")
        );
        assert!(failure_of(&run(SyncStatus::Running, None))
            .unwrap()
            .contains("running"));
    }

    #[test]
    fn a_failed_dry_run_connection_test_exits_non_zero() {
        assert!(dry_run_verdict(Ok(())).is_ok());
        let err = dry_run_verdict(Err(chalk_core::error::ChalkError::Sync(
            "401 from PowerSchool".into(),
        )))
        .unwrap_err();
        assert!(err.to_string().contains("401 from PowerSchool"));
    }

    /// The spec this command's exit status is modelled in.
    #[test]
    fn conforms_to_tla_sis_sync_run_terminal_statuses() {
        let spec = chalk_formal::Spec::load("SisSyncRun");
        spec.assert_predicate(
            "TerminalStatuses",
            SyncStatus::ALL,
            |s| s.as_str(),
            |s| s.is_terminal(),
        );
    }
}
