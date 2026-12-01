//! `chalk mdm sync` — pull the Intune and/or Jamf fleets into the inventory.
//!
//! Read-only against the MDM, like every sync. `--dry-run` walks the whole
//! fleet and prints what would happen without writing a row — the same
//! contract `chalk sync --dry-run` honors.

use std::sync::Arc;

use chalk_core::config::ChalkConfig;
use chalk_core::db::repository::{AssetEventRepository, AssetRepository, UserRepository};
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_devices::mdm::{MdmConnector, MdmSource, MdmSyncEngine, MdmSyncSummary};

use super::common;

pub async fn sync(config_path: &str, source: &str, dry_run: bool) -> anyhow::Result<()> {
    let config = ChalkConfig::load(std::path::Path::new(config_path))?;
    config.validate()?;
    common::assert_sqlite_only(&config.chalk.database.driver)?;
    let path = config
        .chalk
        .database
        .path
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("SQLite path not configured"))?;
    let pool = DatabasePool::new_sqlite(&format!("sqlite:{path}?mode=rwc")).await?;
    let repo = Arc::new(SqliteRepository::new(common::unwrap_sqlite_pool(pool)?));
    let repos = MdmRepos {
        assets: repo.clone(),
        events: repo.clone(),
        roster: repo,
    };

    sync_requested(
        &config,
        source,
        dry_run,
        &repos,
        |s, outcome| match outcome {
            Ok(summary) => print_summary(s, dry_run, summary),
            Err(e) => eprintln!("{} sync failed: {e}", s.as_str()),
        },
    )
    .await
}

/// The repositories an MDM sync engine reads and writes.
pub struct MdmRepos {
    pub assets: Arc<dyn AssetRepository>,
    pub events: Arc<dyn AssetEventRepository>,
    pub roster: Arc<dyn UserRepository>,
}

/// Sync every console `source` names, one engine each, reporting each
/// outcome to `report` as it lands. Shared by `chalk mdm sync` and the
/// `mdm_sync` job, so the two cannot disagree about which consoles run.
///
/// Every requested connector is resolved before any sync runs, so a
/// configuration mistake fails fast rather than after half the fleets. Then
/// one console failing must not cost the district the other's sync: each
/// runs, each reports, and this fails at the end naming every console that
/// failed.
pub async fn sync_requested(
    config: &ChalkConfig,
    source: &str,
    dry_run: bool,
    repos: &MdmRepos,
    mut report: impl FnMut(MdmSource, &chalk_core::error::Result<MdmSyncSummary>),
) -> anyhow::Result<()> {
    let connectors = requested_sources(config, source)?
        .into_iter()
        .map(|s| connector_for(config, s).map(|c| (s, c)))
        .collect::<anyhow::Result<Vec<_>>>()?;

    let mut failures: Vec<String> = Vec::new();
    for (s, connector) in connectors {
        let engine = MdmSyncEngine::new(
            repos.assets.clone(),
            repos.events.clone(),
            repos.roster.clone(),
            connector,
        );
        let outcome = engine.run_sync(dry_run).await;
        report(s, &outcome);
        if let Err(e) = outcome {
            failures.push(format!("{}: {e}", s.as_str()));
        }
    }
    if !failures.is_empty() {
        anyhow::bail!("MDM sync failed for {}", failures.join("; "));
    }
    Ok(())
}

/// The consoles `--source` names: one of them, or every configured one for
/// `all`.
pub fn requested_sources(config: &ChalkConfig, source: &str) -> anyhow::Result<Vec<MdmSource>> {
    match source.trim().to_ascii_lowercase().as_str() {
        "all" => {
            let mut all = Vec::new();
            if config.mdm.intune.is_configured() {
                all.push(MdmSource::Intune);
            }
            if config.mdm.jamf.is_configured() {
                all.push(MdmSource::Jamf);
            }
            if all.is_empty() {
                anyhow::bail!(
                    "no MDM connector is configured — add [mdm.intune] or [mdm.jamf] \
                     to chalk.toml first"
                );
            }
            Ok(all)
        }
        other => match MdmSource::parse(other) {
            Some(s) => Ok(vec![s]),
            None => anyhow::bail!("unknown MDM source {other:?} — use intune, jamf, or all"),
        },
    }
}

/// The read-only connector for one console, or why it cannot be built.
pub fn connector_for(
    config: &ChalkConfig,
    source: MdmSource,
) -> anyhow::Result<Arc<dyn MdmConnector>> {
    Ok(match source {
        MdmSource::Intune => {
            if !config.mdm.intune.is_configured() {
                anyhow::bail!("[mdm.intune] is not configured in chalk.toml");
            }
            chalk_devices::intune::connector(config.mdm.intune.clone())
        }
        MdmSource::Jamf => {
            if !config.mdm.jamf.is_configured() {
                anyhow::bail!("[mdm.jamf] is not configured in chalk.toml");
            }
            chalk_devices::jamf::connector(config.mdm.jamf.clone())
        }
    })
}

fn print_summary(source: MdmSource, dry_run: bool, s: &MdmSyncSummary) {
    let mode = if dry_run {
        " (dry run — nothing written)"
    } else {
        ""
    };
    println!("{} sync{mode}:", source.as_str());
    println!("  fetched:   {}", s.fetched);
    println!("  created:   {}", s.created);
    println!("  updated:   {}", s.updated);
    println!("  matched:   {}", s.matched);
    println!("  unmatched: {}", s.unmatched);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A config with both consoles pointing at a closed local port, so every
    /// connector fails fast without touching the network.
    fn unreachable_config(dir: &std::path::Path) -> String {
        let db = dir.join("chalk.db");
        let path = dir.join("chalk.toml");
        std::fs::write(
            &path,
            format!(
                "[chalk]\ninstance_name = \"Test\"\ndata_dir = \"{dir}\"\n\
                 [chalk.database]\ndriver = \"sqlite\"\npath = \"{db}\"\n\
                 [mdm.intune]\nenabled = true\ntenant_id = \"t\"\nclient_id = \"c\"\n\
                 client_secret = \"s\"\nbase_url = \"http://127.0.0.1:9\"\n\
                 [mdm.jamf]\nenabled = true\nurl = \"http://127.0.0.1:9\"\n\
                 client_id = \"c\"\nclient_secret = \"s\"\n",
                dir = dir.display(),
                db = db.display()
            ),
        )
        .unwrap();
        path.to_string_lossy().into_owned()
    }

    /// Regression (MdmFleetMerge, EveryRequestedConsoleRuns): `--source all`
    /// used to stop at the first console that failed, so an Intune outage
    /// also skipped the Jamf sync. Every console runs; the command fails at
    /// the end and names each failure.
    #[tokio::test]
    async fn one_failing_console_does_not_skip_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let config = unreachable_config(dir.path());
        let err = sync(&config, "all", true).await.unwrap_err().to_string();
        assert!(err.contains("intune:"), "{err}");
        assert!(err.contains("jamf:"), "the second console still ran: {err}");
    }

    #[test]
    fn sources_resolve_from_the_flag_and_the_config() {
        let mut config = ChalkConfig::generate_default();
        assert!(
            requested_sources(&config, "all").is_err(),
            "nothing configured"
        );
        assert!(requested_sources(&config, "kandji").is_err());
        assert_eq!(
            requested_sources(&config, " Intune ").unwrap(),
            vec![MdmSource::Intune]
        );
        assert!(
            connector_for(&config, MdmSource::Jamf).is_err(),
            "an unconfigured console is refused before any sync runs"
        );
        config.mdm.jamf = chalk_core::config::JamfConfig {
            enabled: true,
            url: "https://district.jamfcloud.com".into(),
            client_id: "c".into(),
            client_secret: "s".into(),
        };
        assert_eq!(
            requested_sources(&config, "all").unwrap(),
            vec![MdmSource::Jamf]
        );
        assert!(connector_for(&config, MdmSource::Jamf).is_ok());
    }

    #[test]
    fn conforms_to_tla_mdm_fleet_merge_command() {
        use chalk_formal::Value;
        let spec = chalk_formal::Spec::load("MdmFleetMerge");
        let mut config = ChalkConfig::generate_default();
        config.mdm.intune = chalk_core::config::IntuneConfig {
            enabled: true,
            tenant_id: "t".into(),
            client_id: "c".into(),
            client_secret: "s".into(),
            base_url: None,
        };
        config.mdm.jamf = chalk_core::config::JamfConfig {
            enabled: true,
            url: "https://district.jamfcloud.com".into(),
            client_id: "c".into(),
            client_secret: "s".into(),
        };
        let order: Vec<Value> = requested_sources(&config, "all")
            .unwrap()
            .iter()
            .map(|s| s.as_str().into())
            .collect();
        spec.assert_value("AllOrder", Value::Tuple(order));
    }
}
