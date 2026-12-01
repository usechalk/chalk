use std::path::Path;

use chalk_core::config::ChalkConfig;
use chalk_core::db::repository::{SyncRepository, UserRepository};
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use tracing::info;

use super::common;

/// Run the `status` command: show sync status and statistics.
pub async fn run(config_path: &str) -> anyhow::Result<()> {
    let config = ChalkConfig::load(Path::new(config_path))?;
    config.validate()?;

    info!("Loaded configuration from {}", config_path);

    common::assert_sqlite_only(&config.chalk.database.driver)?;

    let path = config
        .chalk
        .database
        .path
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("SQLite path not configured"))?;
    let connect_str = format!("sqlite:{}?mode=rwc", path);
    let pool = DatabasePool::new_sqlite(&connect_str).await?;

    let db_size = std::fs::metadata(path)
        .map(|m| format_bytes(m.len()))
        .unwrap_or_else(|_| "unknown".to_string());

    let repo = SqliteRepository::new(common::unwrap_sqlite_pool(pool)?);
    let driver_name = "SQLite";

    println!("Chalk Status");
    println!("============");
    println!("Instance: {}", config.chalk.instance_name);
    println!("Database: {} ({})", driver_name, db_size);
    println!();

    match repo
        .get_latest_sync_run(sync_run_provider_label(&config))
        .await?
    {
        Some(run) => {
            println!("Last Sync");
            println!("---------");
            println!("Provider: {}", run.provider);
            println!("Status:   {:?}", run.status);
            println!(
                "Started:  {}",
                run.started_at.format("%Y-%m-%d %H:%M:%S UTC")
            );
            if let Some(completed) = run.completed_at {
                println!("Completed: {}", completed.format("%Y-%m-%d %H:%M:%S UTC"));
            }
            if let Some(ref err) = run.error_message {
                println!("Error:    {}", err);
            }
            if let Some(ref warning) = run.warning {
                println!("Warning:  {}", warning);
            }
            println!();
        }
        None => {
            println!("No sync runs recorded.");
            println!();
        }
    }

    let counts = repo.get_user_counts().await?;
    println!("User Counts");
    println!("-----------");
    println!("Students:       {}", counts.students);
    println!("Teachers:       {}", counts.teachers);
    println!("Administrators: {}", counts.administrators);
    println!("Other:          {}", counts.other);
    println!("Total:          {}", counts.total);

    Ok(())
}

/// The provider label sync runs are recorded under, to look the latest one
/// up by. It must be the connector's `provider_name`, which is the wire name
/// (`infinite_campus`, `oneroster_csv`). This used to lowercase the `Debug`
/// form (`infinitecampus`, `onerostercsv`), so `chalk status` reported "No
/// sync runs recorded" on every Infinite Campus and CSV install. It also
/// ignored the provider whenever `[sis] enabled` was off, hiding the runs a
/// district made before switching sync off for the summer.
///
/// With the 1.4 breaking change `sis.provider` is optional; when unset fall
/// back to "powerschool", the label historical rows from before the change
/// were written under.
pub(crate) fn sync_run_provider_label(config: &ChalkConfig) -> &'static str {
    match config.sis.provider.as_ref() {
        Some(p) => p.wire_name(),
        None => "powerschool",
    }
}

fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    const GB: u64 = 1024 * MB;

    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_bytes_displays_correctly() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(1048576), "1.0 MB");
        assert_eq!(format_bytes(1073741824), "1.0 GB");
    }

    #[test]
    fn status_looks_up_sync_runs_under_the_label_they_were_written_with() {
        let mut config = ChalkConfig::generate_default();
        for sis_on in [true, false] {
            config.sis.enabled = sis_on;
            for provider in chalk_core::config::SisProvider::ALL {
                config.sis.provider = Some(provider.clone());
                assert_eq!(sync_run_provider_label(&config), provider.wire_name());
            }
            config.sis.provider = None;
            assert_eq!(sync_run_provider_label(&config), "powerschool");
        }
        config.sis.enabled = false;
        config.sis.provider = Some(chalk_core::config::SisProvider::InfiniteCampus);
        assert_eq!(
            sync_run_provider_label(&config),
            "infinite_campus",
            "switching SIS off must not hide the runs it recorded"
        );
    }
}
