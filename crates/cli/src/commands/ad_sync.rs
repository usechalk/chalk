use std::path::Path;
use std::sync::Arc;

use chalk_core::config::ChalkConfig;
use chalk_core::db::repository::{AdSyncRunRepository, AdSyncStateRepository};
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::models::ad_sync::AdSyncUserState;
use tracing::info;

use super::common;

/// Run the `ad-sync` command: sync roster data to the directory
/// (`[ad_sync] directory`: Active Directory or OpenLDAP).
pub async fn run(
    config_path: &str,
    dry_run: bool,
    full: bool,
    export_passwords: bool,
    status_only: bool,
    test_connection: bool,
) -> anyhow::Result<()> {
    let config = ChalkConfig::load(Path::new(config_path))?;
    config.validate()?;

    if !config.ad_sync.enabled {
        anyhow::bail!("AD Sync is not enabled in configuration. Set ad_sync.enabled = true.");
    }

    common::assert_sqlite_only(&config.chalk.database.driver)?;

    let path = config
        .chalk
        .database
        .path
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("SQLite path not configured"))?;
    let connect_str = format!("sqlite:{}?mode=rwc", path);
    let pool = DatabasePool::new_sqlite(&connect_str).await?;

    let repo = Arc::new(SqliteRepository::new(common::unwrap_sqlite_pool(pool)?));

    if status_only {
        return show_status(&repo).await;
    }

    if test_connection {
        return test_ldap_connection(&config).await;
    }

    let effective_dry_run = dry_run || config.ad_sync.options.dry_run;

    info!(
        dry_run = effective_dry_run,
        full, export_passwords, "Starting AD sync"
    );

    let client = chalk_ad_sync::client::AdClient::for_sync(&config.ad_sync);
    let engine =
        chalk_ad_sync::sync::AdSyncEngine::new(repo.clone(), client, config.ad_sync.clone());

    let summary = engine.run_sync(effective_dry_run, full).await?;

    println!(
        "AD sync {}!",
        if effective_dry_run {
            "preview"
        } else {
            "completed"
        }
    );
    println!("  Users created:  {}", summary.users_created);
    println!("  Users updated:  {}", summary.users_updated);
    println!("  Users disabled: {}", summary.users_disabled);
    println!("  Users skipped:  {}", summary.users_skipped);
    println!("  Errors:         {}", summary.errors);

    // Errors, and notes that are not errors (a groupOfNames' last member kept).
    if let Some(ref details) = summary.error_details {
        println!("  Details:");
        for line in details.lines() {
            println!("    {}", line);
        }
    }

    if effective_dry_run {
        println!();
        println!("This was a dry run. No changes were made to the directory.");
        println!("Run `chalk ad-sync` without --dry-run to apply changes.");
    }

    // Export passwords as CSV if requested
    if export_passwords {
        let states = repo.list_ad_sync_states().await?;
        println!();
        match password_export_csv(&states) {
            Some(csv) => print!("{csv}"),
            None => println!("No initial passwords found in sync state."),
        }
    }

    Ok(())
}

/// The `--export-passwords` CSV: one row per account with an initial
/// password, or `None` when there are none. Fields are quoted per RFC 4180
/// when they need it: a pattern like `{lastName}{birthYear}` puts the
/// family name in the password, and "Hill, Jr." used to split the row into
/// an extra column (a quote broke it the same way).
fn password_export_csv(states: &[AdSyncUserState]) -> Option<String> {
    let rows: Vec<String> = states
        .iter()
        .filter_map(|state| {
            let pw = state.initial_password.as_deref()?;
            Some(format!(
                "{},{},{}\n",
                csv_field(&state.user_sourced_id),
                csv_field(&state.ad_sam_account_name),
                csv_field(pw)
            ))
        })
        .collect();
    if rows.is_empty() {
        return None;
    }
    Some(format!(
        "sourced_id,sam_account_name,password\n{}",
        rows.concat()
    ))
}

fn csv_field(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

async fn show_status(repo: &SqliteRepository) -> anyhow::Result<()> {
    match repo.get_latest_ad_sync_run().await? {
        Some(run) => {
            println!("Last AD Sync Run:");
            println!("  ID:             {}", run.id);
            println!("  Status:         {:?}", run.status);
            println!("  Started:        {}", run.started_at);
            if let Some(completed) = run.completed_at {
                println!("  Completed:      {}", completed);
            }
            println!("  Users created:  {}", run.users_created);
            println!("  Users updated:  {}", run.users_updated);
            println!("  Users disabled: {}", run.users_disabled);
            println!("  Users skipped:  {}", run.users_skipped);
            println!("  Errors:         {}", run.errors);
            println!("  Dry run:        {}", run.dry_run);
            if let Some(ref details) = run.error_details {
                println!("  Error details:  {}", details);
            }
        }
        None => {
            println!("No AD sync runs found.");
        }
    }
    Ok(())
}

async fn test_ldap_connection(config: &ChalkConfig) -> anyhow::Result<()> {
    println!(
        "Testing LDAP connection to {} ({})...",
        config.ad_sync.connection.server,
        config.ad_sync.directory().as_str()
    );

    let client = chalk_ad_sync::client::AdClient::for_sync(&config.ad_sync);
    match client.test_connection().await {
        Ok(()) => {
            println!("LDAP connection successful!");
            Ok(())
        }
        Err(e) => {
            println!("LDAP connection failed: {e}");
            Err(e.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ad_sync_requires_config_file() {
        let result = run("/nonexistent/chalk.toml", true, false, false, false, false).await;
        assert!(result.is_err());
    }

    fn state(id: &str, password: Option<&str>) -> AdSyncUserState {
        let now = chrono::Utc::now();
        AdSyncUserState {
            user_sourced_id: id.into(),
            ad_dn: format!("CN={id},DC=x"),
            ad_sam_account_name: format!("sam-{id}"),
            ad_upn: None,
            ad_ou: "DC=x".into(),
            field_hash: String::new(),
            sync_status: chalk_core::models::ad_sync::AdSyncStatus::Synced,
            initial_password: password.map(str::to_string),
            last_synced_at: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// Regression: passwords were printed unquoted, so one containing a
    /// comma or a quote (a family name in the pattern) broke its row.
    #[test]
    fn the_password_export_is_valid_csv() {
        let csv = password_export_csv(&[
            state("u1", Some("Plain2010!")),
            state("u2", None),
            state("u3", Some("Hill, Jr.2011")),
            state("u4", Some("O\"Brien")),
        ])
        .unwrap();
        assert_eq!(
            csv,
            "sourced_id,sam_account_name,password\n\
             u1,sam-u1,Plain2010!\n\
             u3,sam-u3,\"Hill, Jr.2011\"\n\
             u4,sam-u4,\"O\"\"Brien\"\n"
        );
        assert_eq!(password_export_csv(&[state("u2", None)]), None);
    }
}
