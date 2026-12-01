use std::path::Path;
use std::sync::Arc;

use chalk_core::config::ChalkConfig;
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_google_sync::client::GoogleAdminClient;
use chalk_google_sync::sync::{GoogleSyncEngine, SyncSummary};
use tracing::info;

use super::common;

/// Run the `google-sync` command: sync roster data to Google Workspace.
pub async fn run(config_path: &str, dry_run: bool) -> anyhow::Result<()> {
    let config = ChalkConfig::load(Path::new(config_path))?;
    config.validate()?;

    if !config.google_sync.enabled {
        anyhow::bail!(
            "Google Sync is not enabled in configuration. Set google_sync.enabled = true."
        );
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

    let admin_email = config
        .google_sync
        .admin_email
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("google_sync.admin_email not configured"))?;

    let key_path = config
        .google_sync
        .service_account_key_path
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("google_sync.service_account_key_path not configured"))?;

    info!(admin_email, dry_run, "Starting Google Workspace sync");

    // A refreshing token source, not one token fetched up front: a first
    // provisioning of a whole district outlasts a token's hour.
    let client =
        GoogleAdminClient::from_service_account_file(key_path, admin_email, "my_customer").await?;
    let engine = GoogleSyncEngine::new(repo, client, config.google_sync.clone());

    let summary = engine.run_sync(dry_run).await?;
    print!("{}", report(&summary));
    Ok(())
}

/// What `chalk google-sync` prints for a finished run: the counts, every
/// existing account adopted, and every user left with a conflict and why.
fn report(summary: &SyncSummary) -> String {
    let dry_run = summary.dry_run;
    let mut out = format!(
        "Google Workspace sync {}!\n",
        if dry_run { "preview" } else { "completed" }
    );
    let would = if dry_run { "would be " } else { "" };
    out += &format!("  Users created:   {}\n", summary.users_created);
    out += &format!(
        "  Users updated:   {} ({} existing accounts adopted)\n",
        summary.users_updated,
        summary.adoptions.len()
    );
    out += &format!("  Users suspended: {}\n", summary.users_suspended);
    out += &format!("  OUs created:     {}\n", summary.ous_created);
    out += &format!("  Conflicts:       {}\n", summary.conflicts.len());
    if !summary.adoptions.is_empty() {
        out += &format!("\nExisting Google accounts {would}adopted:\n");
        for a in &summary.adoptions {
            out += &format!(
                "  {} -> {} (by {})\n",
                a.user_sourced_id,
                a.address,
                a.by.name()
            );
        }
    }
    if !summary.conflicts.is_empty() {
        out += "\nUsers without an account (address conflict, see docs/google-sync.md):\n";
        for c in &summary.conflicts {
            out += &format!("  {}: {}\n", c.user_sourced_id, c.message());
        }
    }
    if dry_run {
        out += "\nThis was a dry run. No changes were made to Google Workspace.\n";
        out += "Run `chalk google-sync` without --dry-run to apply changes.\n";
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn google_sync_requires_config_file() {
        let result = run("/nonexistent/chalk.toml", true).await;
        assert!(result.is_err());
    }

    #[test]
    fn the_report_lists_adoptions_and_conflicts() {
        use chalk_google_sync::adopt::{AdoptedBy, ConflictReason};
        use chalk_google_sync::sync::{SyncAdoption, SyncConflict};
        let summary = SyncSummary {
            users_created: 3,
            users_updated: 2,
            users_suspended: 0,
            ous_created: 1,
            dry_run: true,
            adoptions: vec![SyncAdoption {
                user_sourced_id: "u2".into(),
                address: "jroe@school.edu".into(),
                by: AdoptedBy::Marker,
            }],
            conflicts: vec![SyncConflict {
                user_sourced_id: "u1".into(),
                address: "jdoe@school.edu".into(),
                reason: ConflictReason::Unmarked,
            }],
        };
        let out = report(&summary);
        assert!(
            out.contains("Users updated:   2 (1 existing accounts adopted)"),
            "{out}"
        );
        assert!(out.contains("Conflicts:       1"), "{out}");
        assert!(
            out.contains("would be adopted:\n  u2 -> jroe@school.edu (by marker)"),
            "{out}"
        );
        assert!(
            out.contains("  u1: jdoe@school.edu is an existing Google account"),
            "{out}"
        );
        assert!(out.contains("This was a dry run"), "{out}");

        let live = report(&SyncSummary {
            dry_run: false,
            adoptions: vec![],
            conflicts: vec![],
            ..summary
        });
        assert!(
            !live.contains("adopted:\n") && !live.contains("dry run"),
            "{live}"
        );
    }
}
