use std::path::Path;
use std::time::Instant;

use chalk_core::config::ChalkConfig;
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::migration::classlink::parse_classlink_export;
use chalk_core::migration::clever::parse_clever_export;
use chalk_core::migration::MigrationPlan;
use chalk_core::sync::SyncEngine;
use tracing::{error, info};

use super::common;
use super::import::{persist_completed, print_run};

/// Parse the export for the named source platform.
pub fn parse_plan(from: &str, export_path: &Path) -> anyhow::Result<MigrationPlan> {
    Ok(match from {
        "clever" => parse_clever_export(export_path)?,
        "classlink" => parse_classlink_export(export_path)?,
        _ => anyhow::bail!("Unsupported migration source: {from}. Use 'clever' or 'classlink'."),
    })
}

/// Run the `migrate` command: parse a Clever or ClassLink export and persist to the database.
pub async fn run(
    config_path: &str,
    from: &str,
    export_dir: &str,
    dry_run: bool,
) -> anyhow::Result<()> {
    let config = ChalkConfig::load(Path::new(config_path))?;
    config.validate()?;

    info!("Loaded configuration from {}", config_path);

    let export_path = Path::new(export_dir);
    println!("Parsing {from} export from: {}", export_path.display());

    let start = Instant::now();
    let plan = parse_plan(from, export_path)?;

    let summary = plan.roster_summary();
    println!(
        "Parsed {} export in {:.1}s:",
        plan.source,
        start.elapsed().as_secs_f64()
    );
    println!("  Orgs:              {}", summary.orgs);
    println!("  Academic Sessions: {}", summary.academic_sessions);
    println!("  Users:             {}", summary.users);
    println!("  Courses:           {}", summary.courses);
    println!("  Classes:           {}", summary.classes);
    println!("  Enrollments:       {}", summary.enrollments);
    println!("  Demographics:      {}", summary.demographics);

    if !plan.app_configs.is_empty() {
        println!("\nApplication Configs ({}):", plan.app_configs.len());
        for app in &plan.app_configs {
            println!("  - {} (SSO: {})", app.app_name, app.sso_type);
        }
    }

    println!("\nCutover Steps:");
    for (i, step) in plan.cutover_steps.iter().enumerate() {
        let check = if step.completed { "x" } else { " " };
        println!("  [{}] {}. {}", check, i + 1, step.description);
    }

    if dry_run {
        println!("\nDry run mode - no data was written to the database.");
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

    let repo = SqliteRepository::new(common::unwrap_sqlite_pool(pool)?);

    let engine = SyncEngine::new(repo);
    let provider = format!("{}-migration", from);
    let persist_start = Instant::now();

    match persist_completed(&engine, &provider, &plan.roster_data, None).await {
        Ok(sync_run) => print_run("Migration import", &sync_run, persist_start.elapsed()),
        Err(e) => {
            error!("Migration import failed: {e}");
            println!("Migration import failed: {e}");
            return Err(e);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chalk_core::migration::MigrationSource;

    #[test]
    fn parse_plan_dispatches_on_the_source_name() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            parse_plan("clever", dir.path()).unwrap().source,
            MigrationSource::Clever
        );
        assert_eq!(
            parse_plan("classlink", dir.path()).unwrap().source,
            MigrationSource::ClassLink
        );
        let err = parse_plan("powerschool", dir.path()).unwrap_err();
        assert!(err.to_string().contains("Unsupported migration source"));
    }

    #[test]
    fn parse_plan_fails_on_a_missing_export_directory() {
        let err = parse_plan("clever", Path::new("/nonexistent/export")).unwrap_err();
        assert!(err.to_string().contains("not found"), "{err}");
    }
}
