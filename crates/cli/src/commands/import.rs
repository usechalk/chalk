use std::path::Path;
use std::time::Instant;

use anyhow::bail;
use chalk_core::config::ChalkConfig;
use chalk_core::connectors::SyncPayload;
use chalk_core::db::repository::ChalkRepository;
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::models::sync::{SyncRun, SyncStatus};
use chalk_core::oneroster_csv::read_oneroster_csv;
use chalk_core::sync::{PasswordGenConfig, SyncEngine};
use chalk_idp::auth::hash_password;
use tracing::{error, info};

use super::common;

/// The sync-run statuses a roster import may report as success.
pub const SUCCESS_STATUSES: [SyncStatus; 1] = [SyncStatus::Completed];

/// The source an import's runs and records are recorded under: a bulk
/// import marks absent only the records an earlier import wrote.
pub const IMPORT_SOURCE: &str = "csv-import";

/// Turn a finished sync run into the command's outcome.
///
/// `SyncEngine` records a failed persist as a failed sync run and returns it
/// as `Ok`, so checking only the `Result` printed "Import completed" and
/// exited 0 after, say, a foreign-key failure half way through the users.
pub fn require_completed(run: SyncRun) -> anyhow::Result<SyncRun> {
    if SUCCESS_STATUSES.contains(&run.status) {
        return Ok(run);
    }
    bail!(
        "{} import did not complete (status {:?}): {}",
        run.provider,
        run.status,
        run.error_message.as_deref().unwrap_or("no error recorded")
    )
}

/// Persist a parsed roster and insist the run completed.
pub async fn persist_completed<R: ChalkRepository>(
    engine: &SyncEngine<R>,
    provider: &str,
    payload: &SyncPayload,
    password_config: Option<&PasswordGenConfig>,
) -> anyhow::Result<SyncRun> {
    let run = engine
        .persist_payload_with_passwords(provider, payload, password_config)
        .await?;
    require_completed(run)
}

/// Print a completed run's counts.
pub fn print_run(label: &str, run: &SyncRun, elapsed: std::time::Duration) {
    println!("\n{label} completed in {:.1}s", elapsed.as_secs_f64());
    println!("  Provider:    {}", run.provider);
    println!("  Orgs:        {}", run.orgs_synced);
    println!("  Users:       {}", run.users_synced);
    println!("  Courses:     {}", run.courses_synced);
    println!("  Classes:     {}", run.classes_synced);
    println!("  Enrollments: {}", run.enrollments_synced);
    super::sync::print_run_warning(run);
}

/// The import's dry run: what it would mark `tobedeleted` in the database
/// as it is. Opens an existing database only -- a dry run never creates
/// one, and with none there is nothing to mark.
async fn preview_import(config: &ChalkConfig, payload: &SyncPayload) -> anyhow::Result<()> {
    common::assert_sqlite_only(&config.chalk.database.driver)?;
    let Some(path) = config.chalk.database.path.as_deref() else {
        bail!("SQLite path not configured");
    };
    if !Path::new(path).exists() {
        println!("Absences: no database yet, so nothing would be marked tobedeleted.");
        return Ok(());
    }
    let pool = DatabasePool::new_sqlite(&format!("sqlite:{path}?mode=rw")).await?;
    let engine = SyncEngine::new(SqliteRepository::new(common::unwrap_sqlite_pool(pool)?))
        .with_max_deletion_fraction(config.sis.max_deletion_fraction);
    let preview = engine.preview_payload(IMPORT_SOURCE, payload).await?;
    super::sync::print_absence_preview(&preview, config.sis.max_deletion_fraction);
    Ok(())
}

/// Run the `import` command: read OneRoster CSV files and persist to the database.
pub async fn run(config_path: &str, csv_dir: &str, dry_run: bool) -> anyhow::Result<()> {
    let config = ChalkConfig::load(Path::new(config_path))?;
    config.validate()?;

    info!("Loaded configuration from {}", config_path);

    let csv_path = Path::new(csv_dir);
    println!("Reading OneRoster CSV from: {}", csv_path.display());

    let start = Instant::now();
    let payload = read_oneroster_csv(csv_path)?;

    println!("Parsed CSV in {:.1}s:", start.elapsed().as_secs_f64());
    println!("  Orgs:              {}", payload.orgs.len());
    println!("  Academic Sessions: {}", payload.academic_sessions.len());
    println!("  Users:             {}", payload.users.len());
    println!("  Courses:           {}", payload.courses.len());
    println!("  Classes:           {}", payload.classes.len());
    println!("  Enrollments:       {}", payload.enrollments.len());
    println!("  Demographics:      {}", payload.demographics.len());

    if dry_run {
        println!();
        preview_import(&config, &payload).await?;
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

    let engine = SyncEngine::new(repo).with_max_deletion_fraction(config.sis.max_deletion_fraction);
    let persist_start = Instant::now();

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

    match persist_completed(&engine, IMPORT_SOURCE, &payload, pw_config.as_ref()).await {
        Ok(sync_run) => print_run("Import", &sync_run, persist_start.elapsed()),
        Err(e) => {
            error!("Import failed: {e}");
            println!("Import failed: {e}");
            return Err(e);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chalk_core::db::sqlite::SqliteRepository;
    use chalk_core::models::common::{EnrollmentRole, Status};
    use chalk_core::models::enrollment::Enrollment;
    use chrono::Utc;

    async fn engine() -> SyncEngine<SqliteRepository> {
        let pool = DatabasePool::new_sqlite_memory().await.unwrap();
        SyncEngine::new(SqliteRepository::new(
            common::unwrap_sqlite_pool(pool).unwrap(),
        ))
    }

    fn run_with(status: SyncStatus) -> SyncRun {
        SyncRun {
            id: 1,
            provider: "csv-import".into(),
            status,
            started_at: Utc::now(),
            completed_at: None,
            error_message: Some("FOREIGN KEY constraint failed".into()),
            users_synced: 0,
            orgs_synced: 0,
            courses_synced: 0,
            classes_synced: 0,
            enrollments_synced: 0,
            warning: None,
        }
    }

    /// Regression: a failed persist (recorded as a failed sync run, returned
    /// as `Ok`) was reported as "Import completed" with exit status 0.
    #[tokio::test]
    async fn a_failed_persist_is_an_error_not_a_success() {
        let engine = engine().await;
        let payload = SyncPayload {
            enrollments: vec![Enrollment {
                sourced_id: "e1".into(),
                status: Status::Active,
                date_last_modified: Utc::now(),
                metadata: None,
                user: "nobody".into(),
                class: "nothing".into(),
                school: "nowhere".into(),
                role: EnrollmentRole::Student,
                primary: None,
                begin_date: None,
                end_date: None,
            }],
            ..Default::default()
        };
        let err = persist_completed(&engine, "csv-import", &payload, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("did not complete"), "{err}");
    }

    #[tokio::test]
    async fn a_clean_persist_succeeds() {
        let engine = engine().await;
        let run = persist_completed(&engine, "csv-import", &SyncPayload::default(), None)
            .await
            .unwrap();
        assert_eq!(run.status, SyncStatus::Completed);
    }

    #[test]
    fn only_completed_runs_succeed() {
        for status in [SyncStatus::Pending, SyncStatus::Running, SyncStatus::Failed] {
            let err = require_completed(run_with(status)).unwrap_err();
            assert!(err.to_string().contains("FOREIGN KEY"), "{err}");
        }
        assert!(require_completed(run_with(SyncStatus::Completed)).is_ok());
    }

    #[test]
    fn conforms_to_tla_roster_migration_import() {
        let spec = chalk_formal::Spec::load("RosterMigrationImport");
        let all = [
            SyncStatus::Pending,
            SyncStatus::Running,
            SyncStatus::Completed,
            SyncStatus::Failed,
        ];
        spec.assert_predicate(
            "RunSucceedsOn",
            all,
            |s| {
                serde_json::to_value(s)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_string()
            },
            |s| require_completed(run_with(s.clone())).is_ok(),
        );
    }
}
