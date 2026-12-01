use std::path::Path;
use std::time::Instant;

use chalk_core::config::ChalkConfig;
use chalk_core::connectors::SyncPayload;
use chalk_core::db::repository::{
    AcademicSessionRepository, ClassRepository, CourseRepository, DemographicsRepository,
    EnrollmentRepository, OrgRepository, UserRepository,
};
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::models::sync::UserFilter;
use chalk_core::oneroster_csv::write_oneroster_csv;
use tracing::{error, info};

use super::common;

/// A roster collection the export reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Collection {
    Orgs,
    AcademicSessions,
    Users,
    Courses,
    Classes,
    Enrollments,
    Demographics,
}

impl Collection {
    pub fn name(self) -> &'static str {
        match self {
            Self::Orgs => "orgs",
            Self::AcademicSessions => "academicSessions",
            Self::Users => "users",
            Self::Courses => "courses",
            Self::Classes => "classes",
            Self::Enrollments => "enrollments",
            Self::Demographics => "demographics",
        }
    }
}

/// The order the export reads collections in: every referencing collection
/// before the collections it references.
///
/// The reads are separate queries, not one snapshot, and a sync may be
/// upserting while they run. A sync writes parents before children and
/// roster rows are never deleted, so a child read first can only point at
/// parents that already exist -- and the later parent read includes them.
/// Read parents first (the natural order) and a user plus enrollment synced
/// between the two reads leaves an enrollment whose user is not in the
/// bundle, which then fails to import on its foreign key.
pub const EXPORT_READ_ORDER: [Collection; 7] = [
    Collection::Enrollments,
    Collection::Demographics,
    Collection::Classes,
    Collection::Courses,
    Collection::Users,
    Collection::AcademicSessions,
    Collection::Orgs,
];

/// Read every roster collection, in [`EXPORT_READ_ORDER`].
pub async fn read_roster<R>(repo: &R) -> chalk_core::error::Result<SyncPayload>
where
    R: OrgRepository
        + AcademicSessionRepository
        + UserRepository
        + CourseRepository
        + ClassRepository
        + EnrollmentRepository
        + DemographicsRepository,
{
    let mut payload = SyncPayload::default();
    for collection in EXPORT_READ_ORDER {
        tracing::debug!(collection = collection.name(), "Reading collection");
        match collection {
            Collection::Orgs => payload.orgs = repo.list_orgs().await?,
            Collection::AcademicSessions => {
                payload.academic_sessions = repo.list_academic_sessions().await?
            }
            Collection::Users => payload.users = repo.list_users(&UserFilter::default()).await?,
            Collection::Courses => payload.courses = repo.list_courses().await?,
            Collection::Classes => payload.classes = repo.list_classes().await?,
            Collection::Enrollments => payload.enrollments = repo.list_enrollments().await?,
            Collection::Demographics => payload.demographics = repo.list_demographics().await?,
        }
    }
    Ok(payload)
}

/// Run the `export` command: read all data from the database and write OneRoster CSV files.
pub async fn run(config_path: &str, output_dir: &str) -> anyhow::Result<()> {
    let config = ChalkConfig::load(Path::new(config_path))?;
    config.validate()?;

    info!("Loaded configuration from {}", config_path);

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

    println!("Reading data from database...");
    let start = Instant::now();

    let payload = read_roster(&repo).await?;

    let read_duration = start.elapsed();
    println!("Read data in {:.1}s", read_duration.as_secs_f64());

    let output_path = Path::new(output_dir);
    println!("Writing OneRoster CSV to: {}", output_path.display());

    let write_start = Instant::now();
    match write_oneroster_csv(&payload, output_path) {
        Ok(()) => {
            let duration = write_start.elapsed();
            println!("\nExport completed in {:.1}s", duration.as_secs_f64());
            println!("  Orgs:              {}", payload.orgs.len());
            println!("  Academic Sessions: {}", payload.academic_sessions.len());
            println!("  Users:             {}", payload.users.len());
            println!("  Courses:           {}", payload.courses.len());
            println!("  Classes:           {}", payload.classes.len());
            println!("  Enrollments:       {}", payload.enrollments.len());
            println!("  Demographics:      {}", payload.demographics.len());
            println!("\nFiles written to: {}", output_path.display());
        }
        Err(e) => {
            error!("Export failed: {e}");
            println!("Export failed: {e}");
            return Err(e.into());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chalk_core::db::repository::{OrgRepository, UserRepository};
    use chalk_core::models::common::{OrgType, RoleType, Status};
    use chalk_core::models::org::Org;
    use chalk_core::models::user::User;
    use chrono::Utc;

    #[test]
    fn conforms_to_tla_roster_export_snapshot() {
        let spec = chalk_formal::Spec::load("RosterExportSnapshot");
        spec.assert_value(
            "ExportReadOrder",
            chalk_formal::Value::Tuple(
                EXPORT_READ_ORDER
                    .iter()
                    .map(|c| chalk_formal::Value::from(c.name()))
                    .collect(),
            ),
        );
    }

    #[tokio::test]
    async fn read_roster_reads_every_collection() {
        let pool = DatabasePool::new_sqlite_memory().await.unwrap();
        let repo = SqliteRepository::new(common::unwrap_sqlite_pool(pool).unwrap());
        repo.upsert_org(&Org {
            sourced_id: "s1".into(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            name: "School".into(),
            org_type: OrgType::School,
            identifier: None,
            parent: None,
            children: vec![],
        })
        .await
        .unwrap();
        repo.upsert_user(&User {
            sourced_id: "u1".into(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            username: "u1".into(),
            user_ids: vec![],
            enabled_user: true,
            given_name: "A".into(),
            family_name: "B".into(),
            middle_name: None,
            role: RoleType::Student,
            identifier: None,
            email: None,
            sms: None,
            phone: None,
            agents: vec![],
            orgs: vec!["s1".into()],
            grades: vec![],
        })
        .await
        .unwrap();
        let payload = read_roster(&repo).await.unwrap();
        assert_eq!(payload.orgs.len(), 1);
        assert_eq!(payload.users.len(), 1);
        assert_eq!(payload.users[0].orgs, vec!["s1"]);
    }
}
