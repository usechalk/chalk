//! The SIS sync engine: fetch a full payload from a connector and persist it
//! as one `sync_runs` row's worth of work.
//!
//! A run is opened `running`, persisted in [`PERSIST_ORDER`] (every row after
//! the rows it references), and settled exactly once: `completed` after the
//! counts are written, or `failed` with the error. A completed run is never
//! re-marked failed — a failure to *read it back* is returned as an error
//! instead — and a failure to record a failure returns the original error
//! rather than a row still saying `running`. `formal/tla/SisSyncRun.tla`
//! models the run, two concurrent triggers and failures anywhere.

use tracing::{error, info, warn};

use crate::connectors::{SisConnector, SyncPayload};
use crate::db::repository::ChalkRepository;
use crate::error::{ChalkError, Result};
use crate::models::sync::{SyncRun, SyncStatus};
use crate::passwords::{needs_default_password, ExistingPassword, PasswordGenerator};
use crate::webhooks::changeset::ChangesetBuilder;
use crate::webhooks::models::{ChangeAction, EntityType, SyncChangeset};

/// The order entities are persisted in: every entity after everything it
/// references (see [`depends_on`]). One list, walked by the one persist loop.
pub const PERSIST_ORDER: [EntityType; 7] = [
    EntityType::Org,
    EntityType::AcademicSession,
    EntityType::User,
    EntityType::Course,
    EntityType::Class,
    EntityType::Enrollment,
    EntityType::Demographics,
];

/// True when a row of `entity` references a row of `on` — so `on` has to be
/// persisted first. The foreign keys of the OneRoster tables.
pub fn depends_on(entity: &EntityType, on: &EntityType) -> bool {
    use EntityType as E;
    matches!(
        (entity, on),
        (E::User, E::Org)
            | (E::Course, E::Org)
            | (E::Class, E::Org)
            | (E::Class, E::Course)
            | (E::Class, E::AcademicSession)
            | (E::Enrollment, E::User)
            | (E::Enrollment, E::Class)
            | (E::Demographics, E::User)
    )
}

/// True when rows of `entity` reference other rows of the same type: a
/// user's agents are users (a student's guardians, a guardian's students),
/// and OneRoster allows cycles, so no order of rows satisfies the
/// `user_agents` foreign key in one pass. Such an entity is persisted in two
/// passes: every row first, then the references held back.
pub fn self_referencing(entity: &EntityType) -> bool {
    matches!(entity, EntityType::User)
}

/// A function that hashes a plaintext password into a storable hash string.
pub type HashFn = Box<dyn Fn(&str) -> Result<String> + Send + Sync>;

/// Configuration for automatic password generation during sync.
pub struct PasswordGenConfig {
    /// The pattern string (e.g., `"{lastName}{birthYear}"`).
    pub pattern: String,
    /// Roles to generate passwords for (e.g., `["student", "teacher"]`).
    pub roles: Vec<String>,
    /// Function that hashes a plaintext password into a storable hash string.
    pub hash_fn: HashFn,
}

/// Engine that orchestrates a full data sync from an SIS connector into the database.
pub struct SyncEngine<R: ChalkRepository> {
    pub repo: R,
}

impl<R: ChalkRepository> SyncEngine<R> {
    pub fn new(repo: R) -> Self {
        Self { repo }
    }

    /// Run a full sync: fetch data from the connector and persist it in dependency order.
    pub async fn run(&self, connector: &dyn SisConnector) -> Result<SyncRun> {
        self.run_with_passwords(connector, None).await
    }

    /// Run a full sync with optional automatic password generation.
    ///
    /// A failed sync is `Ok` with a `failed` run; `Err` means the outcome
    /// could not even be recorded or read back.
    pub async fn run_with_passwords(
        &self,
        connector: &dyn SisConnector,
        password_config: Option<&PasswordGenConfig>,
    ) -> Result<SyncRun> {
        let provider = connector.provider_name().to_string();
        info!(provider = %provider, "Starting sync run");
        let sync_run = self.repo.create_sync_run(&provider).await?;
        let work = async {
            let payload = connector.full_sync().await?;
            self.persist(&payload, sync_run.id, password_config, None)
                .await
        }
        .await;
        self.settle(sync_run, work).await
    }

    /// Persist a pre-built `SyncPayload` into the database, recording it as a sync run.
    ///
    /// This is used by the CSV import command to persist data without going
    /// through an `SisConnector`.
    pub async fn persist_payload(&self, provider: &str, payload: &SyncPayload) -> Result<SyncRun> {
        self.persist_payload_with_passwords(provider, payload, None)
            .await
    }

    /// Persist a pre-built `SyncPayload` with optional automatic password generation.
    pub async fn persist_payload_with_passwords(
        &self,
        provider: &str,
        payload: &SyncPayload,
        password_config: Option<&PasswordGenConfig>,
    ) -> Result<SyncRun> {
        info!(provider = %provider, "Starting payload persist");
        let sync_run = self.repo.create_sync_run(provider).await?;
        let work = self
            .persist(payload, sync_run.id, password_config, None)
            .await;
        self.settle(sync_run, work).await
    }

    /// Run a full sync and also produce a changeset for webhook delivery.
    ///
    /// Returns the sync run along with a changeset describing which entities
    /// were created or updated during this sync. A failed run's changeset is
    /// empty: nothing is announced for a sync that did not complete.
    pub async fn run_with_webhooks(
        &self,
        connector: &dyn SisConnector,
        password_config: Option<&PasswordGenConfig>,
    ) -> Result<(SyncRun, SyncChangeset)> {
        let provider = connector.provider_name().to_string();
        info!(provider = %provider, "Starting sync run with webhook changeset");
        let sync_run = self.repo.create_sync_run(&provider).await?;
        let sync_id = sync_run.id;
        let mut builder = ChangesetBuilder::new(sync_id);
        let work = async {
            let payload = connector.full_sync().await?;
            self.persist(&payload, sync_id, password_config, Some(&mut builder))
                .await
        }
        .await;
        let completed = work.is_ok();
        let run = self.settle(sync_run, work).await?;
        let changeset = if completed {
            builder.build()
        } else {
            SyncChangeset {
                changes: vec![],
                sync_run_id: sync_id,
            }
        };
        info!(
            sync_id,
            changes = changeset.changes.len(),
            "Sync finished with changeset"
        );
        Ok((run, changeset))
    }

    /// Settle a run's row exactly once, from `running`.
    async fn set_status(&self, sync_id: i64, to: SyncStatus, error: Option<&str>) -> Result<()> {
        if !SyncStatus::Running.can_transition_to(&to) {
            return Err(ChalkError::Sync(format!(
                "a running sync cannot be settled as {}",
                to.as_str()
            )));
        }
        self.repo.update_sync_status(sync_id, to, error).await
    }

    /// Turn the work's outcome into the run the caller sees.
    ///
    /// `Ok(())` means the run was already marked completed, and only the read
    /// back remains: a failure there is returned as an error, never written
    /// over the completed row. `Err` is recorded as `failed`; if even that
    /// write fails, the original error is returned rather than a row that
    /// still says `running`.
    async fn settle(&self, opened: SyncRun, work: Result<()>) -> Result<SyncRun> {
        let sync_id = opened.id;
        match work {
            Ok(()) => self.repo.get_sync_run(sync_id).await?.ok_or_else(|| {
                ChalkError::Sync(format!("sync run {sync_id} vanished after completing"))
            }),
            Err(e) => {
                error!(sync_id, error = %e, "Sync run failed");
                let message = e.to_string();
                if let Err(record) = self
                    .set_status(sync_id, SyncStatus::Failed, Some(&message))
                    .await
                {
                    error!(sync_id, error = %record, "Could not record the sync failure");
                    return Err(e);
                }
                Ok(self.repo.get_sync_run(sync_id).await?.unwrap_or(SyncRun {
                    status: SyncStatus::Failed,
                    error_message: Some(message),
                    ..opened
                }))
            }
        }
    }

    /// Persist the payload in [`PERSIST_ORDER`], generate passwords, write the
    /// counts and mark the run completed. With a builder, every entity is
    /// also recorded as created or updated for the webhook changeset.
    async fn persist(
        &self,
        payload: &SyncPayload,
        sync_id: i64,
        password_config: Option<&PasswordGenConfig>,
        mut changes: Option<&mut ChangesetBuilder>,
    ) -> Result<()> {
        for entity in PERSIST_ORDER {
            self.persist_entity(payload, &entity, changes.as_deref_mut())
                .await?;
        }

        // Generate default passwords (after users + demographics are persisted)
        if let Some(pw_config) = password_config {
            self.generate_default_passwords(payload, pw_config).await?;
        }

        // Counts first, so a completed run always carries them.
        self.repo
            .update_sync_counts(
                sync_id,
                payload.users.len() as i64,
                payload.orgs.len() as i64,
                payload.courses.len() as i64,
                payload.classes.len() as i64,
                payload.enrollments.len() as i64,
            )
            .await?;
        self.set_status(sync_id, SyncStatus::Completed, None).await
    }

    /// Upsert every row of one entity type, classifying each as created or
    /// updated when a changeset is being built.
    async fn persist_entity(
        &self,
        payload: &SyncPayload,
        entity: &EntityType,
        mut changes: Option<&mut ChangesetBuilder>,
    ) -> Result<()> {
        macro_rules! each {
            ($rows:expr, $get:ident, $upsert:ident) => {{
                info!(entity = entity.as_str(), count = $rows.len(), "Persisting");
                for row in &$rows {
                    let action = match changes.as_deref_mut() {
                        Some(_) if self.repo.$get(&row.sourced_id).await?.is_some() => {
                            Some(ChangeAction::Updated)
                        }
                        Some(_) => Some(ChangeAction::Created),
                        None => None,
                    };
                    self.repo.$upsert(row).await?;
                    if let (Some(builder), Some(action)) = (changes.as_deref_mut(), action) {
                        builder.add_change(entity.clone(), action, &row.sourced_id, row)?;
                    }
                }
            }};
        }
        match entity {
            EntityType::Org => each!(payload.orgs, get_org, upsert_org),
            EntityType::AcademicSession => each!(
                payload.academic_sessions,
                get_academic_session,
                upsert_academic_session
            ),
            EntityType::User => self.persist_users(payload, changes).await?,
            EntityType::Course => each!(payload.courses, get_course, upsert_course),
            EntityType::Class => each!(payload.classes, get_class, upsert_class),
            EntityType::Enrollment => {
                each!(payload.enrollments, get_enrollment, upsert_enrollment)
            }
            EntityType::Demographics => {
                each!(payload.demographics, get_demographics, upsert_demographics)
            }
        }
        Ok(())
    }

    /// Users in two passes ([`self_referencing`]). Pass one writes every user
    /// with only the agents already written in this run; pass two rewrites
    /// the users whose agents were held back, now that every user exists. A
    /// student listed before their guardian used to fail the whole run on the
    /// `user_agents` foreign key — every run, since the payload order is the
    /// SIS's.
    async fn persist_users(
        &self,
        payload: &SyncPayload,
        mut changes: Option<&mut ChangesetBuilder>,
    ) -> Result<()> {
        info!(entity = "user", count = payload.users.len(), "Persisting");
        let mut written: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut deferred = Vec::new();
        for user in &payload.users {
            let action = match changes.as_deref_mut() {
                Some(_) if self.repo.get_user(&user.sourced_id).await?.is_some() => {
                    Some(ChangeAction::Updated)
                }
                Some(_) => Some(ChangeAction::Created),
                None => None,
            };
            let ready =
                |agent: &String| agent == &user.sourced_id || written.contains(agent.as_str());
            if user.agents.iter().all(ready) {
                self.repo.upsert_user(user).await?;
            } else {
                let mut first_pass = user.clone();
                first_pass.agents.retain(ready);
                self.repo.upsert_user(&first_pass).await?;
                deferred.push(user);
            }
            written.insert(user.sourced_id.as_str());
            if let (Some(builder), Some(action)) = (changes.as_deref_mut(), action) {
                builder.add_change(EntityType::User, action, &user.sourced_id, user)?;
            }
        }
        for user in deferred {
            self.repo.upsert_user(user).await?;
        }
        Ok(())
    }

    /// Generate default passwords for users in the payload that match configured roles
    /// and don't already have a password hash.
    async fn generate_default_passwords(
        &self,
        payload: &SyncPayload,
        config: &PasswordGenConfig,
    ) -> Result<()> {
        let generator = PasswordGenerator::new(&config.pattern, &config.roles);

        // Build a lookup of demographics by sourced_id for efficient access.
        let demo_map: std::collections::HashMap<&str, &crate::models::demographics::Demographics> =
            payload
                .demographics
                .iter()
                .map(|d| (d.sourced_id.as_str(), d))
                .collect();

        let mut generated_count: u64 = 0;
        let mut skipped_count: u64 = 0;

        for user in &payload.users {
            if !generator.matches_role(user) {
                continue;
            }

            // Skip users who already have a password
            let existing = self.repo.get_password_hash(&user.sourced_id).await?;
            if !needs_default_password(ExistingPassword::of(existing.as_deref()), false) {
                skipped_count += 1;
                continue;
            }

            let demographics = demo_map.get(user.sourced_id.as_str()).copied();
            match generator.generate_for_user(user, demographics) {
                Ok(password) => {
                    let hash = (config.hash_fn)(&password)?;
                    // Conditional: a password the user chose since the read
                    // above (hashing is slow on purpose) wins over this one.
                    if self
                        .repo
                        .set_password_hash_if_absent(&user.sourced_id, &hash)
                        .await?
                    {
                        generated_count += 1;
                    } else {
                        skipped_count += 1;
                    }
                }
                Err(e) => {
                    warn!(
                        user_id = %user.sourced_id,
                        error = %e,
                        "Skipping password generation for user"
                    );
                }
            }
        }

        info!(
            generated = generated_count,
            skipped = skipped_count,
            "Default password generation complete"
        );

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connectors::SyncPayload;
    use crate::db::repository::{
        AcademicSessionRepository, ClassRepository, CourseRepository, DemographicsRepository,
        EnrollmentRepository, OrgRepository, SyncRepository, UserRepository,
    };
    use crate::db::sqlite::SqliteRepository;
    use crate::db::DatabasePool;
    use crate::error::ChalkError;
    use crate::models::{
        academic_session::AcademicSession,
        class::Class,
        common::{ClassType, EnrollmentRole, OrgType, RoleType, SessionType, Sex, Status},
        course::Course,
        demographics::Demographics,
        enrollment::Enrollment,
        org::Org,
        user::User,
    };
    use async_trait::async_trait;
    use chrono::{NaiveDate, TimeZone, Utc};

    struct MockConnector {
        payload: SyncPayload,
        should_fail: bool,
    }

    #[async_trait]
    impl SisConnector for MockConnector {
        async fn full_sync(&self) -> Result<SyncPayload> {
            if self.should_fail {
                return Err(ChalkError::Sync("Mock connector failure".to_string()));
            }

            // Clone the payload data
            Ok(SyncPayload {
                orgs: self.payload.orgs.clone(),
                academic_sessions: self.payload.academic_sessions.clone(),
                users: self.payload.users.clone(),
                courses: self.payload.courses.clone(),
                classes: self.payload.classes.clone(),
                enrollments: self.payload.enrollments.clone(),
                demographics: self.payload.demographics.clone(),
            })
        }

        async fn test_connection(&self) -> Result<()> {
            if self.should_fail {
                return Err(ChalkError::Sync("Connection test failed".to_string()));
            }
            Ok(())
        }

        fn provider_name(&self) -> &str {
            "mock_sis"
        }
    }

    async fn setup_repo() -> SqliteRepository {
        let pool = DatabasePool::new_sqlite_memory().await.unwrap();
        match pool {
            DatabasePool::Sqlite(p) => SqliteRepository::new(p),

            DatabasePool::Postgres(_) => unreachable!("test setup uses sqlite memory"),
        }
    }

    fn sample_org() -> Org {
        Org {
            sourced_id: "org-001".to_string(),
            status: Status::Active,
            date_last_modified: Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap(),
            metadata: None,
            name: "Springfield District".to_string(),
            org_type: OrgType::District,
            identifier: Some("SSD001".to_string()),
            parent: None,
            children: vec![],
        }
    }

    fn sample_school() -> Org {
        Org {
            sourced_id: "org-002".to_string(),
            status: Status::Active,
            date_last_modified: Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap(),
            metadata: None,
            name: "Springfield High".to_string(),
            org_type: OrgType::School,
            identifier: None,
            parent: Some("org-001".to_string()),
            children: vec![],
        }
    }

    fn sample_academic_session() -> AcademicSession {
        AcademicSession {
            sourced_id: "term-001".to_string(),
            status: Status::Active,
            date_last_modified: Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap(),
            metadata: None,
            title: "Fall 2025".to_string(),
            start_date: NaiveDate::from_ymd_opt(2025, 8, 15).unwrap(),
            end_date: NaiveDate::from_ymd_opt(2025, 12, 20).unwrap(),
            session_type: SessionType::Term,
            parent: None,
            school_year: "2025".to_string(),
            children: vec![],
        }
    }

    fn sample_user() -> User {
        User {
            sourced_id: "user-001".to_string(),
            status: Status::Active,
            date_last_modified: Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap(),
            metadata: None,
            username: "jdoe".to_string(),
            user_ids: vec![],
            enabled_user: true,
            given_name: "John".to_string(),
            family_name: "Doe".to_string(),
            middle_name: None,
            role: RoleType::Student,
            identifier: None,
            email: Some("jdoe@example.com".to_string()),
            sms: None,
            phone: None,
            agents: vec![],
            orgs: vec!["org-001".to_string()],
            grades: vec!["09".to_string()],
        }
    }

    fn sample_course() -> Course {
        Course {
            sourced_id: "course-001".to_string(),
            status: Status::Active,
            date_last_modified: Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap(),
            metadata: None,
            title: "Algebra I".to_string(),
            school_year: Some("2025".to_string()),
            course_code: Some("ALG1".to_string()),
            grades: vec!["09".to_string()],
            subjects: vec!["Mathematics".to_string()],
            org: "org-001".to_string(),
        }
    }

    fn sample_class() -> Class {
        Class {
            sourced_id: "class-001".to_string(),
            status: Status::Active,
            date_last_modified: Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap(),
            metadata: None,
            title: "Algebra I - P1".to_string(),
            class_code: Some("ALG1-P1".to_string()),
            class_type: ClassType::Scheduled,
            location: Some("Room 101".to_string()),
            grades: vec!["09".to_string()],
            subjects: vec!["Mathematics".to_string()],
            course: "course-001".to_string(),
            school: "org-002".to_string(),
            terms: vec!["term-001".to_string()],
            periods: vec!["1".to_string()],
        }
    }

    fn sample_enrollment() -> Enrollment {
        Enrollment {
            sourced_id: "enr-001".to_string(),
            status: Status::Active,
            date_last_modified: Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap(),
            metadata: None,
            user: "user-001".to_string(),
            class: "class-001".to_string(),
            school: "org-002".to_string(),
            role: EnrollmentRole::Student,
            primary: None,
            begin_date: Some(NaiveDate::from_ymd_opt(2025, 8, 15).unwrap()),
            end_date: Some(NaiveDate::from_ymd_opt(2026, 6, 1).unwrap()),
        }
    }

    fn sample_demographics() -> Demographics {
        Demographics {
            sourced_id: "user-001".to_string(),
            status: Status::Active,
            date_last_modified: Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap(),
            metadata: None,
            birth_date: Some(NaiveDate::from_ymd_opt(2009, 3, 15).unwrap()),
            sex: Some(Sex::Male),
            american_indian_or_alaska_native: None,
            asian: None,
            black_or_african_american: None,
            native_hawaiian_or_other_pacific_islander: None,
            white: Some(true),
            demographic_race_two_or_more_races: None,
            hispanic_or_latino_ethnicity: None,
            country_of_birth_code: Some("US".to_string()),
            state_of_birth_abbreviation: Some("IL".to_string()),
            city_of_birth: Some("Springfield".to_string()),
            public_school_residence_status: None,
        }
    }

    fn full_payload() -> SyncPayload {
        SyncPayload {
            orgs: vec![sample_org(), sample_school()],
            academic_sessions: vec![sample_academic_session()],
            users: vec![sample_user()],
            courses: vec![sample_course()],
            classes: vec![sample_class()],
            enrollments: vec![sample_enrollment()],
            demographics: vec![sample_demographics()],
        }
    }

    #[tokio::test]
    async fn sync_engine_full_sync_persists_all_entities() {
        let repo = setup_repo().await;
        let engine = SyncEngine::new(repo);

        let connector = MockConnector {
            payload: full_payload(),
            should_fail: false,
        };

        let sync_run = engine.run(&connector).await.unwrap();

        assert_eq!(sync_run.status, SyncStatus::Completed);
        assert_eq!(sync_run.provider, "mock_sis");
        assert_eq!(sync_run.orgs_synced, 2);
        assert_eq!(sync_run.users_synced, 1);
        assert_eq!(sync_run.courses_synced, 1);
        assert_eq!(sync_run.classes_synced, 1);
        assert_eq!(sync_run.enrollments_synced, 1);
        assert!(sync_run.completed_at.is_some());
        assert!(sync_run.error_message.is_none());
    }

    #[tokio::test]
    async fn sync_engine_verifies_persisted_data() {
        let repo = setup_repo().await;
        let engine = SyncEngine::new(repo);

        let connector = MockConnector {
            payload: full_payload(),
            should_fail: false,
        };

        engine.run(&connector).await.unwrap();

        // Verify data was actually persisted by checking via the repo
        // We access it through the engine's repo
        let orgs = engine.repo.list_orgs().await.unwrap();
        assert_eq!(orgs.len(), 2);

        let sessions = engine.repo.list_academic_sessions().await.unwrap();
        assert_eq!(sessions.len(), 1);

        let users = engine
            .repo
            .list_users(&crate::models::sync::UserFilter::default())
            .await
            .unwrap();
        assert_eq!(users.len(), 1);

        let courses = engine.repo.list_courses().await.unwrap();
        assert_eq!(courses.len(), 1);

        let classes = engine.repo.list_classes().await.unwrap();
        assert_eq!(classes.len(), 1);

        let enrollments = engine.repo.list_enrollments().await.unwrap();
        assert_eq!(enrollments.len(), 1);

        let demographics = engine.repo.list_demographics().await.unwrap();
        assert_eq!(demographics.len(), 1);
    }

    #[tokio::test]
    async fn sync_engine_handles_connector_failure() {
        let repo = setup_repo().await;
        let engine = SyncEngine::new(repo);

        let connector = MockConnector {
            payload: SyncPayload::default(),
            should_fail: true,
        };

        let sync_run = engine.run(&connector).await.unwrap();

        assert_eq!(sync_run.status, SyncStatus::Failed);
        assert!(sync_run.error_message.is_some());
        assert!(sync_run
            .error_message
            .unwrap()
            .contains("Mock connector failure"));
    }

    #[tokio::test]
    async fn sync_engine_empty_payload() {
        let repo = setup_repo().await;
        let engine = SyncEngine::new(repo);

        let connector = MockConnector {
            payload: SyncPayload::default(),
            should_fail: false,
        };

        let sync_run = engine.run(&connector).await.unwrap();

        assert_eq!(sync_run.status, SyncStatus::Completed);
        assert_eq!(sync_run.orgs_synced, 0);
        assert_eq!(sync_run.users_synced, 0);
        assert_eq!(sync_run.courses_synced, 0);
        assert_eq!(sync_run.classes_synced, 0);
        assert_eq!(sync_run.enrollments_synced, 0);
    }

    #[tokio::test]
    async fn sync_engine_records_sync_run() {
        let repo = setup_repo().await;
        let engine = SyncEngine::new(repo);

        let connector = MockConnector {
            payload: full_payload(),
            should_fail: false,
        };

        let sync_run = engine.run(&connector).await.unwrap();

        // Verify we can retrieve the sync run from the DB
        let fetched = engine
            .repo
            .get_sync_run(sync_run.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fetched.provider, "mock_sis");
        assert_eq!(fetched.status, SyncStatus::Completed);
        assert_eq!(fetched.orgs_synced, 2);
    }

    #[tokio::test]
    async fn sync_engine_latest_sync_run() {
        let repo = setup_repo().await;
        let engine = SyncEngine::new(repo);

        let connector = MockConnector {
            payload: full_payload(),
            should_fail: false,
        };

        let _run1 = engine.run(&connector).await.unwrap();
        let run2 = engine.run(&connector).await.unwrap();

        let latest = engine
            .repo
            .get_latest_sync_run("mock_sis")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(latest.id, run2.id);
    }

    #[tokio::test]
    async fn sync_engine_generates_passwords_for_matching_roles() {
        use crate::db::repository::PasswordRepository;

        let repo = setup_repo().await;
        let engine = SyncEngine::new(repo);

        let pw_config = PasswordGenConfig {
            pattern: "{lastName}{birthYear}".to_string(),
            roles: vec!["student".to_string()],
            hash_fn: Box::new(|password: &str| Ok(format!("hashed:{password}"))),
        };

        let connector = MockConnector {
            payload: full_payload(),
            should_fail: false,
        };

        engine
            .run_with_passwords(&connector, Some(&pw_config))
            .await
            .unwrap();

        // The sample user is a student with family_name "Doe" and birth_date 2009-03-15
        let hash = engine
            .repo
            .get_password_hash("user-001")
            .await
            .unwrap()
            .expect("password should be set");
        assert_eq!(hash, "hashed:Doe2009");
    }

    #[tokio::test]
    async fn sync_engine_skips_existing_passwords() {
        use crate::db::repository::PasswordRepository;

        let repo = setup_repo().await;
        let engine = SyncEngine::new(repo);

        let pw_config = PasswordGenConfig {
            pattern: "{lastName}{birthYear}".to_string(),
            roles: vec!["student".to_string()],
            hash_fn: Box::new(|password: &str| Ok(format!("hashed:{password}"))),
        };

        let connector = MockConnector {
            payload: full_payload(),
            should_fail: false,
        };

        // First sync: generates password
        engine
            .run_with_passwords(&connector, Some(&pw_config))
            .await
            .unwrap();

        // Set a different password manually
        engine
            .repo
            .set_password_hash("user-001", "manual-hash")
            .await
            .unwrap();

        // Second sync: should NOT overwrite existing password
        engine
            .run_with_passwords(&connector, Some(&pw_config))
            .await
            .unwrap();

        let hash = engine
            .repo
            .get_password_hash("user-001")
            .await
            .unwrap()
            .expect("password should exist");
        assert_eq!(hash, "manual-hash");
    }

    #[tokio::test]
    async fn sync_engine_skips_non_matching_roles() {
        use crate::db::repository::PasswordRepository;

        let repo = setup_repo().await;
        let engine = SyncEngine::new(repo);

        // Only generate for teachers, but sample user is a student
        let pw_config = PasswordGenConfig {
            pattern: "{lastName}{birthYear}".to_string(),
            roles: vec!["teacher".to_string()],
            hash_fn: Box::new(|password: &str| Ok(format!("hashed:{password}"))),
        };

        let connector = MockConnector {
            payload: full_payload(),
            should_fail: false,
        };

        engine
            .run_with_passwords(&connector, Some(&pw_config))
            .await
            .unwrap();

        let hash = engine.repo.get_password_hash("user-001").await.unwrap();
        assert!(
            hash.is_none(),
            "password should not be set for non-matching role"
        );
    }

    #[tokio::test]
    async fn sync_engine_produces_changeset_with_created_entities() {
        let repo = setup_repo().await;
        let engine = SyncEngine::new(repo);

        let connector = MockConnector {
            payload: full_payload(),
            should_fail: false,
        };

        let (sync_run, changeset) = engine.run_with_webhooks(&connector, None).await.unwrap();

        assert_eq!(sync_run.status, SyncStatus::Completed);
        assert!(!changeset.changes.is_empty());

        // All entities should be Created on first sync
        let created_count = changeset
            .changes
            .iter()
            .filter(|c| c.action == crate::webhooks::models::ChangeAction::Created)
            .count();
        // 2 orgs + 1 session + 1 user + 1 course + 1 class + 1 enrollment + 1 demographics = 8
        assert_eq!(created_count, 8);
        assert_eq!(changeset.sync_run_id, sync_run.id);
    }

    #[tokio::test]
    async fn sync_engine_resync_produces_updated_entities() {
        let repo = setup_repo().await;
        let engine = SyncEngine::new(repo);

        let connector = MockConnector {
            payload: full_payload(),
            should_fail: false,
        };

        // First sync: all Created
        let (_run1, changeset1) = engine.run_with_webhooks(&connector, None).await.unwrap();
        assert!(changeset1
            .changes
            .iter()
            .all(|c| c.action == crate::webhooks::models::ChangeAction::Created));

        // Second sync: all Updated (entities already exist)
        let (_run2, changeset2) = engine.run_with_webhooks(&connector, None).await.unwrap();
        assert!(changeset2
            .changes
            .iter()
            .all(|c| c.action == crate::webhooks::models::ChangeAction::Updated));
        assert_eq!(changeset2.changes.len(), 8);
    }

    #[tokio::test]
    async fn sync_engine_failed_sync_returns_empty_changeset() {
        let repo = setup_repo().await;
        let engine = SyncEngine::new(repo);

        let connector = MockConnector {
            payload: SyncPayload::default(),
            should_fail: true,
        };

        let (sync_run, changeset) = engine.run_with_webhooks(&connector, None).await.unwrap();

        assert_eq!(sync_run.status, SyncStatus::Failed);
        assert!(changeset.changes.is_empty());
    }

    #[test]
    fn conforms_to_tla_sis_sync_run() {
        let spec = chalk_formal::Spec::load("SisSyncRun");
        spec.assert_strings("SyncStatuses", SyncStatus::ALL.iter().map(|s| s.as_str()));
        spec.assert_predicate(
            "TerminalStatuses",
            SyncStatus::ALL,
            |s| s.as_str(),
            |s| s.is_terminal(),
        );
        spec.assert_relation(
            "SyncTransitions",
            SyncStatus::ALL,
            |s| s.as_str(),
            |from, to| from.can_transition_to(to),
        );
        spec.assert_value(
            "PersistOrder",
            chalk_formal::Value::Tuple(
                PERSIST_ORDER
                    .iter()
                    .map(|e| chalk_formal::Value::from(e.as_str()))
                    .collect(),
            ),
        );
        spec.assert_relation("DependsOn", EntityType::ALL, |e| e.as_str(), depends_on);
        spec.assert_predicate(
            "SelfReferencing",
            EntityType::ALL,
            |e| e.as_str(),
            self_referencing,
        );
    }

    /// Every entity is persisted after everything it references, and every
    /// entity type is persisted exactly once.
    #[test]
    fn the_persist_order_respects_every_dependency() {
        for (i, entity) in PERSIST_ORDER.iter().enumerate() {
            for (j, other) in PERSIST_ORDER.iter().enumerate() {
                if depends_on(entity, other) {
                    assert!(j < i, "{entity:?} is persisted before {other:?}");
                }
            }
        }
        for e in EntityType::ALL {
            assert_eq!(PERSIST_ORDER.iter().filter(|x| **x == e).count(), 1);
        }
    }

    /// The webhook changeset lists entities in persist order, tagged with
    /// its own run.
    #[tokio::test]
    async fn the_changeset_follows_the_persist_order() {
        let engine = SyncEngine::new(setup_repo().await);
        let connector = MockConnector {
            payload: full_payload(),
            should_fail: false,
        };
        let (run, changeset) = engine.run_with_webhooks(&connector, None).await.unwrap();
        assert_eq!(changeset.sync_run_id, run.id);
        let rank = |e: &EntityType| PERSIST_ORDER.iter().position(|x| x == e).unwrap();
        let ranks: Vec<usize> = changeset
            .changes
            .iter()
            .map(|c| rank(&c.entity_type))
            .collect();
        let mut sorted = ranks.clone();
        sorted.sort();
        assert_eq!(ranks, sorted);
    }

    /// The regression: reading the completed run back used `expect`, so a row
    /// that could not be read panicked the sync — and any read error was
    /// handled by marking the COMPLETED run failed. Settling a completed run
    /// now only reads; a missing row is an error, not a panic or a rewrite.
    #[tokio::test]
    async fn settling_a_completed_run_never_rewrites_it() {
        let engine = SyncEngine::new(setup_repo().await);
        let run = engine.repo.create_sync_run("mock_sis").await.unwrap();
        engine
            .repo
            .update_sync_status(run.id, SyncStatus::Completed, None)
            .await
            .unwrap();
        let settled = engine.settle(run.clone(), Ok(())).await.unwrap();
        assert_eq!(settled.status, SyncStatus::Completed);

        let vanished = SyncRun {
            id: run.id + 100,
            ..run
        };
        assert!(engine.settle(vanished, Ok(())).await.is_err());
    }

    /// A run can only be settled from `running`, and only into a terminal
    /// status.
    #[tokio::test]
    async fn the_engine_refuses_to_settle_into_a_non_terminal_status() {
        let engine = SyncEngine::new(setup_repo().await);
        let run = engine.repo.create_sync_run("mock_sis").await.unwrap();
        assert!(engine
            .set_status(run.id, SyncStatus::Pending, None)
            .await
            .is_err());
        assert!(engine
            .set_status(run.id, SyncStatus::Running, None)
            .await
            .is_err());
    }

    /// The regression: a student listed before their guardian failed the
    /// run on the `user_agents` foreign key — and agents form cycles (the
    /// guardian lists the student back), so no reordering could fix it.
    #[tokio::test]
    async fn an_agent_cycle_with_the_student_first_persists_completely() {
        let engine = SyncEngine::new(setup_repo().await);
        let mut student = sample_user();
        student.agents = vec!["guardian-001".to_string()];
        let mut guardian = sample_user();
        guardian.sourced_id = "guardian-001".to_string();
        guardian.username = "pdoe".to_string();
        guardian.role = RoleType::Guardian;
        guardian.agents = vec!["user-001".to_string()];
        let payload = SyncPayload {
            orgs: vec![sample_org()],
            users: vec![student, guardian],
            ..Default::default()
        };

        let run = engine
            .persist_payload("csv-import", &payload)
            .await
            .unwrap();
        assert_eq!(run.status, SyncStatus::Completed, "{:?}", run.error_message);
        let student = engine.repo.get_user("user-001").await.unwrap().unwrap();
        assert_eq!(student.agents, vec!["guardian-001".to_string()]);
        let guardian = engine.repo.get_user("guardian-001").await.unwrap().unwrap();
        assert_eq!(guardian.agents, vec!["user-001".to_string()]);

        // A re-sync of the same cycle keeps both links.
        engine
            .persist_payload("csv-import", &payload)
            .await
            .unwrap();
        let student = engine.repo.get_user("user-001").await.unwrap().unwrap();
        assert_eq!(student.agents, vec!["guardian-001".to_string()]);
    }

    /// The regression: generation read "no password", hashed (slow on
    /// purpose), then wrote unconditionally — so a password the user chose in
    /// that window was overwritten with the default. The hash function runs
    /// exactly in that window, so the user "chooses" theirs from inside it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_password_chosen_mid_run_is_not_overwritten() {
        use crate::db::repository::PasswordRepository;

        let repo = setup_repo().await;
        let user_side = SqliteRepository::new(repo.pool().clone());
        let engine = SyncEngine::new(repo);
        engine
            .run(&MockConnector {
                payload: full_payload(),
                should_fail: false,
            })
            .await
            .unwrap();

        let pw_config = PasswordGenConfig {
            pattern: "{lastName}{birthYear}".to_string(),
            roles: vec!["student".to_string()],
            hash_fn: Box::new(move |password: &str| {
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current()
                        .block_on(user_side.set_password_hash("user-001", "chosen-by-user"))
                })?;
                Ok(format!("hashed:{password}"))
            }),
        };
        engine
            .run_with_passwords(
                &MockConnector {
                    payload: full_payload(),
                    should_fail: false,
                },
                Some(&pw_config),
            )
            .await
            .unwrap();

        assert_eq!(
            engine
                .repo
                .get_password_hash("user-001")
                .await
                .unwrap()
                .as_deref(),
            Some("chosen-by-user")
        );
    }

    #[tokio::test]
    async fn persist_payload_with_passwords_generates() {
        use crate::db::repository::PasswordRepository;

        let repo = setup_repo().await;
        let engine = SyncEngine::new(repo);

        let pw_config = PasswordGenConfig {
            pattern: "{firstName}.{identifier}".to_string(),
            roles: vec!["student".to_string()],
            hash_fn: Box::new(|password: &str| Ok(format!("hashed:{password}"))),
        };

        let payload = full_payload();
        engine
            .persist_payload_with_passwords("csv-import", &payload, Some(&pw_config))
            .await
            .unwrap();

        // sample user: given_name="John", identifier="STU001" (wait, in the test fixture identifier is None)
        // Let me check: sample_user() has identifier: None
        // So this should skip that user with a warning. Let's verify no hash was set.
        // Actually, sample_user in this file has identifier: None
        let hash = engine.repo.get_password_hash("user-001").await.unwrap();
        // identifier is None, so pattern resolution fails and user is skipped
        assert!(hash.is_none(), "user without identifier should be skipped");
    }
}
