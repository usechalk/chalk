//! PostgreSQL implementation of `ChalkRepository`.
//!
//! Behavior parity with `SqliteRepository`. Differences from SQLite:
//! - Placeholder syntax: `$1, $2, …` instead of `?1, ?2, …`.
//! - Timestamps: `TIMESTAMPTZ` columns are read/written as `DateTime<Utc>`
//!   directly. Two exceptions, both unchanged from SQLite for compatibility:
//!     - `access_tokens` columns are accessed as `String` because the
//!       `AccessToken` model declares string fields with `FromRow`.
//!     - `admin_sessions` and `admin_audit_log.created_at` columns: in SQLite
//!       these are TEXT formatted as `%Y-%m-%d %H:%M:%S`. The Postgres
//!       migration uses `TIMESTAMPTZ NOT NULL DEFAULT now()`. We bind/read
//!       `DateTime<Utc>` here.
//! - Booleans: native `BOOLEAN`, no integer coercion.
//! - JSON: columns declared `JSONB` in the migrations are read as
//!   `serde_json::Value` and written via the same.
//! - Auto-increment: `BIGSERIAL` columns return their id via `RETURNING id`.
//! - Conflict resolution: `INSERT … ON CONFLICT (pk) DO UPDATE SET …`.

use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use sqlx::{PgPool, Row};
use std::collections::HashMap;

use chalk_model::error::Result;
use chalk_model::models::access_token::AccessToken;
use chalk_model::models::sso::{
    OidcAuthorizationCode, PortalSession, SsoAudience, SsoPartner, SsoPartnerSource, SsoProtocol,
};
use chalk_model::models::{
    academic_session::AcademicSession,
    ad_sync::{AdSyncRun, AdSyncRunStatus, AdSyncStatus, AdSyncUserState},
    audit::{AdminAuditEntry, AdminSession},
    class::Class,
    common::{ClassType, EnrollmentRole, OrgType, RoleType, SessionType, Sex, Status},
    course::Course,
    demographics::Demographics,
    enrollment::Enrollment,
    entra::{EntraRunStatus, EntraSyncRun, EntraSyncStatus, EntraUserState},
    google_sync::{GoogleSyncRun, GoogleSyncRunStatus, GoogleSyncStatus, GoogleSyncUserState},
    idp::{AuthLogEntry, AuthMethod, IdpSession, PicturePassword, QrBadge},
    org::Org,
    sync::{SyncRun, SyncStatus, UserCounts, UserFilter},
    user::{User, UserIdentifier},
};
use chalk_model::webhooks::models::{
    DeliveryStatus, WebhookDelivery, WebhookEndpoint, WebhookMode, WebhookScoping,
    WebhookSecurityMode, WebhookSource,
};

use super::escape_like;
use super::repository::{
    AcademicSessionRepository, AccessTokenRepository, AdSyncConfigRecord, AdSyncRunRepository,
    AdSyncStateRepository, AdminAuditRepository, AdminSessionRepository, ApiTokenRepository,
    AssetReportRepository, AttestationRepository, ChalkRepository, ClassRepository,
    ConfigRepository, CourseRepository, DashboardShareRepository, DemographicsRepository,
    DeviceConfigRecord, EnrollmentRepository, EntraSyncRunRepository, EntraSyncStateRepository,
    ExternalIdRepository, GoogleSyncConfigRecord, GoogleSyncRunRepository,
    GoogleSyncStateRepository, IdpAuthLogRepository, IdpConfigRecord, IdpSessionRepository,
    ItemRepository, JobRepository, MagicLoginRepository, OidcCodeRepository, OrgRepository,
    PasswordRepository, PasswordResetTokenRepository, PermissionSetRepository,
    PicturePasswordRepository, PortalSessionRepository, ProcurementRepository, QrBadgeRepository,
    SisConfigRecord, SsoPartnerRepository, SyncRepository, TenantConfigRepo, TicketRepository,
    UserRepository, WebhookDeliveryRepository, WebhookEndpointRepository,
};

use sha2::{Digest, Sha256};

#[derive(Clone)]
pub struct PostgresRepository {
    pool: PgPool,
    #[allow(dead_code)]
    schema: String,
}

impl PostgresRepository {
    pub fn new(pool: PgPool, schema: String) -> Self {
        Self { pool, schema }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    async fn row_to_user(&self, row: Option<sqlx::postgres::PgRow>) -> Result<Option<User>> {
        match row {
            Some(r) => {
                let sid: String = r.get("sourced_id");
                let (orgs, agents, user_ids, grades) =
                    load_user_junction_data(&self.pool, &sid).await?;
                Ok(Some(User {
                    sourced_id: sid,
                    status: parse_status(r.get("status")),
                    date_last_modified: r.get("date_last_modified"),
                    metadata: r.get("metadata"),
                    username: r.get("username"),
                    enabled_user: r.get("enabled_user"),
                    given_name: r.get("given_name"),
                    family_name: r.get("family_name"),
                    middle_name: r.get("middle_name"),
                    role: parse_role_type(r.get("role")),
                    identifier: r.get("identifier"),
                    email: r.get("email"),
                    sms: r.get("sms"),
                    phone: r.get("phone"),
                    orgs,
                    agents,
                    user_ids,
                    grades,
                }))
            }
            None => Ok(None),
        }
    }
}

impl ChalkRepository for PostgresRepository {}

// -- Helper functions for parsing enums from DB strings --

fn parse_status(s: &str) -> Status {
    match s {
        "active" => Status::Active,
        "tobedeleted" => Status::ToBeDeleted,
        _ => Status::Active,
    }
}

fn status_to_str(s: &Status) -> &'static str {
    match s {
        Status::Active => "active",
        Status::ToBeDeleted => "tobedeleted",
    }
}

fn parse_org_type(s: &str) -> OrgType {
    match s {
        "department" => OrgType::Department,
        "school" => OrgType::School,
        "district" => OrgType::District,
        "local" => OrgType::Local,
        "state" => OrgType::State,
        "national" => OrgType::National,
        _ => OrgType::School,
    }
}

fn org_type_to_str(t: &OrgType) -> &'static str {
    match t {
        OrgType::Department => "department",
        OrgType::School => "school",
        OrgType::District => "district",
        OrgType::Local => "local",
        OrgType::State => "state",
        OrgType::National => "national",
    }
}

fn parse_session_type(s: &str) -> SessionType {
    match s {
        "term" => SessionType::Term,
        "gradingPeriod" => SessionType::GradingPeriod,
        _ => SessionType::Term,
    }
}

fn session_type_to_str(t: &SessionType) -> &'static str {
    match t {
        SessionType::Term => "term",
        SessionType::GradingPeriod => "gradingPeriod",
    }
}

/// The stored role, by its OneRoster name (`RoleType::parse`, so a role
/// added to `RoleType` is read back as itself rather than as a student).
fn parse_role_type(s: &str) -> RoleType {
    RoleType::parse(s).unwrap_or(RoleType::Student)
}

fn role_type_to_str(r: &RoleType) -> &'static str {
    r.as_str()
}

fn parse_class_type(s: &str) -> ClassType {
    match s {
        "homeroom" => ClassType::Homeroom,
        "scheduled" => ClassType::Scheduled,
        _ => ClassType::Scheduled,
    }
}

fn class_type_to_str(t: &ClassType) -> &'static str {
    match t {
        ClassType::Homeroom => "homeroom",
        ClassType::Scheduled => "scheduled",
    }
}

fn parse_enrollment_role(s: &str) -> EnrollmentRole {
    match s {
        "administrator" => EnrollmentRole::Administrator,
        "proctor" => EnrollmentRole::Proctor,
        "student" => EnrollmentRole::Student,
        "teacher" => EnrollmentRole::Teacher,
        _ => EnrollmentRole::Student,
    }
}

fn enrollment_role_to_str(r: &EnrollmentRole) -> &'static str {
    match r {
        EnrollmentRole::Administrator => "administrator",
        EnrollmentRole::Proctor => "proctor",
        EnrollmentRole::Student => "student",
        EnrollmentRole::Teacher => "teacher",
    }
}

fn parse_sex(s: &str) -> Sex {
    match s {
        "male" => Sex::Male,
        "female" => Sex::Female,
        _ => Sex::Male,
    }
}

fn sex_to_str(s: &Sex) -> &'static str {
    match s {
        Sex::Male => "male",
        Sex::Female => "female",
    }
}

fn parse_sync_status(s: &str) -> SyncStatus {
    match s {
        "pending" => SyncStatus::Pending,
        "running" => SyncStatus::Running,
        "completed" => SyncStatus::Completed,
        "failed" => SyncStatus::Failed,
        _ => SyncStatus::Pending,
    }
}

fn sync_status_to_str(s: &SyncStatus) -> &'static str {
    match s {
        SyncStatus::Pending => "pending",
        SyncStatus::Running => "running",
        SyncStatus::Completed => "completed",
        SyncStatus::Failed => "failed",
    }
}

fn parse_naive_date(s: &str) -> NaiveDate {
    NaiveDate::parse_from_str(s, "%Y-%m-%d")
        .unwrap_or_else(|_| NaiveDate::from_ymd_opt(2000, 1, 1).unwrap())
}

fn naive_date_to_str(d: &NaiveDate) -> String {
    d.format("%Y-%m-%d").to_string()
}

fn parse_auth_method(s: &str) -> AuthMethod {
    match s {
        "password" => AuthMethod::Password,
        "qr_badge" => AuthMethod::QrBadge,
        "picture_password" => AuthMethod::PicturePassword,
        "saml" => AuthMethod::Saml,
        _ => AuthMethod::Password,
    }
}

fn auth_method_to_str(m: &AuthMethod) -> &'static str {
    match m {
        AuthMethod::Password => "password",
        AuthMethod::QrBadge => "qr_badge",
        AuthMethod::PicturePassword => "picture_password",
        AuthMethod::Saml => "saml",
    }
}

// The status vocabulary lives on the model types, shared with SQLite.
fn parse_google_sync_status(s: &str) -> GoogleSyncStatus {
    GoogleSyncStatus::from_db(s)
}

fn google_sync_status_to_str(s: &GoogleSyncStatus) -> &'static str {
    s.as_str()
}

fn parse_google_sync_run_status(s: &str) -> GoogleSyncRunStatus {
    GoogleSyncRunStatus::from_db(s)
}

fn google_sync_run_status_to_str(s: &GoogleSyncRunStatus) -> &'static str {
    s.as_str()
}

fn parse_sso_protocol(s: &str) -> SsoProtocol {
    match s {
        "oidc" => SsoProtocol::Oidc,
        "clever_compat" => SsoProtocol::CleverCompat,
        "classlink_compat" => SsoProtocol::ClassLinkCompat,
        "link" => SsoProtocol::Link,
        _ => SsoProtocol::Saml,
    }
}

fn sso_protocol_to_str(p: &SsoProtocol) -> &'static str {
    match p {
        SsoProtocol::Saml => "saml",
        SsoProtocol::Oidc => "oidc",
        SsoProtocol::CleverCompat => "clever_compat",
        SsoProtocol::ClassLinkCompat => "classlink_compat",
        SsoProtocol::Link => "link",
    }
}

fn parse_sso_source(s: &str) -> SsoPartnerSource {
    match s {
        "toml" => SsoPartnerSource::Toml,
        "marketplace" => SsoPartnerSource::Marketplace,
        _ => SsoPartnerSource::Database,
    }
}

fn sso_source_to_str(s: &SsoPartnerSource) -> &'static str {
    match s {
        SsoPartnerSource::Toml => "toml",
        SsoPartnerSource::Database => "database",
        SsoPartnerSource::Marketplace => "marketplace",
    }
}

fn parse_webhook_mode(s: &str) -> WebhookMode {
    match s {
        "per_entity" => WebhookMode::PerEntity,
        _ => WebhookMode::Batched,
    }
}

fn webhook_mode_to_str(m: &WebhookMode) -> &'static str {
    match m {
        WebhookMode::Batched => "batched",
        WebhookMode::PerEntity => "per_entity",
    }
}

fn parse_webhook_security_mode(s: &str) -> WebhookSecurityMode {
    match s {
        "encrypted" => WebhookSecurityMode::Encrypted,
        _ => WebhookSecurityMode::SignOnly,
    }
}

fn webhook_security_mode_to_str(m: &WebhookSecurityMode) -> &'static str {
    match m {
        WebhookSecurityMode::SignOnly => "sign_only",
        WebhookSecurityMode::Encrypted => "encrypted",
    }
}

fn parse_webhook_source(s: &str) -> WebhookSource {
    match s {
        "toml" => WebhookSource::Toml,
        "marketplace" => WebhookSource::Marketplace,
        _ => WebhookSource::Database,
    }
}

fn webhook_source_to_str(s: &WebhookSource) -> &'static str {
    match s {
        WebhookSource::Toml => "toml",
        WebhookSource::Database => "database",
        WebhookSource::Marketplace => "marketplace",
    }
}

fn parse_delivery_status(s: &str) -> DeliveryStatus {
    match s {
        "delivered" => DeliveryStatus::Delivered,
        "failed" => DeliveryStatus::Failed,
        "retrying" => DeliveryStatus::Retrying,
        _ => DeliveryStatus::Pending,
    }
}

fn delivery_status_to_str(s: &DeliveryStatus) -> &'static str {
    match s {
        DeliveryStatus::Pending => "pending",
        DeliveryStatus::Delivered => "delivered",
        DeliveryStatus::Failed => "failed",
        DeliveryStatus::Retrying => "retrying",
    }
}

fn parse_ad_sync_status(s: &str) -> AdSyncStatus {
    match s {
        "synced" => AdSyncStatus::Synced,
        "error" => AdSyncStatus::Error,
        "disabled" => AdSyncStatus::Disabled,
        _ => AdSyncStatus::Pending,
    }
}

fn ad_sync_status_to_str(s: &AdSyncStatus) -> &'static str {
    match s {
        AdSyncStatus::Pending => "pending",
        AdSyncStatus::Synced => "synced",
        AdSyncStatus::Error => "error",
        AdSyncStatus::Disabled => "disabled",
    }
}

fn parse_ad_sync_run_status(s: &str) -> AdSyncRunStatus {
    match s {
        "completed" => AdSyncRunStatus::Completed,
        "failed" => AdSyncRunStatus::Failed,
        _ => AdSyncRunStatus::Running,
    }
}

fn ad_sync_run_status_to_str(s: &AdSyncRunStatus) -> &'static str {
    match s {
        AdSyncRunStatus::Running => "running",
        AdSyncRunStatus::Completed => "completed",
        AdSyncRunStatus::Failed => "failed",
    }
}

// -- OrgRepository --

#[async_trait]
impl OrgRepository for PostgresRepository {
    async fn upsert_org(&self, org: &Org) -> Result<()> {
        sqlx::query(
            "INSERT INTO orgs (sourced_id, status, date_last_modified, metadata, name, org_type, identifier, parent_sourced_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (sourced_id) DO UPDATE SET
                status = EXCLUDED.status,
                date_last_modified = EXCLUDED.date_last_modified,
                metadata = EXCLUDED.metadata,
                name = EXCLUDED.name,
                org_type = EXCLUDED.org_type,
                identifier = EXCLUDED.identifier,
                parent_sourced_id = EXCLUDED.parent_sourced_id"
        )
        .bind(&org.sourced_id)
        .bind(status_to_str(&org.status))
        .bind(org.date_last_modified)
        .bind(&org.metadata)
        .bind(&org.name)
        .bind(org_type_to_str(&org.org_type))
        .bind(&org.identifier)
        .bind(&org.parent)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_org(&self, sourced_id: &str) -> Result<Option<Org>> {
        let row = sqlx::query(
            "SELECT sourced_id, status, date_last_modified, metadata, name, org_type, identifier, parent_sourced_id FROM orgs WHERE sourced_id = $1"
        )
        .bind(sourced_id)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(r) => {
                let sid: String = r.get("sourced_id");
                let children_rows =
                    sqlx::query("SELECT sourced_id FROM orgs WHERE parent_sourced_id = $1")
                        .bind(&sid)
                        .fetch_all(&self.pool)
                        .await?;
                let children: Vec<String> = children_rows
                    .iter()
                    .map(|cr| cr.get("sourced_id"))
                    .collect();

                Ok(Some(Org {
                    sourced_id: sid,
                    status: parse_status(r.get("status")),
                    date_last_modified: r.get("date_last_modified"),
                    metadata: r.get("metadata"),
                    name: r.get("name"),
                    org_type: parse_org_type(r.get("org_type")),
                    identifier: r.get("identifier"),
                    parent: r.get("parent_sourced_id"),
                    children,
                }))
            }
            None => Ok(None),
        }
    }

    async fn list_orgs(&self) -> Result<Vec<Org>> {
        let rows = sqlx::query(
            "SELECT sourced_id, status, date_last_modified, metadata, name, org_type, identifier, parent_sourced_id FROM orgs"
        )
        .fetch_all(&self.pool)
        .await?;

        // Batch-load children: one query that buckets each org's children by
        // its parent_sourced_id. Replaces N per-parent SELECTs with a single
        // SELECT-and-group pass.
        let parent_ids: Vec<String> = rows.iter().map(|r| r.get("sourced_id")).collect();
        let child_rows = sqlx::query(
            "SELECT sourced_id, parent_sourced_id FROM orgs WHERE parent_sourced_id = ANY($1::text[])"
        )
        .bind(&parent_ids)
        .fetch_all(&self.pool)
        .await?;
        let mut children_by_parent: HashMap<String, Vec<String>> = HashMap::new();
        for cr in &child_rows {
            let parent: String = cr.get("parent_sourced_id");
            let child: String = cr.get("sourced_id");
            children_by_parent.entry(parent).or_default().push(child);
        }

        let mut orgs = Vec::with_capacity(rows.len());
        for r in &rows {
            let sid: String = r.get("sourced_id");
            let children = children_by_parent.remove(&sid).unwrap_or_default();
            orgs.push(Org {
                sourced_id: sid,
                status: parse_status(r.get("status")),
                date_last_modified: r.get("date_last_modified"),
                metadata: r.get("metadata"),
                name: r.get("name"),
                org_type: parse_org_type(r.get("org_type")),
                identifier: r.get("identifier"),
                parent: r.get("parent_sourced_id"),
                children,
            });
        }
        Ok(orgs)
    }

    async fn delete_org(&self, sourced_id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM orgs WHERE sourced_id = $1")
            .bind(sourced_id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

// -- AcademicSessionRepository --

#[async_trait]
impl AcademicSessionRepository for PostgresRepository {
    async fn upsert_academic_session(&self, session: &AcademicSession) -> Result<()> {
        sqlx::query(
            "INSERT INTO academic_sessions (sourced_id, status, date_last_modified, metadata, title, start_date, end_date, session_type, parent_sourced_id, school_year)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT (sourced_id) DO UPDATE SET
                status = EXCLUDED.status,
                date_last_modified = EXCLUDED.date_last_modified,
                metadata = EXCLUDED.metadata,
                title = EXCLUDED.title,
                start_date = EXCLUDED.start_date,
                end_date = EXCLUDED.end_date,
                session_type = EXCLUDED.session_type,
                parent_sourced_id = EXCLUDED.parent_sourced_id,
                school_year = EXCLUDED.school_year"
        )
        .bind(&session.sourced_id)
        .bind(status_to_str(&session.status))
        .bind(session.date_last_modified)
        .bind(&session.metadata)
        .bind(&session.title)
        .bind(naive_date_to_str(&session.start_date))
        .bind(naive_date_to_str(&session.end_date))
        .bind(session_type_to_str(&session.session_type))
        .bind(&session.parent)
        .bind(&session.school_year)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_academic_session(&self, sourced_id: &str) -> Result<Option<AcademicSession>> {
        let row = sqlx::query(
            "SELECT sourced_id, status, date_last_modified, metadata, title, start_date, end_date, session_type, parent_sourced_id, school_year FROM academic_sessions WHERE sourced_id = $1"
        )
        .bind(sourced_id)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(r) => {
                let sid: String = r.get("sourced_id");
                let children_rows = sqlx::query(
                    "SELECT sourced_id FROM academic_sessions WHERE parent_sourced_id = $1",
                )
                .bind(&sid)
                .fetch_all(&self.pool)
                .await?;
                let children: Vec<String> = children_rows
                    .iter()
                    .map(|cr| cr.get("sourced_id"))
                    .collect();

                let start_date_str: String = r.get("start_date");
                let end_date_str: String = r.get("end_date");
                Ok(Some(AcademicSession {
                    sourced_id: sid,
                    status: parse_status(r.get("status")),
                    date_last_modified: r.get("date_last_modified"),
                    metadata: r.get("metadata"),
                    title: r.get("title"),
                    start_date: parse_naive_date(&start_date_str),
                    end_date: parse_naive_date(&end_date_str),
                    session_type: parse_session_type(r.get("session_type")),
                    parent: r.get("parent_sourced_id"),
                    school_year: r.get("school_year"),
                    children,
                }))
            }
            None => Ok(None),
        }
    }

    async fn list_academic_sessions(&self) -> Result<Vec<AcademicSession>> {
        let rows = sqlx::query(
            "SELECT sourced_id, status, date_last_modified, metadata, title, start_date, end_date, session_type, parent_sourced_id, school_year FROM academic_sessions"
        )
        .fetch_all(&self.pool)
        .await?;

        // Batch-load children grouped by parent_sourced_id.
        let parent_ids: Vec<String> = rows.iter().map(|r| r.get("sourced_id")).collect();
        let child_rows = sqlx::query(
            "SELECT sourced_id, parent_sourced_id FROM academic_sessions WHERE parent_sourced_id = ANY($1::text[])"
        )
        .bind(&parent_ids)
        .fetch_all(&self.pool)
        .await?;
        let mut children_by_parent: HashMap<String, Vec<String>> = HashMap::new();
        for cr in &child_rows {
            let parent: String = cr.get("parent_sourced_id");
            let child: String = cr.get("sourced_id");
            children_by_parent.entry(parent).or_default().push(child);
        }

        let mut sessions = Vec::with_capacity(rows.len());
        for r in &rows {
            let sid: String = r.get("sourced_id");
            let children = children_by_parent.remove(&sid).unwrap_or_default();
            let start_date_str: String = r.get("start_date");
            let end_date_str: String = r.get("end_date");
            sessions.push(AcademicSession {
                sourced_id: sid,
                status: parse_status(r.get("status")),
                date_last_modified: r.get("date_last_modified"),
                metadata: r.get("metadata"),
                title: r.get("title"),
                start_date: parse_naive_date(&start_date_str),
                end_date: parse_naive_date(&end_date_str),
                session_type: parse_session_type(r.get("session_type")),
                parent: r.get("parent_sourced_id"),
                school_year: r.get("school_year"),
                children,
            });
        }
        Ok(sessions)
    }

    async fn delete_academic_session(&self, sourced_id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM academic_sessions WHERE sourced_id = $1")
            .bind(sourced_id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

// -- UserRepository --

async fn load_user_junction_data(
    pool: &PgPool,
    user_sourced_id: &str,
) -> Result<(Vec<String>, Vec<String>, Vec<UserIdentifier>, Vec<String>)> {
    let org_rows = sqlx::query("SELECT org_sourced_id FROM user_orgs WHERE user_sourced_id = $1")
        .bind(user_sourced_id)
        .fetch_all(pool)
        .await?;
    let orgs: Vec<String> = org_rows.iter().map(|r| r.get("org_sourced_id")).collect();

    let agent_rows =
        sqlx::query("SELECT agent_sourced_id FROM user_agents WHERE user_sourced_id = $1")
            .bind(user_sourced_id)
            .fetch_all(pool)
            .await?;
    let agents: Vec<String> = agent_rows
        .iter()
        .map(|r| r.get("agent_sourced_id"))
        .collect();

    let id_rows =
        sqlx::query("SELECT type, identifier FROM user_identifiers WHERE user_sourced_id = $1")
            .bind(user_sourced_id)
            .fetch_all(pool)
            .await?;
    let user_ids: Vec<UserIdentifier> = id_rows
        .iter()
        .map(|r| UserIdentifier {
            type_: r.get("type"),
            identifier: r.get("identifier"),
        })
        .collect();

    let grade_rows = sqlx::query("SELECT grade FROM user_grades WHERE user_sourced_id = $1")
        .bind(user_sourced_id)
        .fetch_all(pool)
        .await?;
    let grades: Vec<String> = grade_rows.iter().map(|r| r.get("grade")).collect();

    Ok((orgs, agents, user_ids, grades))
}

/// Batch-load all four user junction tables with one query per table,
/// regardless of how many users are involved. Returns four maps keyed by
/// user_sourced_id. Replaces the per-user 4-query fan-out for `list_users`.
type UserJunctionMaps = (
    HashMap<String, Vec<String>>,
    HashMap<String, Vec<String>>,
    HashMap<String, Vec<UserIdentifier>>,
    HashMap<String, Vec<String>>,
);

async fn batch_load_user_junctions(pool: &PgPool, user_ids: &[String]) -> Result<UserJunctionMaps> {
    let mut orgs_map: HashMap<String, Vec<String>> = HashMap::new();
    let mut agents_map: HashMap<String, Vec<String>> = HashMap::new();
    let mut ids_map: HashMap<String, Vec<UserIdentifier>> = HashMap::new();
    let mut grades_map: HashMap<String, Vec<String>> = HashMap::new();

    if user_ids.is_empty() {
        return Ok((orgs_map, agents_map, ids_map, grades_map));
    }

    let org_rows = sqlx::query(
        "SELECT user_sourced_id, org_sourced_id FROM user_orgs WHERE user_sourced_id = ANY($1::text[])",
    )
    .bind(user_ids)
    .fetch_all(pool)
    .await?;
    for r in &org_rows {
        let k: String = r.get("user_sourced_id");
        let v: String = r.get("org_sourced_id");
        orgs_map.entry(k).or_default().push(v);
    }

    let agent_rows = sqlx::query(
        "SELECT user_sourced_id, agent_sourced_id FROM user_agents WHERE user_sourced_id = ANY($1::text[])",
    )
    .bind(user_ids)
    .fetch_all(pool)
    .await?;
    for r in &agent_rows {
        let k: String = r.get("user_sourced_id");
        let v: String = r.get("agent_sourced_id");
        agents_map.entry(k).or_default().push(v);
    }

    let id_rows = sqlx::query(
        "SELECT user_sourced_id, type, identifier FROM user_identifiers WHERE user_sourced_id = ANY($1::text[])",
    )
    .bind(user_ids)
    .fetch_all(pool)
    .await?;
    for r in &id_rows {
        let k: String = r.get("user_sourced_id");
        ids_map.entry(k).or_default().push(UserIdentifier {
            type_: r.get("type"),
            identifier: r.get("identifier"),
        });
    }

    let grade_rows = sqlx::query(
        "SELECT user_sourced_id, grade FROM user_grades WHERE user_sourced_id = ANY($1::text[])",
    )
    .bind(user_ids)
    .fetch_all(pool)
    .await?;
    for r in &grade_rows {
        let k: String = r.get("user_sourced_id");
        let v: String = r.get("grade");
        grades_map.entry(k).or_default().push(v);
    }

    Ok((orgs_map, agents_map, ids_map, grades_map))
}

#[async_trait]
impl UserRepository for PostgresRepository {
    async fn upsert_user(&self, user: &User) -> Result<()> {
        let mut tx = self.pool.begin().await?;

        sqlx::query(
            "INSERT INTO users (sourced_id, status, date_last_modified, metadata, username, enabled_user, given_name, family_name, middle_name, role, identifier, email, sms, phone)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
             ON CONFLICT(sourced_id) DO UPDATE SET
                status = EXCLUDED.status,
                date_last_modified = EXCLUDED.date_last_modified,
                metadata = EXCLUDED.metadata,
                username = EXCLUDED.username,
                enabled_user = EXCLUDED.enabled_user,
                given_name = EXCLUDED.given_name,
                family_name = EXCLUDED.family_name,
                middle_name = EXCLUDED.middle_name,
                role = EXCLUDED.role,
                identifier = EXCLUDED.identifier,
                email = EXCLUDED.email,
                sms = EXCLUDED.sms,
                phone = EXCLUDED.phone"
        )
        .bind(&user.sourced_id)
        .bind(status_to_str(&user.status))
        .bind(user.date_last_modified)
        .bind(&user.metadata)
        .bind(&user.username)
        .bind(user.enabled_user)
        .bind(&user.given_name)
        .bind(&user.family_name)
        .bind(&user.middle_name)
        .bind(role_type_to_str(&user.role))
        .bind(&user.identifier)
        .bind(&user.email)
        .bind(&user.sms)
        .bind(&user.phone)
        .execute(&mut *tx)
        .await?;

        sqlx::query("DELETE FROM user_orgs WHERE user_sourced_id = $1")
            .bind(&user.sourced_id)
            .execute(&mut *tx)
            .await?;
        for org_id in &user.orgs {
            sqlx::query("INSERT INTO user_orgs (user_sourced_id, org_sourced_id) VALUES ($1, $2)")
                .bind(&user.sourced_id)
                .bind(org_id)
                .execute(&mut *tx)
                .await?;
        }

        sqlx::query("DELETE FROM user_agents WHERE user_sourced_id = $1")
            .bind(&user.sourced_id)
            .execute(&mut *tx)
            .await?;
        for agent_id in &user.agents {
            sqlx::query(
                "INSERT INTO user_agents (user_sourced_id, agent_sourced_id) VALUES ($1, $2)",
            )
            .bind(&user.sourced_id)
            .bind(agent_id)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query("DELETE FROM user_identifiers WHERE user_sourced_id = $1")
            .bind(&user.sourced_id)
            .execute(&mut *tx)
            .await?;
        for uid in &user.user_ids {
            sqlx::query("INSERT INTO user_identifiers (user_sourced_id, type, identifier) VALUES ($1, $2, $3)")
                .bind(&user.sourced_id)
                .bind(&uid.type_)
                .bind(&uid.identifier)
                .execute(&mut *tx)
                .await?;
        }

        sqlx::query("DELETE FROM user_grades WHERE user_sourced_id = $1")
            .bind(&user.sourced_id)
            .execute(&mut *tx)
            .await?;
        for grade in &user.grades {
            sqlx::query("INSERT INTO user_grades (user_sourced_id, grade) VALUES ($1, $2)")
                .bind(&user.sourced_id)
                .bind(grade)
                .execute(&mut *tx)
                .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    async fn get_user(&self, sourced_id: &str) -> Result<Option<User>> {
        let row = sqlx::query(
            "SELECT sourced_id, status, date_last_modified, metadata, username, enabled_user, given_name, family_name, middle_name, role, identifier, email, sms, phone FROM users WHERE sourced_id = $1"
        )
        .bind(sourced_id)
        .fetch_optional(&self.pool)
        .await?;
        self.row_to_user(row).await
    }

    async fn get_user_by_username(&self, username: &str) -> Result<Option<User>> {
        let row = sqlx::query(
            "SELECT sourced_id, status, date_last_modified, metadata, username, enabled_user, given_name, family_name, middle_name, role, identifier, email, sms, phone FROM users WHERE LOWER(username) = LOWER($1)"
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;
        self.row_to_user(row).await
    }

    async fn list_users(&self, filter: &UserFilter) -> Result<Vec<User>> {
        let mut sql = String::from(
            "SELECT sourced_id, status, date_last_modified, metadata, username, enabled_user, given_name, family_name, middle_name, role, identifier, email, sms, phone FROM users WHERE 1=1"
        );
        let mut binds: Vec<String> = Vec::new();
        let mut idx = 1usize;

        // role uses a fixed enum-derived string today (`role_type_to_str`)
        // so SQL injection is not currently possible, but switch to a $N
        // bind for defense-in-depth.
        if let Some(ref role) = filter.role {
            sql.push_str(&format!(" AND role = ${idx}"));
            idx += 1;
            binds.push(role_type_to_str(role).to_string());
        }
        if let Some(ref org_id) = filter.org_sourced_id {
            sql.push_str(&format!(
                " AND sourced_id IN (SELECT user_sourced_id FROM user_orgs WHERE org_sourced_id = ${idx})"
            ));
            idx += 1;
            binds.push(org_id.clone());
        }
        if let Some(ref grade) = filter.grade {
            sql.push_str(&format!(
                " AND sourced_id IN (SELECT user_sourced_id FROM user_grades WHERE grade = ${idx})"
            ));
            idx += 1;
            binds.push(grade.clone());
        }
        if let Some(ref term) = filter.search {
            // ILIKE, not LIKE: Postgres `LIKE` is case-sensitive and the filter
            // is documented case-insensitive. SQLite's `LIKE` is already ASCII
            // case-insensitive, which is why only this half carries the `I`.
            sql.push_str(&format!(
                " AND (given_name ILIKE ${idx} ESCAPE '\\' OR family_name ILIKE ${} ESCAPE '\\' \
                 OR email ILIKE ${} ESCAPE '\\' OR username ILIKE ${} ESCAPE '\\')",
                idx + 1,
                idx + 2,
                idx + 3
            ));
            #[allow(unused_assignments)]
            {
                idx += 4;
            }
            let pattern = format!("%{}%", escape_like(term));
            for _ in 0..4 {
                binds.push(pattern.clone());
            }
        }
        // Ordered so the cap takes a stable set rather than whatever the
        // planner happens to emit first.
        sql.push_str(" ORDER BY family_name, given_name, sourced_id");
        if let Some(limit) = filter.limit {
            sql.push_str(&format!(" LIMIT {}", limit.max(0)));
        }

        let mut query = super::dyn_query(&sql);
        for b in &binds {
            query = query.bind(b);
        }
        let rows = query.fetch_all(&self.pool).await?;

        // Batch-load all 4 user junction tables: a constant 4 queries
        // regardless of N (was 4*N before).
        let user_ids_vec: Vec<String> = rows.iter().map(|r| r.get("sourced_id")).collect();
        let (mut orgs_map, mut agents_map, mut ids_map, mut grades_map) =
            batch_load_user_junctions(&self.pool, &user_ids_vec).await?;

        let mut users = Vec::with_capacity(rows.len());
        for r in &rows {
            let sid: String = r.get("sourced_id");
            let orgs = orgs_map.remove(&sid).unwrap_or_default();
            let agents = agents_map.remove(&sid).unwrap_or_default();
            let user_ids = ids_map.remove(&sid).unwrap_or_default();
            let grades = grades_map.remove(&sid).unwrap_or_default();
            users.push(User {
                sourced_id: sid,
                status: parse_status(r.get("status")),
                date_last_modified: r.get("date_last_modified"),
                metadata: r.get("metadata"),
                username: r.get("username"),
                enabled_user: r.get("enabled_user"),
                given_name: r.get("given_name"),
                family_name: r.get("family_name"),
                middle_name: r.get("middle_name"),
                role: parse_role_type(r.get("role")),
                identifier: r.get("identifier"),
                email: r.get("email"),
                sms: r.get("sms"),
                phone: r.get("phone"),
                orgs,
                agents,
                user_ids,
                grades,
            });
        }
        Ok(users)
    }

    async fn delete_user(&self, sourced_id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM users WHERE sourced_id = $1")
            .bind(sourced_id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn get_user_counts(&self) -> Result<UserCounts> {
        let row = sqlx::query(
            "SELECT
                COUNT(*) as total,
                COUNT(*) FILTER (WHERE role = 'student') as students,
                COUNT(*) FILTER (WHERE role = 'teacher') as teachers,
                COUNT(*) FILTER (WHERE role = 'administrator') as administrators,
                COUNT(*) FILTER (WHERE role NOT IN ('student', 'teacher', 'administrator')) as other
             FROM users",
        )
        .fetch_one(&self.pool)
        .await?;

        Ok(UserCounts {
            total: row.get::<i64, _>("total"),
            students: row.get::<i64, _>("students"),
            teachers: row.get::<i64, _>("teachers"),
            administrators: row.get::<i64, _>("administrators"),
            other: row.get::<i64, _>("other"),
        })
    }
}

// -- CourseRepository --

#[async_trait]
impl CourseRepository for PostgresRepository {
    async fn upsert_course(&self, course: &Course) -> Result<()> {
        let mut tx = self.pool.begin().await?;

        sqlx::query(
            "INSERT INTO courses (sourced_id, status, date_last_modified, metadata, title, school_year, course_code, org_sourced_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (sourced_id) DO UPDATE SET
                status = EXCLUDED.status,
                date_last_modified = EXCLUDED.date_last_modified,
                metadata = EXCLUDED.metadata,
                title = EXCLUDED.title,
                school_year = EXCLUDED.school_year,
                course_code = EXCLUDED.course_code,
                org_sourced_id = EXCLUDED.org_sourced_id"
        )
        .bind(&course.sourced_id)
        .bind(status_to_str(&course.status))
        .bind(course.date_last_modified)
        .bind(&course.metadata)
        .bind(&course.title)
        .bind(&course.school_year)
        .bind(&course.course_code)
        .bind(&course.org)
        .execute(&mut *tx)
        .await?;

        sqlx::query("DELETE FROM course_grades WHERE course_sourced_id = $1")
            .bind(&course.sourced_id)
            .execute(&mut *tx)
            .await?;
        for grade in &course.grades {
            sqlx::query("INSERT INTO course_grades (course_sourced_id, grade) VALUES ($1, $2)")
                .bind(&course.sourced_id)
                .bind(grade)
                .execute(&mut *tx)
                .await?;
        }

        sqlx::query("DELETE FROM course_subjects WHERE course_sourced_id = $1")
            .bind(&course.sourced_id)
            .execute(&mut *tx)
            .await?;
        for subject in &course.subjects {
            sqlx::query("INSERT INTO course_subjects (course_sourced_id, subject) VALUES ($1, $2)")
                .bind(&course.sourced_id)
                .bind(subject)
                .execute(&mut *tx)
                .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    async fn get_course(&self, sourced_id: &str) -> Result<Option<Course>> {
        let row = sqlx::query(
            "SELECT sourced_id, status, date_last_modified, metadata, title, school_year, course_code, org_sourced_id FROM courses WHERE sourced_id = $1"
        )
        .bind(sourced_id)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(r) => {
                let sid: String = r.get("sourced_id");
                let grade_rows =
                    sqlx::query("SELECT grade FROM course_grades WHERE course_sourced_id = $1")
                        .bind(&sid)
                        .fetch_all(&self.pool)
                        .await?;
                let grades: Vec<String> = grade_rows.iter().map(|gr| gr.get("grade")).collect();

                let subject_rows =
                    sqlx::query("SELECT subject FROM course_subjects WHERE course_sourced_id = $1")
                        .bind(&sid)
                        .fetch_all(&self.pool)
                        .await?;
                let subjects: Vec<String> =
                    subject_rows.iter().map(|sr| sr.get("subject")).collect();

                Ok(Some(Course {
                    sourced_id: sid,
                    status: parse_status(r.get("status")),
                    date_last_modified: r.get("date_last_modified"),
                    metadata: r.get("metadata"),
                    title: r.get("title"),
                    school_year: r.get("school_year"),
                    course_code: r.get("course_code"),
                    grades,
                    subjects,
                    org: r.get("org_sourced_id"),
                }))
            }
            None => Ok(None),
        }
    }

    async fn list_courses(&self) -> Result<Vec<Course>> {
        let rows = sqlx::query(
            "SELECT sourced_id, status, date_last_modified, metadata, title, school_year, course_code, org_sourced_id FROM courses"
        )
        .fetch_all(&self.pool)
        .await?;

        // Batch-load both junction tables; constant 2 queries regardless of N.
        let course_ids: Vec<String> = rows.iter().map(|r| r.get("sourced_id")).collect();
        let mut grades_map: HashMap<String, Vec<String>> = HashMap::new();
        let mut subjects_map: HashMap<String, Vec<String>> = HashMap::new();
        if !course_ids.is_empty() {
            let grade_rows = sqlx::query(
                "SELECT course_sourced_id, grade FROM course_grades WHERE course_sourced_id = ANY($1::text[])",
            )
            .bind(&course_ids)
            .fetch_all(&self.pool)
            .await?;
            for gr in &grade_rows {
                let k: String = gr.get("course_sourced_id");
                let v: String = gr.get("grade");
                grades_map.entry(k).or_default().push(v);
            }

            let subject_rows = sqlx::query(
                "SELECT course_sourced_id, subject FROM course_subjects WHERE course_sourced_id = ANY($1::text[])",
            )
            .bind(&course_ids)
            .fetch_all(&self.pool)
            .await?;
            for sr in &subject_rows {
                let k: String = sr.get("course_sourced_id");
                let v: String = sr.get("subject");
                subjects_map.entry(k).or_default().push(v);
            }
        }

        let mut courses = Vec::with_capacity(rows.len());
        for r in &rows {
            let sid: String = r.get("sourced_id");
            let grades = grades_map.remove(&sid).unwrap_or_default();
            let subjects = subjects_map.remove(&sid).unwrap_or_default();
            courses.push(Course {
                sourced_id: sid,
                status: parse_status(r.get("status")),
                date_last_modified: r.get("date_last_modified"),
                metadata: r.get("metadata"),
                title: r.get("title"),
                school_year: r.get("school_year"),
                course_code: r.get("course_code"),
                grades,
                subjects,
                org: r.get("org_sourced_id"),
            });
        }
        Ok(courses)
    }

    async fn delete_course(&self, sourced_id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM courses WHERE sourced_id = $1")
            .bind(sourced_id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

// -- ClassRepository --

async fn load_class_junction_data(
    pool: &PgPool,
    class_sourced_id: &str,
) -> Result<(Vec<String>, Vec<String>, Vec<String>, Vec<String>)> {
    let term_rows = sqlx::query(
        "SELECT academic_session_sourced_id FROM class_terms WHERE class_sourced_id = $1",
    )
    .bind(class_sourced_id)
    .fetch_all(pool)
    .await?;
    let terms: Vec<String> = term_rows
        .iter()
        .map(|r| r.get("academic_session_sourced_id"))
        .collect();

    let grade_rows = sqlx::query("SELECT grade FROM class_grades WHERE class_sourced_id = $1")
        .bind(class_sourced_id)
        .fetch_all(pool)
        .await?;
    let grades: Vec<String> = grade_rows.iter().map(|r| r.get("grade")).collect();

    let subject_rows =
        sqlx::query("SELECT subject FROM class_subjects WHERE class_sourced_id = $1")
            .bind(class_sourced_id)
            .fetch_all(pool)
            .await?;
    let subjects: Vec<String> = subject_rows.iter().map(|r| r.get("subject")).collect();

    let period_rows = sqlx::query("SELECT period FROM class_periods WHERE class_sourced_id = $1")
        .bind(class_sourced_id)
        .fetch_all(pool)
        .await?;
    let periods: Vec<String> = period_rows.iter().map(|r| r.get("period")).collect();

    Ok((terms, grades, subjects, periods))
}

/// Batch-load all four class junction tables. One query per table (4 total)
/// regardless of how many classes are involved. Returns four maps keyed by
/// class_sourced_id.
type ClassJunctionMaps = (
    HashMap<String, Vec<String>>,
    HashMap<String, Vec<String>>,
    HashMap<String, Vec<String>>,
    HashMap<String, Vec<String>>,
);

async fn batch_load_class_junctions(
    pool: &PgPool,
    class_ids: &[String],
) -> Result<ClassJunctionMaps> {
    let mut terms_map: HashMap<String, Vec<String>> = HashMap::new();
    let mut grades_map: HashMap<String, Vec<String>> = HashMap::new();
    let mut subjects_map: HashMap<String, Vec<String>> = HashMap::new();
    let mut periods_map: HashMap<String, Vec<String>> = HashMap::new();

    if class_ids.is_empty() {
        return Ok((terms_map, grades_map, subjects_map, periods_map));
    }

    let term_rows = sqlx::query(
        "SELECT class_sourced_id, academic_session_sourced_id FROM class_terms WHERE class_sourced_id = ANY($1::text[])",
    )
    .bind(class_ids)
    .fetch_all(pool)
    .await?;
    for r in &term_rows {
        let k: String = r.get("class_sourced_id");
        let v: String = r.get("academic_session_sourced_id");
        terms_map.entry(k).or_default().push(v);
    }

    let grade_rows = sqlx::query(
        "SELECT class_sourced_id, grade FROM class_grades WHERE class_sourced_id = ANY($1::text[])",
    )
    .bind(class_ids)
    .fetch_all(pool)
    .await?;
    for r in &grade_rows {
        let k: String = r.get("class_sourced_id");
        let v: String = r.get("grade");
        grades_map.entry(k).or_default().push(v);
    }

    let subject_rows = sqlx::query(
        "SELECT class_sourced_id, subject FROM class_subjects WHERE class_sourced_id = ANY($1::text[])",
    )
    .bind(class_ids)
    .fetch_all(pool)
    .await?;
    for r in &subject_rows {
        let k: String = r.get("class_sourced_id");
        let v: String = r.get("subject");
        subjects_map.entry(k).or_default().push(v);
    }

    let period_rows = sqlx::query(
        "SELECT class_sourced_id, period FROM class_periods WHERE class_sourced_id = ANY($1::text[])",
    )
    .bind(class_ids)
    .fetch_all(pool)
    .await?;
    for r in &period_rows {
        let k: String = r.get("class_sourced_id");
        let v: String = r.get("period");
        periods_map.entry(k).or_default().push(v);
    }

    Ok((terms_map, grades_map, subjects_map, periods_map))
}

#[async_trait]
impl ClassRepository for PostgresRepository {
    async fn upsert_class(&self, class: &Class) -> Result<()> {
        let mut tx = self.pool.begin().await?;

        sqlx::query(
            "INSERT INTO classes (sourced_id, status, date_last_modified, metadata, title, class_code, class_type, location, course_sourced_id, school_sourced_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT (sourced_id) DO UPDATE SET
                status = EXCLUDED.status,
                date_last_modified = EXCLUDED.date_last_modified,
                metadata = EXCLUDED.metadata,
                title = EXCLUDED.title,
                class_code = EXCLUDED.class_code,
                class_type = EXCLUDED.class_type,
                location = EXCLUDED.location,
                course_sourced_id = EXCLUDED.course_sourced_id,
                school_sourced_id = EXCLUDED.school_sourced_id"
        )
        .bind(&class.sourced_id)
        .bind(status_to_str(&class.status))
        .bind(class.date_last_modified)
        .bind(&class.metadata)
        .bind(&class.title)
        .bind(&class.class_code)
        .bind(class_type_to_str(&class.class_type))
        .bind(&class.location)
        .bind(&class.course)
        .bind(&class.school)
        .execute(&mut *tx)
        .await?;

        for (table, values) in [
            ("class_terms", &class.terms),
            ("class_grades", &class.grades),
            ("class_subjects", &class.subjects),
            ("class_periods", &class.periods),
        ] {
            let col = match table {
                "class_terms" => "academic_session_sourced_id",
                "class_grades" => "grade",
                "class_subjects" => "subject",
                "class_periods" => "period",
                _ => unreachable!(),
            };
            let del = format!("DELETE FROM {table} WHERE class_sourced_id = $1");
            super::dyn_query(&del)
                .bind(&class.sourced_id)
                .execute(&mut *tx)
                .await?;
            let ins = format!("INSERT INTO {table} (class_sourced_id, {col}) VALUES ($1, $2)");
            for v in values {
                super::dyn_query(&ins)
                    .bind(&class.sourced_id)
                    .bind(v)
                    .execute(&mut *tx)
                    .await?;
            }
        }

        tx.commit().await?;
        Ok(())
    }

    async fn get_class(&self, sourced_id: &str) -> Result<Option<Class>> {
        let row = sqlx::query(
            "SELECT sourced_id, status, date_last_modified, metadata, title, class_code, class_type, location, course_sourced_id, school_sourced_id FROM classes WHERE sourced_id = $1"
        )
        .bind(sourced_id)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(r) => {
                let sid: String = r.get("sourced_id");
                let (terms, grades, subjects, periods) =
                    load_class_junction_data(&self.pool, &sid).await?;
                Ok(Some(Class {
                    sourced_id: sid,
                    status: parse_status(r.get("status")),
                    date_last_modified: r.get("date_last_modified"),
                    metadata: r.get("metadata"),
                    title: r.get("title"),
                    class_code: r.get("class_code"),
                    class_type: parse_class_type(r.get("class_type")),
                    location: r.get("location"),
                    course: r.get("course_sourced_id"),
                    school: r.get("school_sourced_id"),
                    terms,
                    grades,
                    subjects,
                    periods,
                }))
            }
            None => Ok(None),
        }
    }

    async fn list_classes(&self) -> Result<Vec<Class>> {
        let rows = sqlx::query(
            "SELECT sourced_id, status, date_last_modified, metadata, title, class_code, class_type, location, course_sourced_id, school_sourced_id FROM classes"
        )
        .fetch_all(&self.pool)
        .await?;

        // Batch-load all 4 class junction tables: constant 4 queries
        // regardless of N (was 4*N before).
        let class_ids: Vec<String> = rows.iter().map(|r| r.get("sourced_id")).collect();
        let (mut terms_map, mut grades_map, mut subjects_map, mut periods_map) =
            batch_load_class_junctions(&self.pool, &class_ids).await?;

        let mut classes = Vec::with_capacity(rows.len());
        for r in &rows {
            let sid: String = r.get("sourced_id");
            let terms = terms_map.remove(&sid).unwrap_or_default();
            let grades = grades_map.remove(&sid).unwrap_or_default();
            let subjects = subjects_map.remove(&sid).unwrap_or_default();
            let periods = periods_map.remove(&sid).unwrap_or_default();
            classes.push(Class {
                sourced_id: sid,
                status: parse_status(r.get("status")),
                date_last_modified: r.get("date_last_modified"),
                metadata: r.get("metadata"),
                title: r.get("title"),
                class_code: r.get("class_code"),
                class_type: parse_class_type(r.get("class_type")),
                location: r.get("location"),
                course: r.get("course_sourced_id"),
                school: r.get("school_sourced_id"),
                terms,
                grades,
                subjects,
                periods,
            });
        }
        Ok(classes)
    }

    async fn delete_class(&self, sourced_id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM classes WHERE sourced_id = $1")
            .bind(sourced_id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

// -- EnrollmentRepository --

fn enrollment_from_row(r: &sqlx::postgres::PgRow) -> Enrollment {
    Enrollment {
        sourced_id: r.get("sourced_id"),
        status: parse_status(r.get("status")),
        date_last_modified: r.get("date_last_modified"),
        metadata: r.get("metadata"),
        user: r.get("user_sourced_id"),
        class: r.get("class_sourced_id"),
        school: r.get("school_sourced_id"),
        role: parse_enrollment_role(r.get("role")),
        primary: r.get("is_primary"),
        begin_date: r
            .get::<Option<String>, _>("begin_date")
            .map(|s| parse_naive_date(&s)),
        end_date: r
            .get::<Option<String>, _>("end_date")
            .map(|s| parse_naive_date(&s)),
    }
}

#[async_trait]
impl EnrollmentRepository for PostgresRepository {
    async fn upsert_enrollment(&self, enrollment: &Enrollment) -> Result<()> {
        sqlx::query(
            "INSERT INTO enrollments (sourced_id, status, date_last_modified, metadata, user_sourced_id, class_sourced_id, school_sourced_id, role, is_primary, begin_date, end_date)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             ON CONFLICT (sourced_id) DO UPDATE SET
                status = EXCLUDED.status,
                date_last_modified = EXCLUDED.date_last_modified,
                metadata = EXCLUDED.metadata,
                user_sourced_id = EXCLUDED.user_sourced_id,
                class_sourced_id = EXCLUDED.class_sourced_id,
                school_sourced_id = EXCLUDED.school_sourced_id,
                role = EXCLUDED.role,
                is_primary = EXCLUDED.is_primary,
                begin_date = EXCLUDED.begin_date,
                end_date = EXCLUDED.end_date"
        )
        .bind(&enrollment.sourced_id)
        .bind(status_to_str(&enrollment.status))
        .bind(enrollment.date_last_modified)
        .bind(&enrollment.metadata)
        .bind(&enrollment.user)
        .bind(&enrollment.class)
        .bind(&enrollment.school)
        .bind(enrollment_role_to_str(&enrollment.role))
        .bind(enrollment.primary)
        .bind(enrollment.begin_date.as_ref().map(naive_date_to_str))
        .bind(enrollment.end_date.as_ref().map(naive_date_to_str))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_enrollment(&self, sourced_id: &str) -> Result<Option<Enrollment>> {
        let row = sqlx::query(
            "SELECT sourced_id, status, date_last_modified, metadata, user_sourced_id, class_sourced_id, school_sourced_id, role, is_primary, begin_date, end_date FROM enrollments WHERE sourced_id = $1"
        )
        .bind(sourced_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| enrollment_from_row(&r)))
    }

    async fn list_enrollments(&self) -> Result<Vec<Enrollment>> {
        let rows = sqlx::query(
            "SELECT sourced_id, status, date_last_modified, metadata, user_sourced_id, class_sourced_id, school_sourced_id, role, is_primary, begin_date, end_date FROM enrollments"
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(enrollment_from_row).collect())
    }

    async fn list_enrollments_for_user(&self, user_sourced_id: &str) -> Result<Vec<Enrollment>> {
        let rows = sqlx::query(
            "SELECT sourced_id, status, date_last_modified, metadata, user_sourced_id, class_sourced_id, school_sourced_id, role, is_primary, begin_date, end_date FROM enrollments WHERE user_sourced_id = $1"
        )
        .bind(user_sourced_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(enrollment_from_row).collect())
    }

    async fn list_enrollments_for_class(&self, class_sourced_id: &str) -> Result<Vec<Enrollment>> {
        let rows = sqlx::query(
            "SELECT sourced_id, status, date_last_modified, metadata, user_sourced_id, class_sourced_id, school_sourced_id, role, is_primary, begin_date, end_date FROM enrollments WHERE class_sourced_id = $1"
        )
        .bind(class_sourced_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(enrollment_from_row).collect())
    }

    async fn delete_enrollment(&self, sourced_id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM enrollments WHERE sourced_id = $1")
            .bind(sourced_id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

// -- DemographicsRepository --

#[async_trait]
impl DemographicsRepository for PostgresRepository {
    async fn upsert_demographics(&self, demo: &Demographics) -> Result<()> {
        sqlx::query(
            "INSERT INTO demographics (sourced_id, status, date_last_modified, metadata, birth_date, sex, american_indian_or_alaska_native, asian, black_or_african_american, native_hawaiian_or_other_pacific_islander, white, demographic_race_two_or_more_races, hispanic_or_latino_ethnicity, country_of_birth_code, state_of_birth_abbreviation, city_of_birth, public_school_residence_status)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
             ON CONFLICT (sourced_id) DO UPDATE SET
                status = EXCLUDED.status,
                date_last_modified = EXCLUDED.date_last_modified,
                metadata = EXCLUDED.metadata,
                birth_date = EXCLUDED.birth_date,
                sex = EXCLUDED.sex,
                american_indian_or_alaska_native = EXCLUDED.american_indian_or_alaska_native,
                asian = EXCLUDED.asian,
                black_or_african_american = EXCLUDED.black_or_african_american,
                native_hawaiian_or_other_pacific_islander = EXCLUDED.native_hawaiian_or_other_pacific_islander,
                white = EXCLUDED.white,
                demographic_race_two_or_more_races = EXCLUDED.demographic_race_two_or_more_races,
                hispanic_or_latino_ethnicity = EXCLUDED.hispanic_or_latino_ethnicity,
                country_of_birth_code = EXCLUDED.country_of_birth_code,
                state_of_birth_abbreviation = EXCLUDED.state_of_birth_abbreviation,
                city_of_birth = EXCLUDED.city_of_birth,
                public_school_residence_status = EXCLUDED.public_school_residence_status"
        )
        .bind(&demo.sourced_id)
        .bind(status_to_str(&demo.status))
        .bind(demo.date_last_modified)
        .bind(&demo.metadata)
        .bind(demo.birth_date.as_ref().map(naive_date_to_str))
        .bind(demo.sex.as_ref().map(sex_to_str))
        .bind(demo.american_indian_or_alaska_native)
        .bind(demo.asian)
        .bind(demo.black_or_african_american)
        .bind(demo.native_hawaiian_or_other_pacific_islander)
        .bind(demo.white)
        .bind(demo.demographic_race_two_or_more_races)
        .bind(demo.hispanic_or_latino_ethnicity)
        .bind(&demo.country_of_birth_code)
        .bind(&demo.state_of_birth_abbreviation)
        .bind(&demo.city_of_birth)
        .bind(&demo.public_school_residence_status)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_demographics(&self, sourced_id: &str) -> Result<Option<Demographics>> {
        let row = sqlx::query(
            "SELECT sourced_id, status, date_last_modified, metadata, birth_date, sex, american_indian_or_alaska_native, asian, black_or_african_american, native_hawaiian_or_other_pacific_islander, white, demographic_race_two_or_more_races, hispanic_or_latino_ethnicity, country_of_birth_code, state_of_birth_abbreviation, city_of_birth, public_school_residence_status FROM demographics WHERE sourced_id = $1"
        )
        .bind(sourced_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| demo_from_row(&r)))
    }

    async fn list_demographics(&self) -> Result<Vec<Demographics>> {
        let rows = sqlx::query(
            "SELECT sourced_id, status, date_last_modified, metadata, birth_date, sex, american_indian_or_alaska_native, asian, black_or_african_american, native_hawaiian_or_other_pacific_islander, white, demographic_race_two_or_more_races, hispanic_or_latino_ethnicity, country_of_birth_code, state_of_birth_abbreviation, city_of_birth, public_school_residence_status FROM demographics"
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(demo_from_row).collect())
    }

    async fn delete_demographics(&self, sourced_id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM demographics WHERE sourced_id = $1")
            .bind(sourced_id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

fn demo_from_row(r: &sqlx::postgres::PgRow) -> Demographics {
    Demographics {
        sourced_id: r.get("sourced_id"),
        status: parse_status(r.get("status")),
        date_last_modified: r.get("date_last_modified"),
        metadata: r.get("metadata"),
        birth_date: r
            .get::<Option<String>, _>("birth_date")
            .map(|s| parse_naive_date(&s)),
        sex: r.get::<Option<String>, _>("sex").map(|s| parse_sex(&s)),
        american_indian_or_alaska_native: r.get("american_indian_or_alaska_native"),
        asian: r.get("asian"),
        black_or_african_american: r.get("black_or_african_american"),
        native_hawaiian_or_other_pacific_islander: r
            .get("native_hawaiian_or_other_pacific_islander"),
        white: r.get("white"),
        demographic_race_two_or_more_races: r.get("demographic_race_two_or_more_races"),
        hispanic_or_latino_ethnicity: r.get("hispanic_or_latino_ethnicity"),
        country_of_birth_code: r.get("country_of_birth_code"),
        state_of_birth_abbreviation: r.get("state_of_birth_abbreviation"),
        city_of_birth: r.get("city_of_birth"),
        public_school_residence_status: r.get("public_school_residence_status"),
    }
}

// -- SyncRepository --

#[async_trait]
impl SyncRepository for PostgresRepository {
    async fn create_sync_run(&self, provider: &str) -> Result<SyncRun> {
        let now = Utc::now();
        let row = sqlx::query(
            "INSERT INTO sync_runs (provider, status, started_at, users_synced, orgs_synced, courses_synced, classes_synced, enrollments_synced)
             VALUES ($1, $2, $3, 0, 0, 0, 0, 0) RETURNING id"
        )
        .bind(provider)
        .bind(sync_status_to_str(&SyncStatus::Running))
        .bind(now)
        .fetch_one(&self.pool)
        .await?;

        Ok(SyncRun {
            id: row.get::<i64, _>("id"),
            provider: provider.to_string(),
            status: SyncStatus::Running,
            started_at: now,
            completed_at: None,
            error_message: None,
            users_synced: 0,
            orgs_synced: 0,
            courses_synced: 0,
            classes_synced: 0,
            enrollments_synced: 0,
            warning: None,
        })
    }

    async fn update_sync_status(
        &self,
        id: i64,
        status: SyncStatus,
        error_message: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE sync_runs SET status = $1, completed_at = $2, error_message = $3 WHERE id = $4",
        )
        .bind(sync_status_to_str(&status))
        .bind(Utc::now())
        .bind(error_message)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn update_sync_counts(
        &self,
        id: i64,
        users: i64,
        orgs: i64,
        courses: i64,
        classes: i64,
        enrollments: i64,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE sync_runs SET users_synced = $1, orgs_synced = $2, courses_synced = $3, classes_synced = $4, enrollments_synced = $5 WHERE id = $6"
        )
        .bind(users)
        .bind(orgs)
        .bind(courses)
        .bind(classes)
        .bind(enrollments)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_sync_run(&self, id: i64) -> Result<Option<SyncRun>> {
        let row = sqlx::query(
            "SELECT id, provider, status, started_at, completed_at, error_message, users_synced, orgs_synced, courses_synced, classes_synced, enrollments_synced, warning FROM sync_runs WHERE id = $1"
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| sync_run_from_row(&r)))
    }

    async fn get_latest_sync_run(&self, provider: &str) -> Result<Option<SyncRun>> {
        let row = sqlx::query(
            "SELECT id, provider, status, started_at, completed_at, error_message, users_synced, orgs_synced, courses_synced, classes_synced, enrollments_synced, warning FROM sync_runs WHERE provider = $1 ORDER BY id DESC LIMIT 1"
        )
        .bind(provider)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| sync_run_from_row(&r)))
    }

    async fn set_sync_warning(&self, id: i64, warning: &str) -> Result<()> {
        sqlx::query("UPDATE sync_runs SET warning = $1 WHERE id = $2")
            .bind(warning)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn claim_roster_records(
        &self,
        collection: &chalk_model::webhooks::models::EntityType,
        source: &str,
        sourced_ids: &[&str],
    ) -> Result<()> {
        // One statement over the whole list; DISTINCT because ON CONFLICT
        // DO UPDATE may not touch a row twice in one statement.
        sqlx::query(
            "INSERT INTO roster_record_sources (collection, sourced_id, source)
             SELECT $1, ids.sourced_id, $2 FROM (SELECT DISTINCT UNNEST($3::text[]) AS sourced_id) ids
             ON CONFLICT (collection, sourced_id) DO UPDATE SET source = EXCLUDED.source
             WHERE roster_record_sources.source <> EXCLUDED.source",
        )
        .bind(collection.as_str())
        .bind(source)
        .bind(sourced_ids)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn mark_absent_records(
        &self,
        request: &chalk_model::models::sync::AbsenceRequest<'_>,
    ) -> Result<chalk_model::models::sync::AbsenceSweep> {
        let table = super::roster_table(&request.collection);
        // The read locks the rows it returns (FOR UPDATE), so the guard
        // judges exactly the rows the update then marks.
        let mut tx = self.pool.begin().await?;
        let read = format!(
            "SELECT t.sourced_id FROM {table} t \
             LEFT JOIN roster_record_sources s ON s.collection = $1 AND s.sourced_id = t.sourced_id \
             WHERE t.status = $2 AND {owner} FOR UPDATE OF t",
            owner = super::sweep_owner_condition("$3"),
        );
        let absent: Vec<String> = super::dyn_query(&read)
            .bind(request.collection.as_str())
            .bind(status_to_str(&Status::Active))
            .bind(request.source)
            .fetch_all(&mut *tx)
            .await?
            .iter()
            .map(|r| r.get::<String, _>("sourced_id"))
            .filter(|id| !request.listed.contains(id))
            .collect();
        let mut sweep = chalk_model::models::sync::AbsenceSweep::plan(
            request.collection.clone(),
            absent.len() as u64,
            request.kept_active,
            request.max_deletion_fraction,
        );
        if request.apply && sweep.would_mark() > 0 {
            let mark = format!(
                "UPDATE {table} SET status = $1, date_last_modified = $2 \
                 WHERE status = $3 AND sourced_id = ANY($4)"
            );
            sweep.marked = super::dyn_query(&mark)
                .bind(status_to_str(&Status::ToBeDeleted))
                .bind(request.now)
                .bind(status_to_str(&Status::Active))
                .bind(&absent)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        }
        tx.commit().await?;
        Ok(sweep)
    }
}

fn sync_run_from_row(r: &sqlx::postgres::PgRow) -> SyncRun {
    SyncRun {
        id: r.get::<i64, _>("id"),
        provider: r.get("provider"),
        status: parse_sync_status(r.get("status")),
        started_at: r.get("started_at"),
        completed_at: r.get("completed_at"),
        error_message: r.get("error_message"),
        users_synced: r.get::<i32, _>("users_synced") as i64,
        orgs_synced: r.get::<i32, _>("orgs_synced") as i64,
        courses_synced: r.get::<i32, _>("courses_synced") as i64,
        classes_synced: r.get::<i32, _>("classes_synced") as i64,
        enrollments_synced: r.get::<i32, _>("enrollments_synced") as i64,
        warning: r.get("warning"),
    }
}

// -- IdpSessionRepository --

#[async_trait]
impl IdpSessionRepository for PostgresRepository {
    async fn create_session(&self, session: &IdpSession) -> Result<()> {
        sqlx::query(
            "INSERT INTO idp_sessions (id, user_sourced_id, auth_method, created_at, expires_at, saml_request_id, relay_state)
             VALUES ($1, $2, $3, $4, $5, $6, $7)"
        )
        .bind(&session.id)
        .bind(&session.user_sourced_id)
        .bind(auth_method_to_str(&session.auth_method))
        .bind(session.created_at)
        .bind(session.expires_at)
        .bind(&session.saml_request_id)
        .bind(&session.relay_state)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_session(&self, id: &str) -> Result<Option<IdpSession>> {
        let row = sqlx::query(
            "SELECT id, user_sourced_id, auth_method, created_at, expires_at, saml_request_id, relay_state FROM idp_sessions WHERE id = $1"
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| IdpSession {
            id: r.get("id"),
            user_sourced_id: r.get("user_sourced_id"),
            auth_method: parse_auth_method(r.get("auth_method")),
            created_at: r.get("created_at"),
            expires_at: r.get("expires_at"),
            saml_request_id: r.get("saml_request_id"),
            relay_state: r.get("relay_state"),
        }))
    }

    async fn delete_session(&self, id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM idp_sessions WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn delete_expired_sessions(&self) -> Result<u64> {
        let result = sqlx::query("DELETE FROM idp_sessions WHERE expires_at < $1")
            .bind(Utc::now())
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }

    async fn list_active_sessions(&self) -> Result<Vec<IdpSession>> {
        let rows = sqlx::query(
            "SELECT id, user_sourced_id, auth_method, created_at, expires_at, saml_request_id, relay_state FROM idp_sessions WHERE expires_at > NOW() ORDER BY created_at DESC"
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| IdpSession {
                id: r.get("id"),
                user_sourced_id: r.get("user_sourced_id"),
                auth_method: parse_auth_method(r.get("auth_method")),
                created_at: r.get("created_at"),
                expires_at: r.get("expires_at"),
                saml_request_id: r.get("saml_request_id"),
                relay_state: r.get("relay_state"),
            })
            .collect())
    }

    async fn list_sessions_for_user(&self, user_sourced_id: &str) -> Result<Vec<IdpSession>> {
        let rows = sqlx::query(
            "SELECT id, user_sourced_id, auth_method, created_at, expires_at, saml_request_id, relay_state FROM idp_sessions WHERE user_sourced_id = $1 ORDER BY created_at DESC"
        )
        .bind(user_sourced_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| IdpSession {
                id: r.get("id"),
                user_sourced_id: r.get("user_sourced_id"),
                auth_method: parse_auth_method(r.get("auth_method")),
                created_at: r.get("created_at"),
                expires_at: r.get("expires_at"),
                saml_request_id: r.get("saml_request_id"),
                relay_state: r.get("relay_state"),
            })
            .collect())
    }
}

// -- QrBadgeRepository --

#[async_trait]
impl QrBadgeRepository for PostgresRepository {
    async fn create_badge(&self, badge: &QrBadge) -> Result<i64> {
        let row = sqlx::query(
            "INSERT INTO qr_badges (badge_token, user_sourced_id, is_active, created_at, revoked_at)
             VALUES ($1, $2, $3, $4, $5) RETURNING id"
        )
        .bind(&badge.badge_token)
        .bind(&badge.user_sourced_id)
        .bind(badge.is_active)
        .bind(badge.created_at)
        .bind(badge.revoked_at)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.get::<i64, _>("id"))
    }

    async fn get_badge_by_token(&self, token: &str) -> Result<Option<QrBadge>> {
        let row = sqlx::query(
            "SELECT id, badge_token, user_sourced_id, is_active, created_at, revoked_at FROM qr_badges WHERE badge_token = $1"
        )
        .bind(token)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| QrBadge {
            id: r.get::<i64, _>("id"),
            badge_token: r.get("badge_token"),
            user_sourced_id: r.get("user_sourced_id"),
            is_active: r.get("is_active"),
            created_at: r.get("created_at"),
            revoked_at: r.get("revoked_at"),
        }))
    }

    async fn list_badges(&self) -> Result<Vec<QrBadge>> {
        let rows = sqlx::query(
            "SELECT id, badge_token, user_sourced_id, is_active, created_at, revoked_at FROM qr_badges ORDER BY created_at DESC"
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| QrBadge {
                id: r.get::<i64, _>("id"),
                badge_token: r.get("badge_token"),
                user_sourced_id: r.get("user_sourced_id"),
                is_active: r.get("is_active"),
                created_at: r.get("created_at"),
                revoked_at: r.get("revoked_at"),
            })
            .collect())
    }

    async fn list_badges_for_user(&self, user_sourced_id: &str) -> Result<Vec<QrBadge>> {
        let rows = sqlx::query(
            "SELECT id, badge_token, user_sourced_id, is_active, created_at, revoked_at FROM qr_badges WHERE user_sourced_id = $1 ORDER BY created_at DESC"
        )
        .bind(user_sourced_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| QrBadge {
                id: r.get::<i64, _>("id"),
                badge_token: r.get("badge_token"),
                user_sourced_id: r.get("user_sourced_id"),
                is_active: r.get("is_active"),
                created_at: r.get("created_at"),
                revoked_at: r.get("revoked_at"),
            })
            .collect())
    }

    async fn revoke_badge(&self, id: i64) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE qr_badges SET is_active = FALSE, revoked_at = $1 WHERE id = $2 AND is_active = TRUE",
        )
        .bind(Utc::now())
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }
}

// -- PicturePasswordRepository --

#[async_trait]
impl PicturePasswordRepository for PostgresRepository {
    async fn upsert_picture_password(&self, pp: &PicturePassword) -> Result<()> {
        let sequence_json = serde_json::to_string(&pp.image_sequence)
            .map_err(|e| chalk_model::error::ChalkError::Serialization(e.to_string()))?;
        sqlx::query(
            "INSERT INTO picture_passwords (user_sourced_id, image_sequence) VALUES ($1, $2)
             ON CONFLICT (user_sourced_id) DO UPDATE SET image_sequence = EXCLUDED.image_sequence",
        )
        .bind(&pp.user_sourced_id)
        .bind(&sequence_json)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_picture_password(&self, user_sourced_id: &str) -> Result<Option<PicturePassword>> {
        let row = sqlx::query(
            "SELECT user_sourced_id, image_sequence FROM picture_passwords WHERE user_sourced_id = $1"
        )
        .bind(user_sourced_id)
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(r) => {
                let json_str: String = r.get("image_sequence");
                let image_sequence: Vec<String> = serde_json::from_str(&json_str)
                    .map_err(|e| chalk_model::error::ChalkError::Serialization(e.to_string()))?;
                Ok(Some(PicturePassword {
                    user_sourced_id: r.get("user_sourced_id"),
                    image_sequence,
                }))
            }
            None => Ok(None),
        }
    }

    async fn delete_picture_password(&self, user_sourced_id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM picture_passwords WHERE user_sourced_id = $1")
            .bind(user_sourced_id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

// -- IdpAuthLogRepository --

#[async_trait]
impl IdpAuthLogRepository for PostgresRepository {
    async fn log_auth_attempt(&self, entry: &AuthLogEntry) -> Result<i64> {
        let row = sqlx::query(
            "INSERT INTO idp_auth_log (user_sourced_id, username, auth_method, success, ip_address, user_agent, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id"
        )
        .bind(&entry.user_sourced_id)
        .bind(&entry.username)
        .bind(auth_method_to_str(&entry.auth_method))
        .bind(entry.success)
        .bind(&entry.ip_address)
        .bind(&entry.user_agent)
        .bind(entry.created_at)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.get::<i64, _>("id"))
    }

    async fn list_auth_log(&self, limit: i64) -> Result<Vec<AuthLogEntry>> {
        let rows = sqlx::query(
            "SELECT id, user_sourced_id, username, auth_method, success, ip_address, user_agent, created_at FROM idp_auth_log ORDER BY created_at DESC LIMIT $1"
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(auth_log_from_row).collect())
    }

    async fn list_auth_log_for_user(
        &self,
        user_sourced_id: &str,
        limit: i64,
    ) -> Result<Vec<AuthLogEntry>> {
        let rows = sqlx::query(
            "SELECT id, user_sourced_id, username, auth_method, success, ip_address, user_agent, created_at FROM idp_auth_log WHERE user_sourced_id = $1 ORDER BY created_at DESC LIMIT $2"
        )
        .bind(user_sourced_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(auth_log_from_row).collect())
    }
}

fn auth_log_from_row(r: &sqlx::postgres::PgRow) -> AuthLogEntry {
    AuthLogEntry {
        id: r.get::<i64, _>("id"),
        user_sourced_id: r.get("user_sourced_id"),
        username: r.get("username"),
        auth_method: parse_auth_method(r.get("auth_method")),
        success: r.get("success"),
        ip_address: r.get("ip_address"),
        user_agent: r.get("user_agent"),
        created_at: r.get("created_at"),
    }
}

// -- GoogleSyncStateRepository --

#[async_trait]
impl GoogleSyncStateRepository for PostgresRepository {
    async fn upsert_sync_state(&self, state: &GoogleSyncUserState) -> Result<()> {
        sqlx::query(
            "INSERT INTO google_sync_state (user_sourced_id, google_id, google_email, google_ou, field_hash, sync_status, last_synced_at, created_at, updated_at, status_reason)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT (user_sourced_id) DO UPDATE SET
                google_id = EXCLUDED.google_id,
                google_email = EXCLUDED.google_email,
                google_ou = EXCLUDED.google_ou,
                field_hash = EXCLUDED.field_hash,
                sync_status = EXCLUDED.sync_status,
                last_synced_at = EXCLUDED.last_synced_at,
                updated_at = EXCLUDED.updated_at,
                status_reason = EXCLUDED.status_reason"
        )
        .bind(&state.user_sourced_id)
        .bind(&state.google_id)
        .bind(&state.google_email)
        .bind(&state.google_ou)
        .bind(&state.field_hash)
        .bind(google_sync_status_to_str(&state.sync_status))
        .bind(state.last_synced_at)
        .bind(state.created_at)
        .bind(state.updated_at)
        .bind(&state.status_reason)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_sync_state(&self, user_sourced_id: &str) -> Result<Option<GoogleSyncUserState>> {
        let row = sqlx::query(
            "SELECT user_sourced_id, google_id, google_email, google_ou, field_hash, sync_status, status_reason, last_synced_at, created_at, updated_at FROM google_sync_state WHERE user_sourced_id = $1"
        )
        .bind(user_sourced_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| google_sync_state_from_row(&r)))
    }

    async fn list_sync_states(&self) -> Result<Vec<GoogleSyncUserState>> {
        let rows = sqlx::query(
            "SELECT user_sourced_id, google_id, google_email, google_ou, field_hash, sync_status, status_reason, last_synced_at, created_at, updated_at FROM google_sync_state"
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(google_sync_state_from_row).collect())
    }

    async fn delete_sync_state(&self, user_sourced_id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM google_sync_state WHERE user_sourced_id = $1")
            .bind(user_sourced_id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

fn google_sync_state_from_row(r: &sqlx::postgres::PgRow) -> GoogleSyncUserState {
    GoogleSyncUserState {
        user_sourced_id: r.get("user_sourced_id"),
        google_id: r.get("google_id"),
        google_email: r.get("google_email"),
        google_ou: r.get("google_ou"),
        field_hash: r.get("field_hash"),
        sync_status: parse_google_sync_status(r.get("sync_status")),
        status_reason: r.get("status_reason"),
        last_synced_at: r.get("last_synced_at"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

// -- GoogleSyncRunRepository --

#[async_trait]
impl GoogleSyncRunRepository for PostgresRepository {
    async fn create_google_sync_run(&self, dry_run: bool) -> Result<GoogleSyncRun> {
        let now = Utc::now();
        let row = sqlx::query(
            "INSERT INTO google_sync_runs (started_at, status, dry_run) VALUES ($1, $2, $3) RETURNING id",
        )
        .bind(now)
        .bind(google_sync_run_status_to_str(&GoogleSyncRunStatus::Running))
        .bind(dry_run)
        .fetch_one(&self.pool)
        .await?;

        Ok(GoogleSyncRun {
            id: row.get::<i64, _>("id"),
            started_at: now,
            completed_at: None,
            status: GoogleSyncRunStatus::Running,
            users_created: 0,
            users_updated: 0,
            users_suspended: 0,
            ous_created: 0,
            dry_run,
            error_message: None,
        })
    }

    async fn update_google_sync_run(
        &self,
        id: i64,
        status: GoogleSyncRunStatus,
        users_created: i64,
        users_updated: i64,
        users_suspended: i64,
        ous_created: i64,
        error_message: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE google_sync_runs SET status = $1, completed_at = $2, users_created = $3, users_updated = $4, users_suspended = $5, ous_created = $6, error_message = $7 WHERE id = $8"
        )
        .bind(google_sync_run_status_to_str(&status))
        .bind(Utc::now())
        .bind(users_created as i32)
        .bind(users_updated as i32)
        .bind(users_suspended as i32)
        .bind(ous_created as i32)
        .bind(error_message)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_google_sync_run(&self, id: i64) -> Result<Option<GoogleSyncRun>> {
        let row = sqlx::query(
            "SELECT id, started_at, completed_at, status, users_created, users_updated, users_suspended, ous_created, dry_run, error_message FROM google_sync_runs WHERE id = $1"
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| google_sync_run_from_row(&r)))
    }

    async fn get_latest_google_sync_run(&self) -> Result<Option<GoogleSyncRun>> {
        let row = sqlx::query(
            "SELECT id, started_at, completed_at, status, users_created, users_updated, users_suspended, ous_created, dry_run, error_message FROM google_sync_runs ORDER BY id DESC LIMIT 1"
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| google_sync_run_from_row(&r)))
    }

    async fn list_google_sync_runs(&self, limit: i64) -> Result<Vec<GoogleSyncRun>> {
        let rows = sqlx::query(
            "SELECT id, started_at, completed_at, status, users_created, users_updated, users_suspended, ous_created, dry_run, error_message FROM google_sync_runs ORDER BY id DESC LIMIT $1"
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(google_sync_run_from_row).collect())
    }
}

fn google_sync_run_from_row(r: &sqlx::postgres::PgRow) -> GoogleSyncRun {
    GoogleSyncRun {
        id: r.get::<i64, _>("id"),
        started_at: r.get("started_at"),
        completed_at: r.get("completed_at"),
        status: parse_google_sync_run_status(r.get("status")),
        users_created: r.get::<i32, _>("users_created") as i64,
        users_updated: r.get::<i32, _>("users_updated") as i64,
        users_suspended: r.get::<i32, _>("users_suspended") as i64,
        ous_created: r.get::<i32, _>("ous_created") as i64,
        dry_run: r.get("dry_run"),
        error_message: r.get("error_message"),
    }
}

// -- PasswordRepository --

#[async_trait]
impl PasswordRepository for PostgresRepository {
    async fn get_password_hash(&self, user_sourced_id: &str) -> Result<Option<String>> {
        let row = sqlx::query("SELECT password_hash FROM users WHERE sourced_id = $1")
            .bind(user_sourced_id)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(r.get("password_hash")),
            None => Ok(None),
        }
    }

    async fn set_password_hash(&self, user_sourced_id: &str, hash: &str) -> Result<()> {
        sqlx::query("UPDATE users SET password_hash = $1 WHERE sourced_id = $2")
            .bind(hash)
            .bind(user_sourced_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn set_password_hash_if_absent(&self, user_sourced_id: &str, hash: &str) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE users SET password_hash = $1 \
             WHERE sourced_id = $2 AND (password_hash IS NULL OR password_hash = '')",
        )
        .bind(hash)
        .bind(user_sourced_id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }
}

// -- AdminSessionRepository --

#[async_trait]
impl AdminSessionRepository for PostgresRepository {
    async fn create_admin_session(&self, session: &AdminSession) -> Result<()> {
        sqlx::query(
            "INSERT INTO admin_sessions \
             (token, created_at, expires_at, ip_address, actor_id, actor_label, actor_role) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(&session.token)
        .bind(session.created_at)
        .bind(session.expires_at)
        .bind(&session.ip_address)
        .bind(&session.actor_id)
        .bind(&session.actor_label)
        .bind(&session.actor_role)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_admin_session(&self, token: &str) -> Result<Option<AdminSession>> {
        let row = sqlx::query(
            "SELECT token, created_at, expires_at, ip_address, actor_id, actor_label, actor_role \
             FROM admin_sessions WHERE token = $1",
        )
        .bind(token)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| AdminSession {
            token: r.get("token"),
            created_at: r.get("created_at"),
            expires_at: r.get("expires_at"),
            ip_address: r.get("ip_address"),
            actor_id: r.get("actor_id"),
            actor_label: r.get("actor_label"),
            actor_role: r.get("actor_role"),
        }))
    }

    async fn delete_admin_session(&self, token: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM admin_sessions WHERE token = $1")
            .bind(token)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn delete_expired_admin_sessions(&self) -> Result<u64> {
        let result = sqlx::query("DELETE FROM admin_sessions WHERE expires_at < now()")
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }
}

// -- AdminAuditRepository --

#[async_trait]
impl AdminAuditRepository for PostgresRepository {
    async fn log_admin_action(
        &self,
        action: &str,
        details: Option<&str>,
        admin_ip: Option<&str>,
    ) -> Result<i64> {
        let row = sqlx::query(
            "INSERT INTO admin_audit_log (action, details, admin_ip) VALUES ($1, $2, $3) RETURNING id",
        )
        .bind(action)
        .bind(details)
        .bind(admin_ip)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.get::<i64, _>("id"))
    }

    async fn list_admin_audit_log(&self, limit: i64) -> Result<Vec<AdminAuditEntry>> {
        let rows = sqlx::query(
            "SELECT id, action, details, admin_ip, created_at FROM admin_audit_log ORDER BY id DESC LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        let mut entries = Vec::with_capacity(rows.len());
        for r in &rows {
            entries.push(AdminAuditEntry {
                id: r.get::<i64, _>("id"),
                action: r.get("action"),
                details: r.get("details"),
                admin_ip: r.get("admin_ip"),
                created_at: r.get("created_at"),
            });
        }
        Ok(entries)
    }

    async fn prune_admin_audit_log(
        &self,
        older_than: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64> {
        let result = sqlx::query("DELETE FROM admin_audit_log WHERE created_at < $1")
            .bind(older_than)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }
}

// -- ConfigRepository --

#[async_trait]
impl ConfigRepository for PostgresRepository {
    async fn get_config_override(&self, key: &str) -> Result<Option<String>> {
        let row = sqlx::query("SELECT value FROM config_overrides WHERE key = $1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| r.get("value")))
    }

    async fn set_config_override(&self, key: &str, value: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO config_overrides (key, value, updated_at) VALUES ($1, $2, now())
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
        )
        .bind(key)
        .bind(value)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

// -- SsoPartnerRepository --

fn row_to_sso_partner(r: &sqlx::postgres::PgRow) -> SsoPartner {
    let roles_json: serde_json::Value = r.get("roles_json");
    let roles: Vec<String> = serde_json::from_value(roles_json).unwrap_or_default();
    let uris_json: serde_json::Value = r.get("oidc_redirect_uris_json");
    let oidc_redirect_uris: Vec<String> = serde_json::from_value(uris_json).unwrap_or_default();
    let audience: Option<SsoAudience> = r
        .get::<Option<String>, _>("audience_json")
        .and_then(|s| serde_json::from_str(&s).ok());
    let launch_url: Option<String> = r.get("launch_url");

    SsoPartner {
        id: r.get("id"),
        name: r.get("name"),
        logo_url: r.get("logo_url"),
        protocol: parse_sso_protocol(r.get("protocol")),
        enabled: r.get("enabled"),
        source: parse_sso_source(r.get("source")),
        tenant_id: r.get("tenant_id"),
        roles,
        audience,
        saml_entity_id: r.get("saml_entity_id"),
        saml_acs_url: r.get("saml_acs_url"),
        oidc_client_id: r.get("oidc_client_id"),
        oidc_client_secret: r.get("oidc_client_secret"),
        oidc_redirect_uris,
        launch_url,
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

#[async_trait]
impl SsoPartnerRepository for PostgresRepository {
    async fn upsert_sso_partner(&self, partner: &SsoPartner) -> Result<()> {
        let roles_json = serde_json::to_value(&partner.roles)
            .map_err(|e| chalk_model::error::ChalkError::Serialization(e.to_string()))?;
        let uris_json = serde_json::to_value(&partner.oidc_redirect_uris)
            .map_err(|e| chalk_model::error::ChalkError::Serialization(e.to_string()))?;
        let audience_json = match &partner.audience {
            Some(a) => Some(
                serde_json::to_string(a)
                    .map_err(|e| chalk_model::error::ChalkError::Serialization(e.to_string()))?,
            ),
            None => None,
        };

        sqlx::query(
            "INSERT INTO sso_partners (id, name, logo_url, protocol, enabled, source, tenant_id, roles_json, audience_json, launch_url, saml_entity_id, saml_acs_url, oidc_client_id, oidc_client_secret, oidc_redirect_uris_json, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
             ON CONFLICT (id) DO UPDATE SET
                name = EXCLUDED.name,
                logo_url = EXCLUDED.logo_url,
                protocol = EXCLUDED.protocol,
                enabled = EXCLUDED.enabled,
                source = EXCLUDED.source,
                tenant_id = EXCLUDED.tenant_id,
                roles_json = EXCLUDED.roles_json,
                audience_json = EXCLUDED.audience_json,
                launch_url = EXCLUDED.launch_url,
                saml_entity_id = EXCLUDED.saml_entity_id,
                saml_acs_url = EXCLUDED.saml_acs_url,
                oidc_client_id = EXCLUDED.oidc_client_id,
                oidc_client_secret = EXCLUDED.oidc_client_secret,
                oidc_redirect_uris_json = EXCLUDED.oidc_redirect_uris_json,
                updated_at = EXCLUDED.updated_at"
        )
        .bind(&partner.id)
        .bind(&partner.name)
        .bind(&partner.logo_url)
        .bind(sso_protocol_to_str(&partner.protocol))
        .bind(partner.enabled)
        .bind(sso_source_to_str(&partner.source))
        .bind(&partner.tenant_id)
        .bind(&roles_json)
        .bind(&audience_json)
        .bind(&partner.launch_url)
        .bind(&partner.saml_entity_id)
        .bind(&partner.saml_acs_url)
        .bind(&partner.oidc_client_id)
        .bind(&partner.oidc_client_secret)
        .bind(&uris_json)
        .bind(partner.created_at)
        .bind(partner.updated_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_sso_partner(&self, id: &str) -> Result<Option<SsoPartner>> {
        let row = sqlx::query(
            "SELECT id, name, logo_url, protocol, enabled, source, tenant_id, roles_json, audience_json, launch_url, saml_entity_id, saml_acs_url, oidc_client_id, oidc_client_secret, oidc_redirect_uris_json, created_at, updated_at FROM sso_partners WHERE id = $1"
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_sso_partner))
    }

    async fn get_sso_partner_by_entity_id(&self, entity_id: &str) -> Result<Option<SsoPartner>> {
        let row = sqlx::query(
            "SELECT id, name, logo_url, protocol, enabled, source, tenant_id, roles_json, audience_json, launch_url, saml_entity_id, saml_acs_url, oidc_client_id, oidc_client_secret, oidc_redirect_uris_json, created_at, updated_at FROM sso_partners WHERE saml_entity_id = $1"
        )
        .bind(entity_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_sso_partner))
    }

    async fn get_sso_partner_by_client_id(&self, client_id: &str) -> Result<Option<SsoPartner>> {
        let row = sqlx::query(
            "SELECT id, name, logo_url, protocol, enabled, source, tenant_id, roles_json, audience_json, launch_url, saml_entity_id, saml_acs_url, oidc_client_id, oidc_client_secret, oidc_redirect_uris_json, created_at, updated_at FROM sso_partners WHERE oidc_client_id = $1"
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_sso_partner))
    }

    async fn list_sso_partners(&self) -> Result<Vec<SsoPartner>> {
        let rows = sqlx::query(
            "SELECT id, name, logo_url, protocol, enabled, source, tenant_id, roles_json, audience_json, launch_url, saml_entity_id, saml_acs_url, oidc_client_id, oidc_client_secret, oidc_redirect_uris_json, created_at, updated_at FROM sso_partners ORDER BY name"
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_sso_partner).collect())
    }

    async fn list_sso_partners_for_role(&self, role: &str) -> Result<Vec<SsoPartner>> {
        let rows = sqlx::query(
            "SELECT id, name, logo_url, protocol, enabled, source, tenant_id, roles_json, audience_json, launch_url, saml_entity_id, saml_acs_url, oidc_client_id, oidc_client_secret, oidc_redirect_uris_json, created_at, updated_at FROM sso_partners WHERE enabled = TRUE ORDER BY name"
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(row_to_sso_partner)
            .filter(|p| p.is_accessible_by_role(role))
            .collect())
    }

    async fn delete_sso_partner(&self, id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM sso_partners WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn set_sso_partner_enabled(&self, id: &str, enabled: bool) -> Result<bool> {
        let result =
            sqlx::query("UPDATE sso_partners SET enabled = $2, updated_at = $3 WHERE id = $1")
                .bind(id)
                .bind(enabled)
                .bind(Utc::now())
                .execute(&self.pool)
                .await?;
        Ok(result.rows_affected() > 0)
    }
}

// -- OidcCodeRepository --

#[async_trait]
impl OidcCodeRepository for PostgresRepository {
    async fn create_oidc_code(&self, code: &OidcAuthorizationCode) -> Result<()> {
        sqlx::query(
            "INSERT INTO oidc_authorization_codes (code, client_id, user_sourced_id, redirect_uri, scope, nonce, created_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"
        )
        .bind(&code.code)
        .bind(&code.client_id)
        .bind(&code.user_sourced_id)
        .bind(&code.redirect_uri)
        .bind(&code.scope)
        .bind(&code.nonce)
        .bind(code.created_at)
        .bind(code.expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_oidc_code(&self, code: &str) -> Result<Option<OidcAuthorizationCode>> {
        let row = sqlx::query(
            "SELECT code, client_id, user_sourced_id, redirect_uri, scope, nonce, created_at, expires_at FROM oidc_authorization_codes WHERE code = $1"
        )
        .bind(code)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| OidcAuthorizationCode {
            code: r.get("code"),
            client_id: r.get("client_id"),
            user_sourced_id: r.get("user_sourced_id"),
            redirect_uri: r.get("redirect_uri"),
            scope: r.get("scope"),
            nonce: r.get("nonce"),
            created_at: r.get("created_at"),
            expires_at: r.get("expires_at"),
        }))
    }

    async fn delete_oidc_code(&self, code: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM oidc_authorization_codes WHERE code = $1")
            .bind(code)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn delete_expired_oidc_codes(&self) -> Result<u64> {
        let result = sqlx::query("DELETE FROM oidc_authorization_codes WHERE expires_at < now()")
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }
}

// -- PortalSessionRepository --

#[async_trait]
impl PortalSessionRepository for PostgresRepository {
    async fn create_portal_session(&self, session: &PortalSession) -> Result<()> {
        sqlx::query(
            "INSERT INTO portal_sessions (id, user_sourced_id, created_at, expires_at)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(&session.id)
        .bind(&session.user_sourced_id)
        .bind(session.created_at)
        .bind(session.expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_portal_session(&self, id: &str) -> Result<Option<PortalSession>> {
        let row = sqlx::query(
            "SELECT id, user_sourced_id, created_at, expires_at FROM portal_sessions WHERE id = $1 AND expires_at > now()"
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| PortalSession {
            id: r.get("id"),
            user_sourced_id: r.get("user_sourced_id"),
            created_at: r.get("created_at"),
            expires_at: r.get("expires_at"),
        }))
    }

    async fn delete_portal_session(&self, id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM portal_sessions WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn delete_expired_portal_sessions(&self) -> Result<u64> {
        let result = sqlx::query("DELETE FROM portal_sessions WHERE expires_at < now()")
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }
}

// -- WebhookEndpointRepository / WebhookDeliveryRepository --

fn row_to_webhook_endpoint(row: sqlx::postgres::PgRow) -> WebhookEndpoint {
    let scoping_json: serde_json::Value = row.get("scoping_json");
    let scoping: WebhookScoping = serde_json::from_value(scoping_json).unwrap_or_default();

    WebhookEndpoint {
        id: row.get("id"),
        name: row.get("name"),
        url: row.get("url"),
        secret: row.get("secret"),
        enabled: row.get("enabled"),
        mode: parse_webhook_mode(row.get("mode")),
        security_mode: parse_webhook_security_mode(row.get("security_mode")),
        source: parse_webhook_source(row.get("source")),
        tenant_id: row.get("tenant_id"),
        scoping,
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

fn row_to_webhook_delivery(row: sqlx::postgres::PgRow) -> WebhookDelivery {
    WebhookDelivery {
        id: row.get::<i64, _>("id"),
        webhook_endpoint_id: row.get("webhook_endpoint_id"),
        event_id: row.get("event_id"),
        sync_run_id: row.get::<i64, _>("sync_run_id"),
        status: parse_delivery_status(row.get("status")),
        http_status: row.get("http_status"),
        response_body: row.get("response_body"),
        attempt_count: row.get("attempt_count"),
        next_retry_at: row.get("next_retry_at"),
        payload: row.get("payload"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

#[async_trait]
impl WebhookEndpointRepository for PostgresRepository {
    async fn upsert_webhook_endpoint(&self, endpoint: &WebhookEndpoint) -> Result<()> {
        let scoping_json = serde_json::to_value(&endpoint.scoping).unwrap_or(serde_json::json!({}));
        sqlx::query(
            "INSERT INTO webhook_endpoints (id, name, url, secret, enabled, mode, security_mode, source, tenant_id, scoping_json, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now())
             ON CONFLICT (id) DO UPDATE SET
                name = EXCLUDED.name,
                url = EXCLUDED.url,
                secret = EXCLUDED.secret,
                enabled = EXCLUDED.enabled,
                mode = EXCLUDED.mode,
                security_mode = EXCLUDED.security_mode,
                source = EXCLUDED.source,
                tenant_id = EXCLUDED.tenant_id,
                scoping_json = EXCLUDED.scoping_json,
                updated_at = now()",
        )
        .bind(&endpoint.id)
        .bind(&endpoint.name)
        .bind(&endpoint.url)
        .bind(&endpoint.secret)
        .bind(endpoint.enabled)
        .bind(webhook_mode_to_str(&endpoint.mode))
        .bind(webhook_security_mode_to_str(&endpoint.security_mode))
        .bind(webhook_source_to_str(&endpoint.source))
        .bind(&endpoint.tenant_id)
        .bind(&scoping_json)
        .bind(endpoint.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_webhook_endpoint(&self, id: &str) -> Result<Option<WebhookEndpoint>> {
        let row = sqlx::query("SELECT * FROM webhook_endpoints WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(row_to_webhook_endpoint))
    }

    async fn list_webhook_endpoints(&self) -> Result<Vec<WebhookEndpoint>> {
        let rows = sqlx::query("SELECT * FROM webhook_endpoints ORDER BY created_at")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.into_iter().map(row_to_webhook_endpoint).collect())
    }

    async fn list_webhook_endpoints_by_source(&self, source: &str) -> Result<Vec<WebhookEndpoint>> {
        let rows =
            sqlx::query("SELECT * FROM webhook_endpoints WHERE source = $1 ORDER BY created_at")
                .bind(source)
                .fetch_all(&self.pool)
                .await?;
        Ok(rows.into_iter().map(row_to_webhook_endpoint).collect())
    }

    async fn delete_webhook_endpoint(&self, id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM webhook_endpoints WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn update_webhook_endpoint(&self, endpoint: &WebhookEndpoint) -> Result<bool> {
        let scoping_json = serde_json::to_value(&endpoint.scoping).unwrap_or(serde_json::json!({}));
        let result = sqlx::query(
            "UPDATE webhook_endpoints SET name = $1, url = $2, secret = $3, enabled = $4, mode = $5,
                security_mode = $6, scoping_json = $7, updated_at = now()
             WHERE id = $8 AND source = 'database'",
        )
        .bind(&endpoint.name)
        .bind(&endpoint.url)
        .bind(&endpoint.secret)
        .bind(endpoint.enabled)
        .bind(webhook_mode_to_str(&endpoint.mode))
        .bind(webhook_security_mode_to_str(&endpoint.security_mode))
        .bind(&scoping_json)
        .bind(&endpoint.id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }
}

#[async_trait]
impl WebhookDeliveryRepository for PostgresRepository {
    async fn create_webhook_delivery(&self, delivery: &WebhookDelivery) -> Result<i64> {
        let row = sqlx::query(
            "INSERT INTO webhook_deliveries (webhook_endpoint_id, event_id, sync_run_id, status, http_status, response_body, attempt_count, next_retry_at, payload)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id",
        )
        .bind(&delivery.webhook_endpoint_id)
        .bind(&delivery.event_id)
        .bind(delivery.sync_run_id)
        .bind(delivery_status_to_str(&delivery.status))
        .bind(delivery.http_status)
        .bind(&delivery.response_body)
        .bind(delivery.attempt_count)
        .bind(delivery.next_retry_at)
        .bind(&delivery.payload)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.get::<i64, _>("id"))
    }

    async fn claim_delivery_attempt(
        &self,
        id: i64,
        expected_attempts: i32,
        lease_until: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE webhook_deliveries SET next_retry_at = $1, updated_at = now()
             WHERE id = $2 AND attempt_count = $3 AND status IN ('pending', 'retrying')
               AND (next_retry_at IS NULL OR next_retry_at <= now())",
        )
        .bind(lease_until)
        .bind(id)
        .bind(expected_attempts)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn record_delivery_outcome(
        &self,
        id: i64,
        expected_attempts: i32,
        outcome: &chalk_model::webhooks::models::DeliveryOutcome,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE webhook_deliveries SET status = $1, http_status = $2, response_body = $3,
                next_retry_at = $4, attempt_count = attempt_count + $5, updated_at = now()
             WHERE id = $6 AND attempt_count = $7 AND status IN ('pending', 'retrying')",
        )
        .bind(delivery_status_to_str(&outcome.status))
        .bind(outcome.http_status)
        .bind(&outcome.response_body)
        .bind(outcome.next_retry_at)
        .bind(i32::from(outcome.attempted))
        .bind(id)
        .bind(expected_attempts)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Guarded like `record_delivery_outcome`: a terminal delivery
    /// (`delivered` / `failed`) is never rewritten.
    async fn update_delivery_status(
        &self,
        id: i64,
        status: DeliveryStatus,
        http_status: Option<i32>,
        response_body: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE webhook_deliveries SET status = $1, http_status = $2, response_body = $3, attempt_count = attempt_count + 1, updated_at = now() WHERE id = $4 AND status IN ('pending', 'retrying')",
        )
        .bind(delivery_status_to_str(&status))
        .bind(http_status)
        .bind(response_body)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn set_delivery_next_retry_at(
        &self,
        id: i64,
        next_retry_at: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE webhook_deliveries SET next_retry_at = $1, updated_at = now() WHERE id = $2",
        )
        .bind(next_retry_at)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_pending_retries(&self, limit: i64) -> Result<Vec<WebhookDelivery>> {
        let rows = sqlx::query(
            "SELECT * FROM webhook_deliveries WHERE status IN ('pending', 'retrying') AND (next_retry_at IS NULL OR next_retry_at <= now()) ORDER BY created_at LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(row_to_webhook_delivery).collect())
    }

    async fn list_deliveries_by_webhook(
        &self,
        webhook_endpoint_id: &str,
        limit: i64,
    ) -> Result<Vec<WebhookDelivery>> {
        let rows = sqlx::query(
            "SELECT * FROM webhook_deliveries WHERE webhook_endpoint_id = $1 ORDER BY created_at DESC LIMIT $2",
        )
        .bind(webhook_endpoint_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(row_to_webhook_delivery).collect())
    }

    async fn list_deliveries_by_sync_run(&self, sync_run_id: i64) -> Result<Vec<WebhookDelivery>> {
        let rows = sqlx::query(
            "SELECT * FROM webhook_deliveries WHERE sync_run_id = $1 ORDER BY created_at",
        )
        .bind(sync_run_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(row_to_webhook_delivery).collect())
    }
}

// -- AdSyncStateRepository --

fn row_to_ad_sync_state(r: &sqlx::postgres::PgRow) -> AdSyncUserState {
    AdSyncUserState {
        user_sourced_id: r.get("user_sourced_id"),
        ad_dn: r.get("ad_dn"),
        ad_sam_account_name: r.get("ad_sam_account_name"),
        ad_upn: r.get("ad_upn"),
        ad_ou: r.get("ad_ou"),
        field_hash: r.get("field_hash"),
        sync_status: parse_ad_sync_status(r.get("sync_status")),
        initial_password: r.get("initial_password"),
        last_synced_at: r.get("last_synced_at"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

fn row_to_ad_sync_run(r: &sqlx::postgres::PgRow) -> AdSyncRun {
    AdSyncRun {
        id: r.get("id"),
        started_at: r.get("started_at"),
        completed_at: r.get("completed_at"),
        status: parse_ad_sync_run_status(r.get("status")),
        users_created: r.get::<i32, _>("users_created") as i64,
        users_updated: r.get::<i32, _>("users_updated") as i64,
        users_disabled: r.get::<i32, _>("users_disabled") as i64,
        users_skipped: r.get::<i32, _>("users_skipped") as i64,
        groups_created: r.get::<i32, _>("groups_created") as i64,
        groups_updated: r.get::<i32, _>("groups_updated") as i64,
        errors: r.get::<i32, _>("errors") as i64,
        error_details: r.get("error_details"),
        dry_run: r.get("dry_run"),
    }
}

#[async_trait]
impl AdSyncStateRepository for PostgresRepository {
    async fn upsert_ad_sync_state(&self, state: &AdSyncUserState) -> Result<()> {
        sqlx::query(
            "INSERT INTO ad_sync_state (user_sourced_id, ad_dn, ad_sam_account_name, ad_upn, ad_ou, field_hash, sync_status, initial_password, last_synced_at, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             ON CONFLICT (user_sourced_id) DO UPDATE SET
                ad_dn = EXCLUDED.ad_dn,
                ad_sam_account_name = EXCLUDED.ad_sam_account_name,
                ad_upn = EXCLUDED.ad_upn,
                ad_ou = EXCLUDED.ad_ou,
                field_hash = EXCLUDED.field_hash,
                sync_status = EXCLUDED.sync_status,
                initial_password = EXCLUDED.initial_password,
                last_synced_at = EXCLUDED.last_synced_at,
                updated_at = EXCLUDED.updated_at"
        )
        .bind(&state.user_sourced_id)
        .bind(&state.ad_dn)
        .bind(&state.ad_sam_account_name)
        .bind(&state.ad_upn)
        .bind(&state.ad_ou)
        .bind(&state.field_hash)
        .bind(ad_sync_status_to_str(&state.sync_status))
        .bind(&state.initial_password)
        .bind(state.last_synced_at)
        .bind(state.created_at)
        .bind(state.updated_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_ad_sync_state(&self, user_sourced_id: &str) -> Result<Option<AdSyncUserState>> {
        let row = sqlx::query("SELECT * FROM ad_sync_state WHERE user_sourced_id = $1")
            .bind(user_sourced_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(row_to_ad_sync_state))
    }

    async fn list_ad_sync_states(&self) -> Result<Vec<AdSyncUserState>> {
        let rows = sqlx::query("SELECT * FROM ad_sync_state ORDER BY user_sourced_id")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(row_to_ad_sync_state).collect())
    }

    async fn delete_ad_sync_state(&self, user_sourced_id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM ad_sync_state WHERE user_sourced_id = $1")
            .bind(user_sourced_id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

#[async_trait]
impl AdSyncRunRepository for PostgresRepository {
    async fn create_ad_sync_run(&self, dry_run: bool) -> Result<AdSyncRun> {
        let id = uuid::Uuid::new_v4().to_string();
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO ad_sync_runs (id, started_at, status, dry_run) VALUES ($1, $2, 'running', $3)"
        )
        .bind(&id)
        .bind(now)
        .bind(dry_run)
        .execute(&self.pool)
        .await?;

        Ok(AdSyncRun {
            id,
            started_at: now,
            completed_at: None,
            status: AdSyncRunStatus::Running,
            users_created: 0,
            users_updated: 0,
            users_disabled: 0,
            users_skipped: 0,
            groups_created: 0,
            groups_updated: 0,
            errors: 0,
            error_details: None,
            dry_run,
        })
    }

    async fn update_ad_sync_run(
        &self,
        id: &str,
        status: AdSyncRunStatus,
        users_created: i64,
        users_updated: i64,
        users_disabled: i64,
        users_skipped: i64,
        groups_created: i64,
        groups_updated: i64,
        errors: i64,
        error_details: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE ad_sync_runs SET status = $2, completed_at = $3, users_created = $4, users_updated = $5, users_disabled = $6, users_skipped = $7, groups_created = $8, groups_updated = $9, errors = $10, error_details = $11 WHERE id = $1"
        )
        .bind(id)
        .bind(ad_sync_run_status_to_str(&status))
        .bind(Utc::now())
        .bind(users_created as i32)
        .bind(users_updated as i32)
        .bind(users_disabled as i32)
        .bind(users_skipped as i32)
        .bind(groups_created as i32)
        .bind(groups_updated as i32)
        .bind(errors as i32)
        .bind(error_details)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_ad_sync_run(&self, id: &str) -> Result<Option<AdSyncRun>> {
        let row = sqlx::query("SELECT * FROM ad_sync_runs WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(row_to_ad_sync_run))
    }

    async fn get_latest_ad_sync_run(&self) -> Result<Option<AdSyncRun>> {
        let row = sqlx::query("SELECT * FROM ad_sync_runs ORDER BY started_at DESC LIMIT 1")
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(row_to_ad_sync_run))
    }

    async fn list_ad_sync_runs(&self, limit: i64) -> Result<Vec<AdSyncRun>> {
        let rows = sqlx::query("SELECT * FROM ad_sync_runs ORDER BY started_at DESC LIMIT $1")
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(row_to_ad_sync_run).collect())
    }

    async fn claim_ad_sync_run(
        &self,
        dry_run: bool,
        stale_before: DateTime<Utc>,
    ) -> Result<Option<AdSyncRun>> {
        let claimed =
            claim_directory_sync_run(&self.pool, "ad_sync_runs", dry_run, stale_before).await?;
        Ok(claimed.map(|(id, started_at)| AdSyncRun {
            id,
            started_at,
            completed_at: None,
            status: AdSyncRunStatus::Running,
            users_created: 0,
            users_updated: 0,
            users_disabled: 0,
            users_skipped: 0,
            groups_created: 0,
            groups_updated: 0,
            errors: 0,
            error_details: None,
            dry_run,
        }))
    }
}

/// The claim behind `claim_ad_sync_run` / `claim_entra_sync_run`: under a
/// table lock that serialises claimers (and waits out a finishing run's
/// write), mark stale `running` rows failed, then insert a `running` row
/// only if none is running. READ COMMITTED alone would let two concurrent
/// `INSERT ... WHERE NOT EXISTS` both succeed; the lock is what makes the
/// claim one atomic step. `table` is one of the two literal table names.
async fn claim_directory_sync_run(
    pool: &PgPool,
    table: &'static str,
    dry_run: bool,
    stale_before: DateTime<Utc>,
) -> Result<Option<(String, DateTime<Utc>)>> {
    let now = Utc::now();
    let id = uuid::Uuid::new_v4().to_string();
    let mut tx = pool.begin().await?;
    // `table` is a 'static literal chosen by the caller, so interpolating it
    // cannot inject anything; every value is still a bind parameter.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "LOCK TABLE {table} IN SHARE ROW EXCLUSIVE MODE"
    )))
    .execute(&mut *tx)
    .await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE {table} SET status = 'failed', completed_at = $1, error_details = $2 \
         WHERE status = 'running' AND started_at < $3"
    )))
    .bind(now)
    .bind(chalk_model::models::ad_sync::ABANDONED_RUN_DETAILS)
    .bind(stale_before)
    .execute(&mut *tx)
    .await?;
    let inserted = sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO {table} (id, started_at, status, dry_run) \
         SELECT $1, $2, 'running', $3 \
         WHERE NOT EXISTS (SELECT 1 FROM {table} WHERE status = 'running')"
    )))
    .bind(&id)
    .bind(now)
    .bind(dry_run)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((inserted.rows_affected() == 1).then_some((id, now)))
}

// -- ExternalIdRepository --

fn pg_row_to_entra_state(r: &sqlx::postgres::PgRow) -> EntraUserState {
    EntraUserState {
        user_sourced_id: r.get("user_sourced_id"),
        entra_object_id: r.get("entra_object_id"),
        upn: r.get("upn"),
        field_hash: r.get("field_hash"),
        sync_status: EntraSyncStatus::parse(r.get("sync_status")),
        last_synced_at: r.get("last_synced_at"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

fn pg_row_to_entra_run(r: &sqlx::postgres::PgRow) -> EntraSyncRun {
    // The counters are INTEGER (INT4) columns: decoding them straight into
    // i64 panics in sqlx ("INT8 is not compatible with INT4"), so read i32
    // and widen, exactly as row_to_ad_sync_run does for the AD table.
    EntraSyncRun {
        id: r.get("id"),
        started_at: r.get("started_at"),
        completed_at: r.get("completed_at"),
        status: EntraRunStatus::parse(r.get("status")),
        users_created: r.get::<i32, _>("users_created") as i64,
        users_updated: r.get::<i32, _>("users_updated") as i64,
        users_disabled: r.get::<i32, _>("users_disabled") as i64,
        users_skipped: r.get::<i32, _>("users_skipped") as i64,
        errors: r.get::<i32, _>("errors") as i64,
        error_details: r.get("error_details"),
        dry_run: r.get("dry_run"),
    }
}

#[async_trait]
impl EntraSyncStateRepository for PostgresRepository {
    async fn upsert_entra_sync_state(&self, state: &EntraUserState) -> Result<()> {
        sqlx::query(
            "INSERT INTO entra_sync_state (user_sourced_id, entra_object_id, upn, field_hash, sync_status, last_synced_at, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT(user_sourced_id) DO UPDATE SET
                entra_object_id = excluded.entra_object_id,
                upn = excluded.upn,
                field_hash = excluded.field_hash,
                sync_status = excluded.sync_status,
                last_synced_at = excluded.last_synced_at,
                updated_at = excluded.updated_at"
        )
        .bind(&state.user_sourced_id)
        .bind(&state.entra_object_id)
        .bind(&state.upn)
        .bind(&state.field_hash)
        .bind(state.sync_status.as_str())
        .bind(state.last_synced_at)
        .bind(state.created_at)
        .bind(state.updated_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_entra_sync_state(&self, user_sourced_id: &str) -> Result<Option<EntraUserState>> {
        let row = sqlx::query("SELECT * FROM entra_sync_state WHERE user_sourced_id = $1")
            .bind(user_sourced_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(pg_row_to_entra_state))
    }

    async fn list_entra_sync_states(&self) -> Result<Vec<EntraUserState>> {
        let rows = sqlx::query("SELECT * FROM entra_sync_state ORDER BY user_sourced_id")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(pg_row_to_entra_state).collect())
    }

    async fn delete_entra_sync_state(&self, user_sourced_id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM entra_sync_state WHERE user_sourced_id = $1")
            .bind(user_sourced_id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

#[async_trait]
impl EntraSyncRunRepository for PostgresRepository {
    async fn create_entra_sync_run(&self, dry_run: bool) -> Result<EntraSyncRun> {
        let id = uuid::Uuid::new_v4().to_string();
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO entra_sync_runs (id, started_at, status, dry_run) VALUES ($1, $2, 'running', $3)",
        )
        .bind(&id)
        .bind(now)
        .bind(dry_run)
        .execute(&self.pool)
        .await?;
        Ok(EntraSyncRun {
            id,
            started_at: now,
            completed_at: None,
            status: EntraRunStatus::Running,
            users_created: 0,
            users_updated: 0,
            users_disabled: 0,
            users_skipped: 0,
            errors: 0,
            error_details: None,
            dry_run,
        })
    }

    async fn update_entra_sync_run(
        &self,
        id: &str,
        status: EntraRunStatus,
        users_created: i64,
        users_updated: i64,
        users_disabled: i64,
        users_skipped: i64,
        errors: i64,
        error_details: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE entra_sync_runs SET completed_at = $2, status = $3, users_created = $4, users_updated = $5, users_disabled = $6, users_skipped = $7, errors = $8, error_details = $9 WHERE id = $1",
        )
        .bind(id)
        .bind(Utc::now())
        .bind(status.as_str())
        .bind(users_created as i32)
        .bind(users_updated as i32)
        .bind(users_disabled as i32)
        .bind(users_skipped as i32)
        .bind(errors as i32)
        .bind(error_details)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_latest_entra_sync_run(&self) -> Result<Option<EntraSyncRun>> {
        let row = sqlx::query("SELECT * FROM entra_sync_runs ORDER BY started_at DESC LIMIT 1")
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(pg_row_to_entra_run))
    }

    async fn list_entra_sync_runs(&self, limit: i64) -> Result<Vec<EntraSyncRun>> {
        let rows = sqlx::query("SELECT * FROM entra_sync_runs ORDER BY started_at DESC LIMIT $1")
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(pg_row_to_entra_run).collect())
    }

    async fn claim_entra_sync_run(
        &self,
        dry_run: bool,
        stale_before: DateTime<Utc>,
    ) -> Result<Option<EntraSyncRun>> {
        let claimed =
            claim_directory_sync_run(&self.pool, "entra_sync_runs", dry_run, stale_before).await?;
        Ok(claimed.map(|(id, started_at)| EntraSyncRun {
            id,
            started_at,
            completed_at: None,
            status: EntraRunStatus::Running,
            users_created: 0,
            users_updated: 0,
            users_disabled: 0,
            users_skipped: 0,
            errors: 0,
            error_details: None,
            dry_run,
        }))
    }
}

#[async_trait]
impl ExternalIdRepository for PostgresRepository {
    async fn get_external_ids(
        &self,
        user_sourced_id: &str,
    ) -> Result<serde_json::Map<String, serde_json::Value>> {
        let row: Option<(serde_json::Value,)> =
            sqlx::query_as("SELECT external_ids FROM users WHERE sourced_id = $1")
                .bind(user_sourced_id)
                .fetch_optional(&self.pool)
                .await?;

        match row {
            Some((value,)) => {
                if let serde_json::Value::Object(map) = value {
                    Ok(map)
                } else {
                    Ok(serde_json::Map::new())
                }
            }
            None => Ok(serde_json::Map::new()),
        }
    }

    async fn set_external_ids(
        &self,
        user_sourced_id: &str,
        ids: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<()> {
        let value = serde_json::Value::Object(ids.clone());
        sqlx::query("UPDATE users SET external_ids = $2 WHERE sourced_id = $1")
            .bind(user_sourced_id)
            .bind(&value)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn find_user_by_external_id(
        &self,
        provider: &str,
        external_id: &str,
    ) -> Result<Option<User>> {
        // Postgres JSONB extraction: external_ids ->> $1 = $2
        let row = sqlx::query("SELECT * FROM users WHERE external_ids ->> $1 = $2 LIMIT 1")
            .bind(provider)
            .bind(external_id)
            .fetch_optional(&self.pool)
            .await?;
        self.row_to_user(row).await
    }
}

// -- AccessTokenRepository --
//
// AccessToken stores timestamp fields as `String` (RFC 3339) at the model level
// because of `FromRow`. Postgres stores them as TIMESTAMPTZ. We map manually
// here via DateTime<Utc> and stringify on read; we accept either ISO-8601
// inputs by parsing.

fn parse_dt_str(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

#[async_trait]
impl AccessTokenRepository for PostgresRepository {
    async fn create_access_token(&self, token: &AccessToken) -> Result<()> {
        let created_at = parse_dt_str(&token.created_at);
        let expires_at = parse_dt_str(&token.expires_at);
        let revoked_at = token.revoked_at.as_deref().map(parse_dt_str);
        sqlx::query(
            "INSERT INTO access_tokens (token, client_id, user_sourced_id, scopes, created_at, expires_at, revoked_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(&token.token)
        .bind(&token.client_id)
        .bind(&token.user_sourced_id)
        .bind(&token.scopes)
        .bind(created_at)
        .bind(expires_at)
        .bind(revoked_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_access_token(&self, token: &str) -> Result<Option<AccessToken>> {
        let row = sqlx::query(
            "SELECT token, client_id, user_sourced_id, scopes, created_at, expires_at, revoked_at FROM access_tokens WHERE token = $1",
        )
        .bind(token)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| {
            let created: DateTime<Utc> = r.get("created_at");
            let expires: DateTime<Utc> = r.get("expires_at");
            let revoked: Option<DateTime<Utc>> = r.get("revoked_at");
            AccessToken {
                token: r.get("token"),
                client_id: r.get("client_id"),
                user_sourced_id: r.get("user_sourced_id"),
                scopes: r.get("scopes"),
                created_at: created.to_rfc3339(),
                expires_at: expires.to_rfc3339(),
                revoked_at: revoked.map(|d| d.to_rfc3339()),
            }
        }))
    }

    async fn revoke_access_token(&self, token: &str) -> Result<()> {
        sqlx::query("UPDATE access_tokens SET revoked_at = $2 WHERE token = $1")
            .bind(token)
            .bind(Utc::now())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn delete_expired_access_tokens(&self) -> Result<u64> {
        let result = sqlx::query(
            "DELETE FROM access_tokens WHERE expires_at < $1 OR revoked_at IS NOT NULL",
        )
        .bind(Utc::now())
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }
}

// -- ApiTokenRepository --

#[async_trait]
impl ApiTokenRepository for PostgresRepository {
    async fn create_api_token(
        &self,
        token: &chalk_model::models::api_token::ApiToken,
    ) -> Result<()> {
        let scope_json = token
            .scope
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| {
                chalk_model::error::ChalkError::Serialization(format!("token scope: {e}"))
            })?;
        sqlx::query(
            "INSERT INTO api_tokens \
             (id, name, token_hash, token_prefix, created_at, last_used_at, revoked_at, scope) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&token.id)
        .bind(&token.name)
        .bind(&token.token_hash)
        .bind(&token.token_prefix)
        .bind(token.created_at)
        .bind(token.last_used_at)
        .bind(token.revoked_at)
        .bind(scope_json)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_api_tokens(&self) -> Result<Vec<chalk_model::models::api_token::ApiToken>> {
        let rows: Vec<(
            String,
            String,
            String,
            String,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            Option<serde_json::Value>,
        )> = sqlx::query_as(
            "SELECT id, name, token_hash, token_prefix, created_at, last_used_at, revoked_at, scope \
             FROM api_tokens \
             ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(id, name, h, prefix, ca, lu, rv, scope)| {
                chalk_model::models::api_token::ApiToken {
                    id,
                    name,
                    token_hash: h,
                    token_prefix: prefix,
                    created_at: ca,
                    last_used_at: lu,
                    revoked_at: rv,
                    // Display path: tolerate a malformed scope by showing the
                    // token as unscoped rather than failing the whole listing.
                    scope: scope.and_then(|v| serde_json::from_value(v).ok()),
                }
            })
            .collect())
    }

    async fn find_active_api_token_by_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<chalk_model::models::api_token::ApiToken>> {
        let row: Option<(
            String,
            String,
            String,
            String,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            Option<serde_json::Value>,
        )> = sqlx::query_as(
            "SELECT id, name, token_hash, token_prefix, created_at, last_used_at, revoked_at, scope \
             FROM api_tokens \
             WHERE token_hash = $1 AND revoked_at IS NULL",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?;
        // Auth path: a stored-but-unparseable scope must NOT silently widen
        // access to unrestricted. Surface it as an error so the request fails
        // closed rather than open.
        row.map(|(id, name, h, prefix, ca, lu, rv, scope)| {
            let scope = scope.map(serde_json::from_value).transpose().map_err(|e| {
                chalk_model::error::ChalkError::Serialization(format!("token scope: {e}"))
            })?;
            Ok(chalk_model::models::api_token::ApiToken {
                id,
                name,
                token_hash: h,
                token_prefix: prefix,
                created_at: ca,
                last_used_at: lu,
                revoked_at: rv,
                scope,
            })
        })
        .transpose()
    }

    async fn touch_api_token(&self, id: &str) -> Result<()> {
        sqlx::query("UPDATE api_tokens SET last_used_at = NOW() WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn revoke_api_token(&self, id: &str) -> Result<()> {
        sqlx::query(
            "UPDATE api_tokens SET revoked_at = NOW() \
             WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

// -- PasswordResetTokenRepository --

fn sha256_hex(value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    hex::encode(hasher.finalize())
}

#[async_trait]
impl PasswordResetTokenRepository for PostgresRepository {
    async fn create_reset_token(
        &self,
        user_sourced_id: &str,
        token_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO password_reset_tokens (token_hash, user_sourced_id, expires_at) \
             VALUES ($1, $2, $3)",
        )
        .bind(token_hash)
        .bind(user_sourced_id)
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn consume_reset_token(&self, raw_token: &str) -> Result<Option<String>> {
        let token_hash = sha256_hex(raw_token);
        let row = sqlx::query(
            "UPDATE password_reset_tokens \
             SET consumed_at = now() \
             WHERE token_hash = $1 \
               AND consumed_at IS NULL \
               AND expires_at > now() \
             RETURNING user_sourced_id",
        )
        .bind(&token_hash)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| r.get::<String, _>("user_sourced_id")))
    }

    async fn delete_expired_reset_tokens(&self) -> Result<u64> {
        let result = sqlx::query("DELETE FROM password_reset_tokens WHERE expires_at < now()")
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }
}

#[async_trait]
impl MagicLoginRepository for PostgresRepository {
    async fn create_magic_login_token(
        &self,
        user_sourced_id: &str,
        token_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO magic_login_tokens (token_hash, user_sourced_id, expires_at) \
             VALUES ($1, $2, $3)",
        )
        .bind(token_hash)
        .bind(user_sourced_id)
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn consume_magic_login_token(&self, raw_token: &str) -> Result<Option<String>> {
        let token_hash = sha256_hex(raw_token);
        let row = sqlx::query(
            "UPDATE magic_login_tokens \
             SET consumed_at = now() \
             WHERE token_hash = $1 AND consumed_at IS NULL AND expires_at > now() \
             RETURNING user_sourced_id",
        )
        .bind(&token_hash)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| r.get::<String, _>("user_sourced_id")))
    }
}

// -- TenantConfigRepo --
//
// Stores `*_sealed` columns verbatim. The `chalk-hosted` crate wraps this
// repository with a thin facade that applies AES-256-GCM seal/unseal at the
// boundary using `keys::MasterKey`, so this impl never touches the master
// key. Audit logs go to the existing `admin_audit_log` table.

fn audit_details(section: &str, actor: &str) -> String {
    format!("section={section} actor={actor}")
}

#[async_trait]
impl TenantConfigRepo for PostgresRepository {
    async fn get_sis_config(&self) -> Result<Option<SisConfigRecord>> {
        let row = sqlx::query(
            "SELECT enabled, provider, powerschool_base_url, powerschool_token_url, \
             powerschool_client_id, powerschool_client_secret_sealed, infinite_campus_base_url, \
             infinite_campus_token_url, infinite_campus_client_id, \
             infinite_campus_client_secret_sealed, skyward_base_url, skyward_token_url, \
             skyward_client_id, skyward_client_secret_sealed, oneroster_csv_dir, sync_schedule, \
             updated_at, updated_by FROM tenant_config_sis WHERE id = TRUE",
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| SisConfigRecord {
            enabled: r.get("enabled"),
            provider: r.get("provider"),
            powerschool_base_url: r.get("powerschool_base_url"),
            powerschool_token_url: r.get("powerschool_token_url"),
            powerschool_client_id: r.get("powerschool_client_id"),
            powerschool_client_secret: r.get("powerschool_client_secret_sealed"),
            infinite_campus_base_url: r.get("infinite_campus_base_url"),
            infinite_campus_token_url: r.get("infinite_campus_token_url"),
            infinite_campus_client_id: r.get("infinite_campus_client_id"),
            infinite_campus_client_secret: r.get("infinite_campus_client_secret_sealed"),
            skyward_base_url: r.get("skyward_base_url"),
            skyward_token_url: r.get("skyward_token_url"),
            skyward_client_id: r.get("skyward_client_id"),
            skyward_client_secret: r.get("skyward_client_secret_sealed"),
            oneroster_csv_dir: r.get("oneroster_csv_dir"),
            sync_schedule: r.get("sync_schedule"),
            updated_at: Some(r.get("updated_at")),
            updated_by: Some(r.get("updated_by")),
        }))
    }

    async fn put_sis_config(&self, record: SisConfigRecord, actor: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO tenant_config_sis (id, enabled, provider, powerschool_base_url, \
             powerschool_token_url, powerschool_client_id, powerschool_client_secret_sealed, \
             infinite_campus_base_url, infinite_campus_token_url, infinite_campus_client_id, \
             infinite_campus_client_secret_sealed, skyward_base_url, skyward_token_url, \
             skyward_client_id, skyward_client_secret_sealed, oneroster_csv_dir, sync_schedule, \
             updated_at, updated_by) \
             VALUES (TRUE, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, \
             $16, now(), $17) \
             ON CONFLICT (id) DO UPDATE SET \
               enabled = EXCLUDED.enabled, \
               provider = EXCLUDED.provider, \
               powerschool_base_url = EXCLUDED.powerschool_base_url, \
               powerschool_token_url = EXCLUDED.powerschool_token_url, \
               powerschool_client_id = EXCLUDED.powerschool_client_id, \
               powerschool_client_secret_sealed = EXCLUDED.powerschool_client_secret_sealed, \
               infinite_campus_base_url = EXCLUDED.infinite_campus_base_url, \
               infinite_campus_token_url = EXCLUDED.infinite_campus_token_url, \
               infinite_campus_client_id = EXCLUDED.infinite_campus_client_id, \
               infinite_campus_client_secret_sealed = EXCLUDED.infinite_campus_client_secret_sealed, \
               skyward_base_url = EXCLUDED.skyward_base_url, \
               skyward_token_url = EXCLUDED.skyward_token_url, \
               skyward_client_id = EXCLUDED.skyward_client_id, \
               skyward_client_secret_sealed = EXCLUDED.skyward_client_secret_sealed, \
               oneroster_csv_dir = EXCLUDED.oneroster_csv_dir, \
               sync_schedule = EXCLUDED.sync_schedule, \
               updated_at = now(), \
               updated_by = EXCLUDED.updated_by",
        )
        .bind(record.enabled)
        .bind(&record.provider)
        .bind(&record.powerschool_base_url)
        .bind(&record.powerschool_token_url)
        .bind(&record.powerschool_client_id)
        .bind(&record.powerschool_client_secret)
        .bind(&record.infinite_campus_base_url)
        .bind(&record.infinite_campus_token_url)
        .bind(&record.infinite_campus_client_id)
        .bind(&record.infinite_campus_client_secret)
        .bind(&record.skyward_base_url)
        .bind(&record.skyward_token_url)
        .bind(&record.skyward_client_id)
        .bind(&record.skyward_client_secret)
        .bind(&record.oneroster_csv_dir)
        .bind(&record.sync_schedule)
        .bind(actor)
        .execute(&self.pool)
        .await?;

        self.log_admin_action(
            "tenant_config_sis_updated",
            Some(&audit_details("sis", actor)),
            None,
        )
        .await?;
        Ok(())
    }

    async fn get_google_sync_config(&self) -> Result<Option<GoogleSyncConfigRecord>> {
        let row = sqlx::query(
            "SELECT enabled, workspace_domain, admin_email, service_account_key_sealed, \
             provision_users, manage_ous, suspend_inactive, sync_schedule, updated_at, updated_by \
             FROM tenant_config_google_sync WHERE id = TRUE",
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| GoogleSyncConfigRecord {
            enabled: r.get("enabled"),
            workspace_domain: r.get("workspace_domain"),
            admin_email: r.get("admin_email"),
            service_account_key: r.get("service_account_key_sealed"),
            provision_users: r.get("provision_users"),
            manage_ous: r.get("manage_ous"),
            suspend_inactive: r.get("suspend_inactive"),
            sync_schedule: r.get("sync_schedule"),
            updated_at: Some(r.get("updated_at")),
            updated_by: Some(r.get("updated_by")),
        }))
    }

    async fn put_google_sync_config(
        &self,
        record: GoogleSyncConfigRecord,
        actor: &str,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO tenant_config_google_sync (id, enabled, workspace_domain, admin_email, \
             service_account_key_sealed, provision_users, manage_ous, suspend_inactive, \
             sync_schedule, updated_at, updated_by) \
             VALUES (TRUE, $1, $2, $3, $4, $5, $6, $7, $8, now(), $9) \
             ON CONFLICT (id) DO UPDATE SET \
               enabled = EXCLUDED.enabled, \
               workspace_domain = EXCLUDED.workspace_domain, \
               admin_email = EXCLUDED.admin_email, \
               service_account_key_sealed = EXCLUDED.service_account_key_sealed, \
               provision_users = EXCLUDED.provision_users, \
               manage_ous = EXCLUDED.manage_ous, \
               suspend_inactive = EXCLUDED.suspend_inactive, \
               sync_schedule = EXCLUDED.sync_schedule, \
               updated_at = now(), \
               updated_by = EXCLUDED.updated_by",
        )
        .bind(record.enabled)
        .bind(&record.workspace_domain)
        .bind(&record.admin_email)
        .bind(&record.service_account_key)
        .bind(record.provision_users)
        .bind(record.manage_ous)
        .bind(record.suspend_inactive)
        .bind(&record.sync_schedule)
        .bind(actor)
        .execute(&self.pool)
        .await?;

        self.log_admin_action(
            "tenant_config_google_sync_updated",
            Some(&audit_details("google_sync", actor)),
            None,
        )
        .await?;
        Ok(())
    }

    async fn get_device_config(&self) -> Result<Option<DeviceConfigRecord>> {
        let row = sqlx::query(
            "SELECT enabled, write_back_enabled, customer_id, admin_email, \
             service_account_key_sealed, page_size, requests_per_minute, sync_schedule, \
             updated_at, updated_by \
             FROM tenant_config_devices WHERE id = TRUE",
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| DeviceConfigRecord {
            enabled: r.get("enabled"),
            write_back_enabled: r.get("write_back_enabled"),
            customer_id: r.get("customer_id"),
            admin_email: r.get("admin_email"),
            service_account_key: r.get("service_account_key_sealed"),
            page_size: r.get("page_size"),
            requests_per_minute: r.get("requests_per_minute"),
            sync_schedule: r.get("sync_schedule"),
            updated_at: r.get("updated_at"),
            updated_by: Some(r.get::<String, _>("updated_by")),
        }))
    }

    async fn put_device_config(&self, record: DeviceConfigRecord, actor: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO tenant_config_devices (id, enabled, write_back_enabled, customer_id, \
             admin_email, service_account_key_sealed, page_size, requests_per_minute, \
             sync_schedule, updated_at, updated_by) \
             VALUES (TRUE, $1, $2, $3, $4, $5, $6, $7, $8, now(), $9) \
             ON CONFLICT (id) DO UPDATE SET \
               enabled = EXCLUDED.enabled, \
               write_back_enabled = EXCLUDED.write_back_enabled, \
               customer_id = EXCLUDED.customer_id, \
               admin_email = EXCLUDED.admin_email, \
               service_account_key_sealed = EXCLUDED.service_account_key_sealed, \
               page_size = EXCLUDED.page_size, \
               requests_per_minute = EXCLUDED.requests_per_minute, \
               sync_schedule = EXCLUDED.sync_schedule, \
               updated_at = now(), \
               updated_by = EXCLUDED.updated_by",
        )
        .bind(record.enabled)
        .bind(record.write_back_enabled)
        .bind(&record.customer_id)
        .bind(&record.admin_email)
        .bind(&record.service_account_key)
        .bind(record.page_size)
        .bind(record.requests_per_minute)
        .bind(&record.sync_schedule)
        .bind(actor)
        .execute(&self.pool)
        .await?;

        self.log_admin_action(
            "tenant_config_devices_updated",
            Some(&audit_details("devices", actor)),
            None,
        )
        .await?;
        Ok(())
    }

    async fn get_idp_config(&self) -> Result<Option<IdpConfigRecord>> {
        let row = sqlx::query(
            "SELECT enabled, qr_badge_login, picture_passwords, session_timeout_minutes, \
             default_password_pattern, default_password_roles, saml_cert_sealed, \
             saml_signing_key_sealed, updated_at, updated_by FROM tenant_config_idp \
             WHERE id = TRUE",
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| IdpConfigRecord {
            enabled: r.get("enabled"),
            qr_badge_login: r.get("qr_badge_login"),
            picture_passwords: r.get("picture_passwords"),
            session_timeout_minutes: r.get("session_timeout_minutes"),
            default_password_pattern: r.get("default_password_pattern"),
            default_password_roles: r.get("default_password_roles"),
            saml_cert: r.get("saml_cert_sealed"),
            saml_signing_key: r.get("saml_signing_key_sealed"),
            updated_at: Some(r.get("updated_at")),
            updated_by: Some(r.get("updated_by")),
        }))
    }

    async fn put_idp_config(&self, record: IdpConfigRecord, actor: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO tenant_config_idp (id, enabled, qr_badge_login, picture_passwords, \
             session_timeout_minutes, default_password_pattern, default_password_roles, \
             saml_cert_sealed, saml_signing_key_sealed, updated_at, updated_by) \
             VALUES (TRUE, $1, $2, $3, $4, $5, $6, $7, $8, now(), $9) \
             ON CONFLICT (id) DO UPDATE SET \
               enabled = EXCLUDED.enabled, \
               qr_badge_login = EXCLUDED.qr_badge_login, \
               picture_passwords = EXCLUDED.picture_passwords, \
               session_timeout_minutes = EXCLUDED.session_timeout_minutes, \
               default_password_pattern = EXCLUDED.default_password_pattern, \
               default_password_roles = EXCLUDED.default_password_roles, \
               saml_cert_sealed = EXCLUDED.saml_cert_sealed, \
               saml_signing_key_sealed = EXCLUDED.saml_signing_key_sealed, \
               updated_at = now(), \
               updated_by = EXCLUDED.updated_by",
        )
        .bind(record.enabled)
        .bind(record.qr_badge_login)
        .bind(record.picture_passwords)
        .bind(record.session_timeout_minutes)
        .bind(&record.default_password_pattern)
        .bind(&record.default_password_roles)
        .bind(&record.saml_cert)
        .bind(&record.saml_signing_key)
        .bind(actor)
        .execute(&self.pool)
        .await?;

        self.log_admin_action(
            "tenant_config_idp_updated",
            Some(&audit_details("idp", actor)),
            None,
        )
        .await?;
        Ok(())
    }

    async fn get_ad_sync_config(&self) -> Result<Option<AdSyncConfigRecord>> {
        let row = sqlx::query(
            "SELECT enabled, host, port, bind_dn, bind_password_sealed, base_dn, user_filter, \
             use_tls, tls_ca_cert_sealed, sync_schedule, ou_mapping, groups, updated_at, \
             updated_by FROM tenant_config_ad_sync WHERE id = TRUE",
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| AdSyncConfigRecord {
            enabled: r.get("enabled"),
            host: r.get("host"),
            port: r.get("port"),
            bind_dn: r.get("bind_dn"),
            bind_password: r.get("bind_password_sealed"),
            base_dn: r.get("base_dn"),
            user_filter: r.get("user_filter"),
            use_tls: r.get("use_tls"),
            tls_ca_cert: r.get("tls_ca_cert_sealed"),
            sync_schedule: r.get("sync_schedule"),
            ou_mapping: r.get("ou_mapping"),
            groups: r.get("groups"),
            updated_at: Some(r.get("updated_at")),
            updated_by: Some(r.get("updated_by")),
        }))
    }

    async fn put_ad_sync_config(&self, record: AdSyncConfigRecord, actor: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO tenant_config_ad_sync (id, enabled, host, port, bind_dn, \
             bind_password_sealed, base_dn, user_filter, use_tls, tls_ca_cert_sealed, \
             sync_schedule, ou_mapping, groups, updated_at, updated_by) \
             VALUES (TRUE, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, now(), $13) \
             ON CONFLICT (id) DO UPDATE SET \
               enabled = EXCLUDED.enabled, \
               host = EXCLUDED.host, \
               port = EXCLUDED.port, \
               bind_dn = EXCLUDED.bind_dn, \
               bind_password_sealed = EXCLUDED.bind_password_sealed, \
               base_dn = EXCLUDED.base_dn, \
               user_filter = EXCLUDED.user_filter, \
               use_tls = EXCLUDED.use_tls, \
               tls_ca_cert_sealed = EXCLUDED.tls_ca_cert_sealed, \
               sync_schedule = EXCLUDED.sync_schedule, \
               ou_mapping = EXCLUDED.ou_mapping, \
               groups = EXCLUDED.groups, \
               updated_at = now(), \
               updated_by = EXCLUDED.updated_by",
        )
        .bind(record.enabled)
        .bind(&record.host)
        .bind(record.port)
        .bind(&record.bind_dn)
        .bind(&record.bind_password)
        .bind(&record.base_dn)
        .bind(&record.user_filter)
        .bind(record.use_tls)
        .bind(&record.tls_ca_cert)
        .bind(&record.sync_schedule)
        .bind(&record.ou_mapping)
        .bind(&record.groups)
        .bind(actor)
        .execute(&self.pool)
        .await?;

        self.log_admin_action(
            "tenant_config_ad_sync_updated",
            Some(&audit_details("ad_sync", actor)),
            None,
        )
        .await?;
        Ok(())
    }
}

// ===========================================================================
// Device / asset repositories (migrations 019, 021, 022)
//
// These four traits are deliberately NOT part of `ChalkRepository` (see the
// comment above their declaration in `db/repository.rs`).
//
// Conventions in this section, all of which differ from the SQLite half only
// in dialect, never in behavior:
//   - `$n` placeholders; `TIMESTAMPTZ` <-> `DateTime<Utc>`, `DATE` <->
//     `NaiveDate`, `BIGINT` <-> `i64`, `BOOLEAN` <-> `bool`.
//   - Counters are bound as `i64`. Never `as i32` — see the note on
//     `update_google_sync_run` above and the header of migration 021.
//   - Every `list_*` pushes its filter into the `WHERE` clause and its window
//     into `LIMIT`/`OFFSET`. Nothing is filtered in Rust.
//   - The only interpolated (non-bound) SQL text anywhere here comes from
//     closed enums: `AssetSort::as_sql_column()` and `SortDirection::as_sql()`.
// ===========================================================================

use chalk_model::error::ChalkError;
use chalk_model::models::asset::{
    ActorKind, Asset, AssetEvent, AssetEventFilter, AssetEventType, AssetFilter, AssetGroupCount,
    AssetPatch, AssetRow, AssetSource, AssetStatus, AssetType, MatchState, NewAssetEvent,
    PatchValue,
};
use chalk_model::models::attestation::{AttestCondition, Attestation};
use chalk_model::models::canned_response::CannedResponse;
use chalk_model::models::change_set::{
    ChangeSet, ChangeSetFilter, ChangeSetItem, ChangeSetItemStatus, ChangeSetKind, ChangeSetOp,
    ChangeSetProgress, ChangeSetStatus, CommitClaim, NewChangeSetItem, RemoteTarget,
};
use chalk_model::models::charge::{Charge, ChargeKind, ChargeStatus, NewCharge};
use chalk_model::models::console_user::{ConsoleRole, ConsoleUser, ConsoleUserStatus};
use chalk_model::models::csat::{CsatResponse, CsatStats};
use chalk_model::models::custody::CustodyRecord;
use chalk_model::models::device_sync::{
    DeviceSyncCounters, DeviceSyncCursor, DeviceSyncCursorStatus, DeviceSyncMode,
    DeviceSyncResource, DeviceSyncRun, DeviceSyncRunStatus,
};
use chalk_model::models::item::{Item, ItemHolding, ItemType, RepairPart, StockLevel};
use chalk_model::models::job::{Job, JobFilter, JobKind, JobStatus, NewJob};
use chalk_model::models::kb::KbArticle;
use chalk_model::models::page::{Page, PageRequest};
use chalk_model::models::permission::{ConsoleAuthz, Permission, PermissionSet};
use chalk_model::models::procurement::{FundingSource, PurchaseOrder, PurchaseOrderRow};
use chalk_model::models::repair::RepairRecord;
use chalk_model::models::report::{AssetReport, ReportBucket, ReportDimension};
use chalk_model::models::routing::RoutingRule;
use chalk_model::models::saved_view::SavedView;
use chalk_model::models::ticket::{
    NewTicketComment, RequesterIdentity, Ticket, TicketAttachment, TicketComment, TicketFilter,
    TicketPatch, TicketPriority, TicketScope, TicketSource, TicketStatus,
};
use sqlx::postgres::{PgArguments, PgRow};
use sqlx::Postgres;

use super::repository::{
    AssetEventRepository, AssetRepository, CannedResponseRepository, ChangeSetRepository,
    ChargeRepository, ConsoleUserRepository, CsatRepository, CustodyRepository,
    GoogleDeviceSyncRepository, KbRepository, RepairRepository, RoutingRuleRepository,
    SavedViewRepository,
};
use super::{change_set_interrupted_cutoff, change_set_move_guard, change_set_move_target};

type PgQuery<'q> = sqlx::query::Query<'q, Postgres, PgArguments>;

/// One value destined for a `$n` placeholder.
///
/// The list builders below cannot bind eagerly — the count query and the page
/// query share a `WHERE` clause but differ in their trailing `LIMIT`/`OFFSET`
/// binds — so values are collected in order and replayed against each query.
#[derive(Debug, Clone, PartialEq)]
enum PgBind {
    Text(String),
    Date(NaiveDate),
    Timestamp(DateTime<Utc>),
}

fn bind_one<'q>(q: PgQuery<'q>, b: &PgBind) -> PgQuery<'q> {
    match b {
        PgBind::Text(s) => q.bind(s.clone()),
        PgBind::Date(d) => q.bind(*d),
        PgBind::Timestamp(t) => q.bind(*t),
    }
}

/// A `WHERE` clause plus its ordered bind values.
///
/// Built exactly once per list method and replayed against both the
/// `SELECT COUNT(*)` and the windowed `SELECT`, so the two can never drift.
/// Placeholder numbers are assigned as binds are appended (`$1` is the first
/// bind), which makes the trailing `LIMIT $n OFFSET $n+1` of the page query a
/// simple continuation from [`PgWhere::next_idx`] — the count query just stops
/// short of them.
#[derive(Debug, Default)]
struct PgWhere {
    clauses: Vec<String>,
    binds: Vec<PgBind>,
}

impl PgWhere {
    fn new() -> Self {
        Self::default()
    }

    /// The number the *next* appended bind will carry.
    fn next_idx(&self) -> usize {
        self.binds.len() + 1
    }

    /// `col = $n` against a single value.
    fn eq(&mut self, col: &str, value: PgBind) {
        let i = self.next_idx();
        self.clauses.push(format!("{col} = ${i}"));
        self.binds.push(value);
    }

    /// An arbitrary fragment whose placeholders the caller numbered from
    /// [`PgWhere::next_idx`], together with its binds in the same order.
    fn raw(&mut self, clause: String, binds: Vec<PgBind>) {
        self.clauses.push(clause);
        self.binds.extend(binds);
    }

    /// `""` when empty, otherwise `" WHERE a AND b"`.
    fn sql(&self) -> String {
        if self.clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", self.clauses.join(" AND "))
        }
    }

    fn apply<'q>(&self, mut q: PgQuery<'q>) -> PgQuery<'q> {
        for b in &self.binds {
            q = bind_one(q, b);
        }
        q
    }
}

const ASSET_COLUMNS: &str = "id, asset_tag, serial_number, asset_type, make, model, status, \
     school_org_sourced_id, assigned_user_sourced_id, org_unit_path, source, match_state, \
     google_device_id, annotated_user, annotated_asset_id, aue_date, os_version, last_sync_at, \
     last_known_ip, purchase_date, purchase_cost_cents, funding_source, warranty_expires, \
     location, notes, created_at, updated_at, external_id, vendor, po_number";

fn asset_from_row(r: &PgRow) -> Result<Asset> {
    Ok(Asset {
        id: r.get("id"),
        asset_tag: r.get("asset_tag"),
        serial_number: r.get("serial_number"),
        asset_type: AssetType::parse(r.get("asset_type"))?,
        make: r.get("make"),
        model: r.get("model"),
        status: AssetStatus::parse(r.get("status"))?,
        school_org_sourced_id: r.get("school_org_sourced_id"),
        assigned_user_sourced_id: r.get("assigned_user_sourced_id"),
        org_unit_path: r.get("org_unit_path"),
        source: AssetSource::parse(r.get("source"))?,
        match_state: MatchState::parse(r.get("match_state"))?,
        google_device_id: r.get("google_device_id"),
        external_id: r.get("external_id"),
        annotated_user: r.get("annotated_user"),
        annotated_asset_id: r.get("annotated_asset_id"),
        aue_date: r.get("aue_date"),
        os_version: r.get("os_version"),
        last_sync_at: r.get("last_sync_at"),
        last_known_ip: r.get("last_known_ip"),
        purchase_date: r.get("purchase_date"),
        purchase_cost_cents: r.get("purchase_cost_cents"),
        funding_source: r.get("funding_source"),
        warranty_expires: r.get("warranty_expires"),
        location: r.get("location"),
        vendor: r.get("vendor"),
        po_number: r.get("po_number"),
        notes: r.get("notes"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    })
}

/// Bind an asset's 27 columns in [`ASSET_COLUMNS`] order.
fn bind_asset<'q>(q: PgQuery<'q>, a: &Asset) -> PgQuery<'q> {
    q.bind(a.id.clone())
        .bind(a.asset_tag.clone())
        .bind(a.serial_number.clone())
        .bind(a.asset_type.as_str())
        .bind(a.make.clone())
        .bind(a.model.clone())
        .bind(a.status.as_str())
        .bind(a.school_org_sourced_id.clone())
        .bind(a.assigned_user_sourced_id.clone())
        .bind(a.org_unit_path.clone())
        .bind(a.source.as_str())
        .bind(a.match_state.as_str())
        .bind(a.google_device_id.clone())
        .bind(a.annotated_user.clone())
        .bind(a.annotated_asset_id.clone())
        .bind(a.aue_date)
        .bind(a.os_version.clone())
        .bind(a.last_sync_at)
        .bind(a.last_known_ip.clone())
        .bind(a.purchase_date)
        .bind(a.purchase_cost_cents)
        .bind(a.funding_source.clone())
        .bind(a.warranty_expires)
        .bind(a.location.clone())
        .bind(a.notes.clone())
        .bind(a.created_at)
        .bind(a.updated_at)
        .bind(a.external_id.clone())
        .bind(a.vendor.clone())
        .bind(a.po_number.clone())
}

/// `$1, $2, … $n`.
fn placeholders(n: usize) -> String {
    (1..=n)
        .map(|i| format!("${i}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Bind one generated `SET col = $n` value.
///
/// `PatchValue::Null` carries no type, but Postgres needs one to infer the
/// parameter, so the *column* decides which typed `None` is bound. Getting
/// this wrong is a runtime `42P18` (indeterminate parameter type), not a
/// silently wrong write.
fn bind_patch_value<'q>(q: PgQuery<'q>, column: &str, value: &PatchValue) -> PgQuery<'q> {
    match value {
        PatchValue::Text(s) => q.bind(s.clone()),
        PatchValue::Int(i) => q.bind(*i),
        PatchValue::Date(d) => q.bind(*d),
        PatchValue::Timestamp(t) => q.bind(*t),
        PatchValue::Null => match column {
            "purchase_cost_cents" => q.bind(Option::<i64>::None),
            "aue_date" | "purchase_date" | "warranty_expires" => q.bind(Option::<NaiveDate>::None),
            // Every timestamptz column a patch can clear, tickets' included: a
            // NULL bound as text is a type error against timestamptz, which
            // made reopening a ticket (clearing resolved_at/closed_at) fail.
            "last_sync_at" | "sla_due_at" | "resolution_due_at" | "first_response_at"
            | "resolved_at" | "closed_at" => q.bind(Option::<DateTime<Utc>>::None),
            _ => q.bind(Option::<String>::None),
        },
    }
}

/// A site boundary over `assets.school_org_sourced_id`, numbered from `w`'s
/// next placeholder: `IN (…)`, widened to `(… OR IS NULL)` when the
/// unassigned pool is granted. Returned rather than appended so the caller
/// places it — on the assets table directly, or inside the event filter's
/// `assets` subquery — and the two cannot drift on how a boundary reads.
/// `None` for an empty list, which means no restriction.
fn school_scope_condition(
    w: &PgWhere,
    schools: &[String],
    include_unscoped: bool,
) -> Option<(String, Vec<PgBind>)> {
    if schools.is_empty() {
        return None;
    }
    let start = w.next_idx();
    let placeholders: Vec<String> = (0..schools.len())
        .map(|i| format!("${}", start + i))
        .collect();
    let in_list = format!("school_org_sourced_id IN ({})", placeholders.join(", "));
    let condition = if include_unscoped {
        format!("({in_list} OR school_org_sourced_id IS NULL)")
    } else {
        in_list
    };
    Some((
        condition,
        schools.iter().map(|v| PgBind::Text(v.clone())).collect(),
    ))
}

/// Push every [`AssetFilter`] field into SQL. Called once per list/count.
fn asset_where(filter: &AssetFilter) -> PgWhere {
    let mut w = PgWhere::new();

    if let Some(v) = filter.status {
        w.eq("status", PgBind::Text(v.as_str().to_string()));
    }
    if let Some(v) = filter.asset_type {
        w.eq("asset_type", PgBind::Text(v.as_str().to_string()));
    }
    if let Some(v) = filter.source {
        w.eq("source", PgBind::Text(v.as_str().to_string()));
    }
    if let Some(v) = filter.match_state {
        w.eq("match_state", PgBind::Text(v.as_str().to_string()));
    }
    if let Some(v) = &filter.school_org_sourced_id {
        w.eq("school_org_sourced_id", PgBind::Text(v.clone()));
    }
    // ANDed with the single filter above, so an operator's choice narrows
    // within a token's boundary and can never widen past it.
    if let Some((condition, binds)) = school_scope_condition(
        &w,
        &filter.school_org_sourced_ids,
        filter.include_unscoped_school,
    ) {
        w.raw(condition, binds);
    }
    if filter.no_school {
        w.raw("school_org_sourced_id IS NULL".to_string(), vec![]);
    }
    if let Some(v) = &filter.assigned_user_sourced_id {
        w.eq("assigned_user_sourced_id", PgBind::Text(v.clone()));
    }
    if let Some(prefix) = &filter.org_unit_path_prefix {
        // The path itself plus everything strictly below it, normalised the
        // same way as the SQLite driver (`ou_prefix_patterns`).
        let (exact, like) = super::ou_prefix_patterns(prefix);
        let i = w.next_idx();
        w.raw(
            format!(
                "(org_unit_path = ${i} OR org_unit_path LIKE ${} ESCAPE '\\')",
                i + 1
            ),
            vec![PgBind::Text(exact), PgBind::Text(like)],
        );
    }
    if let Some(assigned) = filter.assigned {
        // `true` = has an assignee.
        w.raw(
            if assigned {
                "assigned_user_sourced_id IS NOT NULL".to_string()
            } else {
                "assigned_user_sourced_id IS NULL".to_string()
            },
            vec![],
        );
    }
    if let Some(d) = filter.aue_before {
        let i = w.next_idx();
        w.raw(format!("aue_date < ${i}"), vec![PgBind::Date(d)]);
    }
    if let Some(d) = filter.warranty_before {
        let i = w.next_idx();
        w.raw(format!("warranty_expires < ${i}"), vec![PgBind::Date(d)]);
    }
    if let Some(d) = filter.aue_from {
        let i = w.next_idx();
        w.raw(format!("aue_date >= ${i}"), vec![PgBind::Date(d)]);
    }
    if let Some(d) = filter.warranty_from {
        let i = w.next_idx();
        w.raw(format!("warranty_expires >= ${i}"), vec![PgBind::Date(d)]);
    }
    if filter.aue_unknown {
        w.raw("aue_date IS NULL".to_string(), vec![]);
    }
    if let Some(q) = &filter.search {
        // ILIKE, not LIKE: Postgres `LIKE` is case-sensitive and the filter is
        // documented case-insensitive. SQLite's `LIKE` is already ASCII
        // case-insensitive, which is why only this half needs the `I`.
        let pattern = format!("%{}%", escape_like(q));
        let i = w.next_idx();
        w.raw(
            format!(
                "(asset_tag ILIKE ${i} ESCAPE '\\' OR serial_number ILIKE ${} ESCAPE '\\' \
                 OR annotated_user ILIKE ${} ESCAPE '\\' OR annotated_asset_id ILIKE ${} ESCAPE '\\' \
                 OR po_number ILIKE ${} ESCAPE '\\')",
                i + 1,
                i + 2,
                i + 3,
                i + 4
            ),
            vec![
                PgBind::Text(pattern.clone()),
                PgBind::Text(pattern.clone()),
                PgBind::Text(pattern.clone()),
                PgBind::Text(pattern.clone()),
                PgBind::Text(pattern),
            ],
        );
    }

    w
}

fn asset_event_where(filter: &AssetEventFilter) -> PgWhere {
    let mut w = PgWhere::new();
    if let Some(v) = &filter.asset_id {
        w.eq("asset_id", PgBind::Text(v.clone()));
    }
    if let Some(v) = filter.event_type {
        w.eq("event_type", PgBind::Text(v.as_str().to_string()));
    }
    if let Some(v) = &filter.actor {
        w.eq("actor", PgBind::Text(v.clone()));
    }
    if let Some(v) = &filter.school_org_sourced_id {
        // Unqualified `assets` resolves through the connection's search_path,
        // which is set to the tenant schema — the same way every other query in
        // this file reaches its tables.
        let i = w.next_idx();
        w.raw(
            format!("asset_id IN (SELECT id FROM assets WHERE school_org_sourced_id = ${i})"),
            vec![PgBind::Text(v.clone())],
        );
    }
    // The site boundary: every granted school at once (and the pool when
    // granted), through the same subquery, ANDed with the pick above.
    if let Some((condition, binds)) = school_scope_condition(
        &w,
        &filter.school_org_sourced_ids,
        filter.include_unscoped_school,
    ) {
        w.raw(
            format!("asset_id IN (SELECT id FROM assets WHERE {condition})"),
            binds,
        );
    }
    if let Some(t) = filter.since {
        let i = w.next_idx();
        w.raw(format!("created_at >= ${i}"), vec![PgBind::Timestamp(t)]);
    }
    if let Some(t) = filter.until {
        let i = w.next_idx();
        w.raw(format!("created_at <= ${i}"), vec![PgBind::Timestamp(t)]);
    }
    w
}

fn change_set_where(filter: &ChangeSetFilter) -> PgWhere {
    let mut w = PgWhere::new();
    if let Some(v) = filter.kind {
        w.eq("kind", PgBind::Text(v.as_str().to_string()));
    }
    if let Some(v) = filter.status {
        w.eq("status", PgBind::Text(v.as_str().to_string()));
    }
    if let Some(v) = &filter.created_by {
        w.eq("created_by", PgBind::Text(v.clone()));
    }
    w
}

fn asset_event_from_row(r: &PgRow) -> Result<AssetEvent> {
    let payload: Option<String> = r.get("payload");
    let payload = match payload {
        Some(s) => Some(
            serde_json::from_str::<serde_json::Value>(&s)
                .map_err(|e| ChalkError::Serialization(format!("asset_events.payload: {e}")))?,
        ),
        None => None,
    };
    Ok(AssetEvent {
        id: r.get("id"),
        asset_id: r.get("asset_id"),
        actor: r.get("actor"),
        actor_kind: ActorKind::parse(r.get("actor_kind"))?,
        event_type: AssetEventType::parse(r.get("event_type"))?,
        payload,
        created_at: r.get("created_at"),
    })
}

const RUN_COLUMNS: &str = "id, started_at, completed_at, status, mode, devices_seen, \
     devices_created, devices_updated, devices_matched, devices_unmatched, api_calls, \
     throttle_events, dry_run, error_message";

fn device_run_from_row(r: &PgRow) -> Result<DeviceSyncRun> {
    Ok(DeviceSyncRun {
        id: r.get("id"),
        started_at: r.get("started_at"),
        completed_at: r.get("completed_at"),
        status: DeviceSyncRunStatus::parse(r.get("status"))?,
        mode: DeviceSyncMode::parse(r.get("mode"))?,
        counters: DeviceSyncCounters {
            devices_seen: r.get("devices_seen"),
            devices_created: r.get("devices_created"),
            devices_updated: r.get("devices_updated"),
            devices_matched: r.get("devices_matched"),
            devices_unmatched: r.get("devices_unmatched"),
            api_calls: r.get("api_calls"),
            throttle_events: r.get("throttle_events"),
        },
        dry_run: r.get("dry_run"),
        error_message: r.get("error_message"),
    })
}

const CHANGE_SET_COLUMNS: &str =
    "id, kind, status, created_by, plan_hash, expected_item_count, summary, created_at, \
     committed_at, claimed_at";

fn change_set_from_row(r: &PgRow) -> Result<ChangeSet> {
    let summary: String = r.get("summary");
    Ok(ChangeSet {
        id: r.get("id"),
        kind: ChangeSetKind::parse(r.get("kind"))?,
        status: ChangeSetStatus::parse(r.get("status"))?,
        created_by: r.get("created_by"),
        plan_hash: r.get("plan_hash"),
        expected_item_count: r.get("expected_item_count"),
        summary: serde_json::from_str::<serde_json::Value>(&summary)
            .map_err(|e| ChalkError::Serialization(format!("change_sets.summary: {e}")))?,
        created_at: r.get("created_at"),
        committed_at: r.get("committed_at"),
        claimed_at: r.get("claimed_at"),
    })
}

const CHANGE_SET_ITEM_COLUMNS: &str =
    "id, change_set_id, asset_id, target_ref, google_device_id, op, field, old_value, new_value, \
     remote_target, status, error, applied_at";

fn change_set_item_from_row(r: &PgRow) -> Result<ChangeSetItem> {
    Ok(ChangeSetItem {
        id: r.get("id"),
        change_set_id: r.get("change_set_id"),
        asset_id: r.get("asset_id"),
        target_ref: r.get("target_ref"),
        google_device_id: r.get("google_device_id"),
        op: ChangeSetOp::parse(r.get("op"))?,
        field: r.get("field"),
        old_value: r.get("old_value"),
        new_value: r.get("new_value"),
        remote_target: RemoteTarget::parse(r.get("remote_target"))?,
        status: ChangeSetItemStatus::parse(r.get("status"))?,
        error: r.get("error"),
        applied_at: r.get("applied_at"),
    })
}

// -- AssetRepository --

#[async_trait]
impl AssetRepository for PostgresRepository {
    async fn create_asset(&self, asset: &Asset) -> Result<()> {
        let sql = format!(
            "INSERT INTO assets ({ASSET_COLUMNS}) VALUES ({})",
            placeholders(30)
        );
        bind_asset(super::dyn_query(&sql), asset)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn upsert_asset(&self, asset: &Asset) -> Result<()> {
        let updates = ASSET_COLUMNS
            .split(',')
            .map(|c| c.trim())
            .filter(|c| *c != "id")
            .map(|c| format!("{c} = EXCLUDED.{c}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "INSERT INTO assets ({ASSET_COLUMNS}) VALUES ({}) \
             ON CONFLICT (id) DO UPDATE SET {updates}",
            placeholders(30)
        );
        bind_asset(super::dyn_query(&sql), asset)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn get_asset(&self, id: &str) -> Result<Option<Asset>> {
        let sql = format!("SELECT {ASSET_COLUMNS} FROM assets WHERE id = $1");
        let row = super::dyn_query(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(asset_from_row).transpose()
    }

    async fn get_asset_by_google_device_id(&self, google_device_id: &str) -> Result<Option<Asset>> {
        let sql = format!("SELECT {ASSET_COLUMNS} FROM assets WHERE google_device_id = $1");
        let row = super::dyn_query(&sql)
            .bind(google_device_id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(asset_from_row).transpose()
    }

    async fn get_asset_by_serial(&self, serial_number: &str) -> Result<Option<Asset>> {
        let sql = format!("SELECT {ASSET_COLUMNS} FROM assets WHERE serial_number = $1");
        let row = super::dyn_query(&sql)
            .bind(serial_number)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(asset_from_row).transpose()
    }

    async fn find_assets_by_asset_tag(&self, asset_tag: &str) -> Result<Vec<Asset>> {
        let sql = format!("SELECT {ASSET_COLUMNS} FROM assets WHERE asset_tag = $1");
        let rows = super::dyn_query(&sql)
            .bind(asset_tag)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(asset_from_row).collect()
    }

    async fn list_assets(&self, filter: &AssetFilter, page: PageRequest) -> Result<Page<Asset>> {
        let w = asset_where(filter);
        let where_sql = w.sql();

        let count_sql = format!("SELECT COUNT(*) AS n FROM assets{where_sql}");
        let total: i64 = w
            .apply(super::dyn_query(&count_sql))
            .fetch_one(&self.pool)
            .await?
            .get("n");

        // The ONLY interpolated identifiers in this file's list queries, both
        // from closed enums, rendered by `AssetFilter::order_by_sql` so the two
        // drivers cannot drift on sort column or tiebreaker.
        let limit_idx = w.next_idx();
        let sql = format!(
            "SELECT {ASSET_COLUMNS} FROM assets{where_sql} {} LIMIT ${limit_idx} OFFSET ${}",
            filter.order_by_sql(""),
            limit_idx + 1
        );
        let rows = w
            .apply(super::dyn_query(&sql))
            .bind(page.limit())
            .bind(page.offset())
            .fetch_all(&self.pool)
            .await?;

        let items = rows
            .iter()
            .map(asset_from_row)
            .collect::<Result<Vec<_>>>()?;
        Ok(Page::new(items, total, page))
    }

    async fn list_assets_with_roster(
        &self,
        filter: &AssetFilter,
        page: PageRequest,
    ) -> Result<Page<AssetRow>> {
        let w = asset_where(filter);
        let where_sql = w.sql();

        let count_sql = format!("SELECT COUNT(*) AS n FROM assets{where_sql}");
        let total: i64 = w
            .apply(super::dyn_query(&count_sql))
            .fetch_one(&self.pool)
            .await?
            .get("n");

        // The window is computed first and the joins wrap it, so `users` and
        // `orgs` are probed at most `limit` times each rather than joined
        // against a whole filtered fleet. It also keeps `asset_where`'s column
        // names unqualified and unambiguous — `users` and `orgs` both carry a
        // `status` column, so joining before filtering would silently require
        // every predicate to be re-prefixed.
        //
        // The outer `ORDER BY` is not redundant: a join over a subquery has no
        // guaranteed row order.
        let limit_idx = w.next_idx();
        let sql = format!(
            "SELECT a.*, u.given_name AS assigned_given_name, \
             u.family_name AS assigned_family_name, u.email AS assigned_email, \
             o.name AS school_name \
             FROM (SELECT {ASSET_COLUMNS} FROM assets{where_sql} {} \
             LIMIT ${limit_idx} OFFSET ${}) a \
             LEFT JOIN users u ON u.sourced_id = a.assigned_user_sourced_id \
             LEFT JOIN orgs o ON o.sourced_id = a.school_org_sourced_id {}",
            filter.order_by_sql(""),
            limit_idx + 1,
            filter.order_by_sql("a.")
        );
        let rows = w
            .apply(super::dyn_query(&sql))
            .bind(page.limit())
            .bind(page.offset())
            .fetch_all(&self.pool)
            .await?;

        let mut items = Vec::with_capacity(rows.len());
        for row in &rows {
            items.push(AssetRow {
                asset: asset_from_row(row)?,
                assigned_given_name: row.get("assigned_given_name"),
                assigned_family_name: row.get("assigned_family_name"),
                assigned_email: row.get("assigned_email"),
                school_name: row.get("school_name"),
            });
        }
        Ok(Page::new(items, total, page))
    }

    async fn count_assets(&self, filter: &AssetFilter) -> Result<i64> {
        let w = asset_where(filter);
        let sql = format!("SELECT COUNT(*) AS n FROM assets{}", w.sql());
        Ok(w.apply(super::dyn_query(&sql))
            .fetch_one(&self.pool)
            .await?
            .get("n"))
    }

    async fn count_assets_by_school_and_status(
        &self,
        filter: &AssetFilter,
    ) -> Result<Vec<AssetGroupCount>> {
        let w = asset_where(filter);
        // `NULLS FIRST` is explicit: Postgres defaults NULLs last on ASC, and
        // SQLite sorts them first. Without this the two backends would return
        // the same numbers in a different order.
        let sql = format!(
            "SELECT school_org_sourced_id, status, COUNT(*) AS n FROM assets{} \
             GROUP BY school_org_sourced_id, status \
             ORDER BY school_org_sourced_id ASC NULLS FIRST, status",
            w.sql()
        );
        let rows = w
            .apply(super::dyn_query(&sql))
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|r| {
                Ok(AssetGroupCount {
                    school_org_sourced_id: r.get("school_org_sourced_id"),
                    status: AssetStatus::parse(&r.get::<String, _>("status"))?,
                    count: r.get("n"),
                })
            })
            .collect()
    }

    async fn update_asset(&self, id: &str, patch: &AssetPatch) -> Result<bool> {
        update_asset_on(&self.pool, id, patch, &[]).await
    }

    async fn apply_patch_with_event(
        &self,
        id: &str,
        patch: &AssetPatch,
        event: &NewAssetEvent,
    ) -> Result<bool> {
        self.apply_patch_guarded(
            id,
            &super::repository::AssetGuard::NONE,
            patch,
            std::slice::from_ref(event),
        )
        .await
    }

    async fn apply_patch_guarded(
        &self,
        id: &str,
        guard: &super::repository::AssetGuard<'_>,
        patch: &AssetPatch,
        events: &[NewAssetEvent],
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let updated = update_asset_guarded_on(&mut *tx, id, patch, guard).await?;
        // Roll back rather than log an event against a change that did not
        // happen (a missing id, or a row that no longer passes the guard), matching
        // SQLite exactly — the parity test asserts both backends agree.
        if !updated {
            tx.rollback().await?;
            return Ok(false);
        }
        for event in events {
            append_event_on(&mut *tx, event).await?;
        }
        tx.commit().await?;
        Ok(true)
    }
}

/// The `UPDATE assets` statement, over any executor, so the plain and the
/// transactional callers cannot drift on set-clause, `updated_at` stamping or
/// the empty-patch case.
async fn update_asset_on<'e, E>(
    exec: E,
    id: &str,
    patch: &AssetPatch,
    guard: &[MatchState],
) -> Result<bool>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    update_asset_guarded_on(
        exec,
        id,
        patch,
        &super::repository::AssetGuard::match_state_in(guard),
    )
    .await
}

/// [`update_asset_on`] with the full [`AssetGuard`](super::repository::AssetGuard):
/// a match-state set and, optionally, the exact assignee the row must hold.
async fn update_asset_guarded_on<'e, E>(
    exec: E,
    id: &str,
    patch: &AssetPatch,
    asset_guard: &super::repository::AssetGuard<'_>,
) -> Result<bool>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let guard = asset_guard.match_states;
    let changes = patch.changes();

    if changes.is_empty() && asset_guard.is_none() && patch.require_status.is_empty() {
        let exists = sqlx::query("SELECT 1 FROM assets WHERE id = $1")
            .bind(id)
            .fetch_optional(exec)
            .await?;
        return Ok(exists.is_some());
    }

    // A guarded empty patch is still an UPDATE (of nothing), so the check
    // takes the row lock and cannot race the events appended after it.
    let mut sets: Vec<String> = changes
        .iter()
        .enumerate()
        .map(|(i, (col, _))| format!("{col} = ${}", i + 1))
        .collect();
    let mut n = changes.len();
    if changes.is_empty() {
        sets.push("match_state = match_state".to_string());
    } else {
        n += 1;
        sets.push(format!("updated_at = ${n}"));
    }
    n += 1;
    let mut sql = format!("UPDATE assets SET {} WHERE id = ${n}", sets.join(", "));
    if !guard.is_empty() {
        let slots: Vec<String> = guard
            .iter()
            .map(|_| {
                n += 1;
                format!("${n}")
            })
            .collect();
        sql.push_str(&format!(" AND match_state IN ({})", slots.join(", ")));
    }
    if asset_guard.assignee.is_some() {
        // NULL-safe equality: `=` would never match an unassigned row.
        n += 1;
        sql.push_str(&format!(
            " AND assigned_user_sourced_id IS NOT DISTINCT FROM ${n}"
        ));
    }
    // The patch's own status compare-and-set (desk lifecycle moves): closed
    // enum literals, interpolated by the model so both drivers agree.
    sql.push_str(&patch.status_guard_sql());

    let mut q = super::dyn_query(&sql);
    if !changes.is_empty() {
        for (col, value) in &changes {
            q = bind_patch_value(q, col, value);
        }
        q = q.bind(Utc::now());
    }
    q = q.bind(id);
    for state in guard {
        q = q.bind(state.as_str());
    }
    if let Some(assignee) = asset_guard.assignee {
        q = q.bind(assignee.map(str::to_string));
    }
    let result = q.execute(exec).await?;
    Ok(result.rows_affected() > 0)
}

// -- AssetEventRepository --

/// The `INSERT INTO asset_events` statement, over any executor, so an event
/// appended inside a transaction is byte-for-byte the same row as one appended
/// on its own.
async fn append_event_on<'e, E>(exec: E, event: &NewAssetEvent) -> Result<i64>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let payload = event
        .payload
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| ChalkError::Serialization(format!("asset_events.payload: {e}")))?;
    let row = sqlx::query(
        "INSERT INTO asset_events (asset_id, actor, actor_kind, event_type, payload) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(&event.asset_id)
    .bind(&event.actor)
    .bind(event.actor_kind.as_str())
    .bind(event.event_type.as_str())
    .bind(payload)
    .fetch_one(exec)
    .await?;
    Ok(row.get("id"))
}

// -- jobs (migration 023) --

const JOB_COLUMNS: &str = "id, kind, status, payload, run_after, attempt, max_attempts, \
     started_at, finished_at, last_error, created_at, updated_at";

fn job_from_row(r: &sqlx::postgres::PgRow) -> Result<Job> {
    let payload: String = r.get("payload");
    Ok(Job {
        id: r.get("id"),
        kind: JobKind::parse(r.get::<String, _>("kind").as_str())?,
        status: JobStatus::parse(r.get::<String, _>("status").as_str())?,
        payload: serde_json::from_str(&payload)
            .map_err(|e| ChalkError::Serialization(format!("jobs.payload: {e}")))?,
        run_after: r.get("run_after"),
        attempt: r.get("attempt"),
        max_attempts: r.get("max_attempts"),
        started_at: r.get("started_at"),
        finished_at: r.get("finished_at"),
        last_error: r.get("last_error"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    })
}

fn job_where(filter: &JobFilter) -> PgWhere {
    let mut w = PgWhere::new();
    if let Some(v) = filter.kind {
        w.eq("kind", PgBind::Text(v.as_str().to_string()));
    }
    if let Some(v) = filter.status {
        w.eq("status", PgBind::Text(v.as_str().to_string()));
    }
    w
}

#[async_trait]
impl JobRepository for PostgresRepository {
    async fn enqueue(&self, job: &NewJob) -> Result<Job> {
        let id = uuid::Uuid::new_v4().to_string();
        let sql = format!(
            "INSERT INTO jobs (id, kind, status, payload, run_after, attempt, max_attempts) \
             VALUES ($1, $2, 'queued', $3, $4, 0, $5) RETURNING {JOB_COLUMNS}"
        );
        let row = super::dyn_query(&sql)
            .bind(&id)
            .bind(job.kind.as_str())
            .bind(job.payload.to_string())
            .bind(job.run_after)
            .bind(job.resolved_max_attempts())
            .fetch_one(&self.pool)
            .await?;
        job_from_row(&row)
    }

    async fn get_job(&self, id: &str) -> Result<Option<Job>> {
        let sql = format!("SELECT {JOB_COLUMNS} FROM jobs WHERE id = $1");
        let row = super::dyn_query(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(job_from_row).transpose()
    }

    async fn next_claimable(&self, now: DateTime<Utc>) -> Result<Option<Job>> {
        let sql = format!(
            "SELECT {JOB_COLUMNS} FROM jobs WHERE status = 'queued' \
             AND (run_after IS NULL OR run_after <= $1) \
             ORDER BY created_at ASC, id ASC LIMIT 1"
        );
        let row = super::dyn_query(&sql)
            .bind(now)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(job_from_row).transpose()
    }

    async fn claim(&self, id: &str, now: DateTime<Utc>) -> Result<bool> {
        // `run_after` re-checked: a stale selection must not bypass the retry
        // delay of a job re-queued since it was selected.
        let result = sqlx::query(
            "UPDATE jobs SET status = 'running', started_at = $1, attempt = attempt + 1, \
             updated_at = $1 WHERE id = $2 AND status = 'queued' \
             AND (run_after IS NULL OR run_after <= $1)",
        )
        .bind(now)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    async fn finish(&self, id: &str, status: JobStatus, error: Option<&str>) -> Result<bool> {
        if !status.is_settlement() {
            return Err(chalk_model::error::ChalkError::Sync(format!(
                "a running job cannot be finished as {}",
                status.as_str()
            )));
        }
        let now = Utc::now();
        let result = sqlx::query(
            "UPDATE jobs SET status = $1, finished_at = $2, last_error = $3, updated_at = $2 \
             WHERE id = $4 AND status = 'running'",
        )
        .bind(status.as_str())
        .bind(now)
        .bind(error)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    async fn requeue(
        &self,
        id: &str,
        run_after: Option<DateTime<Utc>>,
        error: &str,
    ) -> Result<bool> {
        // `attempt` is deliberately not reset: the budget is spent by claiming,
        // so a job that keeps failing runs out rather than looping forever.
        let result = sqlx::query(
            "UPDATE jobs SET status = 'queued', run_after = $1, last_error = $2, \
             started_at = NULL, updated_at = $3 WHERE id = $4 AND status = 'running'",
        )
        .bind(run_after)
        .bind(error)
        .bind(Utc::now())
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    async fn heartbeat(&self, id: &str, now: DateTime<Utc>) -> Result<bool> {
        let result =
            sqlx::query("UPDATE jobs SET updated_at = $1 WHERE id = $2 AND status = 'running'")
                .bind(now)
                .bind(id)
                .execute(&self.pool)
                .await?;
        Ok(result.rows_affected() == 1)
    }

    async fn fail_abandoned(&self, cutoff: DateTime<Utc>) -> Result<u64> {
        // The lease is `updated_at` (claim, then every heartbeat), not
        // `started_at`, which would sweep a live job that runs long.
        let result = sqlx::query(
            "UPDATE jobs SET status = 'failed', finished_at = $1, updated_at = $1, \
             last_error = 'abandoned (its worker stopped renewing the lease)' \
             WHERE status = 'running' AND updated_at < $2",
        )
        .bind(Utc::now())
        .bind(cutoff)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    async fn list_jobs(&self, filter: &JobFilter, page: PageRequest) -> Result<Page<Job>> {
        let w = job_where(filter);
        let where_sql = w.sql();

        let count_sql = format!("SELECT COUNT(*) AS n FROM jobs{where_sql}");
        let total: i64 = w
            .apply(super::dyn_query(&count_sql))
            .fetch_one(&self.pool)
            .await?
            .get("n");

        let limit_idx = w.next_idx();
        let sql = format!(
            "SELECT {JOB_COLUMNS} FROM jobs{where_sql} \
             ORDER BY created_at DESC, id DESC LIMIT ${limit_idx} OFFSET ${}",
            limit_idx + 1
        );
        let rows = w
            .apply(super::dyn_query(&sql))
            .bind(page.limit())
            .bind(page.offset())
            .fetch_all(&self.pool)
            .await?;

        let items = rows.iter().map(job_from_row).collect::<Result<Vec<_>>>()?;
        Ok(Page::new(items, total, page))
    }
}

#[async_trait]
impl AssetEventRepository for PostgresRepository {
    async fn append_event(&self, event: &NewAssetEvent) -> Result<i64> {
        append_event_on(&self.pool, event).await
    }

    async fn list_events(
        &self,
        filter: &AssetEventFilter,
        page: PageRequest,
    ) -> Result<Page<AssetEvent>> {
        let w = asset_event_where(filter);
        let where_sql = w.sql();

        let count_sql = format!("SELECT COUNT(*) AS n FROM asset_events{where_sql}");
        let total: i64 = w
            .apply(super::dyn_query(&count_sql))
            .fetch_one(&self.pool)
            .await?
            .get("n");

        let limit_idx = w.next_idx();
        let sql = format!(
            "SELECT id, asset_id, actor, actor_kind, event_type, payload, created_at \
             FROM asset_events{where_sql} ORDER BY created_at DESC, id DESC \
             LIMIT ${limit_idx} OFFSET ${}",
            limit_idx + 1
        );
        let rows = w
            .apply(super::dyn_query(&sql))
            .bind(page.limit())
            .bind(page.offset())
            .fetch_all(&self.pool)
            .await?;

        let items = rows
            .iter()
            .map(asset_event_from_row)
            .collect::<Result<Vec<_>>>()?;
        Ok(Page::new(items, total, page))
    }
}

// -- console users (migration 027) --

fn console_user_from_pg_row(r: &PgRow) -> ConsoleUser {
    ConsoleUser {
        id: r.get("id"),
        email: r.get("email"),
        display_name: r.get("display_name"),
        password_hash: r.get("password_hash"),
        // Fail closed on an unreadable value (it used to read as an active
        // technician): see `ConsoleRole::from_stored`.
        role: ConsoleRole::from_stored(&r.get::<String, _>("role")),
        status: ConsoleUserStatus::from_stored(&r.get::<String, _>("status")),
        totp_secret: r.get("totp_secret"),
        totp_confirmed: r.get("totp_confirmed"),
        totp_recovery: r.get("totp_recovery"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

#[async_trait]
impl ConsoleUserRepository for PostgresRepository {
    async fn create_console_user(&self, user: &ConsoleUser) -> Result<()> {
        sqlx::query(
            "INSERT INTO console_users \
             (id, email, display_name, password_hash, role, status) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&user.id)
        .bind(&user.email)
        .bind(&user.display_name)
        .bind(&user.password_hash)
        .bind(user.role.as_str())
        .bind(user.status.as_str())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_console_user_by_email(&self, email: &str) -> Result<Option<ConsoleUser>> {
        let row = sqlx::query(
            "SELECT id, email, display_name, password_hash, role, status, totp_secret, totp_confirmed, totp_recovery, created_at, updated_at \
             FROM console_users WHERE email = $1",
        )
        .bind(email)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| console_user_from_pg_row(&r)))
    }

    async fn get_console_user(&self, id: &str) -> Result<Option<ConsoleUser>> {
        let row = sqlx::query(
            "SELECT id, email, display_name, password_hash, role, status, totp_secret, totp_confirmed, totp_recovery, created_at, updated_at \
             FROM console_users WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| console_user_from_pg_row(&r)))
    }

    async fn list_console_users(&self) -> Result<Vec<ConsoleUser>> {
        let rows = sqlx::query(
            "SELECT id, email, display_name, password_hash, role, status, totp_secret, totp_confirmed, totp_recovery, created_at, updated_at \
             FROM console_users ORDER BY created_at DESC, email ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(console_user_from_pg_row).collect())
    }

    async fn update_console_user(&self, user: &ConsoleUser) -> Result<()> {
        sqlx::query(
            "UPDATE console_users SET display_name = $1, password_hash = $2, role = $3, \
             status = $4, updated_at = now() WHERE id = $5",
        )
        .bind(&user.display_name)
        .bind(&user.password_hash)
        .bind(user.role.as_str())
        .bind(user.status.as_str())
        .bind(&user.id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn count_console_users(&self) -> Result<i64> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM console_users")
            .fetch_one(&self.pool)
            .await?;
        Ok(row.get("n"))
    }

    async fn set_totp(&self, id: &str, secret: &str, recovery_json: &str) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE console_users SET totp_secret = $2, totp_confirmed = FALSE, \
             totp_recovery = $3, updated_at = NOW() WHERE id = $1",
        )
        .bind(id)
        .bind(secret)
        .bind(recovery_json)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn confirm_totp(&self, id: &str) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE console_users SET totp_confirmed = TRUE, updated_at = NOW() \
             WHERE id = $1 AND totp_secret IS NOT NULL",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn clear_totp(&self, id: &str) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE console_users SET totp_secret = NULL, totp_confirmed = FALSE, \
             totp_recovery = NULL, updated_at = NOW() WHERE id = $1",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn swap_totp_recovery(
        &self,
        id: &str,
        expected: &str,
        replacement: &str,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE console_users SET totp_recovery = $3, updated_at = NOW() \
             WHERE id = $1 AND totp_recovery = $2",
        )
        .bind(id)
        .bind(expected)
        .bind(replacement)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn claim_totp_step(&self, id: &str, step: i64) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE console_users SET totp_last_step = $2 \
             WHERE id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2)",
        )
        .bind(id)
        .bind(step)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn create_totp_challenge(
        &self,
        token: &str,
        console_user_id: &str,
        expires_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO totp_challenges (token, console_user_id, created_at, expires_at) \
             VALUES ($1, $2, NOW(), $3)",
        )
        .bind(token)
        .bind(console_user_id)
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn take_totp_challenge(&self, token: &str) -> Result<Option<String>> {
        let row = sqlx::query(
            "DELETE FROM totp_challenges WHERE token = $1 \
             RETURNING console_user_id, expires_at",
        )
        .bind(token)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.and_then(|r| {
            let expires: chrono::DateTime<chrono::Utc> = r.get("expires_at");
            (expires > chrono::Utc::now()).then(|| r.get("console_user_id"))
        }))
    }
}

// -- canned responses (migration 030) --

fn canned_response_from_pg_row(r: &PgRow) -> CannedResponse {
    CannedResponse {
        id: r.get("id"),
        title: r.get("title"),
        body: r.get("body"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

#[async_trait]
impl CannedResponseRepository for PostgresRepository {
    async fn create_canned_response(&self, response: &CannedResponse) -> Result<()> {
        sqlx::query(
            "INSERT INTO canned_responses (id, title, body, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&response.id)
        .bind(&response.title)
        .bind(&response.body)
        .bind(response.created_at)
        .bind(response.updated_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_canned_responses(&self) -> Result<Vec<CannedResponse>> {
        let rows = sqlx::query(
            "SELECT id, title, body, created_at, updated_at FROM canned_responses \
             ORDER BY created_at DESC, id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(canned_response_from_pg_row).collect())
    }

    async fn get_canned_response(&self, id: &str) -> Result<Option<CannedResponse>> {
        let row = sqlx::query(
            "SELECT id, title, body, created_at, updated_at FROM canned_responses WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| canned_response_from_pg_row(&r)))
    }

    async fn delete_canned_response(&self, id: &str) -> Result<()> {
        sqlx::query("DELETE FROM canned_responses WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

// -- charges (migration 028) --

fn charge_from_pg_row(r: &PgRow) -> Charge {
    Charge {
        id: r.get("id"),
        asset_id: r.get("asset_id"),
        user_sourced_id: r.get("user_sourced_id"),
        ticket_id: r.get("ticket_id"),
        kind: r
            .get::<String, _>("kind")
            .parse()
            .unwrap_or(ChargeKind::Other),
        amount_cents: r.get("amount_cents"),
        status: r
            .get::<String, _>("status")
            .parse()
            .unwrap_or(ChargeStatus::Assessed),
        insurance_applied: r.get("insurance_applied"),
        reason: r.get("reason"),
        actor: r.get("actor"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

const PG_CHARGE_COLUMNS: &str = "id, asset_id, user_sourced_id, ticket_id, kind, amount_cents, \
     status, insurance_applied, reason, actor, created_at, updated_at";

#[async_trait]
impl ChargeRepository for PostgresRepository {
    async fn create_charge(&self, charge: &NewCharge) -> Result<String> {
        let id = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO charges \
             (id, asset_id, user_sourced_id, ticket_id, kind, amount_cents, status, \
              insurance_applied, reason, actor) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(&id)
        .bind(&charge.asset_id)
        .bind(&charge.user_sourced_id)
        .bind(&charge.ticket_id)
        .bind(charge.kind.as_str())
        .bind(charge.amount_cents)
        .bind(charge.status.as_str())
        .bind(charge.insurance_applied)
        .bind(&charge.reason)
        .bind(&charge.actor)
        .execute(&self.pool)
        .await?;
        Ok(id)
    }

    async fn get_charge(&self, id: &str) -> Result<Option<Charge>> {
        let row = super::dyn_query(&format!(
            "SELECT {PG_CHARGE_COLUMNS} FROM charges WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| charge_from_pg_row(&r)))
    }

    async fn list_charges_for_user(&self, user_sourced_id: &str) -> Result<Vec<Charge>> {
        let rows = super::dyn_query(&format!(
            "SELECT {PG_CHARGE_COLUMNS} FROM charges WHERE user_sourced_id = $1 \
             ORDER BY created_at DESC, id ASC"
        ))
        .bind(user_sourced_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(charge_from_pg_row).collect())
    }

    async fn list_charges_for_asset(&self, asset_id: &str) -> Result<Vec<Charge>> {
        let rows = super::dyn_query(&format!(
            "SELECT {PG_CHARGE_COLUMNS} FROM charges WHERE asset_id = $1 \
             ORDER BY created_at DESC, id ASC"
        ))
        .bind(asset_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(charge_from_pg_row).collect())
    }

    async fn update_charge_status(
        &self,
        id: &str,
        status: ChargeStatus,
        insurance_applied: bool,
    ) -> Result<bool> {
        // Compare-and-set: only an outstanding charge changes disposition.
        if !ChargeStatus::Assessed.can_transition_to(status) {
            return Ok(false);
        }
        let result = sqlx::query(
            "UPDATE charges SET status = $1, insurance_applied = $2, updated_at = now() \
             WHERE id = $3 AND status = $4",
        )
        .bind(status.as_str())
        .bind(insurance_applied)
        .bind(id)
        .bind(ChargeStatus::Assessed.as_str())
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }
}

// -- GoogleDeviceSyncRepository --

#[async_trait]
impl GoogleDeviceSyncRepository for PostgresRepository {
    async fn get_cursor(&self, resource: DeviceSyncResource) -> Result<Option<DeviceSyncCursor>> {
        let row = sqlx::query(
            "SELECT resource_type, page_token, last_full_sync_at, last_delta_at, status, \
             error_message, updated_at FROM google_device_sync_cursors WHERE resource_type = $1",
        )
        .bind(resource.as_str())
        .fetch_optional(&self.pool)
        .await?;

        match row {
            None => Ok(None),
            Some(r) => Ok(Some(DeviceSyncCursor {
                resource: DeviceSyncResource::parse(r.get("resource_type"))?,
                page_token: r.get("page_token"),
                last_full_sync_at: r.get("last_full_sync_at"),
                last_delta_at: r.get("last_delta_at"),
                status: DeviceSyncCursorStatus::parse(r.get("status"))?,
                error_message: r.get("error_message"),
                updated_at: r.get("updated_at"),
            })),
        }
    }

    async fn upsert_cursor(&self, cursor: &DeviceSyncCursor) -> Result<()> {
        sqlx::query(
            "INSERT INTO google_device_sync_cursors (resource_type, page_token, \
             last_full_sync_at, last_delta_at, status, error_message, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (resource_type) DO UPDATE SET \
               page_token = EXCLUDED.page_token, \
               last_full_sync_at = GREATEST(google_device_sync_cursors.last_full_sync_at, \
                 EXCLUDED.last_full_sync_at), \
               last_delta_at = GREATEST(google_device_sync_cursors.last_delta_at, \
                 EXCLUDED.last_delta_at), \
               status = EXCLUDED.status, \
               error_message = EXCLUDED.error_message, \
               updated_at = EXCLUDED.updated_at",
        )
        .bind(cursor.resource.as_str())
        .bind(&cursor.page_token)
        .bind(cursor.last_full_sync_at)
        .bind(cursor.last_delta_at)
        .bind(cursor.status.as_str())
        .bind(&cursor.error_message)
        .bind(cursor.updated_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn start_run(&self, mode: DeviceSyncMode, dry_run: bool) -> Result<DeviceSyncRun> {
        let started_at = Utc::now();
        let row = sqlx::query(
            "INSERT INTO google_device_sync_runs (started_at, status, mode, dry_run) \
             VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(started_at)
        .bind(DeviceSyncRunStatus::Running.as_str())
        .bind(mode.as_str())
        .bind(dry_run)
        .fetch_one(&self.pool)
        .await?;

        Ok(DeviceSyncRun {
            id: row.get("id"),
            started_at,
            completed_at: None,
            status: DeviceSyncRunStatus::Running,
            mode,
            counters: DeviceSyncCounters::default(),
            dry_run,
            error_message: None,
        })
    }

    /// Under a table lock that excludes other claimers (but not readers):
    /// abandon stale `running` rows, then insert a `running` row only if no
    /// row is running. Two claimers serialise on the lock, so at most one
    /// inserts.
    async fn claim_run(
        &self,
        mode: DeviceSyncMode,
        dry_run: bool,
        stale_before: DateTime<Utc>,
    ) -> Result<Option<DeviceSyncRun>> {
        let started_at = Utc::now();
        let mut tx = self.pool.begin().await?;
        sqlx::query("LOCK TABLE google_device_sync_runs IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE google_device_sync_runs SET status = 'failed', completed_at = $1, \
             error_message = $2 WHERE status = 'running' AND started_at < $3",
        )
        .bind(started_at)
        .bind(chalk_model::models::ad_sync::ABANDONED_RUN_DETAILS)
        .bind(stale_before)
        .execute(&mut *tx)
        .await?;
        let row = sqlx::query(
            "INSERT INTO google_device_sync_runs (started_at, status, mode, dry_run) \
             SELECT $1, 'running', $2, $3 \
             WHERE NOT EXISTS (SELECT 1 FROM google_device_sync_runs WHERE status = 'running') \
             RETURNING id",
        )
        .bind(started_at)
        .bind(mode.as_str())
        .bind(dry_run)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row.map(|row| DeviceSyncRun {
            id: row.get("id"),
            started_at,
            completed_at: None,
            status: DeviceSyncRunStatus::Running,
            mode,
            counters: DeviceSyncCounters::default(),
            dry_run,
            error_message: None,
        }))
    }

    async fn update_run_counters(&self, id: i64, counters: &DeviceSyncCounters) -> Result<()> {
        // Every counter is BIGINT and every bind is `i64`. Narrowing to `i32`
        // here (as `update_google_sync_run` above does) truncates silently
        // above 2^31 — a 3-billion-device tenant is not the point, an
        // accumulating `api_calls` counter is.
        sqlx::query(
            "UPDATE google_device_sync_runs SET devices_seen = $1, devices_created = $2, \
             devices_updated = $3, devices_matched = $4, devices_unmatched = $5, \
             api_calls = $6, throttle_events = $7 WHERE id = $8",
        )
        .bind(counters.devices_seen)
        .bind(counters.devices_created)
        .bind(counters.devices_updated)
        .bind(counters.devices_matched)
        .bind(counters.devices_unmatched)
        .bind(counters.api_calls)
        .bind(counters.throttle_events)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn finish_run(
        &self,
        id: i64,
        status: DeviceSyncRunStatus,
        counters: &DeviceSyncCounters,
        error_message: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE google_device_sync_runs SET status = $1, completed_at = $2, \
             devices_seen = $3, devices_created = $4, devices_updated = $5, \
             devices_matched = $6, devices_unmatched = $7, api_calls = $8, \
             throttle_events = $9, error_message = $10 WHERE id = $11 AND status = 'running'",
        )
        .bind(status.as_str())
        .bind(Utc::now())
        .bind(counters.devices_seen)
        .bind(counters.devices_created)
        .bind(counters.devices_updated)
        .bind(counters.devices_matched)
        .bind(counters.devices_unmatched)
        .bind(counters.api_calls)
        .bind(counters.throttle_events)
        .bind(error_message)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_run(&self, id: i64) -> Result<Option<DeviceSyncRun>> {
        let sql = format!("SELECT {RUN_COLUMNS} FROM google_device_sync_runs WHERE id = $1");
        let row = super::dyn_query(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(device_run_from_row).transpose()
    }

    async fn latest_run(&self) -> Result<Option<DeviceSyncRun>> {
        let sql =
            format!("SELECT {RUN_COLUMNS} FROM google_device_sync_runs ORDER BY id DESC LIMIT 1");
        let row = super::dyn_query(&sql).fetch_optional(&self.pool).await?;
        row.as_ref().map(device_run_from_row).transpose()
    }

    async fn list_runs(&self, page: PageRequest) -> Result<Page<DeviceSyncRun>> {
        let total: i64 = sqlx::query("SELECT COUNT(*) AS n FROM google_device_sync_runs")
            .fetch_one(&self.pool)
            .await?
            .get("n");

        let sql = format!(
            "SELECT {RUN_COLUMNS} FROM google_device_sync_runs ORDER BY id DESC LIMIT $1 OFFSET $2"
        );
        let rows = super::dyn_query(&sql)
            .bind(page.limit())
            .bind(page.offset())
            .fetch_all(&self.pool)
            .await?;

        let items = rows
            .iter()
            .map(device_run_from_row)
            .collect::<Result<Vec<_>>>()?;
        Ok(Page::new(items, total, page))
    }
}

// -- ChangeSetRepository --

#[async_trait]
impl ChangeSetRepository for PostgresRepository {
    async fn create_change_set(&self, set: &ChangeSet, items: &[NewChangeSetItem]) -> Result<()> {
        let summary = serde_json::to_string(&set.summary)
            .map_err(|e| ChalkError::Serialization(format!("change_sets.summary: {e}")))?;

        // One transaction: a change set whose item list landed only partially
        // would under-apply on commit with nothing to indicate it.
        let mut tx = self.pool.begin().await?;

        sqlx::query(
            "INSERT INTO change_sets (id, kind, status, created_by, plan_hash, \
             expected_item_count, summary, created_at, committed_at, claimed_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(&set.id)
        .bind(set.kind.as_str())
        .bind(set.status.as_str())
        .bind(&set.created_by)
        .bind(&set.plan_hash)
        .bind(set.expected_item_count)
        .bind(summary)
        .bind(set.created_at)
        .bind(set.committed_at)
        .bind(set.claimed_at)
        .execute(&mut *tx)
        .await?;

        for item in items {
            sqlx::query(
                "INSERT INTO change_set_items (change_set_id, asset_id, target_ref, \
                 google_device_id, op, field, old_value, new_value, remote_target, status) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(&set.id)
            .bind(&item.asset_id)
            .bind(&item.target_ref)
            .bind(&item.google_device_id)
            .bind(item.op.as_str())
            .bind(&item.field)
            .bind(&item.old_value)
            .bind(&item.new_value)
            .bind(item.remote_target.as_str())
            .bind(ChangeSetItemStatus::Pending.as_str())
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    async fn get_change_set(&self, id: &str) -> Result<Option<ChangeSet>> {
        let sql = format!("SELECT {CHANGE_SET_COLUMNS} FROM change_sets WHERE id = $1");
        let row = super::dyn_query(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(change_set_from_row).transpose()
    }

    async fn list_change_sets(
        &self,
        filter: &ChangeSetFilter,
        page: PageRequest,
    ) -> Result<Page<ChangeSet>> {
        let w = change_set_where(filter);
        let where_sql = w.sql();

        let count_sql = format!("SELECT COUNT(*) AS n FROM change_sets{where_sql}");
        let total: i64 = w
            .apply(super::dyn_query(&count_sql))
            .fetch_one(&self.pool)
            .await?
            .get("n");

        let limit_idx = w.next_idx();
        let sql = format!(
            "SELECT {CHANGE_SET_COLUMNS} FROM change_sets{where_sql} \
             ORDER BY created_at DESC, id DESC LIMIT ${limit_idx} OFFSET ${}",
            limit_idx + 1
        );
        let rows = w
            .apply(super::dyn_query(&sql))
            .bind(page.limit())
            .bind(page.offset())
            .fetch_all(&self.pool)
            .await?;

        let items = rows
            .iter()
            .map(change_set_from_row)
            .collect::<Result<Vec<_>>>()?;
        Ok(Page::new(items, total, page))
    }

    async fn list_items(
        &self,
        change_set_id: &str,
        status: Option<ChangeSetItemStatus>,
        page: PageRequest,
    ) -> Result<Page<ChangeSetItem>> {
        let mut w = PgWhere::new();
        w.eq("change_set_id", PgBind::Text(change_set_id.to_string()));
        if let Some(s) = status {
            w.eq("status", PgBind::Text(s.as_str().to_string()));
        }
        let where_sql = w.sql();

        let count_sql = format!("SELECT COUNT(*) AS n FROM change_set_items{where_sql}");
        let total: i64 = w
            .apply(super::dyn_query(&count_sql))
            .fetch_one(&self.pool)
            .await?
            .get("n");

        let limit_idx = w.next_idx();
        let sql = format!(
            "SELECT {CHANGE_SET_ITEM_COLUMNS} FROM change_set_items{where_sql} \
             ORDER BY id ASC LIMIT ${limit_idx} OFFSET ${}",
            limit_idx + 1
        );
        let rows = w
            .apply(super::dyn_query(&sql))
            .bind(page.limit())
            .bind(page.offset())
            .fetch_all(&self.pool)
            .await?;

        let items = rows
            .iter()
            .map(change_set_item_from_row)
            .collect::<Result<Vec<_>>>()?;
        Ok(Page::new(items, total, page))
    }

    async fn item_status_counts(&self, change_set_id: &str) -> Result<ChangeSetProgress> {
        let rows = sqlx::query(
            "SELECT status, COUNT(*) AS n FROM change_set_items WHERE change_set_id = $1 \
             GROUP BY status",
        )
        .bind(change_set_id)
        .fetch_all(&self.pool)
        .await?;

        let mut progress = ChangeSetProgress::default();
        for r in &rows {
            let status = ChangeSetItemStatus::parse(r.get("status"))?;
            let n: i64 = r.get("n");
            match status {
                ChangeSetItemStatus::Pending => progress.pending += n,
                ChangeSetItemStatus::Applied => progress.applied += n,
                ChangeSetItemStatus::Failed => progress.failed += n,
                ChangeSetItemStatus::Indeterminate => progress.indeterminate += n,
                ChangeSetItemStatus::Skipped => progress.skipped += n,
            }
        }
        Ok(progress)
    }

    async fn claim_for_commit(
        &self,
        id: &str,
        plan_hash: &str,
        expected_item_count: i64,
    ) -> Result<CommitClaim> {
        let mut tx = self.pool.begin().await?;

        // FOR UPDATE serializes concurrent claimers on this row, so the
        // read-compare-update below is atomic with respect to another commit.
        let row = sqlx::query(
            "SELECT status, plan_hash, expected_item_count FROM change_sets \
             WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            return Ok(CommitClaim::NotFound);
        };

        let status = ChangeSetStatus::parse(row.get("status"))?;
        if status != ChangeSetStatus::Planned {
            return Ok(CommitClaim::NotPlanned { status });
        }

        let stored_hash: String = row.get("plan_hash");
        let stored_count: i64 = row.get("expected_item_count");

        let live_count: i64 =
            sqlx::query("SELECT COUNT(*) AS n FROM change_set_items WHERE change_set_id = $1")
                .bind(id)
                .fetch_one(&mut *tx)
                .await?
                .get("n");

        if stored_hash != plan_hash
            || stored_count != expected_item_count
            || live_count != expected_item_count
        {
            return Ok(CommitClaim::Stale {
                expected_plan_hash: plan_hash.to_string(),
                actual_plan_hash: stored_hash,
                expected_item_count,
                actual_item_count: live_count,
            });
        }

        // claimed_at is what the interrupted-commit window runs from.
        let result = sqlx::query(
            "UPDATE change_sets SET status = 'committing', claimed_at = $2 \
             WHERE id = $1 AND status = 'planned'",
        )
        .bind(id)
        .bind(Utc::now())
        .execute(&mut *tx)
        .await?;

        if result.rows_affected() != 1 {
            return Ok(CommitClaim::NotPlanned { status });
        }

        tx.commit().await?;
        Ok(CommitClaim::Claimed)
    }

    async fn mark_item_applied(
        &self,
        item_id: i64,
        asset_patch: Option<&AssetPatch>,
        event: &NewAssetEvent,
    ) -> Result<()> {
        let payload = event
            .payload
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| ChalkError::Serialization(format!("asset_events.payload: {e}")))?;

        // THE ATOM (ARCHITECTURE 6.3). All four statements run on the same
        // `tx`; no other trait method is called, because a second `Arc<dyn>`
        // would be a second connection and therefore a second transaction.
        // Any error returns early, `tx` drops unfinished, and Postgres rolls
        // the whole thing back.
        let mut tx = self.pool.begin().await?;

        // (a) the item's asset id, and what its preview showed.
        let row = sqlx::query(
            "SELECT asset_id, field, old_value, remote_target, op \
             FROM change_set_items WHERE id = $1",
        )
        .bind(item_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(ChalkError::Database(sqlx::Error::RowNotFound));
        };
        let asset_id: Option<String> = row.get("asset_id");

        // (a2) compare-and-set: a local item writes only over the value its
        // preview showed. FOR UPDATE holds the asset row until the write.
        // Google items are not checked: Google already applied them.
        let local = row.get::<String, _>("remote_target") == RemoteTarget::Local.as_str()
            && row.get::<String, _>("op") != ChangeSetOp::Create.as_str();
        let column = chalk_model::models::change_set::drift_checked_column(
            row.get::<Option<String>, _>("field").as_deref(),
        );
        if let (true, Some(_), Some(column), Some(asset_id)) =
            (local, asset_patch, column, asset_id.as_deref())
        {
            // `column` comes from DRIFT_CHECKED_COLUMNS, never from the row.
            let current: Option<String> = super::dyn_query(&format!(
                "SELECT {column}::text AS v FROM assets WHERE id = $1 FOR UPDATE"
            ))
            .bind(asset_id)
            .fetch_optional(&mut *tx)
            .await?
            .and_then(|r| r.get("v"));
            let previewed: Option<String> = row.get("old_value");
            if let Some(reason) = chalk_model::models::change_set::drift_reason(
                column,
                previewed.as_deref(),
                current.as_deref(),
            ) {
                // Returning drops `tx`: Postgres rolls back, nothing written.
                return Err(ChalkError::Validation(reason));
            }
        }

        // (b) the asset write, when there is one.
        if let (Some(patch), Some(asset_id)) = (asset_patch, asset_id.as_deref()) {
            let changes = patch.changes();
            if !changes.is_empty() {
                let mut sets: Vec<String> = changes
                    .iter()
                    .enumerate()
                    .map(|(i, (col, _))| format!("{col} = ${}", i + 1))
                    .collect();
                let updated_idx = changes.len() + 1;
                sets.push(format!("updated_at = ${updated_idx}"));
                let sql = format!(
                    "UPDATE assets SET {} WHERE id = ${}",
                    sets.join(", "),
                    updated_idx + 1
                );
                let mut q = super::dyn_query(&sql);
                for (col, value) in &changes {
                    q = bind_patch_value(q, col, value);
                }
                q.bind(Utc::now()).bind(asset_id).execute(&mut *tx).await?;
            }
        }

        // (c) the audit event.
        sqlx::query(
            "INSERT INTO asset_events (asset_id, actor, actor_kind, event_type, payload) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&event.asset_id)
        .bind(&event.actor)
        .bind(event.actor_kind.as_str())
        .bind(event.event_type.as_str())
        .bind(payload)
        .execute(&mut *tx)
        .await?;

        // (d) the item outcome.
        sqlx::query(
            "UPDATE change_set_items SET status = 'applied', applied_at = $1, error = NULL \
             WHERE id = $2",
        )
        .bind(Utc::now())
        .bind(item_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    async fn mark_item_created(
        &self,
        item_id: i64,
        asset: &Asset,
        event: &NewAssetEvent,
    ) -> Result<()> {
        let payload = event
            .payload
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| ChalkError::Serialization(format!("asset_events.payload: {e}")))?;

        // The same atom as `mark_item_applied`, with an INSERT where the UPDATE
        // is, and the item pointed at the asset it just created.
        let mut tx = self.pool.begin().await?;

        let sql = format!(
            "INSERT INTO assets ({ASSET_COLUMNS}) VALUES ({})",
            placeholders(30)
        );
        bind_asset(super::dyn_query(&sql), asset)
            .execute(&mut *tx)
            .await?;

        sqlx::query(
            "INSERT INTO asset_events (asset_id, actor, actor_kind, event_type, payload) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&event.asset_id)
        .bind(&event.actor)
        .bind(event.actor_kind.as_str())
        .bind(event.event_type.as_str())
        .bind(payload)
        .execute(&mut *tx)
        .await?;

        let updated = sqlx::query(
            "UPDATE change_set_items SET status = 'applied', applied_at = $1, error = NULL, \
             asset_id = $2 WHERE id = $3",
        )
        .bind(Utc::now())
        .bind(&asset.id)
        .bind(item_id)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(ChalkError::Database(sqlx::Error::RowNotFound));
        }

        tx.commit().await?;
        Ok(())
    }

    async fn mark_item_outcome(
        &self,
        item_id: i64,
        status: ChangeSetItemStatus,
        error: Option<&str>,
    ) -> Result<()> {
        if status == ChangeSetItemStatus::Applied {
            return Err(ChalkError::Sync(
                "mark_item_outcome cannot set 'applied' — use mark_item_applied so the asset \
                 write and the audit event cannot be skipped"
                    .to_string(),
            ));
        }

        // `applied_at = NULL` as SQLite does: a non-applied outcome must not
        // keep the timestamp of an application that is no longer true.
        sqlx::query(
            "UPDATE change_set_items SET status = $1, error = $2, applied_at = NULL WHERE id = $3",
        )
        .bind(status.as_str())
        .bind(error)
        .bind(item_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn finish_commit(&self, id: &str) -> Result<()> {
        let op = "finish_commit";
        let sql = format!(
            "UPDATE change_sets SET status = $1, committed_at = $2 WHERE id = $3 AND {}",
            change_set_move_guard(op, "$4")
        );
        let result = super::dyn_query(&sql)
            .bind(change_set_move_target(op).as_str())
            .bind(Utc::now())
            .bind(id)
            .execute(&self.pool)
            .await?;
        if result.rows_affected() != 1 {
            return Err(ChalkError::Sync(format!(
                "change set {id} is not committing; refusing to mark it committed"
            )));
        }
        Ok(())
    }

    async fn discard_change_set(&self, id: &str) -> Result<bool> {
        let op = "discard_change_set";
        // Only a set no commit ever claimed: a re-armed set is planned again
        // but may have partly landed (see the SQLite driver).
        let sql = format!(
            "UPDATE change_sets SET status = $1 WHERE id = $2 AND claimed_at IS NULL AND {}",
            change_set_move_guard(op, "$3")
        );
        let result = super::dyn_query(&sql)
            .bind(change_set_move_target(op).as_str())
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() == 1)
    }

    async fn exclude_item(&self, change_set_id: &str, item_id: i64) -> Result<bool> {
        // FOR SHARE on the set row: a concurrent claim (which updates that
        // row) waits for this statement, so an item is never struck out of a
        // set that has already started committing.
        let result = sqlx::query(
            "UPDATE change_set_items SET status = 'skipped', error = NULL, applied_at = NULL \
             WHERE id = $1 AND change_set_id = $2 AND status = 'pending' \
             AND EXISTS (SELECT 1 FROM change_sets WHERE id = $2 AND status = 'planned' \
             FOR SHARE)",
        )
        .bind(item_id)
        .bind(change_set_id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    async fn rearm_failed_items(&self, change_set_id: &str) -> Result<i64> {
        // Status first, conditionally — the write takes the row lock, and
        // when it does not land nothing else is touched. See the SQLite
        // driver and `CHANGE_SET_MOVES`.
        let op = "rearm_failed_items";
        let mut tx = self.pool.begin().await?;
        let sql = format!(
            "UPDATE change_sets SET status = $1 WHERE id = $2 AND {}",
            change_set_move_guard(op, "$3")
        );
        let moved = super::dyn_query(&sql)
            .bind(change_set_move_target(op).as_str())
            .bind(change_set_id)
            .bind(change_set_interrupted_cutoff(Utc::now()))
            .execute(&mut *tx)
            .await?;
        if moved.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(0);
        }

        let result = sqlx::query(
            "UPDATE change_set_items SET status = 'pending', error = NULL, applied_at = NULL \
             WHERE change_set_id = $1 AND status IN ('pending', 'failed', 'indeterminate')",
        )
        .bind(change_set_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(result.rows_affected() as i64)
    }
}

// ---------------------------------------------------------------------------
// Tickets (WS-4)
// ---------------------------------------------------------------------------

const TICKET_COLUMNS: &str = "id, number, requester_user_sourced_id, requester_email, asset_id, \
     school_org_sourced_id, assignee_user_sourced_id, status, priority, category, subject, body, \
     source, email_message_id, sla_due_at, first_response_at, resolved_at, closed_at, created_at, \
     updated_at, assignee_console_user_id, resolution_due_at";

fn ticket_from_row(r: &sqlx::postgres::PgRow) -> Result<Ticket> {
    Ok(Ticket {
        id: r.get("id"),
        number: r.get("number"),
        requester_user_sourced_id: r.get("requester_user_sourced_id"),
        requester_email: r.get("requester_email"),
        asset_id: r.get("asset_id"),
        school_org_sourced_id: r.get("school_org_sourced_id"),
        assignee_user_sourced_id: r.get("assignee_user_sourced_id"),
        assignee_console_user_id: r.get("assignee_console_user_id"),
        resolution_due_at: r.get("resolution_due_at"),
        status: TicketStatus::parse(&r.get::<String, _>("status"))?,
        priority: TicketPriority::parse(&r.get::<String, _>("priority"))?,
        category: r.get("category"),
        subject: r.get("subject"),
        body: r.get("body"),
        source: TicketSource::parse(&r.get::<String, _>("source"))?,
        email_message_id: r.get("email_message_id"),
        sla_due_at: r.get("sla_due_at"),
        first_response_at: r.get("first_response_at"),
        resolved_at: r.get("resolved_at"),
        closed_at: r.get("closed_at"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    })
}

fn ticket_comment_from_row(r: &sqlx::postgres::PgRow) -> Result<TicketComment> {
    Ok(TicketComment {
        id: r.get("id"),
        ticket_id: r.get("ticket_id"),
        author_user_sourced_id: r.get("author_user_sourced_id"),
        author_email: r.get("author_email"),
        body: r.get("body"),
        is_internal: r.get("is_internal"),
        source: TicketSource::parse(&r.get::<String, _>("source"))?,
        email_message_id: r.get("email_message_id"),
        created_at: r.get("created_at"),
    })
}

fn ticket_where(filter: &TicketFilter, scope: &TicketScope) -> PgWhere {
    let mut w = PgWhere::new();

    if let Some(v) = filter.status {
        w.eq("status", PgBind::Text(v.as_str().to_string()));
    }
    if let Some(v) = filter.priority {
        w.eq("priority", PgBind::Text(v.as_str().to_string()));
    }
    if let Some(v) = &filter.assignee_user_sourced_id {
        w.eq("assignee_user_sourced_id", PgBind::Text(v.clone()));
    }
    if let Some(v) = &filter.assignee_console_user_id {
        w.eq("assignee_console_user_id", PgBind::Text(v.clone()));
    }
    if let Some(v) = &filter.requester_user_sourced_id {
        w.eq("requester_user_sourced_id", PgBind::Text(v.clone()));
    }
    if let Some(who) = &filter.requested_by {
        // Either identity, matching `RequesterMatch::matches` row for row.
        let n = w.next_idx();
        match who.email_lowercase() {
            Some(email) => w.raw(
                format!(
                    "(requester_user_sourced_id = ${n} OR LOWER(TRIM(requester_email)) = ${})",
                    n + 1
                ),
                vec![
                    PgBind::Text(who.user_sourced_id.clone()),
                    PgBind::Text(email),
                ],
            ),
            None => w.raw(
                format!("requester_user_sourced_id = ${n}"),
                vec![PgBind::Text(who.user_sourced_id.clone())],
            ),
        }
    }
    if let Some(v) = &filter.school_org_sourced_id {
        w.eq("school_org_sourced_id", PgBind::Text(v.clone()));
    }
    if let Some(schools) = scope.schools() {
        if schools.is_empty() {
            // A grant that named no schools granted nothing. Without this the
            // clause would vanish and the narrowest scope would become the
            // widest.
            w.raw("1 = 0".to_string(), Vec::new());
        } else {
            let start = w.next_idx();
            let placeholders: Vec<String> = (0..schools.len())
                .map(|i| format!("${}", start + i))
                .collect();
            w.raw(
                format!("school_org_sourced_id IN ({})", placeholders.join(", ")),
                schools.iter().map(|v| PgBind::Text(v.clone())).collect(),
            );
        }
    }
    if let Some(v) = &filter.asset_id {
        w.eq("asset_id", PgBind::Text(v.clone()));
    }
    if let Some(tag) = &filter.tag {
        let n = w.next_idx();
        w.raw(
            format!(
                "EXISTS (SELECT 1 FROM ticket_tags tt \
                 WHERE tt.ticket_id = tickets.id AND tt.tag = ${n})"
            ),
            vec![PgBind::Text(tag.trim().to_lowercase())],
        );
    }
    // "Unassigned" means no technician (console_user) has claimed it.
    match filter.unassigned {
        Some(true) => w.raw("assignee_console_user_id IS NULL".to_string(), Vec::new()),
        Some(false) => w.raw(
            "assignee_console_user_id IS NOT NULL".to_string(),
            Vec::new(),
        ),
        None => {}
    }
    if filter.breached_only {
        let n = w.next_idx();
        w.raw(
            format!(
                "(sla_due_at IS NOT NULL AND sla_due_at < ${n} AND {})",
                TicketStatus::clock_running_sql_in()
            ),
            vec![PgBind::Timestamp(Utc::now())],
        );
    }
    if let Some(q) = &filter.search {
        let like = format!("%{}%", escape_like(&q.to_lowercase()));
        let a = w.next_idx();
        w.raw(
            format!(
                "(LOWER(subject) LIKE ${a} ESCAPE '\\' OR LOWER(body) LIKE ${} ESCAPE '\\')",
                a + 1
            ),
            vec![PgBind::Text(like.clone()), PgBind::Text(like)],
        );
    }
    w
}

#[async_trait]
impl TicketRepository for PostgresRepository {
    async fn create_ticket(&self, ticket: &Ticket) -> Result<Ticket> {
        // The number is allocated inside the insert transaction, as on SQLite.
        // `UPDATE ... RETURNING` takes the row lock, so concurrent inserts
        // serialize on the counter rather than racing for a number.
        let mut tx = self.pool.begin().await?;
        let number: i64 = sqlx::query(
            "UPDATE ticket_counters SET next_number = next_number + 1 \
             WHERE id = TRUE RETURNING next_number - 1",
        )
        .fetch_one(&mut *tx)
        .await?
        .get(0);

        let sql = format!(
            "INSERT INTO tickets ({TICKET_COLUMNS}) VALUES \
             ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, \
             $19, $20, $21, $22)"
        );
        super::dyn_query(&sql)
            .bind(&ticket.id)
            .bind(number)
            .bind(&ticket.requester_user_sourced_id)
            .bind(&ticket.requester_email)
            .bind(&ticket.asset_id)
            .bind(&ticket.school_org_sourced_id)
            .bind(&ticket.assignee_user_sourced_id)
            .bind(ticket.status.as_str())
            .bind(ticket.priority.as_str())
            .bind(&ticket.category)
            .bind(&ticket.subject)
            .bind(&ticket.body)
            .bind(ticket.source.as_str())
            .bind(&ticket.email_message_id)
            .bind(ticket.sla_due_at)
            .bind(ticket.first_response_at)
            .bind(ticket.resolved_at)
            .bind(ticket.closed_at)
            .bind(ticket.created_at)
            .bind(ticket.updated_at)
            .bind(&ticket.assignee_console_user_id)
            .bind(ticket.resolution_due_at)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(Ticket {
            number,
            ..ticket.clone()
        })
    }

    async fn get_ticket(&self, id: &str) -> Result<Option<Ticket>> {
        let sql = format!("SELECT {TICKET_COLUMNS} FROM tickets WHERE id = $1");
        let row = super::dyn_query(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(ticket_from_row).transpose()
    }

    async fn get_ticket_by_number(&self, number: i64) -> Result<Option<Ticket>> {
        let sql = format!("SELECT {TICKET_COLUMNS} FROM tickets WHERE number = $1");
        let row = super::dyn_query(&sql)
            .bind(number)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(ticket_from_row).transpose()
    }

    async fn get_ticket_by_message_id(&self, message_id: &str) -> Result<Option<Ticket>> {
        let sql = format!("SELECT {TICKET_COLUMNS} FROM tickets WHERE email_message_id = $1");
        let row = super::dyn_query(&sql)
            .bind(message_id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(ticket_from_row).transpose()
    }

    async fn list_tickets(
        &self,
        filter: &TicketFilter,
        scope: &TicketScope,
        page: PageRequest,
    ) -> Result<Page<Ticket>> {
        let w = ticket_where(filter, scope);
        let where_sql = w.sql();
        let total: i64 = w
            .apply(super::dyn_query(&format!(
                "SELECT COUNT(*) AS n FROM tickets{where_sql}"
            )))
            .fetch_one(&self.pool)
            .await?
            .get("n");

        let limit_idx = w.next_idx();
        let sql = format!(
            "SELECT {TICKET_COLUMNS} FROM tickets{where_sql} {} LIMIT ${} OFFSET ${}",
            filter.order_by_sql(""),
            limit_idx,
            limit_idx + 1
        );
        let rows = w
            .apply(super::dyn_query(&sql))
            .bind(page.limit())
            .bind(page.offset())
            .fetch_all(&self.pool)
            .await?;
        Ok(Page {
            items: rows
                .iter()
                .map(ticket_from_row)
                .collect::<Result<Vec<_>>>()?,
            total,
            limit: page.limit(),
            offset: page.offset(),
        })
    }

    async fn count_tickets(&self, filter: &TicketFilter, scope: &TicketScope) -> Result<i64> {
        let w = ticket_where(filter, scope);
        let sql = format!("SELECT COUNT(*) AS n FROM tickets{}", w.sql());
        Ok(w.apply(super::dyn_query(&sql))
            .fetch_one(&self.pool)
            .await?
            .get("n"))
    }

    async fn update_ticket(&self, id: &str, patch: &TicketPatch) -> Result<bool> {
        let changes = crate::db::sqlite::ticket_patch_changes(patch);
        if changes.is_empty() {
            let exists: Option<(String,)> = sqlx::query_as("SELECT id FROM tickets WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?;
            return Ok(exists.is_some());
        }
        let mut sets: Vec<String> = changes
            .iter()
            .enumerate()
            .map(|(i, (col, _))| format!("{col} = ${}", i + 1))
            .collect();
        let updated_idx = changes.len() + 1;
        sets.push(format!("updated_at = ${updated_idx}"));
        let sql = format!(
            "UPDATE tickets SET {} WHERE id = ${}",
            sets.join(", "),
            updated_idx + 1
        );
        let mut q = super::dyn_query(&sql);
        for (col, value) in &changes {
            q = bind_patch_value(q, col, value);
        }
        let res = q.bind(Utc::now()).bind(id).execute(&self.pool).await?;
        Ok(res.rows_affected() > 0)
    }

    async fn append_comment(&self, comment: &NewTicketComment) -> Result<TicketComment> {
        let mut tx = self.pool.begin().await?;
        let now = Utc::now();

        let id: i64 = sqlx::query(
            "INSERT INTO ticket_comments \
             (ticket_id, author_user_sourced_id, author_email, body, is_internal, source, \
             email_message_id, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
        )
        .bind(&comment.ticket_id)
        .bind(&comment.author_user_sourced_id)
        .bind(&comment.author_email)
        .bind(&comment.body)
        .bind(comment.is_internal)
        .bind(comment.source.as_str())
        .bind(&comment.email_message_id)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?
        .get(0);

        // What the comment does to its ticket — first response, a requester's
        // reply bringing it back — is `NewTicketComment::ticket_patch`, the
        // rule SQLite applies too. (This driver used to decide the stamp with
        // `requester IS DISTINCT FROM author`, and NULL is not distinct from
        // NULL, so a console reply on a mailed-in ticket never stamped.)
        // `FOR UPDATE OF t` holds the row until commit, so a concurrent status
        // change cannot land between this read and the UPDATE below.
        let row = sqlx::query(
            "SELECT t.status, t.requester_user_sourced_id, t.first_response_at, \
             COALESCE(t.requester_email, u.email) AS requester_address \
             FROM tickets t LEFT JOIN users u ON u.sourced_id = t.requester_user_sourced_id \
             WHERE t.id = $1 FOR UPDATE OF t",
        )
        .bind(&comment.ticket_id)
        .fetch_optional(&mut *tx)
        .await?;
        let patch = match &row {
            Some(r) => {
                let requester_id: Option<String> = r.get("requester_user_sourced_id");
                let requester_address: Option<String> = r.get("requester_address");
                let answered = r
                    .get::<Option<DateTime<Utc>>, _>("first_response_at")
                    .is_some();
                comment.ticket_patch(
                    &RequesterIdentity {
                        user_sourced_id: requester_id.as_deref(),
                        email: requester_address.as_deref(),
                    },
                    TicketStatus::parse(&r.get::<String, _>("status"))?,
                    answered,
                    now,
                )
            }
            None => TicketPatch::default(),
        };
        let changes = crate::db::sqlite::ticket_patch_changes(&patch);
        let mut sets: Vec<String> = changes
            .iter()
            .enumerate()
            .map(|(i, (col, _))| format!("{col} = ${}", i + 1))
            .collect();
        let updated_idx = changes.len() + 1;
        sets.push(format!("updated_at = ${updated_idx}"));
        let sql = format!(
            "UPDATE tickets SET {} WHERE id = ${}",
            sets.join(", "),
            updated_idx + 1
        );
        let mut q = super::dyn_query(&sql);
        for (col, value) in &changes {
            q = bind_patch_value(q, col, value);
        }
        q.bind(now)
            .bind(&comment.ticket_id)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(TicketComment {
            id,
            ticket_id: comment.ticket_id.clone(),
            author_user_sourced_id: comment.author_user_sourced_id.clone(),
            author_email: comment.author_email.clone(),
            body: comment.body.clone(),
            is_internal: comment.is_internal,
            source: comment.source,
            email_message_id: comment.email_message_id.clone(),
            created_at: now,
        })
    }

    async fn list_comments(
        &self,
        ticket_id: &str,
        include_internal: bool,
    ) -> Result<Vec<TicketComment>> {
        let visibility = if include_internal {
            ""
        } else {
            " AND is_internal = FALSE"
        };
        let sql = format!(
            "SELECT id, ticket_id, author_user_sourced_id, author_email, body, is_internal, \
             source, email_message_id, created_at FROM ticket_comments \
             WHERE ticket_id = $1{visibility} ORDER BY created_at, id"
        );
        let rows = super::dyn_query(&sql)
            .bind(ticket_id)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(ticket_comment_from_row).collect()
    }

    async fn ticket_id_for_comment_message_id(&self, message_id: &str) -> Result<Option<String>> {
        let row = sqlx::query(
            "SELECT ticket_id FROM ticket_comments WHERE email_message_id = $1 LIMIT 1",
        )
        .bind(message_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| r.get::<String, _>("ticket_id")))
    }

    async fn add_attachment(&self, a: &TicketAttachment) -> Result<()> {
        sqlx::query(
            "INSERT INTO ticket_attachments \
             (id, ticket_id, comment_id, filename, content_type, size_bytes, sha256, \
             storage_key, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&a.id)
        .bind(&a.ticket_id)
        .bind(a.comment_id)
        .bind(&a.filename)
        .bind(&a.content_type)
        .bind(a.size_bytes)
        .bind(&a.sha256)
        .bind(&a.storage_key)
        .bind(a.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_attachment(&self, id: &str) -> Result<Option<TicketAttachment>> {
        let row = sqlx::query(
            "SELECT id, ticket_id, comment_id, filename, content_type, size_bytes, sha256, \
             storage_key, created_at FROM ticket_attachments WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| TicketAttachment {
            id: r.get("id"),
            ticket_id: r.get("ticket_id"),
            comment_id: r.get("comment_id"),
            filename: r.get("filename"),
            content_type: r.get("content_type"),
            size_bytes: r.get("size_bytes"),
            sha256: r.get("sha256"),
            storage_key: r.get("storage_key"),
            created_at: r.get("created_at"),
        }))
    }

    async fn list_attachments(&self, ticket_id: &str) -> Result<Vec<TicketAttachment>> {
        let rows = sqlx::query(
            "SELECT id, ticket_id, comment_id, filename, content_type, size_bytes, sha256, \
             storage_key, created_at FROM ticket_attachments WHERE ticket_id = $1 \
             ORDER BY created_at, id",
        )
        .bind(ticket_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| TicketAttachment {
                id: r.get("id"),
                ticket_id: r.get("ticket_id"),
                comment_id: r.get("comment_id"),
                filename: r.get("filename"),
                content_type: r.get("content_type"),
                size_bytes: r.get("size_bytes"),
                sha256: r.get("sha256"),
                storage_key: r.get("storage_key"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    async fn set_ticket_tags(&self, ticket_id: &str, tags: &[String]) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM ticket_tags WHERE ticket_id = $1")
            .bind(ticket_id)
            .execute(&mut *tx)
            .await?;
        for tag in crate::db::sqlite::normalized_tags(tags) {
            sqlx::query(
                "INSERT INTO ticket_tags (ticket_id, tag) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            )
            .bind(ticket_id)
            .bind(tag)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn get_ticket_tags(&self, ticket_id: &str) -> Result<Vec<String>> {
        let rows = sqlx::query("SELECT tag FROM ticket_tags WHERE ticket_id = $1 ORDER BY tag")
            .bind(ticket_id)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(|r| r.get("tag")).collect())
    }

    async fn get_tags_for_tickets(&self, ticket_ids: &[String]) -> Result<Vec<(String, String)>> {
        if ticket_ids.is_empty() {
            return Ok(Vec::new());
        }
        // ANY($1) rather than a placeholder-per-id — the Postgres way to bind a
        // variable-length list.
        let rows = sqlx::query(
            "SELECT ticket_id, tag FROM ticket_tags WHERE ticket_id = ANY($1) ORDER BY tag",
        )
        .bind(ticket_ids)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| (r.get("ticket_id"), r.get("tag")))
            .collect())
    }

    async fn list_all_tags(&self) -> Result<Vec<String>> {
        let rows = sqlx::query("SELECT DISTINCT tag FROM ticket_tags ORDER BY tag")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(|r| r.get("tag")).collect())
    }
}

#[async_trait]
impl SavedViewRepository for PostgresRepository {
    async fn create_saved_view(&self, view: &SavedView) -> Result<()> {
        sqlx::query(
            "INSERT INTO saved_views (id, name, query_string, created_at) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(&view.id)
        .bind(&view.name)
        .bind(&view.query_string)
        .bind(view.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_saved_views(&self) -> Result<Vec<SavedView>> {
        let rows = sqlx::query(
            "SELECT id, name, query_string, created_at FROM saved_views \
             ORDER BY created_at DESC, id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| SavedView {
                id: r.get("id"),
                name: r.get("name"),
                query_string: r.get("query_string"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    async fn delete_saved_view(&self, id: &str) -> Result<()> {
        sqlx::query("DELETE FROM saved_views WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

fn custody_from_pg_row(r: &PgRow) -> CustodyRecord {
    CustodyRecord {
        id: r.get("id"),
        asset_id: r.get("asset_id"),
        user_sourced_id: r.get("user_sourced_id"),
        checked_out_at: r.get("checked_out_at"),
        due_at: r.get("due_at"),
        checked_in_at: r.get("checked_in_at"),
        condition_out: r.get("condition_out"),
        condition_in: r.get("condition_in"),
        agreement_acknowledged: r.get("agreement_acknowledged"),
        actor: r.get("actor"),
        loaner: r.get("loaner"),
        signature_png: r.get("signature_png"),
        signed_at: r.get("signed_at"),
    }
}

const PG_CUSTODY_COLUMNS: &str = "id, asset_id, user_sourced_id, checked_out_at, due_at, \
     checked_in_at, condition_out, condition_in, agreement_acknowledged, actor, loaner, \
     signature_png, signed_at";

fn attestation_from_pg_row(r: &sqlx::postgres::PgRow) -> Attestation {
    Attestation {
        id: r.get("id"),
        custody_id: r.get("custody_id"),
        token: r.get("token"),
        requested_at: r.get("requested_at"),
        responded_at: r.get("responded_at"),
        has_item: r.get("has_item"),
        condition: r
            .get::<Option<String>, _>("condition")
            .as_deref()
            .and_then(AttestCondition::parse),
        note: r.get("note"),
        actor: r.get("actor"),
    }
}

fn item_from_pg_row(r: &sqlx::postgres::PgRow) -> Item {
    Item {
        id: r.get("id"),
        name: r.get("name"),
        item_type: ItemType::parse(r.get("item_type")).unwrap_or(ItemType::Accessory),
        notes: r.get("notes"),
        // INTEGER (int4) in migration 045, and sqlx will not decode int4 into
        // an i64: reading it as i64 panicked on every items page.
        quantity_total: pg_int4_column(r, "quantity_total"),
        unit_cost_cents: r.get("unit_cost_cents"),
        low_stock_threshold: r.get("low_stock_threshold"),
        school_org_sourced_id: r.get("school_org_sourced_id"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

fn holding_from_pg_row(r: &sqlx::postgres::PgRow) -> ItemHolding {
    ItemHolding {
        id: r.get("id"),
        item_id: r.get("item_id"),
        user_sourced_id: r.get("user_sourced_id"),
        quantity: pg_int4_column(r, "quantity"),
        issued_at: r.get("issued_at"),
        returned_at: r.get("returned_at"),
        actor: r.get("actor"),
    }
}

/// Read an `INTEGER` (int4) column into the `i64` the models use. sqlx's
/// Postgres decoder is strict — int4 is not an `i64` — so `row.get::<i64>`
/// on these columns panics; SQLite has one integer type and never noticed.
fn pg_int4_column(r: &sqlx::postgres::PgRow, column: &str) -> i64 {
    i64::from(r.get::<i32, _>(column))
}

fn asset_report_from_pg_row(r: &sqlx::postgres::PgRow) -> AssetReport {
    AssetReport {
        id: r.get("id"),
        name: r.get("name"),
        query: r.get("query"),
        group_by: ReportDimension::parse(r.get("group_by")).unwrap_or(ReportDimension::Status),
        actor: r.get("actor"),
        created_at: r.get("created_at"),
    }
}

fn pg_permission_set_from_row(r: &sqlx::postgres::PgRow) -> Result<PermissionSet> {
    let raw: String = r.get("permissions");
    let keys: Vec<String> = serde_json::from_str(&raw)
        .map_err(|e| ChalkError::Serialization(format!("permission_sets.permissions: {e}")))?;
    let mut permissions = Vec::with_capacity(keys.len());
    for k in &keys {
        // Fail closed: an unknown stored key must not load as a silently
        // narrower set.
        permissions.push(Permission::parse(k)?);
    }
    Ok(PermissionSet {
        id: r.get("id"),
        name: r.get("name"),
        permissions,
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    })
}

fn pg_permissions_json(set: &PermissionSet) -> String {
    let keys: Vec<&str> = set.permissions.iter().map(|p| p.as_str()).collect();
    serde_json::to_string(&keys).expect("string array serializes")
}

#[async_trait]
impl DashboardShareRepository for PostgresRepository {
    async fn create_dashboard_share(&self, token: &str) -> Result<()> {
        sqlx::query("INSERT INTO dashboard_shares (token, created_at) VALUES ($1, $2)")
            .bind(token)
            .bind(Utc::now())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn dashboard_share_exists(&self, token: &str) -> Result<bool> {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dashboard_shares WHERE token = $1")
            .bind(token)
            .fetch_one(&self.pool)
            .await?;
        Ok(n > 0)
    }

    async fn list_dashboard_shares(&self) -> Result<Vec<String>> {
        let rows = sqlx::query("SELECT token FROM dashboard_shares ORDER BY created_at DESC")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(|r| r.get("token")).collect())
    }

    async fn revoke_dashboard_share(&self, token: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM dashboard_shares WHERE token = $1")
            .bind(token)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

#[async_trait]
impl ProcurementRepository for PostgresRepository {
    async fn create_funding_source(&self, source: &FundingSource) -> Result<()> {
        sqlx::query("INSERT INTO funding_sources (id, name, created_at) VALUES ($1, $2, $3)")
            .bind(&source.id)
            .bind(&source.name)
            .bind(source.created_at)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn list_funding_sources(&self) -> Result<Vec<FundingSource>> {
        let rows = sqlx::query("SELECT * FROM funding_sources ORDER BY name")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .iter()
            .map(|r| FundingSource {
                id: r.get("id"),
                name: r.get("name"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    async fn delete_funding_source(&self, id: &str) -> Result<bool> {
        let result = sqlx::query(
            "DELETE FROM funding_sources WHERE id = $1 AND NOT EXISTS \
             (SELECT 1 FROM assets WHERE funding_source = \
              (SELECT name FROM funding_sources WHERE id = $1))",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn create_purchase_order(&self, po: &PurchaseOrder) -> Result<()> {
        sqlx::query(
            "INSERT INTO purchase_orders (id, po_number, vendor, funding_source, po_date, notes, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(&po.id)
        .bind(&po.po_number)
        .bind(&po.vendor)
        .bind(&po.funding_source)
        .bind(po.po_date)
        .bind(&po.notes)
        .bind(po.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_purchase_order(&self, id: &str) -> Result<Option<PurchaseOrder>> {
        let row = sqlx::query("SELECT * FROM purchase_orders WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(po_from_pg_row))
    }

    async fn list_purchase_orders(&self) -> Result<Vec<PurchaseOrderRow>> {
        let rows = sqlx::query(
            "SELECT po.*, (SELECT COUNT(*) FROM assets a WHERE a.po_number = po.po_number) AS n \
             FROM purchase_orders po ORDER BY po.created_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| PurchaseOrderRow {
                po: po_from_pg_row(r),
                asset_count: r.get("n"),
            })
            .collect())
    }

    async fn delete_purchase_order(&self, id: &str) -> Result<bool> {
        let result = sqlx::query(
            "DELETE FROM purchase_orders WHERE id = $1 AND NOT EXISTS \
             (SELECT 1 FROM assets WHERE po_number = \
              (SELECT po_number FROM purchase_orders WHERE id = $1))",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }
}

fn po_from_pg_row(r: &sqlx::postgres::PgRow) -> PurchaseOrder {
    PurchaseOrder {
        id: r.get("id"),
        po_number: r.get("po_number"),
        vendor: r.get("vendor"),
        funding_source: r.get("funding_source"),
        po_date: r.get("po_date"),
        notes: r.get("notes"),
        created_at: r.get("created_at"),
    }
}

#[async_trait]
impl PermissionSetRepository for PostgresRepository {
    async fn create_permission_set(&self, set: &PermissionSet) -> Result<()> {
        sqlx::query(
            "INSERT INTO permission_sets (id, name, permissions, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&set.id)
        .bind(&set.name)
        .bind(pg_permissions_json(set))
        .bind(set.created_at)
        .bind(set.updated_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_permission_set(&self, id: &str) -> Result<Option<PermissionSet>> {
        let row = sqlx::query("SELECT * FROM permission_sets WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(pg_permission_set_from_row).transpose()
    }

    async fn list_permission_sets(&self) -> Result<Vec<PermissionSet>> {
        let rows = sqlx::query("SELECT * FROM permission_sets ORDER BY name")
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(pg_permission_set_from_row).collect()
    }

    async fn update_permission_set(&self, set: &PermissionSet) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE permission_sets SET name = $2, permissions = $3, updated_at = $4 \
             WHERE id = $1",
        )
        .bind(&set.id)
        .bind(&set.name)
        .bind(pg_permissions_json(set))
        .bind(set.updated_at)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn delete_permission_set(&self, id: &str) -> Result<bool> {
        let result = sqlx::query(
            "DELETE FROM permission_sets WHERE id = $1 AND NOT EXISTS \
             (SELECT 1 FROM console_users WHERE permission_set_id = $1)",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn get_console_authz(&self, console_user_id: &str) -> Result<Option<ConsoleAuthz>> {
        Ok(self
            .get_console_access(console_user_id)
            .await?
            .map(|a| a.authz))
    }

    async fn get_console_access(
        &self,
        console_user_id: &str,
    ) -> Result<Option<chalk_model::models::permission::ConsoleAccess>> {
        // ONE statement (one snapshot under READ COMMITTED): the account row
        // and its site grants from the same committed state. Two statements
        // let a concurrent set_console_authz land in between and yield the
        // old set with the new grants (ConsoleAuthorization NoWidening).
        let rows = sqlx::query(
            "SELECT u.role, u.status, u.permission_set_id, u.include_unscoped, \
                    s.school_org_sourced_id AS site \
             FROM console_users u \
             LEFT JOIN console_user_sites s ON s.console_user_id = u.id \
             WHERE u.id = $1 \
             ORDER BY s.school_org_sourced_id",
        )
        .bind(console_user_id)
        .fetch_all(&self.pool)
        .await?;
        let Some(first) = rows.first() else {
            return Ok(None);
        };
        Ok(Some(chalk_model::models::permission::ConsoleAccess {
            role: ConsoleRole::from_stored(&first.get::<String, _>("role")),
            status: ConsoleUserStatus::from_stored(&first.get::<String, _>("status")),
            authz: ConsoleAuthz {
                permission_set_id: first.get("permission_set_id"),
                include_unscoped: first.get("include_unscoped"),
                sites: rows
                    .iter()
                    .filter_map(|r| r.get::<Option<String>, _>("site"))
                    .collect(),
            },
        }))
    }

    async fn set_console_authz(&self, console_user_id: &str, authz: &ConsoleAuthz) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let updated = sqlx::query(
            "UPDATE console_users SET permission_set_id = $2, include_unscoped = $3, \
             updated_at = $4 WHERE id = $1",
        )
        .bind(console_user_id)
        .bind(&authz.permission_set_id)
        .bind(authz.include_unscoped)
        .bind(Utc::now())
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() == 0 {
            return Ok(false);
        }
        sqlx::query("DELETE FROM console_user_sites WHERE console_user_id = $1")
            .bind(console_user_id)
            .execute(&mut *tx)
            .await?;
        for site in &authz.sites {
            sqlx::query(
                "INSERT INTO console_user_sites (console_user_id, school_org_sourced_id) \
                 VALUES ($1, $2)",
            )
            .bind(console_user_id)
            .bind(site)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(true)
    }
}

#[async_trait]
impl AssetReportRepository for PostgresRepository {
    async fn create_asset_report(&self, report: &AssetReport) -> Result<()> {
        sqlx::query(
            "INSERT INTO asset_reports (id, name, query, group_by, actor, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&report.id)
        .bind(&report.name)
        .bind(&report.query)
        .bind(report.group_by.as_str())
        .bind(&report.actor)
        .bind(report.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_asset_report(&self, id: &str) -> Result<Option<AssetReport>> {
        let row = sqlx::query("SELECT * FROM asset_reports WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(asset_report_from_pg_row))
    }

    async fn list_asset_reports(&self) -> Result<Vec<AssetReport>> {
        let rows = sqlx::query("SELECT * FROM asset_reports ORDER BY name")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(asset_report_from_pg_row).collect())
    }

    async fn delete_asset_report(&self, id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM asset_reports WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn count_assets_by_dimension(
        &self,
        filter: &AssetFilter,
        dimension: ReportDimension,
    ) -> Result<Vec<ReportBucket>> {
        let w = asset_where(filter);
        let col = dimension.sql_column();
        let sql = format!(
            "SELECT {col} AS g, COUNT(*) AS n FROM assets{} \
             GROUP BY {col} ORDER BY {col} ASC NULLS FIRST",
            w.sql()
        );
        let rows = w
            .apply(super::dyn_query(&sql))
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .iter()
            .map(|r| ReportBucket {
                group_value: r.get("g"),
                count: r.get("n"),
            })
            .collect())
    }
}

#[async_trait]
impl ItemRepository for PostgresRepository {
    async fn create_item(&self, item: &Item) -> Result<()> {
        sqlx::query(
            "INSERT INTO items (id, name, item_type, notes, quantity_total, school_org_sourced_id, created_at, updated_at, unit_cost_cents, low_stock_threshold) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(&item.id)
        .bind(&item.name)
        .bind(item.item_type.as_str())
        .bind(&item.notes)
        .bind(item.quantity_total)
        .bind(&item.school_org_sourced_id)
        .bind(item.created_at)
        .bind(item.updated_at)
        .bind(item.unit_cost_cents)
        .bind(item.low_stock_threshold)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_item(&self, id: &str) -> Result<Option<Item>> {
        let row = sqlx::query("SELECT * FROM items WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(item_from_pg_row))
    }

    async fn list_all_items(&self) -> Result<Vec<Item>> {
        let rows = sqlx::query("SELECT * FROM items ORDER BY name")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(item_from_pg_row).collect())
    }

    async fn update_item(&self, item: &Item) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE items SET name = $2, item_type = $3, notes = $4, quantity_total = $5, \
             school_org_sourced_id = $6, updated_at = $7, unit_cost_cents = $8, \
             low_stock_threshold = $9 WHERE id = $1",
        )
        .bind(&item.id)
        .bind(&item.name)
        .bind(item.item_type.as_str())
        .bind(&item.notes)
        .bind(item.quantity_total)
        .bind(&item.school_org_sourced_id)
        .bind(Utc::now())
        .bind(item.unit_cost_cents)
        .bind(item.low_stock_threshold)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn delete_item(&self, id: &str) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let Some(stock) = pg_lock_item_stock(&mut tx, id).await? else {
            return Ok(false);
        };
        if stock.issued > 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        let result = sqlx::query("DELETE FROM items WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(result.rows_affected() > 0)
    }

    async fn adjust_item_total(&self, id: &str, quantity_total: i64) -> Result<Option<StockLevel>> {
        let mut tx = self.pool.begin().await?;
        let Some(stock) = pg_lock_item_stock(&mut tx, id).await? else {
            return Ok(None);
        };
        if quantity_total < stock.issued + stock.consumed {
            tx.rollback().await?;
            return Ok(None);
        }
        sqlx::query("UPDATE items SET quantity_total = $1, updated_at = $2 WHERE id = $3")
            .bind(quantity_total)
            .bind(Utc::now())
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Some(StockLevel {
            before: stock.available(),
            after: quantity_total - stock.issued - stock.consumed,
        }))
    }

    async fn issued_quantity(&self, item_id: &str) -> Result<i64> {
        let n: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(quantity), 0) FROM item_holdings \
             WHERE item_id = $1 AND returned_at IS NULL",
        )
        .bind(item_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(n)
    }

    async fn repair_consumed_quantity(&self, item_id: &str) -> Result<i64> {
        let n: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(quantity), 0) FROM repair_parts WHERE item_id = $1",
        )
        .bind(item_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(n)
    }

    async fn consume_for_repair(
        &self,
        item_id: &str,
        repair_id: &str,
        quantity: i64,
    ) -> Result<Option<(RepairPart, StockLevel)>> {
        if quantity <= 0 {
            return Ok(None);
        }
        let mut tx = self.pool.begin().await?;
        // Without the row lock, READ COMMITTED lets two repairs read the same
        // availability and both insert: the shelf overdraws (SQLite's single
        // writer happened to hide this; Postgres does not).
        let Some(stock) = pg_lock_item_stock(&mut tx, item_id).await? else {
            return Ok(None);
        };
        // A closed repair's parts list is a record: refuse rather than append
        // to it. The no-op UPDATE also takes the repair row's lock, so a
        // concurrent close waits for this consumption or wins outright.
        let open = sqlx::query(
            "UPDATE repair_records SET closed_at = closed_at WHERE id = $1 AND closed_at IS NULL",
        )
        .bind(repair_id)
        .execute(&mut *tx)
        .await?;
        if open.rows_affected() == 0 || stock.available() < quantity {
            tx.rollback().await?;
            return Ok(None);
        }
        let item = &stock.row;
        let part = RepairPart {
            id: uuid::Uuid::new_v4().to_string(),
            repair_id: repair_id.to_string(),
            item_id: item_id.to_string(),
            item_name: item.get("name"),
            quantity,
            unit_cost_cents: item.get("unit_cost_cents"),
            created_at: Utc::now(),
        };
        sqlx::query(
            "INSERT INTO repair_parts (id, repair_id, item_id, item_name, quantity, unit_cost_cents, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(&part.id)
        .bind(&part.repair_id)
        .bind(&part.item_id)
        .bind(&part.item_name)
        .bind(part.quantity)
        .bind(part.unit_cost_cents)
        .bind(part.created_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let level = StockLevel {
            before: stock.available(),
            after: stock.available() - quantity,
        };
        Ok(Some((part, level)))
    }

    async fn list_repair_parts(&self, repair_id: &str) -> Result<Vec<RepairPart>> {
        let rows =
            sqlx::query("SELECT * FROM repair_parts WHERE repair_id = $1 ORDER BY created_at")
                .bind(repair_id)
                .fetch_all(&self.pool)
                .await?;
        Ok(rows
            .iter()
            .map(|r| RepairPart {
                id: r.get("id"),
                repair_id: r.get("repair_id"),
                item_id: r.get("item_id"),
                item_name: r.get("item_name"),
                quantity: r.get("quantity"),
                unit_cost_cents: r.get("unit_cost_cents"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    async fn create_holding(&self, holding: &ItemHolding) -> Result<Option<StockLevel>> {
        if holding.quantity <= 0 {
            return Ok(None);
        }
        let mut tx = self.pool.begin().await?;
        let Some(stock) = pg_lock_item_stock(&mut tx, &holding.item_id).await? else {
            return Ok(None);
        };
        if stock.available() < holding.quantity {
            tx.rollback().await?;
            return Ok(None);
        }
        sqlx::query(
            "INSERT INTO item_holdings (id, item_id, user_sourced_id, quantity, issued_at, returned_at, actor) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(&holding.id)
        .bind(&holding.item_id)
        .bind(&holding.user_sourced_id)
        .bind(holding.quantity)
        .bind(holding.issued_at)
        .bind(holding.returned_at)
        .bind(&holding.actor)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(StockLevel {
            before: stock.available(),
            after: stock.available() - holding.quantity,
        }))
    }

    async fn return_holding(&self, item_id: &str, id: &str) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE item_holdings SET returned_at = $3 \
             WHERE id = $1 AND item_id = $2 AND returned_at IS NULL",
        )
        .bind(id)
        .bind(item_id)
        .bind(Utc::now())
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn list_holdings_for_item(&self, item_id: &str) -> Result<Vec<ItemHolding>> {
        let rows =
            sqlx::query("SELECT * FROM item_holdings WHERE item_id = $1 ORDER BY issued_at DESC")
                .bind(item_id)
                .fetch_all(&self.pool)
                .await?;
        Ok(rows.iter().map(holding_from_pg_row).collect())
    }

    async fn list_open_holdings_for_user(&self, user_sourced_id: &str) -> Result<Vec<ItemHolding>> {
        let rows = sqlx::query(
            "SELECT * FROM item_holdings \
             WHERE user_sourced_id = $1 AND returned_at IS NULL ORDER BY issued_at DESC",
        )
        .bind(user_sourced_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(holding_from_pg_row).collect())
    }
}

/// One item's stock, read inside a transaction that holds its row lock.
struct PgLockedStock {
    row: PgRow,
    total: i64,
    issued: i64,
    consumed: i64,
}

impl PgLockedStock {
    fn available(&self) -> i64 {
        self.total - self.issued - self.consumed
    }
}

/// Take the item's row lock, then read its stock. `None` when the item does
/// not exist. Same shape as the SQLite driver's `lock_item_stock`: the no-op
/// `UPDATE` comes first so the reads after it cannot interleave with another
/// stock movement on the same item.
async fn pg_lock_item_stock(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    item_id: &str,
) -> Result<Option<PgLockedStock>> {
    let locked = sqlx::query("UPDATE items SET updated_at = updated_at WHERE id = $1")
        .bind(item_id)
        .execute(&mut **tx)
        .await?;
    if locked.rows_affected() == 0 {
        return Ok(None);
    }
    let row = sqlx::query("SELECT * FROM items WHERE id = $1")
        .bind(item_id)
        .fetch_one(&mut **tx)
        .await?;
    let issued: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(quantity), 0)::BIGINT FROM item_holdings \
         WHERE item_id = $1 AND returned_at IS NULL",
    )
    .bind(item_id)
    .fetch_one(&mut **tx)
    .await?;
    let consumed: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(quantity), 0)::BIGINT FROM repair_parts WHERE item_id = $1",
    )
    .bind(item_id)
    .fetch_one(&mut **tx)
    .await?;
    Ok(Some(PgLockedStock {
        total: pg_int4_column(&row, "quantity_total"),
        row,
        issued,
        consumed,
    }))
}

#[async_trait]
impl AttestationRepository for PostgresRepository {
    async fn create_attestation(&self, a: &Attestation) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        // Lock the loan row (a no-op write) and learn whether it is still
        // open: an ask is only ever about an open loan, and under READ
        // COMMITTED the duplicate check below is only race-free behind it.
        let open = sqlx::query(
            "UPDATE custody_records SET checked_in_at = checked_in_at \
             WHERE id = $1 AND checked_in_at IS NULL",
        )
        .bind(&a.custody_id)
        .execute(&mut *tx)
        .await?;
        if open.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        // Nag, never duplicate: an open ask for the same loan wins.
        let existing: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM custody_attestations \
             WHERE custody_id = $1 AND responded_at IS NULL",
        )
        .bind(&a.custody_id)
        .fetch_one(&mut *tx)
        .await?;
        if existing > 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO custody_attestations \
             (id, custody_id, token, requested_at, responded_at, has_item, condition, note, actor) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&a.id)
        .bind(&a.custody_id)
        .bind(&a.token)
        .bind(a.requested_at)
        .bind(a.responded_at)
        .bind(a.has_item)
        .bind(a.condition.map(|c| c.as_str()))
        .bind(&a.note)
        .bind(&a.actor)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn get_attestation_by_token(&self, token: &str) -> Result<Option<Attestation>> {
        let row = sqlx::query("SELECT * FROM custody_attestations WHERE token = $1")
            .bind(token)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(attestation_from_pg_row))
    }

    async fn respond_attestation(
        &self,
        token: &str,
        has_item: bool,
        condition: AttestCondition,
        note: Option<&str>,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE custody_attestations \
             SET responded_at = $2, has_item = $3, condition = $4, note = $5 \
             WHERE token = $1 AND responded_at IS NULL",
        )
        .bind(token)
        .bind(Utc::now())
        .bind(has_item)
        .bind(condition.as_str())
        .bind(note)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn list_attestations(&self) -> Result<Vec<Attestation>> {
        let rows = sqlx::query("SELECT * FROM custody_attestations ORDER BY requested_at DESC")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(attestation_from_pg_row).collect())
    }
}

#[async_trait]
impl CustodyRepository for PostgresRepository {
    async fn create_custody(&self, record: &CustodyRecord) -> Result<()> {
        super::dyn_query(&format!(
            "INSERT INTO custody_records ({PG_CUSTODY_COLUMNS}) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)"
        ))
        .bind(&record.id)
        .bind(&record.asset_id)
        .bind(&record.user_sourced_id)
        .bind(record.checked_out_at)
        .bind(record.due_at)
        .bind(record.checked_in_at)
        .bind(&record.condition_out)
        .bind(&record.condition_in)
        .bind(record.agreement_acknowledged)
        .bind(&record.actor)
        .bind(record.loaner)
        .bind(&record.signature_png)
        .bind(record.signed_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn open_custody_for_asset(&self, asset_id: &str) -> Result<Option<CustodyRecord>> {
        let row = super::dyn_query(&format!(
            "SELECT {PG_CUSTODY_COLUMNS} FROM custody_records \
             WHERE asset_id = $1 AND checked_in_at IS NULL"
        ))
        .bind(asset_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| custody_from_pg_row(&r)))
    }

    async fn get_custody(&self, id: &str) -> Result<Option<CustodyRecord>> {
        let row = super::dyn_query(&format!(
            "SELECT {PG_CUSTODY_COLUMNS} FROM custody_records WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| custody_from_pg_row(&r)))
    }

    async fn close_custody(
        &self,
        id: &str,
        condition_in: Option<&str>,
        _actor: &str,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE custody_records SET checked_in_at = $1, condition_in = $2 \
             WHERE id = $3 AND checked_in_at IS NULL",
        )
        .bind(Utc::now())
        .bind(condition_in)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn check_out_custody(
        &self,
        record: &CustodyRecord,
        patch: &AssetPatch,
        event: &NewAssetEvent,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        // The asset write first: its row lock serializes this with any other
        // desk's check-out or check-in of the same device, so the open-loan
        // check below cannot go stale before the insert.
        if !update_asset_on(&mut *tx, &record.asset_id, patch, &[]).await? {
            tx.rollback().await?;
            return Ok(false);
        }
        let open: Option<String> = sqlx::query_scalar(
            "SELECT id FROM custody_records WHERE asset_id = $1 AND checked_in_at IS NULL",
        )
        .bind(&record.asset_id)
        .fetch_optional(&mut *tx)
        .await?;
        if open.is_some() {
            tx.rollback().await?;
            return Ok(false);
        }
        super::dyn_query(&format!(
            "INSERT INTO custody_records ({PG_CUSTODY_COLUMNS}) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)"
        ))
        .bind(&record.id)
        .bind(&record.asset_id)
        .bind(&record.user_sourced_id)
        .bind(record.checked_out_at)
        .bind(record.due_at)
        .bind(record.checked_in_at)
        .bind(&record.condition_out)
        .bind(&record.condition_in)
        .bind(record.agreement_acknowledged)
        .bind(&record.actor)
        .bind(record.loaner)
        .bind(&record.signature_png)
        .bind(record.signed_at)
        .execute(&mut *tx)
        .await?;
        append_event_on(&mut *tx, event).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn check_in_custody(
        &self,
        custody_id: &str,
        asset_id: &str,
        condition_in: Option<&str>,
        patch: &AssetPatch,
        event: &NewAssetEvent,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        if !update_asset_on(&mut *tx, asset_id, patch, &[]).await? {
            tx.rollback().await?;
            return Ok(false);
        }
        let closed = sqlx::query(
            "UPDATE custody_records SET checked_in_at = $1, condition_in = $2 \
             WHERE id = $3 AND asset_id = $4 AND checked_in_at IS NULL",
        )
        .bind(Utc::now())
        .bind(condition_in)
        .bind(custody_id)
        .bind(asset_id)
        .execute(&mut *tx)
        .await?;
        if closed.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        append_event_on(&mut *tx, event).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn custody_history_for_asset(&self, asset_id: &str) -> Result<Vec<CustodyRecord>> {
        let rows = super::dyn_query(&format!(
            "SELECT {PG_CUSTODY_COLUMNS} FROM custody_records \
             WHERE asset_id = $1 ORDER BY checked_out_at DESC, id ASC"
        ))
        .bind(asset_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(custody_from_pg_row).collect())
    }

    async fn list_open_custody(&self) -> Result<Vec<CustodyRecord>> {
        let rows = super::dyn_query(&format!(
            "SELECT {PG_CUSTODY_COLUMNS} FROM custody_records \
             WHERE checked_in_at IS NULL \
             ORDER BY due_at NULLS LAST, checked_out_at ASC"
        ))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(custody_from_pg_row).collect())
    }
}

fn repair_from_pg_row(r: &PgRow) -> RepairRecord {
    RepairRecord {
        id: r.get("id"),
        asset_id: r.get("asset_id"),
        ticket_id: r.get("ticket_id"),
        description: r.get("description"),
        vendor: r.get("vendor"),
        opened_at: r.get("opened_at"),
        closed_at: r.get("closed_at"),
        cost_cents: r.get("cost_cents"),
        actor: r.get("actor"),
    }
}

const PG_REPAIR_COLUMNS: &str =
    "id, asset_id, ticket_id, description, vendor, opened_at, closed_at, cost_cents, actor";

#[async_trait]
impl RepairRepository for PostgresRepository {
    async fn create_repair(&self, record: &RepairRecord) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        // Lock the asset row (a no-op write) before looking for an open
        // repair, so two "Open repair" posts cannot both see none.
        let asset = sqlx::query("UPDATE assets SET updated_at = updated_at WHERE id = $1")
            .bind(&record.asset_id)
            .execute(&mut *tx)
            .await?;
        let open: Option<String> = sqlx::query_scalar(
            "SELECT id FROM repair_records WHERE asset_id = $1 AND closed_at IS NULL",
        )
        .bind(&record.asset_id)
        .fetch_optional(&mut *tx)
        .await?;
        if asset.rows_affected() == 0 || open.is_some() {
            tx.rollback().await?;
            return Ok(false);
        }
        super::dyn_query(&format!(
            "INSERT INTO repair_records ({PG_REPAIR_COLUMNS}) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"
        ))
        .bind(&record.id)
        .bind(&record.asset_id)
        .bind(&record.ticket_id)
        .bind(&record.description)
        .bind(&record.vendor)
        .bind(record.opened_at)
        .bind(record.closed_at)
        .bind(record.cost_cents)
        .bind(&record.actor)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn open_repair_for_asset(&self, asset_id: &str) -> Result<Option<RepairRecord>> {
        let row = super::dyn_query(&format!(
            "SELECT {PG_REPAIR_COLUMNS} FROM repair_records \
             WHERE asset_id = $1 AND closed_at IS NULL \
             ORDER BY opened_at DESC LIMIT 1"
        ))
        .bind(asset_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| repair_from_pg_row(&r)))
    }

    async fn close_repair(&self, id: &str, cost_cents: Option<i64>) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE repair_records SET closed_at = $1, cost_cents = $2 \
             WHERE id = $3 AND closed_at IS NULL",
        )
        .bind(Utc::now())
        .bind(cost_cents)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn repair_history_for_asset(&self, asset_id: &str) -> Result<Vec<RepairRecord>> {
        let rows = super::dyn_query(&format!(
            "SELECT {PG_REPAIR_COLUMNS} FROM repair_records \
             WHERE asset_id = $1 ORDER BY opened_at DESC, id ASC"
        ))
        .bind(asset_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(repair_from_pg_row).collect())
    }
}

fn kb_from_pg_row(r: &PgRow) -> KbArticle {
    KbArticle {
        id: r.get("id"),
        title: r.get("title"),
        body: r.get("body"),
        published: r.get("published"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

#[async_trait]
impl KbRepository for PostgresRepository {
    async fn create_kb_article(&self, article: &KbArticle) -> Result<()> {
        sqlx::query(
            "INSERT INTO kb_articles (id, title, body, published, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&article.id)
        .bind(&article.title)
        .bind(&article.body)
        .bind(article.published)
        .bind(article.created_at)
        .bind(article.updated_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn update_kb_article(
        &self,
        article: &KbArticle,
        expected_updated_at: DateTime<Utc>,
    ) -> Result<bool> {
        // Compare-and-set on the version the editor loaded (read back from
        // this column, so it carries the column's own precision).
        let res = sqlx::query(
            "UPDATE kb_articles SET title = $1, body = $2, published = $3, updated_at = $4 \
             WHERE id = $5 AND updated_at = $6",
        )
        .bind(&article.title)
        .bind(&article.body)
        .bind(article.published)
        .bind(Utc::now())
        .bind(&article.id)
        .bind(expected_updated_at)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn get_kb_article(&self, id: &str) -> Result<Option<KbArticle>> {
        let row = sqlx::query(
            "SELECT id, title, body, published, created_at, updated_at \
             FROM kb_articles WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| kb_from_pg_row(&r)))
    }

    async fn list_kb_articles(&self, published_only: bool) -> Result<Vec<KbArticle>> {
        let sql = if published_only {
            "SELECT id, title, body, published, created_at, updated_at FROM kb_articles \
             WHERE published ORDER BY updated_at DESC, id ASC"
        } else {
            "SELECT id, title, body, published, created_at, updated_at FROM kb_articles \
             ORDER BY updated_at DESC, id ASC"
        };
        let rows = super::dyn_query(sql).fetch_all(&self.pool).await?;
        Ok(rows.iter().map(kb_from_pg_row).collect())
    }

    async fn delete_kb_article(&self, id: &str) -> Result<()> {
        sqlx::query("DELETE FROM kb_articles WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[async_trait]
impl RoutingRuleRepository for PostgresRepository {
    async fn create_routing_rule(&self, rule: &RoutingRule) -> Result<()> {
        sqlx::query(
            "INSERT INTO routing_rules \
             (id, category, school_org_sourced_id, assignee_console_user_id, created_at) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&rule.id)
        .bind(&rule.category)
        .bind(&rule.school_org_sourced_id)
        .bind(&rule.assignee_console_user_id)
        .bind(rule.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_routing_rules(&self) -> Result<Vec<RoutingRule>> {
        let rows = sqlx::query(
            "SELECT id, category, school_org_sourced_id, assignee_console_user_id, created_at \
             FROM routing_rules ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| RoutingRule {
                id: r.get("id"),
                category: r.get("category"),
                school_org_sourced_id: r.get("school_org_sourced_id"),
                assignee_console_user_id: r.get("assignee_console_user_id"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    async fn delete_routing_rule(&self, id: &str) -> Result<()> {
        sqlx::query("DELETE FROM routing_rules WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn routable_technicians(&self) -> Result<Option<Vec<String>>> {
        // `ConsoleUser::is_active`, not a second copy of it in SQL.
        let users = ConsoleUserRepository::list_console_users(self).await?;
        Ok(Some(
            users
                .into_iter()
                .filter(|u| u.is_active())
                .map(|u| u.id)
                .collect(),
        ))
    }
}

fn csat_from_pg_row(r: &PgRow) -> CsatResponse {
    CsatResponse {
        id: r.get("id"),
        ticket_id: r.get("ticket_id"),
        token: r.get("token"),
        score: r.get("score"),
        sent_at: r.get("sent_at"),
        responded_at: r.get("responded_at"),
    }
}

#[async_trait]
impl CsatRepository for PostgresRepository {
    async fn create_csat(&self, csat: &CsatResponse) -> Result<bool> {
        let result = sqlx::query(
            "INSERT INTO csat_responses (id, ticket_id, token, score, sent_at) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (ticket_id) DO NOTHING",
        )
        .bind(&csat.id)
        .bind(&csat.ticket_id)
        .bind(&csat.token)
        .bind(csat.score)
        .bind(csat.sent_at)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn get_csat_by_token(&self, token: &str) -> Result<Option<CsatResponse>> {
        let row = sqlx::query(
            "SELECT id, ticket_id, token, score, sent_at, responded_at \
             FROM csat_responses WHERE token = $1",
        )
        .bind(token)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| csat_from_pg_row(&r)))
    }

    async fn record_csat_score(&self, token: &str, score: i64) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE csat_responses SET score = $1, responded_at = $2 \
             WHERE token = $3 AND responded_at IS NULL",
        )
        .bind(score)
        .bind(Utc::now())
        .bind(token)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn withdraw_csat(&self, token: &str) -> Result<bool> {
        let result =
            sqlx::query("DELETE FROM csat_responses WHERE token = $1 AND responded_at IS NULL")
                .bind(token)
                .execute(&self.pool)
                .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn csat_stats(&self, scope: &TicketScope) -> Result<CsatStats> {
        // The ticket listing's own boundary, applied through the survey's
        // ticket, as on SQLite.
        let w = ticket_where(&TicketFilter::default(), scope);
        let sql = format!(
            "SELECT COUNT(*) AS sent, COUNT(csat_responses.score) AS responded, \
             AVG(csat_responses.score)::float8 AS average \
             FROM csat_responses JOIN tickets ON tickets.id = csat_responses.ticket_id{}",
            w.sql()
        );
        let row = w
            .apply(super::dyn_query(&sql))
            .fetch_one(&self.pool)
            .await?;
        Ok(CsatStats {
            sent: row.get("sent"),
            responded: row.get("responded"),
            average: row.get("average"),
        })
    }
}
