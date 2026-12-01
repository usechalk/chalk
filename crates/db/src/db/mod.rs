pub mod postgres;
pub use chalk_model::repository;
pub mod sealing;
pub mod sqlite;

#[cfg(test)]
#[path = "tests/mod.rs"]
mod contract_tests;

use sqlx::postgres::{PgConnectOptions, PgConnection, PgPoolOptions};
use sqlx::{AssertSqlSafe, Connection, PgPool, SqlitePool};
use std::str::FromStr;

use chalk_model::config::is_valid_pg_schema;
use chalk_model::error::{ChalkError, Result};

/// Error text the SQLite runner treats as "this statement already ran on an
/// earlier boot": `ALTER TABLE ADD COLUMN` raises "duplicate column name",
/// and a `CREATE` without `IF NOT EXISTS` raises "already exists". Any other
/// error fails the boot. `MigrationRunner.tla`: `SwallowedSqliteErrors`.
pub(crate) const SQLITE_RERUN_ERRORS: [&str; 2] = ["duplicate column", "already exists"];

/// Whether a SQLite migration error only says the statement already ran.
fn is_sqlite_rerun_error(message: &str) -> bool {
    SQLITE_RERUN_ERRORS.iter().any(|m| message.contains(m))
}

/// SQLSTATE `unique_violation`, which is what losing a concurrent
/// `CREATE ... IF NOT EXISTS` race on the system catalog raises.
/// `MigrationRunner.tla`: `CatalogRaceSqlstate`.
const PG_CATALOG_RACE_SQLSTATE: &str = "23505";

/// The per-schema table recording which Postgres migrations have been
/// applied. `MigrationRunner.tla`: `MetaTable`.
const PG_META_TABLE: &str = "_meta_schema_migrations";

/// Runtime-assembled SQL for sqlx 0.9's `query*` APIs.
///
/// Those functions only accept `&'static str` (or [`AssertSqlSafe`]). Every
/// call site here builds the string from literals, validated identifiers, or
/// column lists this crate owns — user values still go through `.bind()`.
#[inline]
pub(crate) fn dyn_query<'a, DB: sqlx::Database>(
    sql: &'a str,
) -> sqlx::query::Query<'a, DB, <DB as sqlx::Database>::Arguments> {
    sqlx::query(AssertSqlSafe(sql))
}

/// The table holding a roster collection's rows: what an absence sweep reads
/// and marks. A fixed mapping, so the name spliced into the SQL is never
/// caller input.
pub(crate) fn roster_table(collection: &chalk_model::webhooks::models::EntityType) -> &'static str {
    use chalk_model::webhooks::models::EntityType as E;
    match collection {
        E::Org => "orgs",
        E::AcademicSession => "academic_sessions",
        E::User => "users",
        E::Course => "courses",
        E::Class => "classes",
        E::Enrollment => "enrollments",
        E::Demographics => "demographics",
    }
}

/// The owner condition of an absence sweep's read (`s` is the row's
/// `roster_record_sources` entry, if any): rows the source claimed, and,
/// per [`SWEEPS_UNCLAIMED`](chalk_model::models::sync::SWEEPS_UNCLAIMED), rows no
/// feed has. `source` is the driver's placeholder for the source's bind.
pub(crate) fn sweep_owner_condition(source: &str) -> String {
    if chalk_model::models::sync::SWEEPS_UNCLAIMED {
        format!("(s.source IS NULL OR s.source = {source})")
    } else {
        format!("s.source = {source}")
    }
}

/// How many sourcedIds one SQLite marking statement names, well under its
/// bind-parameter limit.
pub(crate) const MARK_CHUNK: usize = 500;

/// Escape the `LIKE`/`ILIKE` metacharacters so a user typing `100%` searches
/// for the literal string. Paired with `ESCAPE '\'` at every use site, in both
/// drivers.
pub(crate) fn escape_like(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 4);
    for c in input.chars() {
        if c == '\\' || c == '%' || c == '_' {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The `(exact, like)` pair an org-unit-path prefix filter matches: the OU
/// itself, and everything strictly below it (`LIKE` with `ESCAPE '\'`).
///
/// One function for both drivers. They used to normalise differently — the
/// Postgres driver trimmed a trailing `/`, the SQLite driver did not — so the
/// root filter `/` matched every device on Postgres and only the devices
/// sitting directly at the root on SQLite (whose pattern became `//%`), and
/// `/Students/` matched nothing at all there. A bare `LIKE '/Students%'`
/// would also swallow the sibling `/StudentsArchive`, hence the `/` before
/// the wildcard.
pub(crate) fn ou_prefix_patterns(prefix: &str) -> (String, String) {
    let trimmed = prefix.trim_end_matches('/');
    let exact = if trimmed.is_empty() { "/" } else { trimmed };
    (exact.to_string(), format!("{}/%", escape_like(trimmed)))
}

/// The SQL condition on `change_sets` admitting exactly the moves `op` makes
/// in [`CHANGE_SET_MOVES`](repository::CHANGE_SET_MOVES). `cutoff` is the
/// placeholder (`?2`, `$2`) bound to "now minus the liveness window"; it is
/// only referenced when `op` has an interrupted-only move. Panics on an
/// unknown `op` — a programming error.
pub(crate) fn change_set_move_guard(op: &str, cutoff: &str) -> String {
    let arms: Vec<String> = repository::CHANGE_SET_MOVES
        .iter()
        .filter(|m| m.op == op)
        .map(|m| {
            if m.interrupted_only {
                format!(
                    "(status = '{}' AND COALESCE(claimed_at, created_at) < {cutoff})",
                    m.from.as_str()
                )
            } else {
                format!("status = '{}'", m.from.as_str())
            }
        })
        .collect();
    assert!(!arms.is_empty(), "no change-set move named {op}");
    format!("({})", arms.join(" OR "))
}

/// The status `op` moves a change set to.
pub(crate) fn change_set_move_target(op: &str) -> chalk_model::models::change_set::ChangeSetStatus {
    repository::CHANGE_SET_MOVES
        .iter()
        .find(|m| m.op == op)
        .map(|m| m.to)
        .unwrap_or_else(|| panic!("no change-set move named {op}"))
}

/// The cutoff an interrupted-only move compares `claimed_at` against.
pub(crate) fn change_set_interrupted_cutoff(
    now: chrono::DateTime<chrono::Utc>,
) -> chrono::DateTime<chrono::Utc> {
    now - chrono::Duration::minutes(chalk_model::models::change_set::COMMIT_LIVENESS_WINDOW_MINUTES)
}

pub enum DatabasePool {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

/// Every Postgres migration, in apply order, keyed by the version string
/// recorded in `_meta_schema_migrations`. Applied once each, whole-file, via
/// `sqlx::raw_sql` — so these files are unconstrained.
const POSTGRES_MIGRATIONS: &[(&str, &str)] = &[
    (
        "001_initial_schema",
        include_str!("../../../../migrations/postgres/001_initial_schema.sql"),
    ),
    (
        "002_idp_google_sync",
        include_str!("../../../../migrations/postgres/002_idp_google_sync.sql"),
    ),
    (
        "003_admin_audit",
        include_str!("../../../../migrations/postgres/003_admin_audit.sql"),
    ),
    (
        "004_config_overrides",
        include_str!("../../../../migrations/postgres/004_config_overrides.sql"),
    ),
    (
        "005_webhooks",
        include_str!("../../../../migrations/postgres/005_webhooks.sql"),
    ),
    (
        "006_sso_partners",
        include_str!("../../../../migrations/postgres/006_sso_partners.sql"),
    ),
    (
        "007_sso_compat",
        include_str!("../../../../migrations/postgres/007_sso_compat.sql"),
    ),
    (
        "008_access_tokens",
        include_str!("../../../../migrations/postgres/008_access_tokens.sql"),
    ),
    (
        "009_ad_sync_groups",
        include_str!("../../../../migrations/postgres/009_ad_sync_groups.sql"),
    ),
    (
        "010_password_reset_tokens",
        include_str!("../../../../migrations/postgres/010_password_reset_tokens.sql"),
    ),
    (
        "011_junction_indexes",
        include_str!("../../../../migrations/postgres/011_junction_indexes.sql"),
    ),
    (
        "012_api_tokens",
        include_str!("../../../../migrations/postgres/012_api_tokens.sql"),
    ),
    (
        "013_tenant_config",
        include_str!("../../../../migrations/postgres/013_tenant_config.sql"),
    ),
    (
        "014_webhook_deliveries_cascade",
        include_str!("../../../../migrations/postgres/014_webhook_deliveries_cascade.sql"),
    ),
    (
        "015_api_token_scope",
        include_str!("../../../../migrations/postgres/015_api_token_scope.sql"),
    ),
    (
        "016_magic_login_tokens",
        include_str!("../../../../migrations/postgres/016_magic_login_tokens.sql"),
    ),
    (
        "017_sso_partner_audience",
        include_str!("../../../../migrations/postgres/017_sso_partner_audience.sql"),
    ),
    (
        "018_sso_partner_launch_url",
        include_str!("../../../../migrations/postgres/018_sso_partner_launch_url.sql"),
    ),
    (
        "019_assets",
        include_str!("../../../../migrations/postgres/019_assets.sql"),
    ),
    (
        "020_tickets",
        include_str!("../../../../migrations/postgres/020_tickets.sql"),
    ),
    (
        "021_google_device_sync",
        include_str!("../../../../migrations/postgres/021_google_device_sync.sql"),
    ),
    (
        "022_change_sets",
        include_str!("../../../../migrations/postgres/022_change_sets.sql"),
    ),
    (
        "023_jobs",
        include_str!("../../../../migrations/postgres/023_jobs.sql"),
    ),
    (
        "024_tenant_config_devices",
        include_str!("../../../../migrations/postgres/024_tenant_config_devices.sql"),
    ),
    (
        "025_sis_token_urls",
        include_str!("../../../../migrations/postgres/025_sis_token_urls.sql"),
    ),
    (
        "026_device_write_back",
        include_str!("../../../../migrations/postgres/026_device_write_back.sql"),
    ),
    (
        "027_console_users",
        include_str!("../../../../migrations/postgres/027_console_users.sql"),
    ),
    (
        "028_charges",
        include_str!("../../../../migrations/postgres/028_charges.sql"),
    ),
    (
        "029_ticket_assignee",
        include_str!("../../../../migrations/postgres/029_ticket_assignee.sql"),
    ),
    (
        "030_canned_responses",
        include_str!("../../../../migrations/postgres/030_canned_responses.sql"),
    ),
    (
        "031_ticket_resolution_sla",
        include_str!("../../../../migrations/postgres/031_ticket_resolution_sla.sql"),
    ),
    (
        "032_ticket_tags",
        include_str!("../../../../migrations/postgres/032_ticket_tags.sql"),
    ),
    (
        "033_saved_views",
        include_str!("../../../../migrations/postgres/033_saved_views.sql"),
    ),
    (
        "034_routing_rules",
        include_str!("../../../../migrations/postgres/034_routing_rules.sql"),
    ),
    (
        "035_csat",
        include_str!("../../../../migrations/postgres/035_csat.sql"),
    ),
    (
        "036_kb_articles",
        include_str!("../../../../migrations/postgres/036_kb_articles.sql"),
    ),
    (
        "037_custody",
        include_str!("../../../../migrations/postgres/037_custody.sql"),
    ),
    (
        "038_repairs",
        include_str!("../../../../migrations/postgres/038_repairs.sql"),
    ),
    (
        "039_custody_loaner",
        include_str!("../../../../migrations/postgres/039_custody_loaner.sql"),
    ),
    (
        "040_mdm_external_id",
        include_str!("../../../../migrations/postgres/040_mdm_external_id.sql"),
    ),
    (
        "041_entra_sync",
        include_str!("../../../../migrations/postgres/041_entra_sync.sql"),
    ),
    (
        "042_custody_signature",
        include_str!("../../../../migrations/postgres/042_custody_signature.sql"),
    ),
    (
        "043_custody_attestations",
        include_str!("../../../../migrations/postgres/043_custody_attestations.sql"),
    ),
    (
        "044_console_totp",
        include_str!("../../../../migrations/postgres/044_console_totp.sql"),
    ),
    (
        "045_quantity_items",
        include_str!("../../../../migrations/postgres/045_quantity_items.sql"),
    ),
    (
        "046_asset_reports",
        include_str!("../../../../migrations/postgres/046_asset_reports.sql"),
    ),
    (
        "047_console_permissions",
        include_str!("../../../../migrations/postgres/047_console_permissions.sql"),
    ),
    (
        "048_procurement",
        include_str!("../../../../migrations/postgres/048_procurement.sql"),
    ),
    (
        "049_repair_parts",
        include_str!("../../../../migrations/postgres/049_repair_parts.sql"),
    ),
    (
        "050_dashboard_shares",
        include_str!("../../../../migrations/postgres/050_dashboard_shares.sql"),
    ),
    (
        "051_webhook_delivery_payload",
        include_str!("../../../../migrations/postgres/051_webhook_delivery_payload.sql"),
    ),
    (
        "052_change_set_claimed_at",
        include_str!("../../../../migrations/postgres/052_change_set_claimed_at.sql"),
    ),
    (
        "053_console_totp_last_step",
        include_str!("../../../../migrations/postgres/053_console_totp_last_step.sql"),
    ),
    (
        "054_roster_absence",
        include_str!("../../../../migrations/postgres/054_roster_absence.sql"),
    ),
    (
        "055_google_sync_conflicts",
        include_str!("../../../../migrations/postgres/055_google_sync_conflicts.sql"),
    ),
];

/// Every SQLite migration, in apply order, paired with its filename for test
/// diagnostics.
///
/// **SQLite has no migration version table.** [`DatabasePool::run_migrations`]
/// re-executes every one of these files on every process start, splitting each
/// on the semicolon character with no SQL parsing, and swallowing only errors
/// containing "duplicate column" or "already exists". Every file must
/// therefore be re-runnable and must contain no semicolon outside a statement
/// terminator — including inside comments. `sqlite_migrations_are_re_runnable`
/// and `sqlite_migrations_have_no_semicolons_in_comments` below enforce both.
const SQLITE_MIGRATIONS: &[(&str, &str)] = &[
    (
        "001_initial_schema.sql",
        include_str!("../../../../migrations/sqlite/001_initial_schema.sql"),
    ),
    (
        "002_idp_google_sync.sql",
        include_str!("../../../../migrations/sqlite/002_idp_google_sync.sql"),
    ),
    (
        "003_admin_audit.sql",
        include_str!("../../../../migrations/sqlite/003_admin_audit.sql"),
    ),
    (
        "004_config_overrides.sql",
        include_str!("../../../../migrations/sqlite/004_config_overrides.sql"),
    ),
    (
        "005_webhooks.sql",
        include_str!("../../../../migrations/sqlite/005_webhooks.sql"),
    ),
    (
        "006_sso_partners.sql",
        include_str!("../../../../migrations/sqlite/006_sso_partners.sql"),
    ),
    (
        "007_sso_compat.sql",
        include_str!("../../../../migrations/sqlite/007_sso_compat.sql"),
    ),
    (
        "008_access_tokens.sql",
        include_str!("../../../../migrations/sqlite/008_access_tokens.sql"),
    ),
    (
        "009_ad_sync_groups.sql",
        include_str!("../../../../migrations/sqlite/009_ad_sync_groups.sql"),
    ),
    (
        "010_password_reset_tokens.sql",
        include_str!("../../../../migrations/sqlite/010_password_reset_tokens.sql"),
    ),
    (
        "011_junction_indexes.sql",
        include_str!("../../../../migrations/sqlite/011_junction_indexes.sql"),
    ),
    (
        "012_api_tokens.sql",
        include_str!("../../../../migrations/sqlite/012_api_tokens.sql"),
    ),
    (
        "013_tenant_config.sql",
        include_str!("../../../../migrations/sqlite/013_tenant_config.sql"),
    ),
    (
        "014_webhook_deliveries_cascade.sql",
        include_str!("../../../../migrations/sqlite/014_webhook_deliveries_cascade.sql"),
    ),
    (
        "015_api_token_scope.sql",
        include_str!("../../../../migrations/sqlite/015_api_token_scope.sql"),
    ),
    (
        "016_magic_login_tokens.sql",
        include_str!("../../../../migrations/sqlite/016_magic_login_tokens.sql"),
    ),
    (
        "017_sso_partner_audience.sql",
        include_str!("../../../../migrations/sqlite/017_sso_partner_audience.sql"),
    ),
    (
        "018_sso_partner_launch_url.sql",
        include_str!("../../../../migrations/sqlite/018_sso_partner_launch_url.sql"),
    ),
    // 020 (tickets) and 023/024 are reserved in ARCHITECTURE §4.2 but not
    // written yet. Gaps are fine: this list is ordered, not indexed.
    (
        "019_assets.sql",
        include_str!("../../../../migrations/sqlite/019_assets.sql"),
    ),
    (
        "020_tickets.sql",
        include_str!("../../../../migrations/sqlite/020_tickets.sql"),
    ),
    (
        "021_google_device_sync.sql",
        include_str!("../../../../migrations/sqlite/021_google_device_sync.sql"),
    ),
    (
        "022_change_sets.sql",
        include_str!("../../../../migrations/sqlite/022_change_sets.sql"),
    ),
    (
        "023_jobs.sql",
        include_str!("../../../../migrations/sqlite/023_jobs.sql"),
    ),
    (
        "024_tenant_config_devices.sql",
        include_str!("../../../../migrations/sqlite/024_tenant_config_devices.sql"),
    ),
    (
        "025_sis_token_urls.sql",
        include_str!("../../../../migrations/sqlite/025_sis_token_urls.sql"),
    ),
    (
        "026_device_write_back.sql",
        include_str!("../../../../migrations/sqlite/026_device_write_back.sql"),
    ),
    (
        "027_console_users.sql",
        include_str!("../../../../migrations/sqlite/027_console_users.sql"),
    ),
    (
        "028_charges.sql",
        include_str!("../../../../migrations/sqlite/028_charges.sql"),
    ),
    (
        "029_ticket_assignee.sql",
        include_str!("../../../../migrations/sqlite/029_ticket_assignee.sql"),
    ),
    (
        "030_canned_responses.sql",
        include_str!("../../../../migrations/sqlite/030_canned_responses.sql"),
    ),
    (
        "031_ticket_resolution_sla.sql",
        include_str!("../../../../migrations/sqlite/031_ticket_resolution_sla.sql"),
    ),
    (
        "032_ticket_tags.sql",
        include_str!("../../../../migrations/sqlite/032_ticket_tags.sql"),
    ),
    (
        "033_saved_views.sql",
        include_str!("../../../../migrations/sqlite/033_saved_views.sql"),
    ),
    (
        "034_routing_rules.sql",
        include_str!("../../../../migrations/sqlite/034_routing_rules.sql"),
    ),
    (
        "035_csat.sql",
        include_str!("../../../../migrations/sqlite/035_csat.sql"),
    ),
    (
        "036_kb_articles.sql",
        include_str!("../../../../migrations/sqlite/036_kb_articles.sql"),
    ),
    (
        "037_custody.sql",
        include_str!("../../../../migrations/sqlite/037_custody.sql"),
    ),
    (
        "038_repairs.sql",
        include_str!("../../../../migrations/sqlite/038_repairs.sql"),
    ),
    (
        "039_custody_loaner.sql",
        include_str!("../../../../migrations/sqlite/039_custody_loaner.sql"),
    ),
    (
        "040_mdm_external_id.sql",
        include_str!("../../../../migrations/sqlite/040_mdm_external_id.sql"),
    ),
    (
        "041_entra_sync.sql",
        include_str!("../../../../migrations/sqlite/041_entra_sync.sql"),
    ),
    (
        "042_custody_signature.sql",
        include_str!("../../../../migrations/sqlite/042_custody_signature.sql"),
    ),
    (
        "043_custody_attestations.sql",
        include_str!("../../../../migrations/sqlite/043_custody_attestations.sql"),
    ),
    (
        "044_console_totp.sql",
        include_str!("../../../../migrations/sqlite/044_console_totp.sql"),
    ),
    (
        "045_quantity_items.sql",
        include_str!("../../../../migrations/sqlite/045_quantity_items.sql"),
    ),
    (
        "046_asset_reports.sql",
        include_str!("../../../../migrations/sqlite/046_asset_reports.sql"),
    ),
    (
        "047_console_permissions.sql",
        include_str!("../../../../migrations/sqlite/047_console_permissions.sql"),
    ),
    (
        "048_procurement.sql",
        include_str!("../../../../migrations/sqlite/048_procurement.sql"),
    ),
    (
        "049_repair_parts.sql",
        include_str!("../../../../migrations/sqlite/049_repair_parts.sql"),
    ),
    (
        "050_dashboard_shares.sql",
        include_str!("../../../../migrations/sqlite/050_dashboard_shares.sql"),
    ),
    (
        "051_webhook_delivery_payload.sql",
        include_str!("../../../../migrations/sqlite/051_webhook_delivery_payload.sql"),
    ),
    (
        "052_change_set_claimed_at.sql",
        include_str!("../../../../migrations/sqlite/052_change_set_claimed_at.sql"),
    ),
    (
        "053_console_totp_last_step.sql",
        include_str!("../../../../migrations/sqlite/053_console_totp_last_step.sql"),
    ),
    (
        "054_roster_absence.sql",
        include_str!("../../../../migrations/sqlite/054_roster_absence.sql"),
    ),
    (
        "055_google_sync_conflicts.sql",
        include_str!("../../../../migrations/sqlite/055_google_sync_conflicts.sql"),
    ),
];

impl DatabasePool {
    /// Create a new SQLite database pool from a file path and run migrations.
    pub async fn new_sqlite(path: &str) -> Result<Self> {
        let pool = SqlitePool::connect(path).await?;
        Self::run_migrations(&pool).await?;
        Ok(DatabasePool::Sqlite(pool))
    }

    /// Create a new in-memory SQLite database pool and run migrations. Useful for testing.
    pub async fn new_sqlite_memory() -> Result<Self> {
        let pool = SqlitePool::connect(":memory:").await?;
        Self::run_migrations(&pool).await?;
        Ok(DatabasePool::Sqlite(pool))
    }

    /// Default per-tenant Postgres pool size. Hosted multi-tenant runs hold
    /// one pool per cached tenant, so this must stay small to avoid blowing
    /// past Postgres' `max_connections` (default 100). The OSS single-tenant
    /// path opens exactly one pool, so the smaller default is fine there too.
    pub const DEFAULT_POSTGRES_MAX_CONNECTIONS: u32 = 3;

    /// Create a new PostgreSQL database pool. Sets `search_path` to the provided
    /// schema so all subsequent queries are scoped to that schema.
    ///
    /// `schema` MUST satisfy `is_valid_pg_schema` — callers should validate first
    /// (config validation ensures this for the OSS path). Passing an invalid
    /// schema returns an error rather than allowing SQL injection via DDL.
    pub async fn new_postgres(url: &str, schema: &str) -> Result<Self> {
        Self::new_postgres_with_max_connections(url, schema, Self::DEFAULT_POSTGRES_MAX_CONNECTIONS)
            .await
    }

    /// Same as [`new_postgres`](Self::new_postgres) but with an explicit `max_connections` cap,
    /// for callers (e.g. the hosted multi-tenant runtime) that need to size
    /// per-tenant pools relative to a configured budget.
    pub async fn new_postgres_with_max_connections(
        url: &str,
        schema: &str,
        max_connections: u32,
    ) -> Result<Self> {
        if !is_valid_pg_schema(schema) {
            return Err(ChalkError::Config(format!(
                "invalid postgres schema name: {schema}"
            )));
        }
        let opts = PgConnectOptions::from_str(url)
            .map_err(|e| ChalkError::Config(format!("invalid postgres url: {e}")))?
            .options([("search_path", schema)]);
        let pool = PgPoolOptions::new()
            .max_connections(max_connections.max(1))
            .connect_with(opts)
            .await?;
        Ok(DatabasePool::Postgres(pool))
    }

    /// A stable 64-bit advisory-lock key for a schema name.
    ///
    /// Postgres advisory locks are a flat namespace of integers, so the mapping has
    /// to be deterministic (every racer must derive the same key) and well spread
    /// (two tenants colliding would serialise unrelated migrations, which is slow
    /// but still correct).
    fn schema_advisory_key(schema: &str) -> i64 {
        // FNV-1a: tiny, no dependency, and good enough for a lock namespace.
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for b in schema.as_bytes() {
            hash ^= *b as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash as i64
    }

    /// Execute DDL that is meant to be idempotent, tolerating the catalog unique
    /// violation two concurrent callers can produce.
    ///
    /// Postgres's `IF NOT EXISTS` is a check-then-act against the system catalog
    /// and takes no lock. Two sessions issuing the same `CREATE SCHEMA IF NOT
    /// EXISTS` or `CREATE TABLE IF NOT EXISTS` at the same instant both observe
    /// "not there", both attempt the insert, and the loser fails with SQLSTATE
    /// 23505 on `pg_namespace` or `pg_class`. This is documented upstream and is
    /// not something `IF NOT EXISTS` was ever going to prevent.
    ///
    /// Losing that race means the object now exists, which is the outcome the
    /// caller asked for — so [`PG_CATALOG_RACE_SQLSTATE`] here is success, not
    /// failure. Any other error propagates untouched.
    ///
    /// The migration runner holds the schema's advisory lock while calling
    /// this, so two runners of *this* code never race here; the tolerance is
    /// for anything else creating the same objects (an older binary mid-deploy,
    /// an operator's psql session).
    async fn execute_idempotent_ddl(conn: &mut PgConnection, sql: &str) -> Result<()> {
        match dyn_query(sql).execute(&mut *conn).await {
            Ok(_) => Ok(()),
            Err(sqlx::Error::Database(e))
                if e.code().as_deref() == Some(PG_CATALOG_RACE_SQLSTATE) =>
            {
                // Somebody else created it a moment ago. That is the goal state.
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Run Postgres migrations into the provided schema. Creates the schema if
    /// it doesn't exist, then applies each migration file in order. Tracks
    /// applied versions in `PG_META_TABLE` to avoid re-running.
    ///
    /// Modelled by `formal/tla/MigrationRunner.tla`. Everything runs on ONE
    /// dedicated connection, under the schema's session advisory lock:
    ///
    /// - The lock serialises whole runs per schema. Claim-and-skip alone does
    ///   not: a loser that skips moves straight on and applies the next
    ///   migration against a schema the winner has not finished building
    ///   (`relation "users" does not exist`).
    /// - Each migration is one transaction that claims its version *and*
    ///   applies its file (`apply_postgres_migration`). The claim used
    ///   to commit on its own first, so a file that failed — or a process that
    ///   died — after the claim left the version recorded with its DDL
    ///   missing, and every later run skipped it for good.
    /// - The lock is released on every exit path. It used to be released only
    ///   on success; an error returned early with the lock still held by a
    ///   session that went back into the pool, so the next run for that
    ///   tenant blocked in `pg_advisory_lock` forever.
    /// - `search_path` is set with `SET LOCAL` inside each migration's
    ///   transaction on that same connection. It used to be a session-level
    ///   `SET` on whichever pooled connection the pool handed out, while the
    ///   DDL ran on other pooled connections — so the migrations landed in the
    ///   pool's default schema rather than `schema` whenever the two differed,
    ///   and the connection that did get the `SET` went back to the pool
    ///   pointing at `schema` for every later query.
    pub async fn run_migrations_postgres(&self, schema: &str) -> Result<()> {
        let pool = match self {
            DatabasePool::Postgres(p) => p,
            _ => {
                return Err(ChalkError::Config(
                    "run_migrations_postgres called on non-Postgres pool".into(),
                ))
            }
        };
        if !is_valid_pg_schema(schema) {
            return Err(ChalkError::Config(format!(
                "invalid postgres schema name: {schema}"
            )));
        }

        let mut conn = pool.acquire().await?;
        // Derived from the schema name so two different tenants never block
        // each other, and one deterministic key per tenant.
        let lock_key = Self::schema_advisory_key(schema);
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(lock_key)
            .execute(&mut *conn)
            .await?;

        let outcome = Self::migrate_locked_schema(&mut conn, schema).await;

        // Explicit rather than relying on the connection returning to the
        // pool: a session-level advisory lock outlives the `PoolConnection`
        // handle. Released whether or not the run succeeded.
        let unlocked = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(lock_key)
            .execute(&mut *conn)
            .await;
        if unlocked.is_err() {
            // The session may still hold the lock. Closing it is the only
            // way to be sure Postgres drops it; returning it to the pool
            // would park the lock there.
            let _ = conn.detach().close().await;
        }
        outcome?;
        unlocked?;
        Ok(())
    }

    /// The body of [`Self::run_migrations_postgres`], run while the schema's
    /// advisory lock is held on `conn`.
    async fn migrate_locked_schema(conn: &mut PgConnection, schema: &str) -> Result<()> {
        Self::execute_idempotent_ddl(conn, &format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .await?;
        Self::execute_idempotent_ddl(
            conn,
            &format!(
                "CREATE TABLE IF NOT EXISTS \"{schema}\".{PG_META_TABLE} (\
                    version TEXT PRIMARY KEY, \
                    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()\
                )"
            ),
        )
        .await?;
        for (version, sql) in POSTGRES_MIGRATIONS {
            Self::apply_postgres_migration(conn, schema, version, sql).await?;
        }
        Ok(())
    }

    /// Claim `version` and apply `sql` in ONE transaction. Returns whether
    /// this call applied it (`false`: already recorded).
    ///
    /// Postgres DDL is transactional and `raw_sql` runs the whole file inside
    /// the open transaction, so a failure anywhere rolls back the claim with
    /// the DDL — the version is recorded exactly when its schema change is.
    /// No migration may contain a statement Postgres refuses inside a
    /// transaction block (`CREATE INDEX CONCURRENTLY`, `VACUUM`);
    /// `postgres_migrations_run_inside_a_transaction` enforces that.
    async fn apply_postgres_migration(
        conn: &mut PgConnection,
        schema: &str,
        version: &str,
        sql: &'static str,
    ) -> Result<bool> {
        let mut tx = conn.begin().await?;
        dyn_query(&format!("SET LOCAL search_path TO \"{schema}\""))
            .execute(&mut *tx)
            .await?;
        let claimed = dyn_query(&format!(
            "INSERT INTO {PG_META_TABLE} (version) VALUES ($1) \
             ON CONFLICT DO NOTHING RETURNING version"
        ))
        .bind(version)
        .fetch_optional(&mut *tx)
        .await?;
        if claimed.is_none() {
            tx.rollback().await?;
            return Ok(false);
        }
        sqlx::raw_sql(sql).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn run_migrations(pool: &SqlitePool) -> Result<()> {
        // Enable foreign keys
        sqlx::query("PRAGMA foreign_keys = ON;")
            .execute(pool)
            .await?;

        // NOTE: there is no version table here — every file re-runs on every
        // call, and the split below is a naive character split with no SQL
        // parsing. See the `SQLITE_MIGRATIONS` doc comment.
        //
        // Full-line `--` comments are stripped *before* the split, so a
        // semicolon inside a comment can no longer corrupt a migration — a
        // mistake that shipped broken migrations 028 and 030. The guard is here
        // rather than in a "remember not to" rule because a failing boot is not
        // a thing to rely on catching in review.
        for (file, migration_sql) in SQLITE_MIGRATIONS {
            let without_comments = strip_full_line_sql_comments(migration_sql);
            for statement in without_comments.split(';') {
                let trimmed = statement.trim();
                if !trimmed.is_empty() && !trimmed.starts_with("PRAGMA") {
                    // A statement that already ran on an earlier boot.
                    let result = dyn_query(trimmed).execute(pool).await;
                    if let Err(e) = &result {
                        let msg = e.to_string();
                        if is_sqlite_rerun_error(&msg) {
                            continue;
                        }
                        // Name the file: a bare syntax error on a fragment is
                        // otherwise almost impossible to trace back to a
                        // migration, which is exactly how a stray semicolon in
                        // a comment hides.
                        return Err(ChalkError::Config(format!(
                            "sqlite migration {file} failed: {msg}"
                        )));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Remove whole-line `--` comments so the naive split on `;` cannot be
/// corrupted by a semicolon inside a comment. Only full-line comments are
/// stripped — an inline `--` after SQL on the same line is left alone, because
/// stripping it would also eat a `--` inside a string literal, and every
/// historical incident has been a comment on its own line.
fn strip_full_line_sql_comments(sql: &str) -> String {
    sql.lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {

    /// A semicolon inside a full-line comment must not survive to corrupt the
    /// naive split — the exact failure that broke migrations 028 and 030.
    #[test]
    fn a_semicolon_in_a_comment_cannot_split_a_migration() {
        let sql = "-- splits naively on ';', which used to break here\n\
                   CREATE TABLE t (id TEXT);\n\
                   INSERT INTO t VALUES ('a');";
        let cleaned = super::strip_full_line_sql_comments(sql);
        // The whole-line comment (with its stray ';') is gone…
        assert!(!cleaned.contains("splits naively"));
        // …and the split now yields exactly the two real statements, where
        // before it split the comment and produced a broken fragment.
        let statements: Vec<&str> = cleaned
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        assert_eq!(statements.len(), 2, "just CREATE and INSERT");
        assert!(statements[0].starts_with("CREATE TABLE t"));
        assert!(statements[1].starts_with("INSERT INTO t"));
    }

    /// Every racer must derive the same key, or the lock serialises nothing.
    #[test]
    fn the_advisory_key_is_stable_and_per_schema() {
        assert_eq!(
            DatabasePool::schema_advisory_key("tenant_acme"),
            DatabasePool::schema_advisory_key("tenant_acme"),
            "the same schema must always map to the same lock key"
        );
        // Different tenants must not serialise on each other. Collisions are
        // merely slow rather than wrong, but they should not happen for names
        // this similar.
        assert_ne!(
            DatabasePool::schema_advisory_key("tenant_acme"),
            DatabasePool::schema_advisory_key("tenant_acmf")
        );
        assert_ne!(
            DatabasePool::schema_advisory_key("tenant_a"),
            DatabasePool::schema_advisory_key("tenant_b")
        );
    }
    use super::*;
    use crate::db::sqlite::SqliteRepository;
    use chalk_model::models::asset::{Asset, AssetFilter};
    use chalk_model::models::page::PageRequest;
    use chalk_model::repository::AssetRepository;

    /// Strip `--` line comments, returning what SQLite would actually parse.
    fn strip_line_comments(sql: &str) -> String {
        sql.lines()
            .map(|line| match line.find("--") {
                Some(idx) => &line[..idx],
                None => line,
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn sqlite_migration_dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../migrations/sqlite")
            .canonicalize()
            .expect("migrations/sqlite must exist")
    }

    fn postgres_migration_dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../migrations/postgres")
            .canonicalize()
            .expect("migrations/postgres must exist")
    }

    fn sql_files_in(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("readable migration dir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".sql"))
            .collect();
        names.sort();
        names
    }

    /// Timestamps that SQL *compares* must never take a `DEFAULT
    /// (datetime('now'))`.
    ///
    /// Comparison on a TEXT timestamp is lexicographic, and the two formats in
    /// play do not sort against each other: SQLite's `datetime()` emits
    /// `2026-07-27 01:00:00` while every writer in `sqlite.rs` emits RFC 3339
    /// `2026-07-27T01:00:00+00:00`. A space is 0x20 and `T` is 0x54, so a
    /// default-written value always sorts *below* a code-written one — and
    /// `WHERE started_at < :cutoff` then matches rows it should not.
    ///
    /// That is not hypothetical. It produced a wrong result twice while this
    /// module was being built: once making history render out of order, and
    /// once making startup recovery sweep a job whose worker was still alive.
    /// Both times the malformed rows were hand-written SQL rather than
    /// application writes — but a `DEFAULT` would make the application produce
    /// them, which is why this guards the schema rather than the callers.
    ///
    /// `created_at` is exempt: it is displayed and ordered within one format,
    /// never compared against a code-generated bound.
    #[test]
    fn compared_timestamp_columns_have_no_sqlite_default() {
        // Columns some query compares against a bound the code generates.
        const COMPARED: [&str; 3] = ["started_at", "run_after", "finished_at"];

        for (file, sql) in SQLITE_MIGRATIONS {
            for (lineno, line) in sql.lines().enumerate() {
                let code = line.split("--").next().unwrap_or("");
                let Some(col) = COMPARED.iter().find(|c| code.trim_start().starts_with(**c)) else {
                    continue;
                };
                assert!(
                    !code.to_ascii_lowercase().contains("datetime('now')"),
                    "{file}:{}: `{col}` defaults to SQLite's datetime('now'), which \
                     does not sort against the RFC 3339 the code writes. A row \
                     taking this default would compare wrongly in every \
                     `{col} < ?` query:\n  {line}",
                    lineno + 1
                );
            }
        }
    }

    /// The trap this whole suite exists for: a semicolon inside a comment
    /// splits the following statement in half, and the resulting syntax error
    /// is neither "duplicate column" nor "already exists", so it propagates and
    /// fails every boot.
    #[test]
    fn sqlite_migrations_have_no_semicolons_in_comments() {
        for (file, sql) in SQLITE_MIGRATIONS {
            for (lineno, line) in sql.lines().enumerate() {
                if let Some(idx) = line.find("--") {
                    assert!(
                        !line[idx..].contains(';'),
                        "{file}:{}: semicolon inside a comment. The SQLite \
                         migration runner splits on ';' with no SQL parsing, so \
                         this cuts the next statement in half:\n  {line}",
                        lineno + 1
                    );
                }
            }
        }
    }

    /// A fragment containing only comments is still non-empty after `trim()`,
    /// so the runner would hand it to SQLite as a statement. That happens when
    /// a file ends with a trailing comment after its last semicolon.
    #[test]
    fn sqlite_migrations_have_no_comment_only_statements() {
        for (file, sql) in SQLITE_MIGRATIONS {
            for (idx, fragment) in sql.split(';').enumerate() {
                if fragment.trim().is_empty() {
                    continue;
                }
                assert!(
                    !strip_line_comments(fragment).trim().is_empty(),
                    "{file}: fragment {idx} is comments only. The runner would \
                     execute it as a statement — move the comment above the \
                     preceding statement's terminator."
                );
            }
        }
    }

    /// Every registered file must be re-runnable, which rules out `CREATE
    /// TABLE` without `IF NOT EXISTS` and any seed DML or backfill.
    #[test]
    fn sqlite_migrations_are_create_if_not_exists_only() {
        for (file, sql) in SQLITE_MIGRATIONS {
            let bare = strip_line_comments(sql);
            let upper = bare.to_uppercase();
            for forbidden in ["DROP TABLE", "DROP INDEX", "CREATE TRIGGER", "DELETE FROM"] {
                assert!(
                    !upper.contains(forbidden),
                    "{file}: contains `{forbidden}`, which re-runs on every boot"
                );
            }
            for statement in bare.split(';') {
                let s = statement.trim().to_uppercase();
                if s.starts_with("CREATE TABLE") {
                    assert!(
                        s.starts_with("CREATE TABLE IF NOT EXISTS"),
                        "{file}: CREATE TABLE without IF NOT EXISTS"
                    );
                }
                if s.starts_with("CREATE INDEX") || s.starts_with("CREATE UNIQUE INDEX") {
                    assert!(
                        s.contains("IF NOT EXISTS"),
                        "{file}: CREATE INDEX without IF NOT EXISTS"
                    );
                }
            }
        }
    }

    /// Registration trap: both `include_str!` lists are hand-maintained, so a
    /// new file silently does nothing until it is added.
    #[test]
    fn every_sqlite_migration_file_is_registered() {
        let registered: Vec<String> = SQLITE_MIGRATIONS
            .iter()
            .map(|(f, _)| (*f).to_string())
            .collect();
        for file in sql_files_in(&sqlite_migration_dir()) {
            assert!(
                registered.contains(&file),
                "migrations/sqlite/{file} is not in SQLITE_MIGRATIONS — it will never run"
            );
        }
    }

    #[test]
    fn every_postgres_migration_file_is_registered() {
        let registered: Vec<String> = POSTGRES_MIGRATIONS
            .iter()
            .map(|(v, _)| format!("{v}.sql"))
            .collect();
        for file in sql_files_in(&postgres_migration_dir()) {
            assert!(
                registered.contains(&file),
                "migrations/postgres/{file} is not in POSTGRES_MIGRATIONS — it will never run"
            );
        }
    }

    /// The two dialects must stay in lockstep, or a tenant migrated on one
    /// backend has a schema the other cannot read.
    #[test]
    fn sqlite_and_postgres_migration_sets_are_paired() {
        let sqlite: Vec<&str> = SQLITE_MIGRATIONS
            .iter()
            .map(|(f, _)| f.trim_end_matches(".sql"))
            .collect();
        let postgres: Vec<&str> = POSTGRES_MIGRATIONS.iter().map(|(v, _)| *v).collect();
        assert_eq!(sqlite, postgres, "migration lists diverged");
    }

    /// **The guard.** SQLite has no migration version table, so a second
    /// process start re-executes every statement. This opens the same database
    /// file twice in one process and asserts the second run is clean and the
    /// schema still works.
    #[tokio::test]
    async fn sqlite_migrations_are_re_runnable_across_process_starts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rerun.db");
        let url = format!("sqlite://{}?mode=rwc", path.display());

        // First "process start".
        let first = DatabasePool::new_sqlite(&url).await.expect("first migrate");
        drop(first);

        // Second "process start" against the already-migrated file. Every
        // statement in every file runs again. This must not error.
        let second = DatabasePool::new_sqlite(&url)
            .await
            .expect("second migrate must be clean — a stray ';' in a comment fails here");

        let pool = match &second {
            DatabasePool::Sqlite(p) => p.clone(),
            DatabasePool::Postgres(_) => unreachable!(),
        };

        // A third run on the live pool, for good measure.
        DatabasePool::run_migrations(&pool)
            .await
            .expect("third migrate must be clean");

        // The schema still works after three passes: the 019/021/022 tables
        // exist exactly once and accept writes.
        for table in [
            "assets",
            "asset_events",
            "google_device_sync_cursors",
            "google_device_sync_runs",
            "change_sets",
            "change_set_items",
        ] {
            let count: (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            )
            .bind(table)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(count.0, 1, "table {table} missing or duplicated");
        }

        let repo = SqliteRepository::new(pool);
        let asset = Asset::new("asset-rerun");
        repo.create_asset(&asset).await.unwrap();
        let page = repo
            .list_assets(&AssetFilter::default(), PageRequest::default())
            .await
            .unwrap();
        assert_eq!(page.total, 1);
    }

    /// Cursor rows must come from code, never from a migration: a seed INSERT
    /// would re-run on every boot and clobber a live `page_token`.
    #[tokio::test]
    async fn device_sync_cursors_are_not_seeded_by_the_migration() {
        let pool = match DatabasePool::new_sqlite_memory().await.unwrap() {
            DatabasePool::Sqlite(p) => p,
            DatabasePool::Postgres(_) => unreachable!(),
        };
        let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM google_device_sync_cursors")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count.0, 0);
    }

    /// Every migration file on disk is registered in the `include_str!` array.
    ///
    /// The arrays are hand-maintained, which makes a forgotten entry the
    /// obvious failure mode — and a silent one: the file sits in the directory
    /// looking applied, while the column it adds simply does not exist. The
    /// symptom arrives much later as "no such column" from a query nobody
    /// touched. This turns that into a failing test the moment the file is
    /// added.
    #[test]
    fn every_migration_file_on_disk_is_registered() {
        for (dialect, registered) in [
            ("sqlite", SQLITE_MIGRATIONS),
            ("postgres", POSTGRES_MIGRATIONS),
        ] {
            let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../migrations")
                .join(dialect);
            let mut on_disk: Vec<String> = std::fs::read_dir(&dir)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.ends_with(".sql"))
                .collect();
            on_disk.sort();

            for file in &on_disk {
                // The two arrays name their entries differently — SQLite keeps
                // the `.sql` suffix, Postgres does not — so compare on the
                // stem, which is the part that actually identifies a migration.
                let stem = file.trim_end_matches(".sql");
                assert!(
                    registered
                        .iter()
                        .any(|(name, _)| name.trim_end_matches(".sql") == stem),
                    "migrations/{dialect}/{file} exists but is not in {}_MIGRATIONS — \
                     it will never run, and the column it adds will be missing at runtime",
                    dialect.to_uppercase()
                );
            }
            assert_eq!(
                registered.len(),
                on_disk.len(),
                "{dialect}: {} registered vs {} on disk",
                registered.len(),
                on_disk.len()
            );
        }
    }

    /// The two dialects must stay in step. A migration added to one and not the
    /// other is a schema that silently diverges by backend — and the parity
    /// suite only runs with Docker, so it can go unnoticed for a long time.
    #[test]
    fn the_two_dialects_have_the_same_migrations() {
        let sqlite: Vec<&str> = SQLITE_MIGRATIONS
            .iter()
            .map(|(n, _)| n.trim_end_matches(".sql"))
            .collect();
        let postgres: Vec<&str> = POSTGRES_MIGRATIONS
            .iter()
            .map(|(n, _)| n.trim_end_matches(".sql"))
            .collect();
        assert_eq!(sqlite, postgres);
    }

    /// The helpdesk schema lands, and re-running the migration does not reset
    /// a district's ticket numbering.
    ///
    /// The counter row is seeded by the migration itself, which is the one
    /// exception to "no seed DML" in the SQLite set — and every migration file
    /// re-executes on every process start. `INSERT OR IGNORE` is what makes
    /// that safe; without it the second boot would send the next ticket back
    /// to number 1 and collide with an existing one.
    #[tokio::test]
    async fn the_tickets_schema_applies_and_survives_a_re_run() {
        let pool = match DatabasePool::new_sqlite_memory().await.unwrap() {
            DatabasePool::Sqlite(p) => p,
            DatabasePool::Postgres(_) => unreachable!("tests use sqlite memory"),
        };
        for table in [
            "tickets",
            "ticket_comments",
            "ticket_attachments",
            "ticket_counters",
        ] {
            let n: (i64,) =
                sqlx::query_as("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1")
                    .bind(table)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(n.0, 1, "{table} was not created");
        }

        let rows: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM ticket_counters")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows.0, 1, "exactly one counter row");

        sqlx::query("UPDATE ticket_counters SET next_number = 42")
            .execute(&pool)
            .await
            .unwrap();
        DatabasePool::run_migrations(&pool).await.unwrap();
        let after: (i64,) = sqlx::query_as("SELECT next_number FROM ticket_counters")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            after.0, 42,
            "a re-run must not reset live ticket numbering to 1"
        );
    }

    /// sqlx 0.9 refuses a non-`'static` query string unless it is wrapped.
    /// `dyn_query` is that wrap; this is the contract the call sites rely on.
    #[tokio::test]
    async fn dyn_query_runs_runtime_assembled_sql() {
        let pool = sqlx::SqlitePool::connect(":memory:").await.unwrap();
        let table = "dyn_query_probe";
        super::dyn_query::<sqlx::Sqlite>(&format!("CREATE TABLE {table} (n INTEGER NOT NULL)"))
            .execute(&pool)
            .await
            .unwrap();
        super::dyn_query::<sqlx::Sqlite>(&format!("INSERT INTO {table} (n) VALUES (7)"))
            .execute(&pool)
            .await
            .unwrap();
        let n: (i64,) = sqlx::query_as("SELECT n FROM dyn_query_probe")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n.0, 7);
    }

    /// `formal/tla/MigrationRunner.tla` against this file. The literal facts
    /// are compared directly; the three structural ones (claim and apply in
    /// one transaction, unlock on every exit, `SET LOCAL`) are read from the
    /// runner's source, so reverting any of them fails here as well as in TLC.
    #[test]
    fn conforms_to_tla_migration_runner() {
        use super::contract_tests::fn_body;
        let spec = chalk_formal::Spec::load("MigrationRunner");
        spec.assert_strings("SwallowedSqliteErrors", SQLITE_RERUN_ERRORS);
        assert!(
            spec.strings("RerunErrors")
                .iter()
                .all(|e| is_sqlite_rerun_error(e)),
            "every error a re-run raises must be one the SQLite runner swallows"
        );
        spec.assert_value("CatalogRaceSqlstate", PG_CATALOG_RACE_SQLSTATE);
        spec.assert_value("MetaTable", PG_META_TABLE);

        let src = include_str!("mod.rs");
        let apply = fn_body(src, "apply_postgres_migration");
        let atomic = apply.contains("conn.begin()")
            && apply.contains(".bind(version)")
            && apply.contains("sqlx::raw_sql(sql).execute(&mut *tx)")
            && apply.contains("tx.commit()");
        spec.assert_value("ClaimAndApplyAtomic", atomic);

        let run = fn_body(src, "run_migrations_postgres");
        // The body runs WITHOUT `?`, so an error still reaches the unlock.
        let unlock_always = run
            .contains("let outcome = Self::migrate_locked_schema(&mut conn, schema).await;")
            && run.find("pg_advisory_unlock") > run.find("let outcome")
            && run.contains("conn.detach().close()");
        spec.assert_value("UnlockOnEveryExit", unlock_always);

        let scope = if apply.contains("SET LOCAL search_path")
            && !src.contains(concat!("\"SET ", "search_path"))
        {
            "local"
        } else {
            "session"
        };
        spec.assert_value("SearchPathScope", scope);
    }

    #[test]
    fn sqlite_rerun_errors_are_recognised_and_nothing_else_is() {
        assert!(is_sqlite_rerun_error(
            "error returned from database: (code: 1) duplicate column name: payload"
        ));
        assert!(is_sqlite_rerun_error("index idx_x already exists"));
        assert!(!is_sqlite_rerun_error("near \"CREAT\": syntax error"));
        assert!(!is_sqlite_rerun_error("no such table: users"));
    }

    /// `apply_postgres_migration` runs each file inside the transaction that
    /// claims its version. Postgres refuses some statements inside a
    /// transaction block, and a file that opens or closes its own transaction
    /// would commit the claim early — reintroducing "recorded but not applied".
    #[test]
    fn postgres_migrations_run_inside_a_transaction() {
        const FORBIDDEN: [&str; 7] = [
            "CONCURRENTLY",
            "VACUUM",
            "BEGIN",
            "COMMIT",
            "ROLLBACK",
            "ADD VALUE",
            "CREATE DATABASE",
        ];
        for (version, sql) in POSTGRES_MIGRATIONS {
            let code = strip_line_comments(sql).to_uppercase();
            for word in FORBIDDEN {
                let found = code
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .filter(|token| !token.is_empty())
                    .collect::<Vec<_>>()
                    .windows(word.split(' ').count())
                    .any(|w| w.join(" ") == word);
                assert!(
                    !found,
                    "{version}: `{word}` cannot run inside the migration's transaction"
                );
            }
        }
    }

    /// Tenant isolation rests on `search_path`: every migration and every
    /// repository query names tables unqualified. A file that sets its own
    /// path or names a schema would write outside the tenant it is run for.
    #[test]
    fn postgres_migrations_never_name_a_schema() {
        for (version, sql) in POSTGRES_MIGRATIONS {
            let code = strip_line_comments(sql).to_lowercase();
            assert!(
                !code.contains("search_path") && !code.contains("public."),
                "{version}: migrations must not set search_path or name a schema"
            );
        }
    }

    /// The runner validates the schema name before it touches the database,
    /// so an injection attempt fails as a config error even when the server
    /// is unreachable.
    #[tokio::test]
    async fn postgres_runner_rejects_an_invalid_schema_before_connecting() {
        let pool = DatabasePool::Postgres(
            PgPoolOptions::new()
                .connect_lazy("postgres://nobody@127.0.0.1:1/none")
                .unwrap(),
        );
        let err = pool
            .run_migrations_postgres("x\"; DROP SCHEMA public; --")
            .await
            .unwrap_err();
        assert!(matches!(err, ChalkError::Config(_)), "got {err:?}");
    }

    /// The runner pins one connection across awaits. Its future must stay
    /// `Send`, because hosted tenants are migrated from axum handlers.
    #[tokio::test]
    async fn postgres_runner_future_is_send() {
        fn assert_send<T: Send>(_: &T) {}
        let pool = DatabasePool::Postgres(
            PgPoolOptions::new()
                .connect_lazy("postgres://nobody@127.0.0.1:1/none")
                .unwrap(),
        );
        let fut = pool.run_migrations_postgres("tenant_a");
        assert_send(&fut);
        drop(fut);
    }
}
