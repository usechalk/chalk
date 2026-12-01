# Architecture

Chalk is a Rust workspace monorepo that compiles into a single binary. The architecture follows a layered design with clear separation of concerns.

## Crate Overview

```
chalk (workspace)
├── crates/
│   ├── model/         # chalk-model: data models, config, repository traits, errors
│   ├── db/            # chalk-db: SQLite/Postgres repositories, migrations
│   ├── services/      # chalk-services: connectors, sync engine, domain services
│   ├── core/          # chalk-core: facade re-exporting the three above
│   ├── cli/           # Binary entry point and CLI commands
│   ├── console/       # Web admin UI (Askama + HTMX)
│   ├── idp/           # SAML 2.0 identity provider
│   ├── google-sync/   # Google Workspace provisioning
│   ├── ad-sync/       # Active Directory / Entra ID provisioning
│   ├── devices/       # MDM device sync and the matching ladder
│   ├── agent/         # AI diagnostic agent
│   ├── marketplace/   # App marketplace integrations
│   ├── telemetry/     # Anonymous usage telemetry
│   └── formal/        # Test-only glue between the TLA+ specs and the code
├── migrations/
│   └── sqlite/        # SQL migration scripts
└── docs/              # Documentation
```

## Domain crates (`chalk-model`, `chalk-db`, `chalk-services`, `chalk-core`)

The domain is split into three crates so an edit recompiles only what
depends on it:

| Crate | Holds | Depends on |
|---|---|---|
| `chalk-model` | `models/`, `config`, the repository traits (`repository`), `error`, `crypto`, `auth`, `totp`, `cookies`, `http`, `email`, `mail`, `ldap`, `analytics` | no other Chalk crate |
| `chalk-db` | `db/`: pool setup, migrations, secret sealing, `SqliteRepository`, `PostgresRepository` | `chalk-model` |
| `chalk-services` | `connectors/`, `oneroster_csv/`, `migration/`, `sync`, `change_plan`, `change_commit`, `jobs`, `ticket_service`, `inbound_email`, `attachments`, `webhooks`, ... | `chalk-model` (`chalk-db` only for its tests) |
| `chalk-core` | nothing: `pub use` of the three crates | all three |

Services reach storage only through the repository traits, so a change in
`chalk-db` never recompiles `chalk-services`, and neither of them is
recompiled by the other. `chalk-core` keeps every historical
`chalk_core::…` path working (`chalk_core::db` is `chalk_db::db`,
`chalk_core::models` is `chalk_model::models`, and so on);
`crates/core/tests/public_paths.rs` guards that. The interface crates
(`chalk-console`, `chalk-idp`, `chalk-cli`, `chalk-devices`) use the facade;
`chalk-google-sync`, `chalk-ad-sync` and `chalk-agent` depend on
`chalk-model` directly. `architecture.json` enforces the direction
(`domain:model` / `domain:persistence` / `domain:service` / `domain:facade`).

### Models (`chalk-model`: `models/`)

OneRoster 1.1 compliant data models:

| Model | Description |
|-------|-------------|
| `User` | Students, teachers, administrators |
| `Org` | Schools, districts, departments |
| `Course` | Course catalog entries |
| `Class` | Scheduled class sections |
| `Enrollment` | User-to-class assignments |
| `AcademicSession` | Terms and grading periods |
| `Demographics` | Student demographic data |

All models use `#[serde(rename_all = "camelCase")]` for OneRoster JSON/CSV compatibility.

### Database Layer (`chalk-db`: `db/`; traits in `chalk-model`: `repository`)

- **`DatabasePool`** — Enum abstracting over SQLite (and future PostgreSQL)
- **Repository traits** — 15+ async traits defining CRUD operations
- **`SqliteRepository`** — SQLite implementation of all repository traits
- **`ChalkRepository`** — Supertrait combining all repository traits

Migrations are embedded via `include_str!` and run at startup.

### Connectors (`chalk-services`: `connectors/`)

SIS connector trait and implementations:

```rust
#[async_trait]
pub trait SisConnector: Send + Sync {
    async fn full_sync(&self) -> Result<SyncPayload>;
    async fn test_connection(&self) -> Result<()>;
    fn provider_name(&self) -> &str;
}
```

Implementations: PowerSchool, Infinite Campus, Skyward.

### Sync Engine (`chalk-services`: `sync.rs`)

`SyncEngine<R: ChalkRepository>` orchestrates full data syncs:
1. Fetches `SyncPayload` from connector
2. Persists entities in dependency order (orgs → sessions → users → courses → classes → enrollments → demographics)
3. Sweeps for absences (`sweep_absences`): claims every listed record for the
   run's source (`roster_record_sources`), then, for each collection the
   payload's `SnapshotScope` marks complete (a full REST fetch; a CSV file the
   manifest declares `bulk`), marks the active records of that source missing
   from it `tobedeleted` in one locked transaction per collection
   (`mark_absent_records`), unless that exceeds `[sis] max_deletion_fraction`
4. Records sync run metadata: counts, and the guard's warning if it refused

The console's "Sync now" calls the same `sweep_absences`, and `--dry-run`
plans it without writing (`SyncEngine::preview`). Modelled in
`formal/tla/RosterAbsenceSweep.tla` and `SisSyncRun.tla`.

### OneRoster CSV (`oneroster_csv/`)

Read and write OneRoster 1.1 bulk CSV format:
- `reader.rs` — Parses CSV directory into `SyncPayload`
- `writer.rs` — Writes `SyncPayload` to CSV files
- `manifest.rs` — Parses `manifest.csv` metadata

### Migration (`migration/`)

Parsers for Clever and ClassLink export formats, producing `MigrationPlan` structs with roster data and cutover steps.

### Crypto (`crypto.rs`)

AES-256-GCM encryption for sensitive data at rest (SIS credentials, API tokens).

## CLI Crate (`chalk-cli`)

Single binary with subcommands:

| Command | Description |
|---------|-------------|
| `chalk init` | Initialize data directory and database |
| `chalk sync` | Run SIS data sync |
| `chalk serve` | Start admin console web server |
| `chalk status` | Show instance status |
| `chalk update` | Check for updates |
| `chalk import` | Import OneRoster CSV data |
| `chalk export` | Export data to OneRoster CSV |
| `chalk migrate` | Migrate from Clever or ClassLink |
| `chalk google-sync` | Run Google Workspace sync |

## Console Crate (`chalk-console`)

HTMX-powered admin web UI served by the binary:

- **Askama templates** — Compile-time checked Jinja2 templates
- **HTMX** — Partial page updates without JavaScript frameworks
- **Auth middleware** — Session-based admin authentication
- **CSRF protection** — Token validation on POST requests
- **OneRoster REST API** — Read-only API at `/api/oneroster/v1p1/`

## IDP Crate (`chalk-idp`)

SAML 2.0 identity provider with:
- Password authentication
- QR badge login (for young students)
- Picture password login
- SAML SSO for Google Workspace

## Data Flow

```
SIS (PowerSchool/IC/Skyward)
    │
    ▼
SIS Connector (full_sync)
    │
    ▼
SyncPayload
    │
    ▼
SyncEngine → SQLite Database
    │              │
    ▼              ▼
Google Sync    Admin Console
    │              │
    ▼              ▼
Google        OneRoster API
Workspace     (REST/CSV)
```

## Security

- Admin console requires authentication
- CSRF tokens on all POST requests
- Security headers (X-Frame-Options, X-Content-Type-Options, etc.)
- AES-256-GCM encryption for sensitive data at rest
- Argon2 password hashing
- Admin audit logging
