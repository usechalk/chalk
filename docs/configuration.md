# Configuration Reference

Chalk uses a TOML configuration file (`chalk.toml`). Generate a default configuration with `chalk init`.

## Sections

### `[chalk]` — Core Settings

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `instance_name` | String | `"My School District"` | Display name for this Chalk instance |
| `data_dir` | String | `/var/lib/chalk` | Directory for database, keys, and certificates |
| `public_url` | String? | — | Public URL for SAML metadata and SSO callbacks |

### `[chalk.database]` — Database

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `driver` | `"sqlite"` \| `"postgres"` | `"sqlite"` | Database driver |
| `path` | String? | — | SQLite file path (required for sqlite driver) |
| `url` | String? | — | PostgreSQL connection URL (required for postgres driver) |

### `[chalk.telemetry]` — Telemetry

Anonymous usage telemetry. **Off by default.** Unless you set `enabled = true`,
nothing is sent and no reporting task runs.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `enabled` | bool | `false` | Send the anonymous report described below |
| `endpoint` | String? | `https://telemetry.chalk.dev/v1/report` | Where reports are POSTed; set it to send them to a collector of your own instead. Must be an absolute `https://` URL with a host; plain `http://` is accepted only for `localhost` or `127.0.0.1` (local testing). Any other value stops `chalk serve` and `chalk status` at startup with an error naming this key, even while `enabled = false` |

**When.** Only `chalk serve` sends, and only with `enabled = true`: one report
10 minutes after the server starts, then one every 24 hours while it keeps
running. A restarted server starts over, so its first report again comes 10
minutes after it starts. Each report is one HTTP POST with a 5-second timeout
and is never retried. A failure is logged as a warning and otherwise ignored,
and shutdown does not wait for a report in flight, so telemetry cannot stop,
slow down or fail the server. If the database cannot be read when a report is
due, nothing is sent until the next one.

**What.** One JSON object with exactly these fields:

| Field | Example | Meaning |
|-------|---------|---------|
| `chalk_version` | `"1.47.0"` | The Chalk version |
| `report_id` | `"0b5e…"` | A random UUID, new for every report. It does not identify the install |
| `sis_provider` | `"powerschool"` | The SIS *type* (`powerschool`, `infinite_campus`, `skyward`, `oneroster_csv`), or `"none"` when `[sis]` is off. Never its URL |
| `student_count_bucket` | `"101-500"` | Students in the roster, as a range: `0`, `1-100`, `101-500`, `501-1000`, `1001-5000`, `5001-10000` or `10000+` |
| `db_driver` | `"sqlite"` | `sqlite` or `postgres` |
| `features_enabled` | `["idp", "google_sync"]` | Which of `idp`, `google_sync`, `agent` and `marketplace` are on |
| `sync_count_24h` | `1` | SIS sync runs of the configured provider started in the last 24 hours |
| `uptime_hours` | `24` | Whole hours since the server started |
| `reported_at` | `"2026-01-15T12:10:00Z"` | When the report was made |

The report never contains the instance or district name, the public URL, a
hostname or IP address, anyone's name or email, credentials, or an exact
student count. Like any HTTP request, the POST itself arrives from your
server's network address.

**See exactly what is sent.** Run the server with
`RUST_LOG=info,chalk_telemetry=debug` and every report's body is logged, byte
for byte, just before it is POSTed. Or set `endpoint` to a listener of your
own (`http://localhost:<port>/…` is accepted for this) and read what
arrives. When telemetry is on, `chalk serve` also logs one
line at startup naming the endpoint.

**Turn it on, off, or redirect it.**

```toml
[chalk.telemetry]
enabled = true          # opt in; set false (or remove the section) to stop
# endpoint = "https://telemetry.district.example/v1/report"   # optional: your own collector
```

Restart `chalk serve` after changing either key. With `enabled = false`
nothing is sent, whatever `endpoint` says.

### `[sis]` — Student Information System

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `enabled` | bool | `true` | Enable SIS sync |
| `provider` | `"PowerSchool"` \| `"InfiniteCampus"` \| `"Skyward"` | `"PowerSchool"` | SIS provider |
| `base_url` | String | — | SIS API base URL |
| `token_url` | String? | — | OAuth token endpoint (required for IC/Skyward) |
| `client_id` | String | — | OAuth client ID |
| `client_secret` | String | — | OAuth client secret |
| `sync_schedule` | String | `"0 2 * * *"` | Cron expression for automatic sync |
| `max_deletion_fraction` | float | `0.2` | Mass-deletion guard: the largest fraction of a collection's active records one sync may mark `tobedeleted` for being missing from the snapshot. More than that and none of that collection's records are marked, and the run carries a warning. `1.0` means no limit, `0.0` never marks anything. Must be between `0.0` and `1.0`. Also applies to `chalk import` |

#### Records that leave the roster

A sync that fetches a **complete** snapshot of a collection marks the records
missing from it `tobedeleted` (with `dateLastModified` set to the time of the
sync), so AD, Entra and Google Workspace sync deprovision the people who left
the district. Records are marked, never deleted.

- **Complete means complete.** A full PowerSchool, Infinite Campus or Skyward
  sync is complete for every collection, because it fails outright unless
  every page of every collection arrives. A OneRoster CSV bundle
  (`provider = "oneroster_csv"` or `chalk import`) is complete only for the
  files its `manifest.csv` declares `bulk`. A failed sync, a `delta` file, an
  `absent` file, a bundle without a `manifest.csv`, and a Clever or ClassLink
  migration import never mark anything.
- **Only its own records.** Chalk records which feed (the SIS provider,
  `csv-import`, ...) last wrote each record, and a snapshot only marks records
  its own feed wrote, so a staff CSV import never deprovisions SIS students or
  the other way round. Records written before this was recorded belong to no
  feed yet and are swept by the first complete snapshot of any feed. A
  record belongs to the feed that wrote it last, so a Clever or ClassLink
  migration import owns the records only it listed: the SIS never marks
  those, and they need tidying by hand.
- **Only active records.** Records already `tobedeleted` are left as they are.
  A marked record that appears in a later snapshot takes the snapshot's status
  again (normally `active`), and AD, Entra and Google re-enable the account.
- **The guard.** If a collection would lose more than `max_deletion_fraction`
  of its active records in one run (counting the records the snapshot keeps
  active plus the ones it would mark), nothing in that collection is marked.
  The run still completes, with a warning on it (`chalk sync` and
  `chalk status` print it, and the console shows it on the dashboard and the
  sync history) and in the log. This stops an SIS outage that returns an
  empty or nearly empty roster from deprovisioning the district. If the
  departures are real, run one sync with a higher `max_deletion_fraction`.
  Small collections (a handful of schools or terms) trip the guard more
  easily: one of four is already 25%.
- **Preview first.** `chalk sync --dry-run` and `chalk import --dry-run` fetch
  the snapshot and print, per complete collection, how many records would be
  marked and whether the guard would refuse, without writing anything.

> **Upgrading:** before this release Chalk never marked missing records, so
> the first complete sync after upgrading may mark records that left the SIS
> long ago, and AD, Entra or Google then deprovision those accounts. Run
> `chalk sync --dry-run` (or `chalk import --dry-run`) first and check the
> counts. If more than one feed writes your roster (an SIS sync plus a staff
> CSV import, say), run each extra feed once with its files declared `delta`
> before the first complete SIS sync: that records which records are that
> feed's without marking anything.

### `[idp]` — Identity Provider

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `enabled` | bool | `false` | Enable identity provider |
| `qr_badge_login` | bool | `true` | Enable QR badge authentication |
| `picture_passwords` | bool | `true` | Enable picture password authentication |
| `saml_cert_path` | String? | — | Path to SAML signing certificate |
| `saml_key_path` | String? | — | Path to SAML signing private key |
| `session_timeout_minutes` | u32 | `480` | IDP session timeout in minutes |
| `default_password_pattern` | String? | — | Pattern for generating default passwords (e.g., `"{lastName}{birthYear}"`) |
| `default_password_roles` | String[] | `[]` | Roles to generate passwords for (e.g., `["student", "teacher"]`) |

### `[idp.google]` — Google SAML Integration

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `entity_id` | String? | — | SAML entity ID |
| `acs_url` | String? | — | Assertion Consumer Service URL |
| `workspace_domain` | String? | — | Google Workspace domain |

### `[google_sync]` — Google Workspace Sync

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `enabled` | bool | `false` | Enable Google Workspace sync |
| `provision_users` | bool | `true` | Auto-create Google accounts |
| `manage_ous` | bool | `true` | Auto-manage organizational units |
| `suspend_inactive` | bool | `false` | Suspend inactive users |
| `sync_schedule` | String | `"0 3 * * *"` | Cron expression for sync |
| `service_account_key_path` | String? | — | Path to Google service account JSON key |
| `admin_email` | String? | — | Google Workspace admin email |
| `workspace_domain` | String? | — | Google Workspace domain |
| `adopt_existing` | `"marker"` \| `"email"` | `"marker"` | Which existing Google accounts at a planned address a sync may adopt; see [Google Sync](google-sync.md#accounts-that-already-exist) |

### `[google_sync.ou_mapping]` — OU Path Templates

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `students` | String | — | OU path template for students (supports `{school}`, `{grade}`) |
| `teachers` | String | — | OU path template for teachers (supports `{school}`) |
| `staff` | String | — | OU path template for staff (supports `{school}`) |

Example:

```toml
[google_sync.ou_mapping]
students = "/Students/{school}/{grade}"
teachers = "/Teachers/{school}"
staff = "/Staff/{school}"
```

### `[agent]` — AI Agent

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `enabled` | bool | `false` | Enable AI diagnostic agent |

### `[marketplace]` — Marketplace

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `enabled` | bool | `false` | Enable marketplace integrations |

### `[oneroster_api]` — OneRoster REST API

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `legacy_format` | bool | `false` | Serve Chalk 1.47's response shape (bare-id references, JSON booleans, root-relative `Link` URLs) instead of the OneRoster 1.1 binding, the default from 1.48.0. Clients built against 1.47 or earlier set it to `true`. See [OneRoster API](oneroster-api.md#wire-format) |

An unknown key in this table (a typo such as `legacy_fromat`) refuses to load.

## Example Configuration

```toml
[chalk]
instance_name = "Springfield School District"
data_dir = "/var/lib/chalk"
public_url = "https://chalk.springfield.k12.us"

[chalk.database]
driver = "sqlite"
path = "/var/lib/chalk/chalk.db"

[chalk.telemetry]
enabled = false

[sis]
enabled = true
provider = "PowerSchool"
base_url = "https://powerschool.springfield.k12.us"
client_id = "abc123"
client_secret = "secret456"
sync_schedule = "0 2 * * *"

[idp]
enabled = true
qr_badge_login = true
picture_passwords = true
saml_cert_path = "/var/lib/chalk/saml_cert.pem"
saml_key_path = "/var/lib/chalk/saml_key.pem"
session_timeout_minutes = 480

[google_sync]
enabled = false

[agent]
enabled = false

[marketplace]
enabled = false
```
