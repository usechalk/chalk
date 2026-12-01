# Getting Started

## Prerequisites

- A supported operating system (Linux, macOS, or Windows)
- Network access to your SIS (PowerSchool, Infinite Campus, or Skyward)
- Admin credentials for your SIS instance

## Installation

Download the latest release binary for your platform from the [Releases](https://github.com/usechalk/chalk/releases) page.

```bash
# Linux / macOS
chmod +x chalk
sudo mv chalk /usr/local/bin/

# Verify installation
chalk --version
```

## Initialization

Initialize Chalk with your SIS provider:

```bash
chalk init --data-dir /var/lib/chalk --provider powerschool
```

Supported providers: `powerschool`, `infinite_campus`, `skyward`

This creates:
- Configuration file (`chalk.toml`)
- SQLite database (`chalk.db`)
- SAML certificate and key for identity provider

## Configuration

Edit the generated `chalk.toml` to add your SIS credentials:

```toml
[sis]
enabled = true
base_url = "https://your-powerschool.example.com"
client_id = "your-client-id"
client_secret = "your-client-secret"
```

See [Configuration Reference](configuration.md) for all options.

## First Sync

Test your connection and preview the sync:

```bash
chalk --config /var/lib/chalk/chalk.toml sync --dry-run
```

The dry run writes nothing. It tests the connection, fetches the roster and
reports, per collection, how many records the sync would mark `tobedeleted`
because they are missing from the SIS, and whether the mass-deletion guard
would refuse (see [Records that leave the roster](configuration.md#records-that-leave-the-roster)).

Run the first sync:

```bash
chalk --config /var/lib/chalk/chalk.toml sync
```

A complete sync marks the records missing from the SIS `tobedeleted`, which
AD, Entra and Google Workspace sync then deprovision, but never more than
`max_deletion_fraction` (default 20%) of a collection in one run. When the
guard holds a collection back, the sync still completes and prints the
warning.

> **Upgrading from an earlier release:** the first complete sync after
> upgrading may mark people who left the district long ago. Run
> `chalk sync --dry-run` first and check the counts.

## Admin Console

Start the web-based admin console:

```bash
chalk --config /var/lib/chalk/chalk.toml serve --port 8080
```

Open `http://localhost:8080` in your browser. Log in with the admin password set during initialization.

## Data Import/Export

Import OneRoster CSV data:

```bash
chalk --config chalk.toml import --dir /path/to/csv/dir
```

Files the bundle's `manifest.csv` declares `bulk` are complete: records an
earlier import wrote that are missing from them are marked `tobedeleted`,
behind the same guard. `delta` files, and bundles without a manifest, never
mark anything. `--dry-run` previews the counts.

Export data to OneRoster CSV:

```bash
chalk --config chalk.toml export --dir /path/to/output
```

## Migration from Clever or ClassLink

```bash
chalk --config chalk.toml migrate --from clever --path /path/to/clever/export
chalk --config chalk.toml migrate --from classlink --path /path/to/classlink/export
```

See [Clever Migration](migration-clever.md) or [ClassLink Migration](migration-classlink.md) for details.

## Next Steps

- Enable the [Identity Provider](idp-setup.md) for SAML SSO, password management, and QR badge login
- Configure [Google Workspace Sync](configuration.md#google-sync) for user provisioning
- Set up the [OneRoster API](oneroster-api.md) for third-party integrations
