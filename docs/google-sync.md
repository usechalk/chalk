# Google Workspace Sync

## Overview

Chalk's Google Sync provisions and manages Google Workspace user accounts from your SIS roster data. It can:

- **Create accounts** for new students and staff in Google Workspace
- **Update accounts** when roster data changes (name, role, school, grade)
- **Manage Organizational Units (OUs)** to organize users by school, grade, and role
- **Suspend inactive accounts** when users leave the roster

Sync uses a delta approach: only users whose data has changed since the last run are created or updated, keeping API usage efficient.

It also copes with accounts that already exist in Google Workspace, made before Chalk or by an earlier Chalk run whose record was lost: see [Accounts that already exist](#accounts-that-already-exist).

## Prerequisites

Before configuring Google Sync, ensure you have:

1. A [Google Workspace for Education](https://workspace.google.com/products/education/) subscription
2. **Super Admin** access to the Google Admin Console
3. A Google Cloud project with the [Admin SDK API](https://console.cloud.google.com/apis/library/admin.googleapis.com) enabled
4. A service account with domain-wide delegation (see below)
5. Chalk initialized and users synced from your SIS (`chalk init` and `chalk sync`)

## Create a Service Account

Google Sync authenticates using a service account with a JSON key file. Follow these steps:

1. Open the [Google Cloud Console](https://console.cloud.google.com/)
2. Select or create a project for Chalk
3. Navigate to **IAM & Admin > Service Accounts**
4. Click **Create Service Account** and give it a descriptive name (e.g., `chalk-sync`)
5. No roles are required at the project level -- click **Done**
6. Click the new service account, go to the **Keys** tab, and click **Add Key > Create new key**
7. Select **JSON** and download the key file
8. Store the key file securely on the Chalk server (e.g., `/var/lib/chalk/google-sa.json`)

For detailed instructions, see:
- [Creating a service account](https://cloud.google.com/iam/docs/service-accounts-create)
- [Creating service account keys](https://cloud.google.com/iam/docs/keys-create-delete)

## Enable Domain-Wide Delegation

The service account needs domain-wide delegation to manage users on behalf of a Workspace admin.

1. In the Google Cloud Console, go to **IAM & Admin > Service Accounts**
2. Click the service account, then **Show advanced settings**
3. Copy the **Client ID** (a numeric value)
4. Sign in to the [Google Admin Console](https://admin.google.com)
5. Navigate to **Security > Access and data control > API controls > Manage Domain Wide Delegation**
6. Click **Add new** and enter the Client ID from step 3
7. Add the following OAuth scopes (comma-separated):

```
https://www.googleapis.com/auth/admin.directory.user,https://www.googleapis.com/auth/admin.directory.orgunit
```

8. Click **Authorize**

For more details, see [Domain-wide delegation overview](https://developers.google.com/identity/protocols/oauth2/service-account#delegatingauthority).

## Configure Chalk

Add the `[google_sync]` section to your `chalk.toml`:

```toml
[google_sync]
enabled = true
provision_users = true
manage_ous = true
suspend_inactive = false
sync_schedule = "0 3 * * *"
service_account_key_path = "/var/lib/chalk/google-sa.json"
admin_email = "admin@springfield.k12.us"
workspace_domain = "springfield.k12.us"
adopt_existing = "marker"
```

| Key | Description |
|-----|-------------|
| `enabled` | Enable or disable Google Sync |
| `provision_users` | Automatically create Google accounts for new roster users |
| `manage_ous` | Automatically create and assign Organizational Units |
| `suspend_inactive` | Suspend Google accounts for users no longer in the active roster |
| `sync_schedule` | Cron expression controlling when automatic sync runs |
| `service_account_key_path` | Absolute path to the service account JSON key file |
| `admin_email` | A Google Workspace super admin email the service account impersonates |
| `workspace_domain` | Your Google Workspace domain (e.g., `springfield.k12.us`) |
| `adopt_existing` | Which accounts already holding a planned address Chalk may take over: `"marker"` (default) or `"email"`. See [Accounts that already exist](#accounts-that-already-exist) |

## OU Mapping

OU mapping lets you control where users are placed in your Google Workspace OU hierarchy. Add the `[google_sync.ou_mapping]` section:

```toml
[google_sync.ou_mapping]
students = "/Students/{school}/{grade}"
teachers = "/Teachers/{school}"
staff = "/Staff/{school}"
```

### Placeholders

| Placeholder | Source | Example |
|---|---|---|
| `{school}` | User's first organization from roster data | `Lincoln HS` |
| `{grade}` | User's first grade level from roster data | `09` |

### Examples

With the configuration above, a 9th-grade student at Lincoln HS would be placed in:

```
/Students/Lincoln HS/09
```

A teacher at Lincoln HS would be placed in:

```
/Teachers/Lincoln HS
```

If `manage_ous` is enabled, Chalk creates any OUs that do not already exist in Google Workspace.

## Dry Run

Before running a live sync, use dry run mode to preview what changes would be made:

```bash
chalk google-sync --dry-run
```

Dry run output shows the number of users that would be created, updated, or suspended. It also lists every existing account that would be adopted and every user that has a conflict, with the reason. A dry run that would create accounts reads your directory to find those, so it needs the same credentials as a live run. No changes are made to Google Workspace or to Chalk.

## Run Sync

To run a live sync:

```bash
chalk google-sync
```

This will:

1. Load all active, enabled users from the roster database
2. Compare each user against the last known sync state (using a field hash)
3. Read the Google directory once, if any account is to be created or updated
4. Create new Google accounts for users not yet provisioned, or adopt the existing account that holds the address, or record a conflict for that user and move on
5. Update accounts where roster data has changed
6. Suspend accounts for users no longer in the active roster (if `suspend_inactive` is enabled)
7. Create any missing OUs (if `manage_ous` is enabled)

A user leaves the active roster when the SIS sync marks them `tobedeleted`, which it does when a complete snapshot no longer lists them, never more than `[sis] max_deletion_fraction` of the users in one run (see [Records that leave the roster](configuration.md#records-that-leave-the-roster)). A user who reappears is active again, and an account Chalk suspended is reactivated.

New accounts are created with a random password and `changePasswordAtNextLogin` set to `true`, and carry Chalk's identity marker (below).

## Accounts that already exist

The address Chalk plans for a new user (`jdoe@`, or `jdoe2@` when Chalk already uses `jdoe@` for someone else) may already be taken in Google Workspace: by an account made before Chalk, or by one Chalk created on an earlier run whose local record was lost (a crash or database error right after Google created it). Google refuses the create. That used to stop the whole run at that user, on every run. Now it is settled for that one user and the run carries on.

### Chalk's identity marker

Every account Chalk creates carries a marker: an entry in the account's `externalIds` with `type` `custom`, `customType` `chalk_sourced_id`, and the roster user's `sourcedId` as its value. Chalk also adds it to the accounts it already manages the next time it updates them (to accounts created before this version, for instance), keeping any external IDs the account already has, such as an Employee ID. Chalk never changes or removes another user's marker.

The marker is deliberately not the Admin console's **Employee ID** (`externalIds` type `organization`): districts already keep their own numbers there.

### What Chalk does

| What holds the planned address | `adopt_existing = "marker"` (default) | `adopt_existing = "email"` |
|---|---|---|
| Nothing | Create the account | Create the account |
| An account carrying this user's marker (anywhere: the address does not matter) | Adopt it | Adopt it |
| An account with no marker whose primary address is the planned one | Conflict | Adopt it, and add the marker |
| An account carrying another roster user's marker | Conflict | Conflict |
| An alias of an account with no marker, or a group | Conflict | Conflict |
| More than one account carrying this user's marker | Conflict | Conflict |

**Adopting** an account links the roster user to it and treats it exactly like an update: Chalk sets the name and OU (and adds its marker if missing). It never sets a password, and it never lifts a suspension: if an administrator suspended the account, it stays suspended. Adoption is part of provisioning, so with `provision_users = false` nothing is adopted either. A dry run lists the accounts it would adopt and changes nothing.

**A conflict** leaves the user without an account. Chalk records it on the user (status **Conflict** on the console's **Google Sync > Synced Users** page, with the reason), counts it in the run summary, and lists it in `chalk google-sync` output and in dry runs. Google is not touched. Chalk never moves the user on to another address (`jdoe2@`) instead, because the existing account may well be this person's and they would end up with two. The planned address stays reserved for the user (no one else is given it), and every later run tries it again, so once you resolve the conflict the next run provisions the user with no further action. If the user's name changes in the roster meanwhile, the address is planned afresh from the new name. A conflicted user who leaves the roster has no account to suspend.

### Choosing `adopt_existing`

- `"marker"` (the default) adopts only accounts Chalk itself created. It is always safe: it repairs a lost local record and never takes over an account it did not make.
- `"email"` also adopts an unmarked account whose primary address is exactly the planned one. Use it when you introduce Chalk into a domain whose existing accounts follow the same naming rule (`first initial + family name`) and belong to the same people. **Run `chalk google-sync --dry-run` first and review the "would be adopted" list**: an address reused for a different person (a former student's old account, say) would be handed to the new one. You can switch it on for one run and back afterwards; adopted accounts carry the marker from then on.

### Resolving a conflict

The reason recorded on the user says which case it is:

| Reason begins | What to do |
|---|---|
| "… is an existing Google account Chalk did not create" | If the account is this person's, either add Chalk's marker to it (below) or set `adopt_existing = "email"` for a run. If it belongs to someone else, rename that account in the Admin console. |
| "… is the Google account Chalk manages for roster user …" | Two roster users plan the same address. Rename one of the two accounts, or correct the roster if they are the same person. |
| "… is an alias of …" | Remove the alias from the other account, or rename that account. |
| "… is used by a group or another Google resource" | Rename the group (or resource). |
| "more than one Google account carries this user's Chalk marker" | Remove the marker from all but the right account. |

To mark one existing account as a roster user's (for example `jdoe@springfield.k12.us` for the user whose `sourcedId` is `S-1042`), add the marker to its external IDs. The Admin console only edits the Employee ID, so use the Directory API's [`users.update`](https://developers.google.com/admin-sdk/directory/reference/rest/v1/users/update) (its "Try this method" panel needs no setup) or a tool built on it, with a body like:

```json
{"externalIds": [{"type": "custom", "customType": "chalk_sourced_id", "value": "S-1042"}]}
```

Google replaces the whole `externalIds` list, so include any entries the account already has (read them first with `users.get`).

The marker also lets you give a user a different address than the one Chalk planned: create (or rename) the account the person should have, at any address, with their marker, and the next run adopts it.

### Upgrading

Before this version a taken address stopped the run with a `create user failed (409)` error, so users after it in the roster were never provisioned. After upgrading:

- The first run carries on past every taken address. Expect users who were blocked to be created, and the ones whose address is taken to show as **Conflict**; check the list with `chalk google-sync --dry-run`.
- Accounts Chalk created before this version carry no marker until their next update. They need none while Chalk's records of them are intact; to adopt them back after losing those records, use `adopt_existing = "email"` for one run.
- The database migration `055_google_sync_conflicts` adds the `status_reason` column; it runs automatically at startup.

## Schedule Automatic Sync

Automatic sync runs on the schedule defined by `sync_schedule` in your configuration. The value is a standard cron expression:

```toml
[google_sync]
sync_schedule = "0 3 * * *"   # Every day at 3:00 AM
```

You can also configure the schedule through the Chalk admin console under **Settings > Google Sync > Schedule**.

Common schedules:

| Cron Expression | Description |
|---|---|
| `0 3 * * *` | Daily at 3:00 AM |
| `0 */6 * * *` | Every 6 hours |
| `0 3 * * 1-5` | Weekdays at 3:00 AM |
| `30 2 * * *` | Daily at 2:30 AM |

## Monitoring

### Console Dashboard

The Chalk admin console provides a Google Sync dashboard showing:

- **Last sync status** -- success or failure with timestamp
- **Sync history** -- a log of recent sync runs with user counts
- **User status** -- per-user sync state (synced, pending, suspended, conflict, with the reason for a conflict)

Access the dashboard at **Google Sync** in the admin console sidebar.

### CLI

View the latest sync run from the command line:

```bash
chalk google-sync --status
```

## Troubleshooting

| Issue | Cause | Solution |
|---|---|---|
| "workspace_domain not configured" | Missing `workspace_domain` in config | Add `workspace_domain` to `[google_sync]` |
| 401 Unauthorized | Invalid or expired service account key | Re-download the JSON key and update `service_account_key_path` |
| 403 Forbidden | Domain-wide delegation not configured | Verify the OAuth scopes and Client ID in Google Admin Console |
| "cannot suspend user without google_email" | Sync state missing email | Delete the sync state and re-run to re-provision |
| A user shows **Conflict** | Their planned address is held by an account Chalk may not adopt | See [Resolving a conflict](#resolving-a-conflict) |
| Users created in wrong OU | Incorrect `ou_mapping` templates | Check `{school}` and `{grade}` placeholders match your roster data |
| Sync runs but no users created | No active, enabled users in roster | Run `chalk sync` first to populate roster data from your SIS |
| Rate limit errors | Too many API calls | Reduce sync frequency or contact Google to increase quotas |

## Google Reference Links

- [Google Cloud Console](https://console.cloud.google.com/)
- [Creating a service account](https://cloud.google.com/iam/docs/service-accounts-create)
- [Creating service account keys](https://cloud.google.com/iam/docs/keys-create-delete)
- [Domain-wide delegation](https://developers.google.com/identity/protocols/oauth2/service-account#delegatingauthority)
- [Admin SDK Directory API](https://developers.google.com/admin-sdk/directory/v1/guides)
- [Google Admin Console](https://admin.google.com)
- [API controls and domain-wide delegation](https://support.google.com/a/answer/162106)
