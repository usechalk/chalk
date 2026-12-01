# Active Directory Sync

## Overview

Chalk's AD Sync provisions and manages directory user accounts from your SIS roster data via LDAP, in **Active Directory** (the default) or **OpenLDAP** (see [OpenLDAP](#openldap)). It can:

- **Create accounts** for new students and staff in the directory
- **Update accounts** when roster data changes (name, role, school, grade)
- **Manage Organizational Units (OUs)** to organize users by school, grade, and role
- **Generate usernames** using configurable patterns (e.g., first initial + last name)
- **Generate passwords** using templates or random generation
- **Disable or remove accounts** when users leave the roster

Sync uses a delta approach: only users whose data has changed since the last run are created or updated, keeping LDAP operations efficient.

## Prerequisites

1. Chalk initialized and users synced from your SIS (`chalk init` and `chalk sync`)
2. An Active Directory domain controller accessible via LDAP or LDAPS, or an OpenLDAP server set up as described in [OpenLDAP](#openldap)
3. A service account with permissions to create/modify/disable users and manage OUs
4. Network connectivity from the Chalk server to the domain controller (port 636 for LDAPS or 389 for LDAP)

## Configuration

Add the `[ad_sync]` section to your `chalk.toml`:

```toml
[ad_sync]
enabled = true
sync_schedule = "0 3 * * *"
# directory = "active_directory"   # the default; "openldap" for OpenLDAP

[ad_sync.connection]
server = "ldaps://dc01.example.com:636"
bind_dn = "CN=chalk-svc,OU=Service Accounts,DC=school,DC=edu"
bind_password = "secure-password"
base_dn = "DC=school,DC=edu"
tls_verify = true

[ad_sync.ou_mapping]
students = "/Students/{school}/{grade}"
teachers = "/Teachers/{school}"
staff = "/Staff/{school}"

[ad_sync.options]
provision_users = true
deprovision_action = "disable"
manage_ous = true
dry_run = false
```

### Directory

| Key | Description |
|-----|-------------|
| `directory` | The directory server: `"active_directory"` (default) or `"openldap"`. Any other value is refused when the config loads. |

Leaving `directory` out keeps the Active Directory behaviour exactly as it was before the key existed. The older `[ad_sync.options] schema = "open_ldap"` is still read when `directory` is not set; a config that sets `directory = "active_directory"` *and* `schema = "open_ldap"` is refused as contradictory.

### Connection Settings

| Key | Description |
|-----|-------------|
| `server` | LDAP(S) URI of the domain controller |
| `bind_dn` | Distinguished name of the service account |
| `bind_password` | Password for the service account |
| `base_dn` | Base DN for the AD domain |
| `tls_verify` | Verify TLS certificates (recommended: `true`) |

### Options

| Key | Description |
|-----|-------------|
| `provision_users` | Automatically create AD accounts for new roster users |
| `deprovision_action` | Action for removed users: `"disable"`, `"move_to_ou"`, or `"delete"` |
| `manage_ous` | Automatically create OUs that do not exist |
| `dry_run` | Preview changes without modifying AD |

## OU Mapping

OU mapping controls where users are placed in the AD hierarchy:

```toml
[ad_sync.ou_mapping]
students = "/Students/{school}/{grade}"
teachers = "/Teachers/{school}"
staff = "/Staff/{school}"
```

### Placeholders

| Placeholder | Source | Example |
|---|---|---|
| `{school}` | User's first organization from roster data | `Lincoln HS` |
| `{grade}` | User's first grade level from roster data | `09` |

With the configuration above, a 9th-grade student at Lincoln HS would be placed in:

```
OU=09,OU=Lincoln HS,OU=Students,DC=school,DC=edu
```

If `manage_ous` is enabled, Chalk creates any OUs that do not exist in Active Directory.

## Username Generation

Chalk generates usernames (`sAMAccountName` on Active Directory, `uid` on OpenLDAP) as first initial + last name (e.g., `jsmith` for Jane Smith), at most 20 characters.

Collisions are handled automatically by appending a number (e.g., `jsmith2`), including a name already held by an account Chalk does not manage. Active Directory refuses a duplicate `sAMAccountName` itself; OpenLDAP does not enforce `uid` uniqueness, so Chalk searches the base DN for the `uid` before each add.

On Active Directory an account's DN is `CN=<display name>`; two people with the same name in one OU get `CN=<display name> (<username>)` for the second. On OpenLDAP the DN is `uid=<username>`, which is unique already.

On Active Directory the `userPrincipalName` is `<username>@<domain>`, where the domain is the `DC` components of `base_dn` in order: `OU=People,dc=district,dc=org` gives `jsmith@district.org`. `DC`/`dc` and spaces around `=` and `,` make no difference; each label keeps the case it is written in (`DC=District,DC=Org` gives `District.Org`; AD compares UPN suffixes case-insensitively).

## Password Generation

Chalk supports two password generation modes:

### Template Passwords

Use a template pattern to generate predictable passwords for initial distribution:

```toml
[ad_sync.password]
mode = "template"
template = "{firstName}{grade}{random4}"
```

| Placeholder | Description | Example |
|---|---|---|
| `{firstName}` | User's first name | `Jane` |
| `{lastName}` | User's last name | `Smith` |
| `{grade}` | User's grade level | `09` |
| `{random4}` | Four random digits | `3847` |

With the template above, Jane Smith in 9th grade might get: `Jane093847`

### Random Passwords

Generate fully random passwords:

```toml
[ad_sync.password]
mode = "random"
length = 16
```

### Exporting Passwords

After sync, export generated passwords for distribution:

```bash
chalk ad-sync --export-passwords
```

This outputs a CSV with username and initial password for newly created accounts.

## CLI Commands

| Command | Description |
|---------|-------------|
| `chalk ad-sync` | Run AD sync (delta -- only changed users) |
| `chalk ad-sync --full` | Run a full sync (all users, not just changes) |
| `chalk ad-sync --dry-run` | Preview changes without modifying AD |
| `chalk ad-sync --status` | Show the last sync run status |
| `chalk ad-sync --test-connection` | Test LDAP connectivity and authentication |
| `chalk ad-sync --export-passwords` | Export initial passwords for new accounts |

## Dry Run

Before running a live sync, use dry run mode to preview what changes would be made without modifying Active Directory:

```bash
chalk ad-sync --dry-run
```

Dry run output shows the number of users that would be created, updated, or disabled, along with any OUs that would be created. No changes are made to AD.

## Run Sync

To run a delta sync (only changed users):

```bash
chalk ad-sync
```

To run a full sync (all users):

```bash
chalk ad-sync --full
```

This will:

0. On OpenLDAP, check the server can lock accounts (see [The up-front check](#the-up-front-check)); if it cannot, stop before changing anything
1. Load all active, enabled users from the roster database
2. Compare each user against the last known sync state
3. Create new AD accounts for users not yet provisioned
4. Update accounts where roster data has changed
5. Disable, move, or delete accounts for users no longer in the roster (based on `deprovision_action`)
6. Create any missing OUs (if `manage_ous` is enabled)

A user counts as "no longer in the roster" once the SIS sync marks them `tobedeleted`, which it does when a complete snapshot no longer lists them, never more than `[sis] max_deletion_fraction` of the users in one run (see [Records that leave the roster](configuration.md#records-that-leave-the-roster)). A user who reappears is active again and their account is re-enabled; with `deprovision_action = "delete"` the account is gone, so they get a new one.

## Schedule Automatic Sync

Automatic sync runs on the schedule defined by `sync_schedule` in your configuration:

```toml
[ad_sync]
sync_schedule = "0 3 * * *"   # Every day at 3:00 AM
```

Common schedules:

| Cron Expression | Description |
|---|---|
| `0 3 * * *` | Daily at 3:00 AM |
| `0 */6 * * *` | Every 6 hours |
| `0 3 * * 1-5` | Weekdays at 3:00 AM |

## Monitoring

### CLI

View the latest sync run from the command line:

```bash
chalk ad-sync --status
```

### Console Dashboard

The Chalk admin console provides an AD Sync section showing:

- **Last sync status** -- success or failure with timestamp
- **Sync history** -- a log of recent sync runs with user counts
- **User status** -- per-user sync state (synced, pending, disabled)

## OpenLDAP

Set `directory = "openldap"` to provision a stock OpenLDAP (2.4 or later) instead of Active Directory. Everything else (OU mapping and creation, DN escaping, username allocation, password patterns, delta detection, deprovision actions, the one-run-at-a-time guard, and leaving group members Chalk did not add alone) works the same way. What differs is the schema:

| | Active Directory | OpenLDAP |
|---|---|---|
| User object classes | `top`, `person`, `organizationalPerson`, `user` | `top`, `person`, `organizationalPerson`, `inetOrgPerson` |
| Username attribute | `sAMAccountName` | `uid` |
| User DN | `CN=<display name>,<OU>` | `uid=<username>,<OU>` |
| Name attributes | `displayName`, `givenName`, `sn`, `mail`, `userPrincipalName` | `displayName`, `cn`, `givenName`, `sn`, `mail` |
| Initial password | `unicodePwd` (UTF-16LE; AD hashes it; needs LDAPS) | `userPassword` as a salted SHA-1 hash, `{SSHA}` |
| Disable | `userAccountControl: 514` | `pwdAccountLockedTime: 000001010000Z` (ppolicy's permanent lock) |
| Enable | `userAccountControl: 512` | `pwdAccountLockedTime` removed |
| Role groups | `group` (global security group), created empty | `groupOfNames`, created with its first member |
| Group members | `member` (DNs) | `member` (DNs) |
| Before each live run | nothing | [the up-front check](#the-up-front-check) |

### Server setup

OpenLDAP needs four things beyond the stock `core`, `cosine` and `inetorgperson` schemas. The examples use `cn=config` (OLC); `olcDatabase={1}mdb`, the module list DN and how a module is named (`ppolicy`, `ppolicy.la`, or a full path to `ppolicy.so` when the list's `olcModulePath` does not hold it) vary by install, so check yours with `ldapsearch -Y EXTERNAL -H ldapi:/// -b cn=config`. This setup was verified against OpenLDAP 2.4.57 and 2.6.10.

**1. The ppolicy module and overlay.** Chalk disables an account with ppolicy's `pwdAccountLockedTime`, which only exists when the ppolicy module is loaded (on OpenLDAP 2.4 also `include` the `ppolicy` schema, which defines `pwdPolicy`).

```ldif
dn: cn=module{0},cn=config
changetype: modify
add: olcModuleLoad
olcModuleLoad: ppolicy

dn: olcOverlay=ppolicy,olcDatabase={1}mdb,cn=config
changetype: add
objectClass: olcOverlayConfig
objectClass: olcPPolicyConfig
olcOverlay: ppolicy
olcPPolicyDefault: cn=default,ou=Policies,dc=school,dc=edu
```

**2. A default password policy with `pwdLockout: TRUE`.** Without it OpenLDAP (2.4 and 2.6 alike) stores the lock and *still lets the account sign in*. Leave `pwdCheckQuality` at 0 or 1: Chalk sends the password already hashed, which a policy with `pwdCheckQuality: 2` refuses.

```ldif
dn: ou=Policies,dc=school,dc=edu
objectClass: organizationalUnit
ou: Policies

dn: cn=default,ou=Policies,dc=school,dc=edu
objectClass: top
objectClass: device
objectClass: pwdPolicy
cn: default
pwdAttribute: userPassword
pwdLockout: TRUE
```

**3. The refint overlay on `member`, with a placeholder.** Active Directory rewrites a group's `member` value when an account moves and drops it when the account is deleted; OpenLDAP does that only with refint. Without it a student who changes grade (an OU move) would leave a stale DN in the group and a deleted account would stay listed. `olcRefintNothing` is what refint puts in a `groupOfNames` when it deletes the last member, since the schema does not allow an empty one.

```ldif
dn: cn=module{0},cn=config
changetype: modify
add: olcModuleLoad
olcModuleLoad: refint

dn: olcOverlay=refint,olcDatabase={1}mdb,cn=config
changetype: add
objectClass: olcOverlayConfig
objectClass: olcRefintConfig
olcOverlay: refint
olcRefintAttribute: member
olcRefintNothing: cn=nobody,dc=school,dc=edu
```

**4. Access for the bind account.** Bind as a dedicated service account rather than the rootdn (which skips ACLs and password policy). It needs to write the people and group subtrees, set and clear the lock, and read the schema, the root DSE and the password policy. These rules go in front of your existing ones, which must still let users sign in (`to attrs=userPassword by anonymous auth`):

```ldif
dn: olcDatabase={1}mdb,cn=config
changetype: modify
add: olcAccess
olcAccess: {0}to dn.subtree="ou=Students,dc=school,dc=edu" by dn.exact="cn=chalk,ou=Service,dc=school,dc=edu" manage by * break
olcAccess: {1}to dn.subtree="ou=Teachers,dc=school,dc=edu" by dn.exact="cn=chalk,ou=Service,dc=school,dc=edu" manage by * break
olcAccess: {2}to dn.subtree="ou=Staff,dc=school,dc=edu" by dn.exact="cn=chalk,ou=Service,dc=school,dc=edu" manage by * break
olcAccess: {3}to dn.subtree="ou=Groups,dc=school,dc=edu" by dn.exact="cn=chalk,ou=Service,dc=school,dc=edu" manage by * break
olcAccess: {4}to dn.subtree="ou=Policies,dc=school,dc=edu" by dn.exact="cn=chalk,ou=Service,dc=school,dc=edu" read by * break
olcAccess: {5}to dn.base="dc=school,dc=edu" attrs=children by dn.exact="cn=chalk,ou=Service,dc=school,dc=edu" write by * break
olcAccess: {6}to dn.subtree="dc=school,dc=edu" attrs=entry,uid by dn.exact="cn=chalk,ou=Service,dc=school,dc=edu" search by * break
```

`manage` covers the accounts, groups and OUs below each subtree and writing `pwdAccountLockedTime`; `children` on the base lets `manage_ous = true` create the top OUs themselves (`ou=Students`). Grant the subtrees your `ou_mapping`, `groups.base_ou` and `deprovision_ou` actually use; the last rule lets Chalk find a `uid` held anywhere. The root DSE and `cn=Subschema` are readable by everyone in a default install.

Optional: the `unique` overlay on `uid` (`olcUniqueURI: ldap:///?uid?sub`) makes the server refuse a duplicate username too; the `memberof` overlay gives accounts a `memberOf`.

### Configuration

```toml
[ad_sync]
enabled = true
directory = "openldap"

[ad_sync.connection]
server = "ldaps://ldap.school.edu:636"
bind_dn = "cn=chalk,ou=Service,dc=school,dc=edu"
bind_password = "secure-password"
base_dn = "dc=school,dc=edu"
tls_verify = true

[ad_sync.ou_mapping]
students = "/Students/{school}/{grade}"
teachers = "/Teachers/{school}"
staff = "/Staff/{school}"

[ad_sync.groups]
enabled = true
base_ou = "ou=Groups"

[ad_sync.options]
provision_users = true
deprovision_action = "disable"
manage_ous = true
manage_groups = true
```

### The up-front check

A disable that the server refuses, or stores without enforcing, leaves a departed student or teacher able to sign in. So before each live run against OpenLDAP (not a dry run), Chalk reads the root DSE, the schema and the directory, and stops the run with a message naming what to fix if:

- the schema has no `pwdAccountLockedTime` (the ppolicy module is not loaded),
- the root DSE does not list the password policy control `1.3.6.1.4.1.42.2.27.8.5.1` (the module is not running), or
- no `pwdPolicy` entry with `pwdLockout: TRUE` is visible to the bind account in any naming context.

The run is recorded as failed and nothing in the directory is changed. The check cannot see which policy is the default (`olcPPolicyDefault` lives in `cn=config`), so make sure the lockout policy is the one that applies to Chalk's accounts.

### Passwords

The initial password is sent as `{SSHA}` (a salted SHA-1 hash, OpenLDAP's default scheme) inside the same add that creates the account, so the directory never holds it in plain text and an account never exists without its password. (The LDAP password-modify extended operation would let the server pick the hash, but only as a second operation after the add; if it failed, the next run would find the name taken and create a duplicate account.) `--export-passwords` still lists the initial passwords from Chalk's database.

A lock blocks LDAP sign-ins (binds) through slapd. A service that authenticates some other way (SSSD with Kerberos, a cached credential) must honour ppolicy or check `pwdAccountLockedTime` itself.

### Groups

`groupOfNames` must always have at least one `member`, so on OpenLDAP:

- a role group is created with its first member; one with nobody to hold yet (no teachers synced, say) is created on a later run, when it has someone;
- Chalk never removes a group's last member. When every member Chalk manages has left, the last one stays in the group (its account is still locked or deleted as configured), and the run's details say `kept <DN>: a group of this directory cannot be left without a member`. It is removed as soon as someone else joins.

### Upgrading

- **Active Directory installs need no change.** Without `directory`, Chalk sends Active Directory exactly the operations it did before.
- A config using the older `[ad_sync.options] schema = "open_ldap"` keeps working; change it to `[ad_sync] directory = "openldap"` when convenient. That older setting only ever created accounts: disabling, re-enabling and groups did not work against OpenLDAP. They do now, and every live run first checks the server is set up as above, so add the ppolicy module, a lockout policy and refint before upgrading or the sync will stop with a message saying which is missing.
- A managed group that did not exist used to fail every run (`noSuchObject`) instead of being created, on Active Directory as on OpenLDAP. It is now created.
- A `base_dn` written in lowercase (`dc=district,dc=org`) used to give new accounts an invalid `userPrincipalName` such as `jsmith@`; they now get `jsmith@district.org`. Accounts created before keep the UPN they have, and an uppercase `DC=` base DN gives exactly the UPNs it always did.
- `chalk ad-sync` prints `Details:` instead of `Error details:`, because a run can now carry a note (a group's last member kept) without an error.

## Troubleshooting

| Issue | Cause | Solution |
|---|---|---|
| "connection refused" | DC not reachable | Verify network connectivity and `server` URI |
| "invalid credentials" | Wrong bind DN or password | Check `bind_dn` and `bind_password` |
| "TLS handshake failed" | Certificate issue | Set `tls_verify = false` to test, then fix certificates |
| Users created in wrong OU | Incorrect `ou_mapping` | Check `{school}` and `{grade}` placeholders match your roster data |
| Username collisions | Duplicate names | Chalk appends a number automatically; no action needed |
| Sync runs but no users created | No active users in roster | Run `chalk sync` first to populate roster data from your SIS |
| OpenLDAP: "the server's schema has no pwdAccountLockedTime attribute" | The ppolicy module is not loaded | Load it (see [Server setup](#server-setup)) |
| OpenLDAP: "does not run the ppolicy module" | The ppolicy schema is included but the module is not loaded | Add `olcModuleLoad: ppolicy` and the overlay |
| OpenLDAP: "no password policy with pwdLockout: TRUE is visible" | No lockout policy, or the bind account cannot read it | Add the default policy and grant the bind account read on it |
| OpenLDAP: departed users can still sign in | The policy that applies to them has no `pwdLockout: TRUE` | Make the lockout policy the ppolicy default (`olcPPolicyDefault`) |
| OpenLDAP: "kept ... cannot be left without a member" | Every managed member of a `groupOfNames` left | Nothing to do: the member goes when someone else joins |
| OpenLDAP: "object class 'groupOfNames' requires attribute 'member'" from refint | refint deleted a group's last member with no placeholder | Set `olcRefintNothing` on the refint overlay |
