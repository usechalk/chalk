# LDAP / AD sync scenario

End-to-end exercise of the `chalk ad-sync` CLI: bind to a real LDAP server,
provision users derived from synced roster data, verify they land in the
directory.

## What this proves

✅ `chalk ad-sync --test-connection` binds to a real LDAP server.

✅ `chalk ad-sync` reads users from the local SQLite DB and creates real
   LDAP entries (no mocking).

✅ The OU mapping config (`students = "..."`, `teachers = "..."`) actually
   places users in the right containers.

✅ `[ad_sync] directory = "openldap"`: users are `inetOrgPerson` named by
   `uid`, passwords are stored `{SSHA}` and sign in, and the role groups are
   `groupOfNames` created with their first member. The run's up-front check
   passes because the script loads what docs/ad-sync.md requires (the
   ppolicy overlay with a `pwdLockout: TRUE` default policy, and refint's
   placeholder) from `overlays.ldif` and `policy.ldif`.

## What this does NOT prove

⚠️ Real Active Directory specifics. We use OpenLDAP, which is API-compatible
   with AD's LDAP surface but doesn't enforce AD's schema constraints
   (sAMAccountName length, objectClass requirements for `user` vs
   `inetOrgPerson`, password complexity policy, etc.). If your real target
   is Active Directory, also test against a real AD before relying on this.

⚠️ TLS / Kerberos. The container speaks plain LDAP on `:1389`. Production
   binds typically need LDAPS or StartTLS plus a CA cert.

⚠️ Deprovisioning. Disabling (the ppolicy lock), re-enabling and the
   groupOfNames last-member rule are covered by the engine tests against an
   in-memory directory, not by this script.

## Bugs that this scenario originally surfaced (now fixed)

Earlier runs of this scenario surfaced two bugs in `chalk-ad-sync` that
blocked the OpenLDAP path. Both are fixed in the current main:

**Bug A — `manage_ous = true` did not create missing OUs**
- The `ensure_ou_exists` implementation in
  `crates/ad-sync/src/client.rs` did a `Scope::Base` search on the OU's
  own DN, called `.success()` on the result, and bailed on `rc=32
  (noSuchObject)` instead of falling through to the create path.
- Fix: catch `LdapError::LdapResult { result }` where `result.rc == 32`
  specifically, log a debug, and proceed to the `ldap_add` for the OU.

**Bug B — `objectClass` values rejected by OpenLDAP**
- `create_user` always emitted `objectClass=[top, person,
  organizationalPerson, user]` plus `sAMAccountName`,
  `userAccountControl`, and `unicodePwd` — all Microsoft-specific.
- Fix: `[ad_sync] directory = "openldap"` (default `active_directory`;
  the older `[ad_sync.options] schema = "open_ldap"` still reads). On the
  OpenLDAP path every request comes from the OpenLDAP table in
  `crates/ad-sync/src/flavor.rs`: `inetOrgPerson` with `uid` and a
  `{SSHA}` `userPassword`, `uid=...` RDNs, ppolicy locks, `groupOfNames`.

The current `run.sh` sets `directory = "openldap"` in its temp config and
expects PASS. If it ever regresses, both bugs will surface here first.

## Prerequisites

- Docker + Docker Compose (for the OpenLDAP container).
- `ldapsearch` on PATH (`apt install ldap-utils` / `brew install openldap`).
  Used to verify what landed in LDAP from outside the container.

## Run

```bash
./run.sh
```

The script:
1. Brings up `osixia/openldap` on `localhost:1389`, root dn `dc=test,dc=local`,
   and loads the ppolicy overlay, a lockout policy and refint's placeholder.
2. Imports `../oneroster-csv/data/` into a temp SQLite DB.
3. Generates a temp `chalk.toml` pointing AD sync at the container.
4. `chalk ad-sync --test-connection` — assert success.
5. `chalk ad-sync` — provision users.
6. `ldapsearch` against the container — assert all 5 users present, the
   password stored `{SSHA}` and signing in, and the group members there.
7. `docker compose down` (always — even on failure or interrupt).

## Layout

```
ldap-target/
├── README.md
├── docker-compose.yml      # osixia/openldap on :1389
├── overlays.ldif           # ppolicy module + overlay, refint placeholder
├── policy.ldif             # the default pwdLockout policy
└── run.sh                  # up → import → ad-sync → ldapsearch → down
```
