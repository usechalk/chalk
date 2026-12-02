---
name: hosted-release
description: Ship and prod-verify the hosted (multi-tenant) build — pins, tenant wrappers, deploy, plan-flip verification
---

# Hosted release + prod verification

The hosted crate (separate private repo) pins chalk by git tag. **Its main
deploys:** after every green CI run on main, its `release.yml` publishes
`v<crate version>` and deploys it to the droplet, if that version is not
released yet. A merge without a version bump deploys nothing.

## Ship

1. Bump the four pins in `Cargo.toml` (`chalk-core`, `chalk-console`,
   `chalk-idp`, `chalk-google-sync` → `tag = "vX.Y.Z"`) and the crate
   `version`. `chalk-google-sync` is direct because the hosted Google run
   claim reads the engine's stale window; all four must name the same tag.
   `chalk-core` is a facade over `chalk-model`, `chalk-db` and
   `chalk-services`; those come from the same git tag as path dependencies
   inside it, so they need no pin of their own, and every `chalk_core::`
   path (including the repository traits the tenant wrappers implement)
   still names the same item. The one hosted change the split needs, on the
   first pin past 1.48.0: `tests/wrapper_forwarding.rs` reads the traits'
   source by path, which moved from `chalk-core`'s `src/db/repository.rs`
   to `chalk-model`'s `src/repository.rs` (`package_dir("chalk-model")`).
2. `cargo update -p chalk-core -p chalk-console -p chalk-idp -p chalk-google-sync`,
   build, test, including the `--ignored` Postgres suites
   (`CHALK_TEST_POSTGRES_URL`).
3. **New or changed repository method since last pin?** The hosted
   `tests/wrapper_forwarding.rs` fails until every wrapper forwards it
   explicitly; a default method that is not atomic must delegate to the
   driver, not inherit the default.
   **New repository trait since last pin?** It needs a `TenantScoped*`
   wrapper in `src/tenant_assert.rs` (the `scoped_wrapper!` macro + forward
   every method through `self.check()?`) and a `.with_*` call in
   `src/context.rs`'s console block. This is the hosted twin of the
   serve-wiring rule: the public repo's guard can't see this repo.
4. Open a PR with the pins, the crate `version` bump and any forwarding;
   merge it when CI is green. Merging **is** the deploy: the release
   workflow builds, publishes `v<version>` and SSH-deploys with
   health-check/rollback. No tag to push. To redeploy or roll back: Actions →
   Release → Run workflow with an existing tag.
   Confirm: `ssh root@143.198.104.245 'chalk-hosted --version'`.

## Prod verification (the standing choreography)

- Postgres DB on the droplet is named **`chalk`** (not chalk_hosted).
  Tenants meta: `_meta.tenants (slug, db_schema, plan, status)`.
- Migrations apply per tenant schema on deploy — verify with one query
  across `information_schema` joined from `_meta.tenants`.
- Tenant contexts are LRU-cached with NO TTL: after ANY `_meta.tenants`
  change, `NOTIFY chalk_tenant_invalidate, '<slug>'` on the same DB or the
  change does nothing.
- Plan gating check: flip `test-123` to `full_stack` + NOTIFY, probe the
  gated routes (auth-gated routes 303 to /login; plan-gated 404 on free),
  then **revert + NOTIFY** and confirm the gate closes. Leave the tenant as
  found.
- Functional store check: INSERT/SELECT/DELETE a probe row directly in the
  tenant schema (e.g. `tenant_test_123.permission_sets`) — proves the
  migration works against real Postgres, then clean up.
- Hosted tenants use the **magic-link** login template, not the password
  one; `WIRED_DEVICES` still holds the devices module back regardless of
  plan. A /devices 404 on full_stack is that flag, not a bug.
