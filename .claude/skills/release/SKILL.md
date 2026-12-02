---
name: release
description: Cut a chalk release — version bump across all crates, changelog, gates, CI-gated tag, release notes
---

# Releasing chalk

The whole loop, in order. Every step exists because skipping it once shipped
a bug; the guards named below fail the build when the rule is broken, so
follow the loop and the guards confirm it.

## 1. Bump every crate

Never work from a list of crate names — derive it:

```bash
for c in $(ls crates/); do
  sed -i '' 's/^version = "OLD"/version = "NEW"/' crates/$c/Cargo.toml
done
grep -h '^version' crates/*/Cargo.toml | sort | uniq -c   # must print ONE line
```

Then sync the lockfile — CI's release build runs `--locked` and fails on a
stale lock:

```bash
cargo update $(sed -n 's/^name = "\(chalk-[a-z-]*\)"/-p \1/p' crates/*/Cargo.toml) --precise NEW
```

The package list is derived from `crates/*/Cargo.toml`, like the bump, so a
new crate (chalk-model, chalk-db and chalk-services were added in the crate
split) is never left at the old version in the lockfile.

## 2. Changelog

Add the `## [NEW] - YYYY-MM-DD` entry at the top of `CHANGELOG.md`. Write
what a district operator gains, not what the code does. The release notes
are extracted from this entry verbatim in step 5.

## 3. Gates — all of them, locally, before pushing

```bash
cargo build --locked          # the lockfile is actually in sync
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all
./scripts/messaging-lint.sh          # no retired product claims
./scripts/route-permission-lint.sh   # every route declares its permission
./scripts/cargo-audit-gate.sh        # advisories, ignore list in .cargo/audit.toml
```

A green local run must mean a green CI run — if CI later disagrees, that
difference is itself the bug to fix (see AGENTS.md).

## 4. Commit and push

Stage **explicit paths**, never `git add -A` — `plans/` is private and
gitignored, and a stray `-A` is how it leaks. Commit message: what and why,
plus the standard trailers.

## 5. Merge: main releases

Open a PR with the bump and the changelog entry, and merge it when CI is
green. There is no tag to push and no notes to paste: when CI passes on
main, `release.yml`

- skips if `v<version>` already exists or main has moved past that commit;
- fails if the crates disagree on their version, or if the newest CHANGELOG
  entry is not `## [<version>]` (fold any `[Unreleased]` section into it);
- otherwise creates the tag on that commit, builds all four platforms,
  publishes the GitHub release whose notes are every CHANGELOG entry since
  the previous published release, and pushes `ghcr.io/usechalk/chalk:<version>`
  and `:latest`.

Watch it with `gh run list --workflow Release --limit 3`. "Run workflow" on
Release republishes the container image of an existing tag.

Beware in shell chains: `grep -c` prints `0` and **exits 1** when the count
is zero — a `&&` chain dies on the success case. Use `grep -cE ... | grep -q '^0$'`
or separate statements.

## 6. Hosted

The hosted crate pins chalk by tag — see the `hosted-release` skill.
