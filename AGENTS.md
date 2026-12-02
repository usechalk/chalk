## Constant Improvement
 - As needed update the lint rules to ensure high quality code
 - As needed update AGENTS.md to ensure high quality code
 - **When CI catches something local didn't, fix the gap, not just the error.** A
   green local run must mean a green CI run. If the two disagree, that difference
   is the bug — close it in the same change that fixes the symptom, and write down
   why. (Example: CI ran a newer `stable` than local, so new clippy lints only
   failed after push. Fixed by pinning `rust-toolchain.toml` and having CI read it
   instead of naming `stable`.)
 - **Prefer a guard that can't be forgotten over a rule someone has to remember.**
   Pin versions, add a CI step, write a lint. A checklist item that lives only in a
   doc will be skipped; a failing build will not.
 - **When you fix a class of mistake, make the class impossible.** Ask what would
   have caught this automatically, then add that. Retired product claims got
   `scripts/messaging-lint.sh`; toolchain drift got a pinned toolchain.
 - **A guard built on a hand-maintained list is still a rule someone has to
   remember.** Derive the list from the thing itself, or the guard only certifies
   the cases you already thought of. v1.11.0 shipped a test asserting "a sidebar
   link is shown exactly when its routes are served" — it walked an array naming
   the two modules it was written for, passed, and sat directly beside a
   Marketplace link that had 404'd in every self-hosted install since it was
   added. v1.11.1 replaced it with a crawl of every link `base.html` actually
   renders. Same shape as the release checklist that named eight crates when
   there were ten. Before writing the assertion, ask: *where does this list come
   from, and what happens when someone adds the eleventh thing?*
 - **A test fixture must be as wired as production, or a 404 means nothing.**
   `AppState` has ten `with_*` builders and `chalk serve` calls them all; a
   fixture calling three makes pages 404 because a repository is absent, which
   reads identically to "the route is not registered". That has produced a
   vacuous test three separate times. Console tests use
   `fully_wired_state` — extend it when a builder is added.

### Toolchain
 - `rust-toolchain.toml` pins the Rust version for local dev and CI both. Never
   name a Rust version in a workflow file — rustup reads the pin automatically.
 - Bumping it is a deliberate, standalone change: raise `channel`, run
   `cargo clippy --all-targets -- -D warnings`, fix what the new lints find, push
   that on its own. New lints should arrive in a reviewed commit, never as a
   surprise failure on someone else's PR.

## Formal Verification (TLA+) is required
 - **Every behavioural change ships with its TLA+ spec.** All shipped code is
   modelled in `formal/tla/` (conventions: `formal/README.md`, how-to: the
   `formal-spec` skill). A new feature, a new module, or a change to how an
   existing one behaves is not done until its spec is written or updated,
   model-checks clean, and a conformance test ties it to the code.
 - Three guards enforce this, so none of it depends on remembering:
   `scripts/formal-coverage-lint.sh` fails on any `.rs` file under
   `crates/*/src` that no spec claims with `\* @covers` (the list is derived
   from the tree); `scripts/tla-check.sh` fails on any TLC violation; and the
   `chalk_formal::Spec::load` conformance tests in `cargo test` fail when a
   spec's states, transitions or limits disagree with the code.
 - **Write the spec first for anything with state or concurrency.** Model the
   change, let TLC find the interleaving you did not think of, then write the
   code. A counterexample costs minutes in TLC and an incident in production.
 - **Never weaken an invariant to get green.** If TLC finds a counterexample
   the code also exhibits, that is a bug: fix the code, add a regression unit
   test, keep the invariant.
 - Run `scripts/formal-coverage-lint.sh && scripts/tla-check.sh` before
   pushing, next to clippy and fmt. Needs Java 11+.

## Architecture is declared and enforced (`architecture.json`)
 - `architecture.json` is the map of the workspace, in Nx's vocabulary: every
   crate is a project with tags (`layer:app` → `layer:interface` →
   `layer:integration` → `layer:domain` → `layer:foundation`), every top-level
   module of every crate is declared with tier/scope tags, and
   `depConstraints` / `moduleConstraints` say who may depend on whom, plus
   `bannedExternalImports` (no web framework in the domain, sqlx only in
   persistence, and so on).
 - `scripts/architecture-lint.sh` derives the crates from `cargo metadata`
   and the module graph from the source and templates. It fails on any crate
   or module that isn't declared, any declaration that no longer exists, any
   forbidden edge, and any cycle. `--graph [crate]` prints the derived graph.
 - **A new crate or module is declared in the same change that adds it**,
   with tags that say where it sits. If it doesn't fit an existing tier or
   scope, that is a design conversation, not a reason to widen a rule.
 - `exceptions` is a ratchet. Each entry needs a reason that names the
   refactor that removes it. An exception that is no longer needed fails the
   lint as stale, so the list can only shrink. Never add one to get green
   without that reason.

 ## Code Quality
 - Always unit test code that we write ALWAYS.
 - Always ensure the code is linted and or type checked
 - Always ensure the project builds
 - Always ensure the code is DRY
 - Always ensure you never use an `Any` type, we will always use high quality types in our code
 - If you find pre-exiting issues, you will fix them.
 - Check clippy after major code is written
 - Check fmt after major code is written

## When testing
- Always ensure 100% unit test pass
- Always find a way to test your feature e2e

## When Planning or testing
 - Always see how you can validate a change you have made to ensure its correct
     - Examples
         - When asked to optimize code or make code faster, always have a performance benchmark you can run before and after
         - When asked to write a new feature, or extend code write supporting unit test if needed first then add the new feature then add more unit test as needed
 - If you plan a large or major feature make sure to update the changelog when done
 - If you make a new changelog record you should bump the cargo.toml version to match

## Releasing
 - Bump the version in **every** crate `Cargo.toml`. Do not work from a list —
   run `ls crates/` and bump them all, then confirm with
   `grep -h '^version' crates/*/Cargo.toml | sort | uniq -c`, which must show a
   single line. This instruction used to name eight crates and there are now ten
   (ad-sync and devices were added later), so a hand-maintained list is exactly
   the thing that ships a release with two versions in it.
 - Update `CHANGELOG.md` with the new version entry. It must be the newest
   entry (no `[Unreleased]` section above it), or the release run fails.
 - Open a PR and merge it when CI is green. **main releases:** when CI passes
   on main, `release.yml` creates the `v<version>` tag, builds the binaries for
   all 4 platforms, publishes the GitHub release with the CHANGELOG entries
   since the previous release as its notes, and pushes the container image.
   Never push a tag by hand. A merge without a version bump releases nothing.
