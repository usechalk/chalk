# Formal verification (TLA+)

Every behavioural module in Chalk is modelled by a TLA+ specification in
[`tla/`](tla/), and TLC model-checks every spec in CI. **A feature is not done
until its behaviour is specified here, model-checked, and tied to the code by
a conformance test.** CI enforces all three:

| Guard | What it fails on |
|---|---|
| `scripts/tla-check.sh` | Any spec TLC cannot check clean: an invariant or property violation, an unintended deadlock, or a parse error |
| `scripts/formal-coverage-lint.sh` | A shipped `.rs` file no spec claims with `@covers`, a dangling `@covers`, a cfg that checks nothing, or a spec no Rust test loads |
| Conformance tests (`cargo test`) | The spec's literal facts (states, transitions, limits) disagreeing with the code |

The file list is derived from the source tree, so adding a module without a
spec fails the build. Nobody has to remember to add it to a list.

## Running it

```sh
scripts/tla-check.sh                    # model-check every spec (needs java 11+)
scripts/tla-check.sh TicketLifecycle    # just one
scripts/formal-coverage-lint.sh         # coverage + wiring
cargo test                              # includes the conformance tests
```

The TLA+ tools are pinned by version and sha256 in `tla-check.sh` and cached
under `~/.cache/chalk/`.

## Anatomy of a spec

`tla/<Module>.tla` plus `tla/<Module>.cfg`. Module names are PascalCase and
name the subsystem or protocol (`TicketLifecycle`, `WebhookDelivery`,
`OidcAuthorizationCode`), not a file.

```tla
------------------------------ MODULE TicketLifecycle ------------------------------
(***************************************************************************)
(* Helpdesk tickets: status workflow, SLA clock, and concurrent edits.     *)
(*                                                                         *)
(* Models: crates/model/src/models/ticket.rs (TicketStatus and its rules),  *)
(* crates/services/src/ticket_service.rs (the only writer of status).          *)
(* Abstractions: tickets are opaque ids; time is a tick counter.           *)
(* Properties: a closed ticket never reopens except via Reopen; the SLA    *)
(* clock runs exactly in Open/InProgress; every ticket eventually settles  *)
(* under weak fairness of technician actions.                              *)
(***************************************************************************)
\* @covers crates/model/src/models/ticket.rs
\* @covers crates/services/src/ticket_service.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
Statuses    == {"open", "in_progress", "waiting", "resolved", "closed"}
ClockRuns   == {"open", "in_progress"}
Transitions == { <<"open", "in_progress">>, <<"in_progress", "waiting">>, ... }

CONSTANTS Tickets, Techs        \* model values, set in the .cfg
VARIABLES status, clock

TypeOK == status \in [Tickets -> Statuses] /\ clock \in [Tickets -> Nat]

Move(t, to) ==
    /\ <<status[t], to>> \in Transitions   \* actions USE the literal table
    /\ status' = [status EXCEPT ![t] = to]
    /\ UNCHANGED clock
...
NoReopenWithoutAction == ...
=============================================================================
```

```
\* TicketLifecycle.cfg
CONSTANTS Tickets = {t1, t2}  Techs = {a, b}
INIT Init
NEXT Next
INVARIANT TypeOK
INVARIANT NoReopenWithoutAction
PROPERTY EventuallySettled
```

### The rules

1. **`\* @covers <path>`: one line per source file the spec models.** A file
   may be claimed by several specs. Claiming a file means the spec models its
   *behaviour*: its state, transitions, guards, error paths and concurrency.
   For a request handler that is the authorization → validation → state
   change → audit protocol. For a mapper or parser it is the transformation's
   invariants (totality, determinism, round-trip, uniqueness of keys). For a
   repository it is the atomicity and isolation of each operation.
2. **Write load-bearing facts as literal definitions, and use them.** State
   sets, transition tables, retry limits, TTLs, permission tables: write them
   out in full (strings, integers, `TRUE`/`FALSE`, `{}`, `<<>>`, `[f |-> v]`,
   `a..b`) and have the actions refer to them. That is what lets the Rust
   conformance test compare spec and code. A fact the actions do not use is a
   comment, not a model.
3. **Model the concurrency the code really has.** Two console tabs, two sync
   runs, a retry racing a cancel, a webhook redelivery, two workers claiming
   one job: if production can interleave it, the model must too, with at least
   two actors in the cfg.
4. **Check something real.** Every cfg lists `TypeOK` plus the safety
   invariants that matter (no double-spend, no reopen, no cross-tenant read,
   single-use codes, idempotent replays...). Add liveness `PROPERTY`s with
   explicit fairness where progress is part of the contract (retries
   terminate, jobs drain, syncs finish).
5. **Keep models small and fast.** Small constant sets (2 to 3 of each) and
   bounded counters (use a `MaxX` constant and a state constraint). Target
   under 10 s per spec. CI runs them all on every push.
6. **`CHECK_DEADLOCK FALSE` only when termination is the intended end
   state**, with a `\*` comment in the cfg saying why.
7. **Never weaken an invariant to make TLC pass** unless the invariant itself
   was wrong, and then say why in a comment. A counterexample that the code
   also exhibits is a bug: fix the code, add a regression unit test, keep the
   invariant.
8. **Helper modules** that other specs `EXTEND` carry `\* @library` and no cfg.

## Conformance tests

Every checked spec is loaded by at least one Rust test. Put it in the tests
module of the main file the spec covers:

```rust
#[test]
fn conforms_to_tla_ticket_lifecycle() {
    let spec = chalk_formal::Spec::load("TicketLifecycle");
    spec.assert_strings("Statuses", TicketStatus::ALL.iter().map(|s| s.as_str()));
    spec.assert_predicate("ClockRuns", TicketStatus::ALL, |s| s.as_str(), |s| s.clock_runs());
    spec.assert_relation("Transitions", TicketStatus::ALL, |s| s.as_str(), |a, b| a.can_transition_to(*b));
    spec.assert_int("MaxReopens", MAX_REOPENS);
}
```

The helpers (`crates/formal`) are `assert_strings`, `assert_predicate`,
`assert_relation`, `assert_mapping`, `assert_int`, `assert_value`, plus raw
readers (`strings`, `pairs`, `mapping`, `int`, `bool`, `value`). If the code
has no single function to compare against (the rule is spread across a
handler), extract one. A rule stated once and checked against the spec beats
the same rule restated in three places.
