---
name: formal-spec
description: Write or update the TLA+ spec a feature needs — model, cfg, TLC run, conformance test, and the coverage lint that makes it mandatory
---

# Writing a TLA+ spec for a change

Every shipped `.rs` file is modelled in `formal/tla/`. Read
`formal/README.md` for the full conventions; this is the working recipe.

## 0. Find the spec you are changing

```sh
grep -l "@covers crates/console/src/tickets.rs" formal/tla/*.tla
```

Changing behaviour in a covered file means updating that spec first. A new
file means claiming it in an existing spec (if it is part of that protocol)
or writing a new one. `scripts/formal-coverage-lint.sh` fails until you do.

## 1. Model before code

1. State the facts the code must agree with as **literal** definitions at
   the top: `Statuses == {...}`, `Transitions == {<<"a","b">>, ...}`,
   `MaxAttempts == 5`. Actions must *use* them.
2. Variables are the state the code keeps (rows, statuses, counters, tokens).
   Actions are the things that can happen: one per handler, job step, or
   external event, including failures and retries.
3. Model the concurrency production has: two tabs, two workers, a webhook
   redelivered, a retry racing a cancel. At least two actors in the cfg.
4. Invariants: `TypeOK` plus the properties a user would call a bug if
   broken (never double-charged, code redeemed at most once, no cross-tenant
   read, stock never negative). Liveness `PROPERTY` with `WF_vars(...)` when
   progress is part of the contract.
5. Keep the cfg small (2 to 3 of each constant, bounded counters with a
   state `CONSTRAINT`). Target under 10 s.

## 2. Check it

```sh
scripts/tla-check.sh MySpec
```

A counterexample is a trace. Replay it against the code: if the code can do
it too, **that is a bug**. Fix the code, add a regression test named for the
behaviour, keep the invariant. If the model was wrong, fix the model and
leave a `\*` comment saying what reality it now matches.

`CHECK_DEADLOCK FALSE` only when reaching a terminal state is the intended
end of the protocol, with a comment saying so.

## 3. Tie it to the code

In the tests module of the main covered file:

```rust
#[test]
fn conforms_to_tla_my_spec() {
    let spec = chalk_formal::Spec::load("MySpec");
    spec.assert_strings("Statuses", MyStatus::ALL.iter().map(|s| s.as_str()));
    spec.assert_relation("Transitions", MyStatus::ALL, |s| s.as_str(), |a, b| a.can_transition_to(*b));
    spec.assert_int("MaxAttempts", MAX_ATTEMPTS);
}
```

If there is no single function to compare against because the rule is
spread across handlers, extract one and call it from those handlers. That
also removes the copies that would otherwise drift.

## 4. Before pushing

```sh
scripts/formal-coverage-lint.sh && scripts/tla-check.sh && cargo test --all
```

CI runs all three. The coverage lint also fails on a spec no Rust test
loads, a cfg with no INVARIANT/PROPERTY, and an `@covers` path that no
longer exists (renames).
