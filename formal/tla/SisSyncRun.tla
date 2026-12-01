------------------------------- MODULE SisSyncRun -------------------------------
(***************************************************************************)
(* A full SIS sync run: open a `sync_runs` row (running), fetch the        *)
(* payload, persist it in dependency order, generate default passwords,    *)
(* write the counts, mark it completed -- or, on any failure, mark it      *)
(* failed and report that, never success. The webhook changeset is built   *)
(* alongside and is only ever delivered for a completed run.              *)
(*                                                                         *)
(* Models: crates/core/src/sync.rs (SyncEngine: run, run_with_webhooks,   *)
(* persist_payload; PERSIST_ORDER; settling the run), crates/core/src/    *)
(* models/sync.rs (SyncStatus and its transitions), crates/core/src/      *)
(* webhooks/changeset.rs (the changeset accumulates per persisted entity, *)
(* tagged with its run), crates/cli/src/commands/sync.rs (`chalk sync`:   *)
(* the exit status and webhook delivery follow the run's status).         *)
(*                                                                         *)
(* Concurrency: two triggers (the CLI from cron, the console button) can  *)
(* run at once; each owns its own row. Any database or connector call can *)
(* fail, including the one that records the failure.                      *)
(*                                                                         *)
(* Properties: statuses move only along SyncTransitions and terminal is   *)
(* terminal (a completed run is never re-marked failed); counts are       *)
(* written before completion; entities persist in an order that respects  *)
(* every foreign-key dependency, self-references (user agents, which may  *)
(* form cycles) in a second pass; the caller is told success exactly when *)
(* the run completed; webhooks go out only for completed runs; and every  *)
(* run settles unless recording the failure itself failed (then the       *)
(* caller gets the error).                                                *)
(***************************************************************************)
\* @covers crates/core/src/sync.rs
\* @covers crates/core/src/models/sync.rs
\* @covers crates/core/src/webhooks/changeset.rs
\* @covers crates/cli/src/commands/sync.rs
EXTENDS Naturals, Sequences, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
SyncStatuses     == {"pending", "running", "completed", "failed"}
TerminalStatuses == {"completed", "failed"}
\* The engine opens a row `running` and settles it once. Nothing writes
\* `pending`.
SyncTransitions  == {<<"running", "completed">>, <<"running", "failed">>}
\* sync::PERSIST_ORDER.
PersistOrder == <<"org", "academic_session", "user", "course", "class",
                  "enrollment", "demographics">>
\* <<a, b>>: a row of `a` references a row of `b` (sync::depends_on).
DependsOn == { <<"user", "org">>, <<"course", "org">>, <<"class", "org">>,
               <<"class", "course">>, <<"class", "academic_session">>,
               <<"enrollment", "user">>, <<"enrollment", "class">>,
               <<"demographics", "user">> }
\* sync::self_referencing: rows that reference rows of the SAME type. A
\* user's agents are users, and OneRoster allows cycles (a student lists a
\* guardian who lists the student), so no row order satisfies the foreign
\* key: these persist in two passes, rows first, then the held-back links.
SelfReferencing == {"user"}

CONSTANTS Triggers,    \* the CLI and the console
          MaxFailures  \* injected failures per behaviour

NoRun == "none"
Steps == Len(PersistOrder)
EntityIndex(e) == CHOOSE k \in 1..Steps : PersistOrder[k] = e

VARIABLES
    status,    \* sync_runs.status per trigger's row (NoRun before it exists)
    pc,        \* where the engine is
    done,      \* entity phases persisted so far, as a count into PersistOrder
    links,     \* a self-referencing phase's links: none | held | written
    counts,    \* the row's counts were written
    changes,   \* changeset entries accumulated (one per persisted phase)
    result,    \* what the engine returned: none | ok | err
    delivered, \* webhooks were delivered for this run
    exitOk,    \* `chalk sync` / the console reported success
    failures

vars == <<status, pc, done, links, counts, changes, result, delivered, exitOk, failures>>

PCs == {"idle", "fetch", "persist", "passwords", "counts", "complete",
        "read", "markFailed", "returned"}

TypeOK ==
    /\ status \in [Triggers -> SyncStatuses \cup {NoRun}]
    /\ pc \in [Triggers -> PCs]
    /\ done \in [Triggers -> 0..Steps]
    /\ links \in [Triggers -> {"none", "held", "written"}]
    /\ counts \in [Triggers -> BOOLEAN]
    /\ changes \in [Triggers -> 0..Steps]
    /\ result \in [Triggers -> {"none", "ok", "err"}]
    /\ delivered \in [Triggers -> BOOLEAN]
    /\ exitOk \in [Triggers -> BOOLEAN]
    /\ failures \in 0..MaxFailures

Init ==
    /\ status = [t \in Triggers |-> NoRun]
    /\ pc = [t \in Triggers |-> "idle"]
    /\ done = [t \in Triggers |-> 0]
    /\ links = [t \in Triggers |-> "none"]
    /\ counts = [t \in Triggers |-> FALSE]
    /\ changes = [t \in Triggers |-> 0]
    /\ result = [t \in Triggers |-> "none"]
    /\ delivered = [t \in Triggers |-> FALSE]
    /\ exitOk = [t \in Triggers |-> FALSE]
    /\ failures = 0

SetStatus(t, to) ==
    /\ <<status[t], to>> \in SyncTransitions
    /\ status' = [status EXCEPT ![t] = to]

Go(t, next) == pc' = [pc EXCEPT ![t] = next]

\* A call fails: the engine stops where it is and records the failure.
Fail(t) ==
    /\ pc[t] \in {"fetch", "persist", "passwords", "counts", "complete"}
    /\ failures < MaxFailures
    /\ failures' = failures + 1
    /\ Go(t, "markFailed")
    /\ UNCHANGED <<status, done, links, counts, changes, result, delivered, exitOk>>

\* create_sync_run: the row exists, `running`.
Start(t) ==
    /\ pc[t] = "idle"
    /\ status' = [status EXCEPT ![t] = "running"]
    /\ Go(t, "fetch")
    /\ UNCHANGED <<done, links, counts, changes, result, delivered, exitOk, failures>>

Fetch(t) ==
    /\ pc[t] = "fetch"
    /\ Go(t, "persist")
    /\ UNCHANGED <<status, done, links, counts, changes, result, delivered, exitOk, failures>>

\* One entity phase, in PERSIST_ORDER, each change recorded for the webhook.
\* A self-referencing phase writes its rows with only the links already
\* satisfiable and holds the rest back; nothing moves on until they are set.
Persist(t) ==
    /\ pc[t] = "persist"
    /\ done[t] < Steps
    /\ links[t] # "held"
    /\ done' = [done EXCEPT ![t] = @ + 1]
    /\ changes' = [changes EXCEPT ![t] = @ + 1]
    /\ links' = [links EXCEPT ![t] =
                   IF PersistOrder[done[t] + 1] \in SelfReferencing THEN "held" ELSE @]
    /\ IF done[t] + 1 = Steps THEN Go(t, "passwords") ELSE UNCHANGED pc
    /\ UNCHANGED <<status, counts, result, delivered, exitOk, failures>>

\* Pass two: every row of the type now exists, so the held links can be set.
PersistLinks(t) ==
    /\ pc[t] = "persist"
    /\ links[t] = "held"
    /\ links' = [links EXCEPT ![t] = "written"]
    /\ UNCHANGED <<status, pc, done, counts, changes, result, delivered, exitOk, failures>>

Passwords(t) ==
    /\ pc[t] = "passwords"
    /\ Go(t, "counts")
    /\ UNCHANGED <<status, done, links, counts, changes, result, delivered, exitOk, failures>>

WriteCounts(t) ==
    /\ pc[t] = "counts"
    /\ counts' = [counts EXCEPT ![t] = TRUE]
    /\ Go(t, "complete")
    /\ UNCHANGED <<status, done, links, changes, result, delivered, exitOk, failures>>

Complete(t) ==
    /\ pc[t] = "complete"
    /\ SetStatus(t, "completed")
    /\ Go(t, "read")
    /\ UNCHANGED <<done, links, counts, changes, result, delivered, exitOk, failures>>

\* Read the settled row back. If THAT fails the run stays completed and the
\* caller gets the error -- it is never re-marked failed.
ReadBack(t) ==
    /\ pc[t] = "read"
    /\ \/ result' = [result EXCEPT ![t] = "ok"]
       \/ /\ failures < MaxFailures
          /\ failures' = failures + 1
          /\ result' = [result EXCEPT ![t] = "err"]
    /\ (result'[t] = "ok") => UNCHANGED failures
    /\ Go(t, "returned")
    /\ UNCHANGED <<status, done, links, counts, changes, delivered, exitOk>>

\* Record the failure. If even that write fails, the original error is
\* returned and the row stays `running` (no sweeper exists for sync_runs).
\* A failed run returns an EMPTY changeset.
MarkFailed(t) ==
    /\ pc[t] = "markFailed"
    /\ changes' = [changes EXCEPT ![t] = 0]
    /\ \/ /\ SetStatus(t, "failed")
          /\ result' = [result EXCEPT ![t] = "ok"]
          /\ UNCHANGED failures
       \/ /\ failures < MaxFailures
          /\ failures' = failures + 1
          /\ result' = [result EXCEPT ![t] = "err"]
          /\ UNCHANGED status
    /\ Go(t, "returned")
    /\ UNCHANGED <<done, links, counts, delivered, exitOk>>

\* The caller: success, and webhook delivery, only for a completed run.
Report(t) ==
    /\ pc[t] = "returned"
    /\ exitOk' = [exitOk EXCEPT ![t] = result[t] = "ok" /\ status[t] = "completed"]
    /\ delivered' = [delivered EXCEPT ![t] =
                       result[t] = "ok" /\ status[t] = "completed" /\ changes[t] > 0]
    /\ Go(t, "idle")
    /\ UNCHANGED <<status, done, links, counts, changes, result, failures>>

Step(t) ==
    \/ Fetch(t) \/ Persist(t) \/ PersistLinks(t) \/ Passwords(t) \/ WriteCounts(t)
    \/ Complete(t) \/ ReadBack(t) \/ MarkFailed(t) \/ Report(t)

\* Each trigger runs one sync.
Next ==
    \E t \in Triggers :
        \/ (status[t] = NoRun /\ Start(t))
        \/ Step(t)
        \/ Fail(t)

Spec == Init /\ [][Next]_vars /\ \A t \in Triggers : WF_vars(Step(t))

\* ---- Safety ----------------------------------------------------------------

StatusChangesFollowTable ==
    [][\A t \in Triggers :
         (status[t] # NoRun /\ status'[t] # status[t])
             => <<status[t], status'[t]>> \in SyncTransitions]_vars

TerminalIsFinal ==
    [][\A t \in Triggers : status[t] \in TerminalStatuses => status'[t] = status[t]]_vars

CompletedHasCounts ==
    \A t \in Triggers : status[t] = "completed" => (counts[t] /\ done[t] = Steps /\ links[t] = "written")

\* Links are only set once every row of their type is written: a payload
\* whose agents form a cycle, in any order, never trips the foreign key.
LinksAfterAllRows ==
    \A t \in Triggers : links[t] = "written" =>
        \A e \in SelfReferencing : EntityIndex(e) <= done[t]

\* Every phase persisted so far has every row it references persisted first.
DependenciesPersistedFirst ==
    \A t \in Triggers : \A k \in 1..done[t] :
        \A d \in DependsOn : d[1] = PersistOrder[k] => EntityIndex(d[2]) < k

\* Success is reported exactly when the run completed.
SuccessMeansCompleted ==
    \A t \in Triggers : exitOk[t] => status[t] = "completed"

FailureIsReported ==
    \A t \in Triggers : (pc[t] = "idle" /\ status[t] = "failed") => ~exitOk[t]

WebhooksOnlyForCompletedRuns ==
    \A t \in Triggers : delivered[t] => status[t] = "completed"

\* The changeset carries one entry per persisted phase of its own run, and
\* nothing once the run failed.
ChangesetMatchesItsRun ==
    \A t \in Triggers : /\ changes[t] <= done[t]
                        /\ status[t] = "failed" => changes[t] = 0

\* The cfg turns TLC's deadlock check off for the end state only: both
\* triggers have run and reported.
Finished == \A t \in Triggers : status[t] # NoRun /\ pc[t] = "idle"
OnlyFinishedStops == ~Finished => ENABLED Next

\* ---- Liveness --------------------------------------------------------------

\* Every run settles, unless recording the failure failed -- and then the
\* caller was told.
EveryRunSettlesOrErrs ==
    \A t \in Triggers :
        (status[t] = "running") ~> (status[t] \in TerminalStatuses \/ result[t] = "err")
=============================================================================
