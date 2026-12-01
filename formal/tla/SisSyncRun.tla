------------------------------- MODULE SisSyncRun -------------------------------
(***************************************************************************)
(* A full SIS sync run: open a `sync_runs` row (running), fetch the        *)
(* payload, persist it in dependency order, generate default passwords,    *)
(* write the counts, mark it completed -- or, on any failure, mark it      *)
(* failed and report that, never success. The webhook changeset is built   *)
(* alongside and is only ever delivered for a completed run.              *)
(*                                                                         *)
(* Models: crates/services/src/sync.rs (SyncEngine: run, run_with_webhooks, *)
(* persist_payload; PERSIST_ORDER; settling the run), crates/model/src/    *)
(* models/sync.rs (SyncStatus and its transitions), crates/services/src/   *)
(* webhooks/changeset.rs (the changeset accumulates per persisted entity, *)
(* tagged with its run), crates/cli/src/commands/sync.rs (`chalk sync`:    *)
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
(*                                                                         *)
(* Absences: once everything is persisted, the run sweeps (sync::         *)
(* sweep_absences): it claims the records its snapshot lists for its       *)
(* source and, for each collection the snapshot holds COMPLETELY, marks    *)
(* the absent ones tobedeleted behind the mass-deletion guard. Here a      *)
(* fetch's scope is all the sweep depends on; the records, sources, the    *)
(* guard and the dry run are modelled in RosterAbsenceSweep.tla (folding   *)
(* them into this model's persist interleavings exceeds TLC's budget).    *)
(* Properties: only a complete snapshot that persisted in full is swept    *)
(* for absences, so a failed or partial fetch marks nothing; and every     *)
(* completed run of a complete snapshot did sweep.                         *)
(***************************************************************************)
\* @covers crates/services/src/sync.rs
\* @covers crates/model/src/models/sync.rs
\* @covers crates/services/src/webhooks/changeset.rs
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
\* What a fetch holds of each collection (connectors::SnapshotScope): all of
\* it -- a full REST fetch (SisConnectorFetch OkMeansComplete), a CSV file
\* the manifest declares `bulk` -- or only part: a `delta` or `absent` file,
\* a bundle with no manifest. A failed fetch returns no snapshot at all.
SnapshotScopes == {"bulk", "partial"}
\* The scopes whose absences are marked.
MarksAbsences == {"bulk"}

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
    failures,
    scope,     \* what the run's snapshot holds of a collection ("none": no snapshot)
    swept      \* the run marked that collection's absences

vars == <<status, pc, done, links, counts, changes, result, delivered, exitOk, failures,
          scope, swept>>

PCs == {"idle", "fetch", "persist", "passwords", "sweep", "counts", "complete",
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
    /\ scope \in [Triggers -> SnapshotScopes \cup {"none"}]
    /\ swept \in [Triggers -> BOOLEAN]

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
    /\ scope = [t \in Triggers |-> "none"]
    /\ swept = [t \in Triggers |-> FALSE]

SetStatus(t, to) ==
    /\ <<status[t], to>> \in SyncTransitions
    /\ status' = [status EXCEPT ![t] = to]

Go(t, next) == pc' = [pc EXCEPT ![t] = next]

\* A call fails: the engine stops where it is and records the failure.
Fail(t) ==
    /\ pc[t] \in {"fetch", "persist", "passwords", "sweep", "counts", "complete"}
    /\ failures < MaxFailures
    /\ failures' = failures + 1
    /\ Go(t, "markFailed")
    /\ UNCHANGED <<status, done, links, counts, changes, result, delivered, exitOk, scope, swept>>

\* create_sync_run: the row exists, `running`.
Start(t) ==
    /\ pc[t] = "idle"
    /\ status' = [status EXCEPT ![t] = "running"]
    /\ Go(t, "fetch")
    /\ UNCHANGED <<done, links, counts, changes, result, delivered, exitOk, failures, scope, swept>>

\* The payload arrives, holding the collection whole or in part.
Fetch(t) ==
    /\ pc[t] = "fetch"
    /\ \E sc \in SnapshotScopes : scope' = [scope EXCEPT ![t] = sc]
    /\ Go(t, "persist")
    /\ UNCHANGED <<status, done, links, counts, changes, result, delivered, exitOk, failures, swept>>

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
    /\ UNCHANGED <<status, counts, result, delivered, exitOk, failures, scope, swept>>

\* Pass two: every row of the type now exists, so the held links can be set.
PersistLinks(t) ==
    /\ pc[t] = "persist"
    /\ links[t] = "held"
    /\ links' = [links EXCEPT ![t] = "written"]
    /\ UNCHANGED <<status, pc, done, counts, changes, result, delivered, exitOk, failures,
                   scope, swept>>

Passwords(t) ==
    /\ pc[t] = "passwords"
    /\ Go(t, "sweep")
    /\ UNCHANGED <<status, done, links, counts, changes, result, delivered, exitOk, failures,
                   scope, swept>>

\* sweep_absences: claim the listed records, then, for a complete snapshot
\* only, mark the absent ones (RosterAbsenceSweep has the rows).
Sweep(t) ==
    /\ pc[t] = "sweep"
    /\ swept' = [swept EXCEPT ![t] = scope[t] \in MarksAbsences]
    /\ Go(t, "counts")
    /\ UNCHANGED <<status, done, links, counts, changes, result, delivered, exitOk, failures, scope>>

WriteCounts(t) ==
    /\ pc[t] = "counts"
    /\ counts' = [counts EXCEPT ![t] = TRUE]
    /\ Go(t, "complete")
    /\ UNCHANGED <<status, done, links, changes, result, delivered, exitOk, failures, scope, swept>>

Complete(t) ==
    /\ pc[t] = "complete"
    /\ SetStatus(t, "completed")
    /\ Go(t, "read")
    /\ UNCHANGED <<done, links, counts, changes, result, delivered, exitOk, failures, scope, swept>>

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
    /\ UNCHANGED <<status, done, links, counts, changes, delivered, exitOk, scope, swept>>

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
    /\ UNCHANGED <<done, links, counts, delivered, exitOk, scope, swept>>

\* The caller: success, and webhook delivery, only for a completed run.
Report(t) ==
    /\ pc[t] = "returned"
    /\ exitOk' = [exitOk EXCEPT ![t] = result[t] = "ok" /\ status[t] = "completed"]
    /\ delivered' = [delivered EXCEPT ![t] =
                       result[t] = "ok" /\ status[t] = "completed" /\ changes[t] > 0]
    /\ Go(t, "idle")
    /\ UNCHANGED <<status, done, links, counts, changes, result, failures, scope, swept>>

Step(t) ==
    \/ Fetch(t) \/ Persist(t) \/ PersistLinks(t) \/ Passwords(t) \/ Sweep(t)
    \/ WriteCounts(t) \/ Complete(t) \/ ReadBack(t) \/ MarkFailed(t) \/ Report(t)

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

\* Absences are marked only from a snapshot that holds the collection
\* completely, and only once all of it is persisted: a failed fetch (no
\* snapshot), a partial one, or a run that failed while persisting marks
\* nothing.
OnlyCompleteSnapshotsDelete ==
    \A t \in Triggers : swept[t] =>
        /\ scope[t] \in MarksAbsences
        /\ done[t] = Steps /\ links[t] = "written"

\* A completed run of a complete snapshot did sweep: absences are never
\* silently skipped.
CompleteSnapshotsAreSwept ==
    \A t \in Triggers : (status[t] = "completed" /\ scope[t] \in MarksAbsences) => swept[t]

\* ---- Liveness --------------------------------------------------------------

\* Every run settles, unless recording the failure failed -- and then the
\* caller was told.
EveryRunSettlesOrErrs ==
    \A t \in Triggers :
        (status[t] = "running") ~> (status[t] \in TerminalStatuses \/ result[t] = "err")
=============================================================================
