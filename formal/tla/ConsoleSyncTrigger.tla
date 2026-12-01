------------------------------ MODULE ConsoleSyncTrigger ------------------------------
(***************************************************************************)
(* The console's "sync now" buttons: one background sync at a time, and   *)
(* every run row it opens reaches a terminal status.                       *)
(*                                                                         *)
(* Models: sync_trigger, SyncInFlight, run_admin_console_sync and          *)
(* settle_abandoned_sync_run (SIS), google_sync_trigger,                   *)
(* run_google_sync_for_tenant and settle_abandoned_google_run (Google)     *)
(* in crates/console/src/lib.rs.                                           *)
(*                                                                         *)
(* Concurrency: two operators (or a double click) press the button while  *)
(* a sync runs; the sync itself can fail before its connector exists,      *)
(* while fetching, while persisting, or crash outright.                    *)
(*                                                                         *)
(* Abstractions: one sync kind at a time (the SIS and Google buttons are   *)
(* the same protocol over separate guards and tables); a run row is its    *)
(* status. A task has one row: the Google engine records on the row the    *)
(* button opened (`run_sync_in`; GoogleSyncRunGuard OneRowPerRun), and a   *)
(* crash settles that row by id, not whatever else is running.            *)
(*                                                                         *)
(* Properties: at most one sync task holds the guard; a run row is only    *)
(* Running while its task is alive; the guard is always released, even    *)
(* after a crash; every run settles.                                       *)
(***************************************************************************)
\* @covers crates/console/src/lib.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
RunStatuses == {"pending", "running", "completed", "failed"}
TerminalStatuses == {"completed", "failed"}

CONSTANTS Clicks, MaxRuns

VARIABLES
    guard,      \* AppState::sync_in_flight
    task,       \* the background task: "none" | "started" | "working" | "crashed"
    runs,       \* sequence index -> status of each run row opened
    current     \* the run the live task opened (0 = none yet)

vars == <<guard, task, runs, current>>

TypeOK ==
    /\ guard \in BOOLEAN
    /\ task \in {"none", "started", "working", "crashed"}
    /\ runs \in [1..MaxRuns -> RunStatuses \cup {"unopened"}]
    /\ current \in 0..MaxRuns

Init ==
    /\ guard = FALSE
    /\ task = "none"
    /\ runs = [i \in 1..MaxRuns |-> "unopened"]
    /\ current = 0

Opened == {i \in 1..MaxRuns : runs[i] # "unopened"}

\* A click: compare-and-swap the guard; the loser is told a sync is running.
Click(c) ==
    /\ ~guard
    /\ task = "none"
    /\ Cardinality(Opened) < MaxRuns
    /\ guard' = TRUE
    /\ task' = "started"
    /\ current' = 0
    /\ UNCHANGED runs

\* The run row is opened first, before the provider or connector is even
\* looked at, so every later failure lands on it.
OpenRun ==
    /\ task = "started"
    /\ \E i \in 1..MaxRuns :
          /\ runs[i] = "unopened"
          /\ \A j \in 1..MaxRuns : j < i => runs[j] # "unopened"
          /\ runs' = [runs EXCEPT ![i] = "running"]
          /\ current' = i
    /\ task' = "working"
    /\ UNCHANGED guard

\* Fetch and persist finish, or fail at any stage: the row is marked, the
\* task ends, and the guard (owned by the task) is dropped.
Finish(outcome) ==
    /\ task = "working"
    /\ runs' = [runs EXCEPT ![current] = outcome]
    /\ task' = "none"
    /\ guard' = FALSE
    /\ UNCHANGED current

\* The connector panics. The worker task dies; its guard drops as it
\* unwinds; the watching task sees the JoinError.
Crash ==
    /\ task \in {"started", "working"}
    /\ task' = "crashed"
    /\ guard' = FALSE
    /\ UNCHANGED <<runs, current>>

\* settle_abandoned_*: the watcher marks the run the crash left Running.
Settle ==
    /\ task = "crashed"
    /\ runs' = IF current # 0 /\ runs[current] = "running"
               THEN [runs EXCEPT ![current] = "failed"] ELSE runs
    /\ task' = "none"
    /\ UNCHANGED <<guard, current>>

Next ==
    \/ \E c \in Clicks : Click(c)
    \/ OpenRun \/ Crash \/ Settle
    \/ \E o \in TerminalStatuses : Finish(o)

Fairness == WF_vars(OpenRun) /\ WF_vars(Settle) /\ WF_vars(Finish("completed") \/ Finish("failed"))

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---- Properties ----------------------------------------------------------

\* The guard is held exactly while a task is starting or working.
OneSyncAtATime == guard <=> task \in {"started", "working"}

\* A row is Running only while the task that opened it is alive.
NoOrphanRun ==
    \A i \in Opened : runs[i] = "running" => (task \in {"working", "crashed"} /\ i = current)

GuardEventuallyReleased == guard ~> ~guard

RunsSettle == \A i \in 1..MaxRuns : runs[i] = "running" ~> runs[i] \in TerminalStatuses
=============================================================================
