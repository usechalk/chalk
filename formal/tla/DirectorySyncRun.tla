------------------------------ MODULE DirectorySyncRun ------------------------------
(***************************************************************************)
(* Directory sync runs (Active Directory over LDAP, Entra ID over Graph): *)
(* the run-row state machine, at most one live run per directory, crash   *)
(* recovery, and partial failure.                                          *)
(*                                                                         *)
(* Models: AdSyncEngine::run_sync (crates/ad-sync/src/sync.rs) and         *)
(* EntraSyncEngine::run_sync (crates/ad-sync/src/entra.rs), which wrap     *)
(* every sync in a run row claimed through the repositories'              *)
(* claim_ad_sync_run / claim_entra_sync_run; the run-status enums in       *)
(* crates/model/src/models/{ad_sync,entra}.rs; and the CLI front ends       *)
(* (crates/cli/src/commands/{ad_sync,entra_sync}.rs), which are just more *)
(* engines racing the console button and the cron loop.                    *)
(*                                                                         *)
(* A claim is ONE atomic step: "insert a running row unless one is         *)
(* already running" (a single INSERT ... WHERE NOT EXISTS on SQLite; the   *)
(* same statement under LOCK TABLE on Postgres). Before inserting, the     *)
(* claimer marks rows that have been running for StaleAfterHours or more  *)
(* as failed: those are runs whose process died (crash, kill, a failed    *)
(* final write) and would otherwise block every later run forever.        *)
(*                                                                         *)
(* Abstractions: one directory (the AD and Entra tables are independent   *)
(* and identical in shape); time is whole hours of run age. Assumption:   *)
(* a live run finishes inside the stale window, so Tick never ages a run  *)
(* whose engine is still executing up to the window (a sync of a large    *)
(* district takes minutes; the window is hours).                          *)
(* Properties: at most one engine executes a sync at a time; a terminal   *)
(* run never changes; every running row eventually becomes terminal.      *)
(***************************************************************************)
\* @covers crates/ad-sync/src/sync.rs
\* @covers crates/ad-sync/src/entra.rs
\* @covers crates/model/src/models/ad_sync.rs
\* @covers crates/model/src/models/entra.rs
\* @covers crates/cli/src/commands/ad_sync.rs
\* @covers crates/cli/src/commands/entra_sync.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
RunStatuses         == {"running", "completed", "failed"}
TerminalRunStatuses == {"completed", "failed"}
RunTransitions      == {<<"running", "completed">>, <<"running", "failed">>}
StaleAfterHours     == 6

CONSTANTS Engines,   \* processes that can start a sync: CLI, console button, cron
          RunIds     \* row ids available to the model (bounds the behaviour)

NoRun == "none"
VARIABLES status,    \* run row id -> "none" (not inserted yet) or a RunStatus
          age,       \* run row id -> hours since started_at
          pc,        \* engine -> "idle" | "exec"
          own        \* engine -> the run id it is executing, or NoRun

vars == <<status, age, pc, own>>

TypeOK ==
    /\ status \in [RunIds -> {NoRun} \cup RunStatuses]
    /\ age \in [RunIds -> 0..StaleAfterHours]
    /\ pc \in [Engines -> {"idle", "exec"}]
    /\ own \in [Engines -> RunIds \cup {NoRun}]

Init ==
    /\ status = [r \in RunIds |-> NoRun]
    /\ age = [r \in RunIds |-> 0]
    /\ pc = [e \in Engines |-> "idle"]
    /\ own = [e \in Engines |-> NoRun]

Stale(r) == status[r] = "running" /\ age[r] >= StaleAfterHours
Live(r)  == status[r] = "running" /\ age[r] < StaleAfterHours
Owned(r) == \E e \in Engines : pc[e] = "exec" /\ own[e] = r

\* The claim's first statement: abandon stale running rows (idempotent, so
\* it needs no atomicity of its own).
AbandonStale(r) ==
    /\ Stale(r)
    /\ <<status[r], "failed">> \in RunTransitions
    /\ status' = [status EXCEPT ![r] = "failed"]
    /\ UNCHANGED <<age, pc, own>>

\* The claim's second statement, atomic: insert a running row unless any row
\* is running. Refusal (some row running) leaves everything unchanged and the
\* engine returns "a sync is already running".
Claim(e, r) ==
    /\ pc[e] = "idle"
    /\ status[r] = NoRun
    /\ \A r2 \in RunIds : status[r2] # "running"
    /\ status' = [status EXCEPT ![r] = "running"]
    /\ age' = [age EXCEPT ![r] = 0]
    /\ pc' = [pc EXCEPT ![e] = "exec"]
    /\ own' = [own EXCEPT ![e] = r]

\* execute_sync returned Ok (possibly with per-user errors counted: partial
\* failure is still a completed run) or Err (the run failed as a whole).
Finish(e, to) ==
    /\ pc[e] = "exec"
    /\ <<status[own[e]], to>> \in RunTransitions
    /\ status' = [status EXCEPT ![own[e]] = to]
    /\ pc' = [pc EXCEPT ![e] = "idle"]
    /\ own' = [own EXCEPT ![e] = NoRun]
    /\ UNCHANGED age

\* The process dies mid-run, or the final update_*_sync_run write fails:
\* the row stays running and the engine is gone.
Crash(e) ==
    /\ pc[e] = "exec"
    /\ pc' = [pc EXCEPT ![e] = "idle"]
    /\ own' = [own EXCEPT ![e] = NoRun]
    /\ UNCHANGED <<status, age>>

\* An hour passes for a running row. A row still owned by a live engine
\* never reaches the stale window (the assumption in the header).
Tick(r) ==
    /\ status[r] = "running"
    /\ age[r] < StaleAfterHours
    /\ Owned(r) => age[r] + 1 < StaleAfterHours
    /\ age' = [age EXCEPT ![r] = age[r] + 1]
    /\ UNCHANGED <<status, pc, own>>

\* Every row id used, every row terminal, every engine idle: the model's
\* bounded supply of runs is spent.
Done ==
    /\ \A r \in RunIds : status[r] \in TerminalRunStatuses
    /\ \A e \in Engines : pc[e] = "idle"
    /\ UNCHANGED vars

Next ==
    \/ \E r \in RunIds : AbandonStale(r) \/ Tick(r)
    \/ \E e \in Engines, r \in RunIds : Claim(e, r)
    \/ \E e \in Engines, to \in TerminalRunStatuses : Finish(e, to)
    \/ \E e \in Engines : Crash(e)
    \/ Done

\* Progress: engines finish what they start, time passes, and a later claim
\* attempt (the next cron tick) clears stale rows.
Spec ==
    /\ Init /\ [][Next]_vars
    /\ \A e \in Engines : WF_vars(\E to \in TerminalRunStatuses : Finish(e, to))
    /\ \A r \in RunIds : WF_vars(Tick(r)) /\ WF_vars(AbandonStale(r))

\* ---- Safety ---------------------------------------------------------------
AtMostOneExecuting == Cardinality({e \in Engines : pc[e] = "exec"}) <= 1

AtMostOneRunning == Cardinality({r \in RunIds : status[r] = "running"}) <= 1

ExecutingOwnsLiveRun ==
    \A e \in Engines : pc[e] = "exec" => Live(own[e])

NoSharedRun ==
    \A e1, e2 \in Engines : (e1 # e2 /\ pc[e1] = "exec" /\ pc[e2] = "exec") => own[e1] # own[e2]

TerminalIsFinal ==
    [][\A r \in RunIds : status[r] \in TerminalRunStatuses => status'[r] = status[r]]_vars

\* ---- Liveness -------------------------------------------------------------
EveryRunSettles ==
    \A r \in RunIds : status[r] = "running" ~> status[r] \in TerminalRunStatuses
=============================================================================
