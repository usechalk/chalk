------------------------------ MODULE GoogleSyncRunGuard ------------------------------
(***************************************************************************)
(* The run row and the single-live-run guard of Google user provisioning: *)
(* GoogleSyncEngine::run_sync / claim_live_run in                          *)
(* crates/google-sync/src/sync.rs, the GoogleSyncRunStatus machine in      *)
(* crates/core/src/models/google_sync.rs, and `chalk google-sync`          *)
(* (crates/cli/src/commands/google_sync.rs), which a cron entry and an     *)
(* operator can start at the same time.                                    *)
(*                                                                         *)
(* A run inserts its row as "running". A live run then lists recent runs: *)
(* a live run still "running" past StaleRunAfterHours is presumed crashed  *)
(* and marked failed; any other live run still "running" makes this one   *)
(* give up (recorded failed). Only then does it read the roster and write *)
(* Google and the stored state. Dry runs write nothing and are not        *)
(* guarded (one that would create accounts reads the Google directory to  *)
(* report adoptions and conflicts, still writing nothing). A conflict is  *)
(* a stored-state write of a live run, so the guard covers it too.        *)
(* Each worker's writes are abstracted to the one that matters:           *)
(* a shared user whose roster status can flip once while runs are in      *)
(* flight; a run writes Google first, then the stored state.              *)
(*                                                                         *)
(* History: there was no guard. TLC's trace: run A reads "active", the    *)
(* roster flips, run B reads "departed"; A reactivates in Google, B        *)
(* suspends in Google and stores "suspended", A stores "synced": Chalk    *)
(* believes an account is active that Google has suspended                 *)
(* (LocalMatchesGoogle), with both runs "completed".                      *)
(*                                                                         *)
(* Abstractions: the stale window is modelled as reclaiming only crashed   *)
(* runs (the lease assumption: a live run finishes well within 12h); two  *)
(* starters that see each other both give up, which is safe and is what   *)
(* the "any other live run" check does. Properties: at most one live run  *)
(* works at a time; the stored state matches Google whenever no run is    *)
(* mid-write; run rows only move running -> completed | failed; every run  *)
(* that does not crash ends.                                               *)
(***************************************************************************)
\* @covers crates/google-sync/src/sync.rs
\* @covers crates/core/src/models/google_sync.rs
\* @covers crates/cli/src/commands/google_sync.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
RunStatuses == {"running", "completed", "failed"}
TerminalStatuses == {"completed", "failed"}
RunTransitions == {<<"running", "completed">>, <<"running", "failed">>}
\* Only live runs take part in the guard; dry runs write nothing.
GuardedKinds == {"live"}
StaleRunAfterHours == 12

CONSTANTS Runs

VARIABLES kind, status, phase, crashed, seen, active, google, local, flips
vars == <<kind, status, phase, crashed, seen, active, google, local, flips>>

Init ==
    /\ kind \in [Runs -> {"live", "dry"}]
    /\ status = [r \in Runs |-> "none"]       \* no row yet
    /\ phase = [r \in Runs |-> "idle"]
    /\ crashed = [r \in Runs |-> FALSE]
    /\ seen = [r \in Runs |-> TRUE]
    /\ active = TRUE
    /\ google = "active"
    /\ local = "synced"
    /\ flips = 0

Others(r) == Runs \ {r}
Live(r) == kind[r] \in GuardedKinds

\* The roster flips once, at any moment.
Flip ==
    /\ flips = 0
    /\ active' = ~active
    /\ flips' = 1
    /\ UNCHANGED <<kind, status, phase, crashed, seen, google, local>>

\* create_google_sync_run
Start(r) ==
    /\ status[r] = "none"
    /\ status' = [status EXCEPT ![r] = "running"]
    /\ phase' = [phase EXCEPT ![r] = IF Live(r) THEN "check" ELSE "read"]
    /\ UNCHANGED <<kind, crashed, seen, active, google, local, flips>>

\* claim_live_run
Check(r) ==
    /\ phase[r] = "check"
    /\ ~crashed[r]
    /\ LET stale == {o \in Others(r) : Live(o) /\ status[o] = "running" /\ crashed[o]}
           blocked == \E o \in Others(r) : Live(o) /\ status[o] = "running" /\ ~crashed[o]
       IN /\ status' = [o \in Runs |->
                          IF o \in stale \/ (o = r /\ blocked) THEN "failed" ELSE status[o]]
          /\ phase' = [phase EXCEPT ![r] = IF blocked THEN "done" ELSE "read"]
    /\ UNCHANGED <<kind, crashed, seen, active, google, local, flips>>

\* list_users / list_sync_states
Read(r) ==
    /\ phase[r] = "read"
    /\ ~crashed[r]
    /\ seen' = [seen EXCEPT ![r] = active]
    /\ phase' = [phase EXCEPT ![r] = IF Live(r) THEN "google" ELSE "finish"]
    /\ UNCHANGED <<kind, status, crashed, active, google, local, flips>>

\* The Google write the run's snapshot calls for (reactivate or suspend).
WriteGoogle(r) ==
    /\ phase[r] = "google"
    /\ ~crashed[r]
    /\ google' = IF seen[r] THEN "active" ELSE "suspended"
    /\ phase' = [phase EXCEPT ![r] = "local"]
    /\ UNCHANGED <<kind, status, crashed, seen, active, local, flips>>

\* upsert_sync_state
WriteLocal(r) ==
    /\ phase[r] = "local"
    /\ ~crashed[r]
    /\ local' = IF seen[r] THEN "synced" ELSE "suspended"
    /\ phase' = [phase EXCEPT ![r] = "finish"]
    /\ UNCHANGED <<kind, status, crashed, seen, active, google, flips>>

Finish(r) ==
    /\ phase[r] = "finish"
    /\ ~crashed[r]
    /\ status' = [status EXCEPT ![r] = "completed"]
    /\ phase' = [phase EXCEPT ![r] = "done"]
    /\ UNCHANGED <<kind, crashed, seen, active, google, local, flips>>

\* The process dies anywhere except mid-write (a death between the Google
\* write and the stored write is GoogleUserSync's "dirty" user).
Crash(r) ==
    /\ phase[r] \in {"check", "read", "finish"}
    /\ ~crashed[r]
    /\ crashed' = [crashed EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<kind, status, phase, seen, active, google, local, flips>>

RunStep(r) == Start(r) \/ Check(r) \/ Read(r) \/ WriteGoogle(r) \/ WriteLocal(r) \/ Finish(r)

Next == Flip \/ \E r \in Runs : RunStep(r) \/ Crash(r)
Spec == Init /\ [][Next]_vars /\ \A r \in Runs : WF_vars(RunStep(r))

TypeOK ==
    /\ kind \in [Runs -> {"live", "dry"}]
    /\ status \in [Runs -> {"none"} \cup RunStatuses]
    /\ phase \in [Runs -> {"idle", "check", "read", "google", "local", "finish", "done"}]
    /\ crashed \in [Runs -> BOOLEAN]
    /\ google \in {"active", "suspended"}
    /\ local \in {"synced", "suspended"}

Working(r) == Live(r) /\ ~crashed[r] /\ phase[r] \in {"read", "google", "local"}

AtMostOneWorking == Cardinality({r \in Runs : Working(r)}) <= 1

MidWrite == \E r \in Runs : phase[r] = "local" /\ ~crashed[r]
LocalMatchesGoogle ==
    ~MidWrite => ((local = "synced") = (google = "active"))

RunStatusesMoveForward ==
    [][\A r \in Runs :
         \/ status'[r] = status[r]
         \/ <<status[r], status'[r]>> = <<"none", "running">>
         \/ <<status[r], status'[r]>> \in RunTransitions]_vars

RunsEnd ==
    \A r \in Runs : (status[r] = "running" /\ ~crashed[r])
                        ~> (status[r] \in TerminalStatuses \/ crashed[r])
=============================================================================
