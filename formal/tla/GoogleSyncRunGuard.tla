------------------------------ MODULE GoogleSyncRunGuard ------------------------------
(***************************************************************************)
(* The run row and the single-live-run guard of Google user provisioning: *)
(* GoogleSyncEngine::run_sync / run_sync_in / claim_live_run in            *)
(* crates/google-sync/src/sync.rs, the GoogleSyncRunStatus machine in      *)
(* crates/model/src/models/google_sync.rs, `chalk google-sync`              *)
(* (crates/cli/src/commands/google_sync.rs), which a cron entry and an     *)
(* operator can start at the same time, and the console and hosted runner *)
(* (run_google_sync_for_tenant in crates/console/src/lib.rs), which opens  *)
(* its row before building the engine and hands that row to it.           *)
(*                                                                         *)
(* A run's row is inserted as "running", by the engine (`run_sync`, the    *)
(* CLI) or by its caller (the console: so a bad key or a missing setting   *)
(* still lands in the History tab). A live run then lists recent runs: a   *)
(* live run still "running" past StaleRunAfterHours is presumed crashed    *)
(* and marked failed; any other live row still "running" makes this one   *)
(* give up (recorded failed). The guard tells rows apart by id: it skips   *)
(* the one row it was told is its own (`r.id != run_id`). Only then does   *)
(* the run read the roster and write Google and the stored state. Dry runs *)
(* write nothing and are not guarded (one that would create accounts reads *)
(* the Google directory to report adoptions and conflicts, still writing   *)
(* nothing). A conflict is a stored-state write of a live run, so the      *)
(* guard covers it too. Each worker's writes are abstracted to the one     *)
(* that matters: a shared user whose roster status can flip once while     *)
(* runs are in flight; a run writes Google first, then the stored state.   *)
(*                                                                         *)
(* History:                                                                *)
(*  - There was no guard. TLC's trace: run A reads "active", the roster    *)
(*    flips, run B reads "departed"; A reactivates in Google, B suspends   *)
(*    in Google and stores "suspended", A stores "synced": Chalk believes  *)
(*    an account is active that Google has suspended (LocalMatchesGoogle), *)
(*    with both runs "completed".                                          *)
(*  - The console runner then opened its row and called `run_sync`, which  *)
(*    opened a second row for the same run; the guard skipped only the    *)
(*    second, saw the runner's own row "running", and refused. Every       *)
(*    console and hosted Google sync failed as "still running"            *)
(*    (RefusedOnlyByAnotherRun, OneRowPerRun). The engine now adopts the   *)
(*    caller's row (`run_sync_in`).                                        *)
(*                                                                         *)
(* Abstractions: the stale window is modelled as reclaiming only crashed   *)
(* runs (the lease assumption: a live run finishes well within 12h); two  *)
(* starters that see each other both give up, which is safe and is what   *)
(* the "any other live run" check does. Properties: at most one live run  *)
(* works at a time; the stored state matches Google whenever no run is    *)
(* mid-write; a run is refused only by another run's row; a run has one   *)
(* row; rows only move running -> completed | failed; every run that does *)
(* not crash ends.                                                        *)
(***************************************************************************)
\* @covers crates/google-sync/src/sync.rs
\* @covers crates/model/src/models/google_sync.rs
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

\* Who inserts the row a run works on: the engine itself (`run_sync`), or
\* the caller before it builds the engine (`run_sync_in`). The console
\* only ever starts live runs.
Openers == {"engine", "caller"}
\* A row is identified by its run and by who opened it, so a run that
\* opened two rows has two distinct rows the guard can tell apart.
Rows == Runs \X Openers
Owner(w) == w[1]
NoRow == <<>>

VARIABLES
    kind,       \* live or dry
    via,        \* who opens the run's row
    row,        \* the row id the engine runs as (`run_id`)
    status,     \* each row's status ("none" = not inserted)
    phase, crashed, seen, active, google, local, flips,
    refused     \* the rows that made a run stand down
vars == <<kind, via, row, status, phase, crashed, seen, active, google, local, flips, refused>>

Live(r) == kind[r] \in GuardedKinds

Init ==
    /\ kind \in [Runs -> {"live", "dry"}]
    /\ via \in [Runs -> Openers]
    /\ \A r \in Runs : via[r] = "caller" => Live(r)
    /\ row = [r \in Runs |-> NoRow]
    /\ status = [w \in Rows |-> "none"]
    /\ phase = [r \in Runs |-> "idle"]
    /\ crashed = [r \in Runs |-> FALSE]
    /\ seen = [r \in Runs |-> TRUE]
    /\ active = TRUE
    /\ google = "active"
    /\ local = "synced"
    /\ flips = 0
    /\ refused = [r \in Runs |-> {}]

\* The roster flips once, at any moment.
Flip ==
    /\ flips = 0
    /\ active' = ~active
    /\ flips' = 1
    /\ UNCHANGED <<kind, via, row, status, phase, crashed, seen, google, local, refused>>

\* run_sync: the engine inserts the run's row itself.
Start(r) ==
    /\ via[r] = "engine"
    /\ phase[r] = "idle"
    /\ row' = [row EXCEPT ![r] = <<r, "engine">>]
    /\ status' = [status EXCEPT ![<<r, "engine">>] = "running"]
    /\ phase' = [phase EXCEPT ![r] = IF Live(r) THEN "check" ELSE "read"]
    /\ UNCHANGED <<kind, via, crashed, seen, active, google, local, flips, refused>>

\* run_google_sync_for_tenant: the caller inserts the row, then builds the
\* engine (key, admin, token).
CallerOpen(r) ==
    /\ via[r] = "caller"
    /\ phase[r] = "idle"
    /\ row' = [row EXCEPT ![r] = <<r, "caller">>]
    /\ status' = [status EXCEPT ![<<r, "caller">>] = "running"]
    /\ phase' = [phase EXCEPT ![r] = "setup"]
    /\ UNCHANGED <<kind, via, crashed, seen, active, google, local, flips, refused>>

\* A missing setting or a bad key: the caller marks its row failed.
SetupFails(r) ==
    /\ phase[r] = "setup"
    /\ ~crashed[r]
    /\ status' = [status EXCEPT ![row[r]] = "failed"]
    /\ phase' = [phase EXCEPT ![r] = "done"]
    /\ UNCHANGED <<kind, via, row, crashed, seen, active, google, local, flips, refused>>

\* run_sync_in(run_id): the engine adopts the caller's row; no new row.
SetupOk(r) ==
    /\ phase[r] = "setup"
    /\ ~crashed[r]
    /\ phase' = [phase EXCEPT ![r] = "check"]
    /\ UNCHANGED <<kind, via, row, status, crashed, seen, active, google, local, flips, refused>>

\* claim_live_run(run_id): skips the row whose id is run_id, and only it.
Check(r) ==
    /\ phase[r] = "check"
    /\ ~crashed[r]
    /\ LET others == {w \in Rows : w # row[r] /\ Live(Owner(w)) /\ status[w] = "running"}
           stale == {w \in others : crashed[Owner(w)]}
           blockers == others \ stale
       IN /\ status' = [w \in Rows |->
                          IF w \in stale \/ (w = row[r] /\ blockers # {})
                          THEN "failed" ELSE status[w]]
          /\ refused' = [refused EXCEPT ![r] = blockers]
          /\ phase' = [phase EXCEPT ![r] = IF blockers # {} THEN "done" ELSE "read"]
    /\ UNCHANGED <<kind, via, row, crashed, seen, active, google, local, flips>>

\* list_users / list_sync_states
Read(r) ==
    /\ phase[r] = "read"
    /\ ~crashed[r]
    /\ seen' = [seen EXCEPT ![r] = active]
    /\ phase' = [phase EXCEPT ![r] = IF Live(r) THEN "google" ELSE "finish"]
    /\ UNCHANGED <<kind, via, row, status, crashed, active, google, local, flips, refused>>

\* The Google write the run's snapshot calls for (reactivate or suspend).
WriteGoogle(r) ==
    /\ phase[r] = "google"
    /\ ~crashed[r]
    /\ google' = IF seen[r] THEN "active" ELSE "suspended"
    /\ phase' = [phase EXCEPT ![r] = "local"]
    /\ UNCHANGED <<kind, via, row, status, crashed, seen, active, local, flips, refused>>

\* upsert_sync_state
WriteLocal(r) ==
    /\ phase[r] = "local"
    /\ ~crashed[r]
    /\ local' = IF seen[r] THEN "synced" ELSE "suspended"
    /\ phase' = [phase EXCEPT ![r] = "finish"]
    /\ UNCHANGED <<kind, via, row, status, crashed, seen, active, google, flips, refused>>

Finish(r) ==
    /\ phase[r] = "finish"
    /\ ~crashed[r]
    /\ status' = [status EXCEPT ![row[r]] = "completed"]
    /\ phase' = [phase EXCEPT ![r] = "done"]
    /\ UNCHANGED <<kind, via, row, crashed, seen, active, google, local, flips, refused>>

\* The process dies anywhere except mid-write (a death between the Google
\* write and the stored write is GoogleUserSync's "dirty" user).
Crash(r) ==
    /\ phase[r] \in {"setup", "check", "read", "finish"}
    /\ ~crashed[r]
    /\ crashed' = [crashed EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<kind, via, row, status, phase, seen, active, google, local, flips, refused>>

RunStep(r) ==
    \/ Start(r) \/ CallerOpen(r) \/ SetupFails(r) \/ SetupOk(r)
    \/ Check(r) \/ Read(r) \/ WriteGoogle(r) \/ WriteLocal(r) \/ Finish(r)

Next == Flip \/ \E r \in Runs : RunStep(r) \/ Crash(r)
Spec == Init /\ [][Next]_vars /\ \A r \in Runs : WF_vars(RunStep(r))

TypeOK ==
    /\ kind \in [Runs -> {"live", "dry"}]
    /\ via \in [Runs -> Openers]
    /\ row \in [Runs -> Rows \cup {NoRow}]
    /\ status \in [Rows -> {"none"} \cup RunStatuses]
    /\ phase \in [Runs -> {"idle", "setup", "check", "read", "google", "local", "finish", "done"}]
    /\ crashed \in [Runs -> BOOLEAN]
    /\ google \in {"active", "suspended"}
    /\ local \in {"synced", "suspended"}
    /\ refused \in [Runs -> SUBSET Rows]

Working(r) == Live(r) /\ ~crashed[r] /\ phase[r] \in {"read", "google", "local"}

AtMostOneWorking == Cardinality({r \in Runs : Working(r)}) <= 1

MidWrite == \E r \in Runs : phase[r] = "local" /\ ~crashed[r]
LocalMatchesGoogle ==
    ~MidWrite => ((local = "synced") = (google = "active"))

\* A run stands down only because of a row some other run opened, never
\* because of a row of its own.
RefusedOnlyByAnotherRun == \A r \in Runs : \A w \in refused[r] : Owner(w) # r

\* Each run is recorded once: caller and engine never both insert a row.
OneRowPerRun == \A r \in Runs : Cardinality({o \in Openers : status[<<r, o>>] # "none"}) <= 1

RunStatusesMoveForward ==
    [][\A w \in Rows :
         \/ status'[w] = status[w]
         \/ <<status[w], status'[w]>> = <<"none", "running">>
         \/ <<status[w], status'[w]>> \in RunTransitions]_vars

\* The status of the row a run works on ("none" before it has one).
RowStatus(r) == IF row[r] = NoRow THEN "none" ELSE status[row[r]]

RunsEnd ==
    \A r \in Runs :
        (RowStatus(r) = "running" /\ ~crashed[r])
            ~> (RowStatus(r) \in TerminalStatuses \/ crashed[r])
=============================================================================
