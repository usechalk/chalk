------------------------------ MODULE JobQueue ------------------------------
(***************************************************************************)
(* The background job queue: the `jobs` table is the queue, a worker     *)
(* claims a row with a conditional UPDATE, keeps it leased with a        *)
(* heartbeat while the handler runs, and settles it. A failure is        *)
(* re-queued while the kind's attempt budget lasts. A job whose worker  *)
(* died is failed by the sweep -- never re-queued, because a job that    *)
(* writes to Google may already have applied part of its work.          *)
(*                                                                         *)
(* Models: crates/model/src/models/job.rs (JobStatus, JobKind and the    *)
(* per-kind attempt budget), crates/services/src/jobs/mod.rs (JobRunner: *)
(* select, claim, heartbeat, finish/requeue, periodic sweep, and the     *)
(* graceful stop `chalk serve` drains on shutdown),                       *)
(* crates/cli/src/jobs.rs (the handlers the runner dispatches to and the *)
(* runner `chalk serve` builds), crates/cli/src/commands/jobs.rs         *)
(* (`chalk jobs retry` queues a FRESH job for a finished one).           *)
(*                                                                         *)
(* Concurrency: two worker processes race to claim the same row (the     *)
(* select is not the claim), either can crash at any point and restart, *)
(* the operator re-arms a finished job from the CLI, and a worker is      *)
(* asked to stop (shutdown) at any point, mid-job included.              *)
(*                                                                         *)
(* Abstractions: jobs are model values with a kind; time advances in     *)
(* heartbeat periods, and a lease's age is how long since its last       *)
(* heartbeat (or claim). The run_after delay of a retry is one period.   *)
(*                                                                         *)
(* Properties: a job is never run by two workers at once; attempts never *)
(* exceed the kind's budget, so a Google-writing job's handler runs at   *)
(* most once; a live worker's job is never swept; statuses move only     *)
(* along Transitions and terminal is terminal; and, under weak fairness, *)
(* every job settles -- including one whose worker crashed moments       *)
(* before a restart (the sweep is periodic, not startup-only). A stopped *)
(* worker finished the job in hand and claimed nothing after the stop,   *)
(* so a graceful shutdown leaves no lease for the sweep to fail.         *)
(***************************************************************************)
\* @covers crates/model/src/models/job.rs
\* @covers crates/services/src/jobs/mod.rs
\* @covers crates/cli/src/jobs.rs
\* @covers crates/cli/src/commands/jobs.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
JobStatuses      == {"queued", "running", "succeeded", "failed", "cancelled"}
TerminalStatuses == {"succeeded", "failed", "cancelled"}
\* Every status change any code path makes: claim, requeue, finish, sweep.
\* Nothing writes `cancelled` today; it is terminal if anything ever does.
Transitions == { <<"queued", "running">>,
                 <<"running", "queued">>,
                 <<"running", "succeeded">>,
                 <<"running", "failed">> }
\* JobKind::default_max_attempts. Only read-only syncs may retry.
MaxAttempts == [google_device_sync |-> 3, change_set_commit |-> 1, mdm_sync |-> 3]
\* jobs::DEFAULT_LIVENESS and jobs::DEFAULT_HEARTBEAT, in minutes.
LivenessMinutes  == 30
HeartbeatMinutes == 10

CONSTANTS CommitJob, SyncJob, RetrySlot,  \* model values: two jobs + one CLI re-arm
          Workers,                        \* two worker processes
          MaxCrashes,                     \* bound crashes + stops together, so
          MaxStops                        \* each disruption is checked anywhere

Jobs   == {CommitJob, SyncJob, RetrySlot}
NoJob  == "none"
\* Lease ages that matter: 0, one period, ..., one period past the window.
MaxAge == LivenessMinutes + HeartbeatMinutes

VARIABLES
    exists,    \* the row has been inserted
    kind,      \* JobKind string
    status,    \* jobs.status
    attempt,   \* jobs.attempt (incremented by the claim)
    due,       \* run_after has passed (a requeue delays one period)
    leaseAge,  \* minutes since the last heartbeat / claim (updated_at)
    wpc,       \* worker program counter
    cur,       \* the job a worker selected or is running
    runs,      \* ghost: handler invocations per job
    sweptLive, \* ghost: the sweep failed a job whose owner was alive
    crashes,
    stopping,  \* run_until's stop future has resolved for this worker
    stops

vars == <<exists, kind, status, attempt, due, leaseAge, wpc, cur, runs,
          sweptLive, crashes, stopping, stops>>

TypeOK ==
    /\ exists \in [Jobs -> BOOLEAN]
    /\ kind \in [Jobs -> DOMAIN MaxAttempts]
    /\ status \in [Jobs -> JobStatuses]
    /\ attempt \in [Jobs -> 0..3]
    /\ due \in [Jobs -> BOOLEAN]
    /\ leaseAge \in [Jobs -> 0..MaxAge]
    /\ wpc \in [Workers -> {"idle", "selected", "running", "dead", "stopped"}]
    /\ cur \in [Workers -> Jobs \cup {NoJob}]
    /\ runs \in [Jobs -> 0..3]
    /\ sweptLive \in BOOLEAN
    /\ crashes \in 0..MaxCrashes
    /\ stopping \in [Workers -> BOOLEAN]
    /\ stops \in 0..MaxStops

Init ==
    /\ exists = [j \in Jobs |-> j # RetrySlot]
    /\ kind = [j \in Jobs |-> IF j = CommitJob THEN "change_set_commit"
                                               ELSE "google_device_sync"]
    /\ status = [j \in Jobs |-> "queued"]
    /\ attempt = [j \in Jobs |-> 0]
    /\ due = [j \in Jobs |-> TRUE]
    /\ leaseAge = [j \in Jobs |-> 0]
    /\ wpc = [w \in Workers |-> "idle"]
    /\ cur = [w \in Workers |-> NoJob]
    /\ runs = [j \in Jobs |-> 0]
    /\ sweptLive = FALSE
    /\ crashes = 0
    /\ stopping = [w \in Workers |-> FALSE]
    /\ stops = 0

\* Every status write goes through the transition table.
Move(j, to) ==
    /\ <<status[j], to>> \in Transitions
    /\ status' = [status EXCEPT ![j] = to]

Claimable(j) == exists[j] /\ status[j] = "queued" /\ due[j]

\* A worker is alive and actually holding j (its handler is running).
LiveOwner(j) == \E w \in Workers : wpc[w] = "running" /\ cur[w] = j

\* next_claimable: a candidate, NOT yet claimed.
Select(w) ==
    /\ wpc[w] = "idle"
    /\ ~stopping[w]          \* run_until checks the stop before each tick
    /\ \E j \in Jobs :
        /\ Claimable(j)
        /\ cur' = [cur EXCEPT ![w] = j]
        /\ wpc' = [wpc EXCEPT ![w] = "selected"]
    /\ UNCHANGED <<exists, kind, status, attempt, due, leaseAge, runs, sweptLive, crashes, stopping, stops>>

\* claim: UPDATE ... SET status='running', attempt=attempt+1, updated_at=now
\*        WHERE id=? AND status='queued' AND (run_after IS NULL OR
\*        run_after <= now). Exactly one racer sees a row change, and a stale
\*        selection cannot claim a job re-queued with a delay since.
Claim(w) ==
    LET j == cur[w] IN
    /\ wpc[w] = "selected"
    /\ IF status[j] = "queued" /\ due[j]
          THEN /\ Move(j, "running")
               /\ attempt' = [attempt EXCEPT ![j] = @ + 1]
               /\ leaseAge' = [leaseAge EXCEPT ![j] = 0]
               /\ runs' = [runs EXCEPT ![j] = @ + 1]   \* the handler starts
               /\ wpc' = [wpc EXCEPT ![w] = "running"]
               /\ UNCHANGED cur
          ELSE /\ wpc' = [wpc EXCEPT ![w] = "idle"]     \* Tick::Lost
               /\ cur' = [cur EXCEPT ![w] = NoJob]
               /\ UNCHANGED <<status, attempt, leaseAge, runs>>
    /\ UNCHANGED <<exists, kind, due, sweptLive, crashes, stopping, stops>>

\* heartbeat: UPDATE ... SET updated_at=now WHERE id=? AND status='running'.
Heartbeat(w) ==
    LET j == cur[w] IN
    /\ wpc[w] = "running"
    /\ status[j] = "running"
    /\ leaseAge[j] > 0
    /\ leaseAge' = [leaseAge EXCEPT ![j] = 0]
    /\ UNCHANGED <<exists, kind, status, attempt, due, wpc, cur, runs, sweptLive, crashes, stopping, stops>>

Done(w) ==
    /\ wpc' = [wpc EXCEPT ![w] = "idle"]
    /\ cur' = [cur EXCEPT ![w] = NoJob]

\* Handler returned Ok: finish(succeeded) WHERE status='running'. A row the
\* sweep already failed is left alone (zero rows change).
Succeed(w) ==
    LET j == cur[w] IN
    /\ wpc[w] = "running"
    /\ IF status[j] = "running" THEN Move(j, "succeeded") ELSE UNCHANGED status
    /\ Done(w)
    /\ UNCHANGED <<exists, kind, attempt, due, leaseAge, runs, sweptLive, crashes, stopping, stops>>

\* Handler returned Err: requeue while the budget lasts (Job::may_retry),
\* otherwise finish(failed). Both are conditional on status='running'.
Fail(w) ==
    LET j == cur[w] IN
    /\ wpc[w] = "running"
    /\ IF status[j] # "running"
          THEN UNCHANGED <<status, due>>
          ELSE IF attempt[j] < MaxAttempts[kind[j]]
                  THEN /\ Move(j, "queued")
                       /\ due' = [due EXCEPT ![j] = FALSE]
                  ELSE /\ Move(j, "failed")
                       /\ UNCHANGED due
    /\ Done(w)
    /\ UNCHANGED <<exists, kind, attempt, leaseAge, runs, sweptLive, crashes, stopping, stops>>

\* The process dies anywhere: between select and claim, or mid-handler.
Crash(w) ==
    /\ wpc[w] \notin {"dead", "stopped"}
    /\ crashes + stops < MaxCrashes
    /\ wpc' = [wpc EXCEPT ![w] = "dead"]
    /\ crashes' = crashes + 1
    /\ UNCHANGED <<exists, kind, status, attempt, due, leaseAge, cur, runs, sweptLive, stopping, stops>>

\* The supervisor restarts a dead worker; the next boot starts a stopped one.
Restart(w) ==
    /\ wpc[w] \in {"dead", "stopped"}
    /\ Done(w)
    /\ stopping' = [stopping EXCEPT ![w] = FALSE]
    /\ UNCHANGED <<exists, kind, status, attempt, due, leaseAge, runs, sweptLive, crashes, stops>>

\* Shutdown resolves the worker's stop future, at any point: idle, between
\* select and claim, or mid-handler.
RequestStop(w) ==
    /\ wpc[w] \in {"idle", "selected", "running"}
    /\ ~stopping[w]
    /\ crashes + stops < MaxStops
    /\ stopping' = [stopping EXCEPT ![w] = TRUE]
    /\ stops' = stops + 1
    /\ UNCHANGED <<exists, kind, status, attempt, due, leaseAge, wpc, cur, runs, sweptLive, crashes>>

\* run_until returns: only between ticks, so only once the job in hand (if
\* any) has been settled by Succeed or Fail.
Stop(w) ==
    /\ wpc[w] = "idle"
    /\ stopping[w]
    /\ wpc' = [wpc EXCEPT ![w] = "stopped"]
    /\ UNCHANGED <<exists, kind, status, attempt, due, leaseAge, cur, runs, sweptLive, crashes,
                   stopping, stops>>

\* fail_abandoned(now - liveness): a running row whose lease is older than
\* the window. Run by every live worker's loop between ticks, periodically.
Sweep(j) ==
    /\ \E w \in Workers : wpc[w] = "idle"
    /\ status[j] = "running"
    /\ leaseAge[j] > LivenessMinutes
    /\ Move(j, "failed")
    /\ sweptLive' = (sweptLive \/ LiveOwner(j))
    /\ UNCHANGED <<exists, kind, attempt, due, leaseAge, wpc, cur, runs, crashes, stopping, stops>>

\* One heartbeat period passes. A live owner beats inside every period, so
\* time cannot run past one whose lease is already a period old.
Tick ==
    /\ \A j \in Jobs : LiveOwner(j) /\ status[j] = "running" => leaseAge[j] = 0
    /\ \E j \in Jobs : (status[j] = "running" /\ leaseAge[j] < MaxAge) \/ ~due[j]
    /\ leaseAge' = [j \in Jobs |->
                      IF status[j] = "running"
                         THEN IF leaseAge[j] + HeartbeatMinutes > MaxAge
                                 THEN MaxAge ELSE leaseAge[j] + HeartbeatMinutes
                         ELSE leaseAge[j]]
    /\ due' = [j \in Jobs |-> TRUE]
    /\ UNCHANGED <<exists, kind, status, attempt, wpc, cur, runs, sweptLive, crashes, stopping, stops>>

\* `chalk jobs retry <id>`: only a finished job, and as a NEW row -- the
\* original keeps its error and attempt count. Modelled for the commit job,
\* the one where the fresh row's own budget of one is what matters; re-arming
\* the sync job is the same action and only grows the state space.
Retry(j) ==
    /\ j = CommitJob
    /\ exists[j]
    /\ status[j] \in TerminalStatuses
    /\ ~exists[RetrySlot]
    /\ exists' = [exists EXCEPT ![RetrySlot] = TRUE]
    /\ kind' = [kind EXCEPT ![RetrySlot] = kind[j]]
    /\ UNCHANGED <<status, attempt, due, leaseAge, wpc, cur, runs, sweptLive, crashes, stopping, stops>>

WorkerStep(w) ==
    Select(w) \/ Claim(w) \/ Heartbeat(w) \/ Succeed(w) \/ Fail(w) \/ Restart(w) \/ Stop(w)

Next ==
    \/ \E w \in Workers : WorkerStep(w) \/ Crash(w) \/ RequestStop(w)
    \/ \E j \in Jobs : Sweep(j) \/ Retry(j)
    \/ Tick

\* Each step is separately fair: in particular a handler eventually returns
\* (Succeed or Fail) -- heartbeating forever is not progress.
Fairness ==
    /\ \A w \in Workers :
        /\ WF_vars(Select(w))
        /\ WF_vars(Claim(w))
        /\ WF_vars(Heartbeat(w))
        /\ WF_vars(Succeed(w) \/ Fail(w))
        /\ WF_vars(Restart(w))
        /\ WF_vars(Stop(w))
    /\ WF_vars(\E j \in Jobs : Sweep(j))
    /\ WF_vars(Tick)

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---- Safety ----------------------------------------------------------------

\* The conditional claim: two workers never run one job.
OneWorkerPerJob ==
    \A w1, w2 \in Workers :
        (w1 # w2 /\ wpc[w1] = "running" /\ wpc[w2] = "running") => cur[w1] # cur[w2]

\* The budget is spent by claiming and never refunded.
AttemptsWithinBudget ==
    \A j \in Jobs : attempt[j] <= MaxAttempts[kind[j]]

\* At-most-once for Google writes: a commit job's handler runs once at most.
HandlerRunsWithinBudget ==
    \A j \in Jobs : runs[j] <= MaxAttempts[kind[j]]

\* The heartbeat keeps a live worker's lease inside the window.
NoLiveJobSwept == ~sweptLive

\* Statuses move only along the table, and terminal is terminal.
StatusChangesFollowTable ==
    [][\A j \in Jobs :
         (exists[j] /\ status'[j] # status[j]) => <<status[j], status'[j]>> \in Transitions]_vars

\* A retry delay is honoured even by a worker whose selection went stale.
ClaimsRespectRetryDelay ==
    [][\A j \in Jobs : (status[j] = "queued" /\ status'[j] = "running") => due[j]]_vars

\* A graceful stop never strands a lease: a stopped worker holds no job, and
\* a worker that has been asked to stop claims nothing new.
StopLeavesNoLease == \A w \in Workers : wpc[w] = "stopped" => cur[w] = NoJob
NoClaimOnceStopping ==
    [][\A w \in Workers : (stopping[w] /\ wpc[w] = "idle") => wpc'[w] \in {"idle", "stopped", "dead"}]_vars

TerminalIsFinal ==
    [][\A j \in Jobs : status[j] \in TerminalStatuses => status'[j] = status[j]]_vars

\* The cfg turns TLC's deadlock check off because a drained queue is the
\* intended end (the worker then polls an empty table, Tick::Idle). This
\* puts the check back for every other state: nothing may be stuck short of
\* every job being terminal.
Drained == \A j \in Jobs : exists[j] => status[j] \in TerminalStatuses
OnlyDrainedQueueStops == ~Drained => ENABLED Next

\* ---- Liveness --------------------------------------------------------------

\* The queue drains: every job that exists ends terminal, whoever crashed.
EveryJobSettles ==
    <>[](\A j \in Jobs : exists[j] => status[j] \in TerminalStatuses)
=============================================================================
