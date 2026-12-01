----------------------------- MODULE FirstRunConnect -----------------------------
(***************************************************************************)
(* The first-run arc: connect Google (save a service-account key and an    *)
(* administrator, or keep / clear what is stored), trigger the first sync *)
(* from the console, and watch its progress until the page stops polling. *)
(*                                                                         *)
(* Models: crates/console/src/connect.rs (the connect form: upload, keep  *)
(* or clear the key; an unreadable key is refused before storage),        *)
(* crates/console/src/sync_settings.rs (the same three-way secret rule    *)
(* every settings form uses -- upload_or_keep / secret_field_bytes),      *)
(* crates/console/src/sync_progress.rs (device_sync_ready, the trigger's  *)
(* pending-work check, the run view and when polling stops).              *)
(*                                                                         *)
(* Concurrency: two console tabs trigger at once (the pending check and   *)
(* the enqueue are separate steps), an administrator re-saves the         *)
(* connection at any moment, and the worker can crash mid-sync.           *)
(*                                                                         *)
(* Abstractions: the TOML half of the configuration is fixed per          *)
(* behaviour (every combination is explored); the stored row is the       *)
(* console's. A key is none / valid / invalid. Time is two flags: is the  *)
(* run row inside the liveness window, has the job's lease lapsed.        *)
(*                                                                         *)
(* Properties: an unreadable key is never stored; saving without choosing *)
(* a file never loses the stored key; the console offers (and accepts) a  *)
(* sync exactly when the worker would run it; and once triggered, the    *)
(* page always stops polling -- even if the worker died mid-sync.         *)
(***************************************************************************)
\* @covers crates/console/src/connect.rs
\* @covers crates/console/src/sync_settings.rs
\* @covers crates/console/src/sync_progress.rs
EXTENDS Naturals

\* ---- Conformance definitions: literal, and read by the Rust tests --------
\* sync_settings::upload_or_keep: what a save stores for each choice, in
\* precedence order -- clear beats a new file beats keeping the old one.
KeyResolution == [clear |-> "none", upload |-> "new", blank |-> "previous"]
\* sync_progress::LIVENESS in minutes: a run row older than this, still
\* `running`, is shown as interrupted and stops the polling.
RunLivenessMinutes == 30

CONSTANTS Tabs, MaxSaves, MaxTriggers

Keys == {"none", "valid", "invalid"}

VARIABLES
    tomlEnabled, tomlKey, tomlAdmin,     \* chalk.toml, fixed per behaviour
    rowExists, rowEnabled, rowKey, rowAdmin,  \* tenant_config_devices
    lostKey,     \* ghost: a save without a file changed the stored key
    tab,         \* "idle" | "checked": the pending check passed, enqueue next
    queued,      \* device-sync jobs waiting
    jobRunning,  \* the worker's job row is `running`
    leaseLapsed, \* that job's lease is older than the liveness window
    worker,      \* "idle" | "running" | "dead"
    run,         \* the latest device_sync_runs row: none|running|succeeded|failed
    runFresh,    \* the run row is inside RunLivenessMinutes
    doomed,      \* ghost: a job was queued that the worker would refuse
    saves, triggers

vars == <<tomlEnabled, tomlKey, tomlAdmin, rowExists, rowEnabled, rowKey, rowAdmin,
          lostKey, tab, queued, jobRunning, leaseLapsed, worker, run, runFresh,
          doomed, saves, triggers>>

TypeOK ==
    /\ tomlEnabled \in BOOLEAN /\ tomlKey \in BOOLEAN /\ tomlAdmin \in BOOLEAN
    /\ rowExists \in BOOLEAN /\ rowEnabled \in BOOLEAN
    /\ rowKey \in Keys /\ rowAdmin \in BOOLEAN
    /\ lostKey \in BOOLEAN
    /\ tab \in [Tabs -> {"idle", "checked"}]
    /\ queued \in 0..MaxTriggers
    /\ jobRunning \in BOOLEAN /\ leaseLapsed \in BOOLEAN
    /\ worker \in {"idle", "running", "dead"}
    /\ run \in {"none", "running", "succeeded", "failed"}
    /\ runFresh \in BOOLEAN
    /\ doomed \in BOOLEAN
    /\ saves \in 0..MaxSaves /\ triggers \in 0..MaxTriggers

Init ==
    /\ tomlEnabled \in BOOLEAN /\ tomlKey \in BOOLEAN /\ tomlAdmin \in BOOLEAN
    /\ rowExists = FALSE /\ rowEnabled = FALSE /\ rowKey = "none" /\ rowAdmin = FALSE
    /\ lostKey = FALSE
    /\ tab = [t \in Tabs |-> "idle"]
    /\ queued = 0 /\ jobRunning = FALSE /\ leaseLapsed = FALSE
    /\ worker = "idle" /\ run = "none" /\ runFresh = FALSE
    /\ doomed = FALSE
    /\ saves = 0 /\ triggers = 0

\* DeviceSyncHandler::resolve + build_engine: what the worker will run with.
\* A stored row is the newer instruction and wins over chalk.toml wholesale
\* for `enabled`; the key and the administrator fall back to chalk.toml.
WorkerReady ==
    IF rowExists
       THEN rowEnabled /\ (rowKey = "valid" \/ tomlKey) /\ (rowAdmin \/ tomlAdmin)
       ELSE tomlEnabled /\ tomlKey /\ tomlAdmin

\* sync_progress::device_sync_ready -- the console's answer, which drives the
\* button and the trigger. It must be the worker's answer.
ConsoleReady == WorkerReady

\* A device-sync job is queued or running (sync_progress::pending_work).
Pending == queued > 0 \/ jobRunning

\* The run view: a `running` row inside the window is in progress.
InProgress == run = "running" /\ runFresh

\* The fragment polls while work is pending or a run is in progress.
Polling == Pending \/ InProgress

\* ---- The connect form ------------------------------------------------------

\* The stored key after a save, by the KeyResolution rule.
Resolve(choice, upload) ==
    CASE KeyResolution[choice] = "none"     -> "none"
      [] KeyResolution[choice] = "new"      -> upload
      [] KeyResolution[choice] = "previous" -> rowKey

\* connect_submit: an unreadable upload is refused and nothing is written;
\* otherwise the whole row is replaced, the key by KeyResolution. The
\* stored row is read after the body is parsed, right before the write.
Save(enabled, admin, choice, upload) ==
    /\ saves < MaxSaves
    /\ saves' = saves + 1
    /\ IF choice = "upload" /\ upload = "invalid"
          THEN UNCHANGED <<rowExists, rowEnabled, rowKey, rowAdmin, lostKey>>
          ELSE /\ rowExists' = TRUE
               /\ rowEnabled' = enabled
               /\ rowAdmin' = admin
               /\ rowKey' = Resolve(choice, upload)
               /\ lostKey' = (lostKey \/ (choice = "blank" /\ rowKey' # rowKey))
    /\ UNCHANGED <<tomlEnabled, tomlKey, tomlAdmin, tab, queued, jobRunning,
                   leaseLapsed, worker, run, runFresh, doomed, triggers>>

\* ---- The trigger (two tabs) ------------------------------------------------

\* sync_trigger: refuse when not ready ("disabled") or when work is pending
\* ("already"). The check and the enqueue are separate statements.
TriggerCheck(t) ==
    /\ tab[t] = "idle"
    /\ triggers < MaxTriggers
    /\ ConsoleReady
    /\ ~Pending
    /\ tab' = [tab EXCEPT ![t] = "checked"]
    /\ doomed' = (doomed \/ ~WorkerReady)
    /\ triggers' = triggers + 1
    /\ UNCHANGED <<tomlEnabled, tomlKey, tomlAdmin, rowExists, rowEnabled, rowKey,
                   rowAdmin, lostKey, queued, jobRunning, leaseLapsed, worker, run,
                   runFresh, saves>>

TriggerEnqueue(t) ==
    /\ tab[t] = "checked"
    /\ tab' = [tab EXCEPT ![t] = "idle"]
    /\ queued' = queued + 1
    /\ UNCHANGED <<tomlEnabled, tomlKey, tomlAdmin, rowExists, rowEnabled, rowKey,
                   rowAdmin, lostKey, jobRunning, leaseLapsed, worker, run, runFresh,
                   doomed, saves, triggers>>

\* ---- The worker (one per server) -------------------------------------------

\* Claim a job; the handler opens a run row only if the configuration (read
\* now, not at enqueue time) is usable, otherwise the job fails at once.
Claim ==
    /\ worker = "idle"
    /\ queued > 0
    /\ queued' = queued - 1
    /\ IF WorkerReady
          THEN /\ worker' = "running" /\ jobRunning' = TRUE /\ leaseLapsed' = FALSE
               /\ run' = "running" /\ runFresh' = TRUE
          ELSE UNCHANGED <<worker, jobRunning, leaseLapsed, run, runFresh>>
    /\ UNCHANGED <<tomlEnabled, tomlKey, tomlAdmin, rowExists, rowEnabled, rowKey,
                   rowAdmin, lostKey, tab, doomed, saves, triggers>>

\* The engine finishes the run and the runner settles the job.
Finish ==
    /\ worker = "running"
    /\ \E outcome \in {"succeeded", "failed"} : run' = outcome
    /\ worker' = "idle" /\ jobRunning' = FALSE
    /\ UNCHANGED <<tomlEnabled, tomlKey, tomlAdmin, rowExists, rowEnabled, rowKey,
                   rowAdmin, lostKey, tab, queued, leaseLapsed, runFresh, doomed,
                   saves, triggers>>

\* The server dies mid-sync: the run row and the job row stay `running`.
Crash ==
    /\ worker = "running"
    /\ worker' = "dead"
    /\ UNCHANGED <<tomlEnabled, tomlKey, tomlAdmin, rowExists, rowEnabled, rowKey,
                   rowAdmin, lostKey, tab, queued, jobRunning, leaseLapsed, run,
                   runFresh, doomed, saves, triggers>>

Restart ==
    /\ worker = "dead"
    /\ worker' = "idle"
    /\ UNCHANGED <<tomlEnabled, tomlKey, tomlAdmin, rowExists, rowEnabled, rowKey,
                   rowAdmin, lostKey, tab, queued, jobRunning, leaseLapsed, run,
                   runFresh, doomed, saves, triggers>>

\* Time passes for a dead worker's job: nobody renews its lease, and its run
\* row ages out of the window (a live worker renews; JobQueue.tla).
Age ==
    /\ worker # "running"
    /\ (jobRunning /\ ~leaseLapsed) \/ (run = "running" /\ runFresh)
    /\ leaseLapsed' = (jobRunning \/ leaseLapsed)
    /\ runFresh' = FALSE
    /\ UNCHANGED <<tomlEnabled, tomlKey, tomlAdmin, rowExists, rowEnabled, rowKey,
                   rowAdmin, lostKey, tab, queued, jobRunning, worker, run, doomed,
                   saves, triggers>>

\* The periodic sweep fails the job whose lease lapsed.
Sweep ==
    /\ worker = "idle"
    /\ jobRunning /\ leaseLapsed
    /\ jobRunning' = FALSE
    /\ UNCHANGED <<tomlEnabled, tomlKey, tomlAdmin, rowExists, rowEnabled, rowKey,
                   rowAdmin, lostKey, tab, queued, leaseLapsed, worker, run, runFresh,
                   doomed, saves, triggers>>

Next ==
    \/ \E en \in BOOLEAN, ad \in BOOLEAN, c \in DOMAIN KeyResolution, u \in Keys :
           Save(en, ad, c, u)
    \/ \E t \in Tabs : TriggerCheck(t) \/ TriggerEnqueue(t)
    \/ Claim \/ Finish \/ Crash \/ Restart \/ Age \/ Sweep

Spec == Init /\ [][Next]_vars
        /\ WF_vars(Claim) /\ WF_vars(Finish) /\ WF_vars(Restart)
        /\ WF_vars(Age) /\ WF_vars(Sweep)
        /\ \A t \in Tabs : WF_vars(TriggerEnqueue(t))

\* ---- Safety ----------------------------------------------------------------

InvalidKeyNeverStored == rowKey # "invalid"

BlankSaveKeepsTheKey == ~lostKey

\* When the console decides to queue a sync, the worker would run it: the
\* two readiness answers agree. (A save landing between the check and the
\* enqueue, or after, can still change the answer; the worker reads the
\* configuration per run and fails the job with the reason.)
ConsoleAgreesWithWorker == ~doomed

\* One worker: one live run at a time.
OneLiveRun == worker = "running" => jobRunning

\* The cfg turns TLC's deadlock check off: with saves and triggers used up
\* and the work drained, nothing is left to do -- the intended end.
OnlyIdleStops == (Polling \/ worker # "idle" \/ \E t \in Tabs : tab[t] # "idle")
                     => ENABLED Next

\* ---- Liveness --------------------------------------------------------------

\* The page stops polling once the work is over -- a dead worker included.
PollingStops == Polling ~> ~Polling
=============================================================================
