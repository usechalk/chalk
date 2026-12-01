------------------------------ MODULE ServeLifecycle ------------------------------
(***************************************************************************)
(* `chalk serve`, from process start to exit: signal handling, config,     *)
(* migrations, wiring, background workers and their supervision, the       *)
(* listener, and graceful shutdown.                                        *)
(*                                                                         *)
(* Models: crates/cli/src/main.rs (the dispatcher: shutdown signals are    *)
(* installed before anything else for `serve`; which commands need a       *)
(* config, how it is found, and that any error exits non-zero) and         *)
(* crates/cli/src/commands/serve.rs (run: load + validate the config,      *)
(* refuse an unauthenticated console, connect and migrate, wire every      *)
(* repository into AppState, start the background workers under a         *)
(* supervisor, bind, serve, and drain on SIGINT/SIGTERM). Serve is the     *)
(* single-tenant runtime; the hosted multi-tenant one is another binary.   *)
(*                                                                         *)
(* Concurrency: clients send requests whenever the listener accepts; the   *)
(* container runtime sends a stop signal at any moment, startup included   *)
(* (`chalk` is PID 1 in the image, where a signal with no handler is       *)
(* IGNORED; elsewhere it kills); any background worker can panic at any    *)
(* point; any startup step that touches the outside world can fail; an    *)
(* admin changes SSO partners while requests rebuild the IdP routes.       *)
(*                                                                         *)
(* Abstractions: startup is the sequence StartupSteps; requests are model  *)
(* values; a worker is off, running or crashed (panicked or returned). The *)
(* process starts at its first statement: a signal delivered before the    *)
(* runtime has run a line of `main` is the exec window every process has.  *)
(* At exit the workers are cancelled where they stand: a job mid-run keeps *)
(* its lease and the next start's sweep fails it (JobQueue); a webhook     *)
(* mid-attempt is retried when its lease lapses (WebhookDelivery). Letting *)
(* them finish first needs a stop hook JobRunner does not have yet.        *)
(*                                                                         *)
(* Properties: no request is served before migrations, wiring and the      *)
(* workers; no in-flight request is cut off; a clean exit is a drained     *)
(* one; startup ends serving or exiting; every stop signal ends the        *)
(* process (it used to be lost on PID 1 when it came before the handler    *)
(* was installed, after bind); every request is answered; and a crashed    *)
(* worker comes back while serving (they used to die silently, forever);   *)
(* and an SSO partner change reaches the IdP's routes without a restart.   *)
(***************************************************************************)
\* @covers crates/cli/src/main.rs
\* @covers crates/cli/src/commands/serve.rs
EXTENDS Naturals, Sequences, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
\* What startup does, in order. The Rust test finds each step's marker in
\* the source, in this order.
StartupSteps == <<"install_signals", "resolve_config", "load_config", "auth_guard",
                  "migrate", "wire_state", "spawn_workers", "bind", "serve">>
\* Steps that can fail (a missing file, a bad config, an unauthenticated
\* console, the database down, the port taken); each exits non-zero.
FallibleSteps == {"resolve_config", "load_config", "auth_guard", "migrate", "bind"}
\* Every long-running task serve spawns, by its supervisor name.
BackgroundTasks == {"job_worker", "webhook_retry", "fleet_digest"}
\* Started on every install; the others depend on the config.
AlwaysStarted == {"webhook_retry"}
\* TRUE: every background task runs under a supervisor that restarts it.
Supervised == TRUE
\* Signals that stop the server gracefully.
StopSignals == {"SIGINT", "SIGTERM"}
\* Subcommands that run without a chalk.toml.
ConfigFreeCommands == {"init", "update", "passwords admin-hash"}
\* Process exit status by outcome.
ExitCodes == [ok |-> 0, error |-> 1]
\* TRUE: a rebuild of the IdP routes notes the partner-change count BEFORE
\* it reads the partners, so a change landing mid-rebuild leaves the new
\* routes marked stale instead of being lost.
ChangeCountReadFirst == TRUE

CONSTANTS Reqs, MaxCrashes, MaxPartnerEdits

N == Len(StartupSteps)
Pos(s) == CHOOSE i \in 1..N : StartupSteps[i] = s

VARIABLES
    step,        \* index of the next startup step
    phase,       \* "starting" | "serving" | "draining" | "exited"
    exit,        \* "none" | a key of ExitCodes | "killed"
    handler,     \* stop-signal handlers are installed
    pid1,        \* running as PID 1 (the container image)
    configFound, \* a chalk.toml exists where resolve_config looks
    signal,      \* "none" | "caught" | "ignored" | "fatal"  (one stop request)
    enabled,     \* BackgroundTasks -> started by this config
    task,        \* BackgroundTasks -> "off" | "running" | "crashed"
    inflight, answered, cut,
    crashes,
    partners,    \* version of the SSO partner rows in the database
    changes,     \* partner changes announced through the invalidator hook
    editing,     \* a console handler wrote a partner, hook not called yet
    built,       \* [changes, version] the live IdP routes were built from
    rb           \* the rebuild in progress: [stage, changes, version]

idpVars == <<partners, changes, editing, built, rb>>

\* Startup step s has completed.
Done(s) == step > Pos(s)

coreVars == <<step, phase, exit, handler, pid1, configFound, signal, enabled, task,
              inflight, answered, cut, crashes>>
vars == <<coreVars, idpVars>>

NoRebuild == [stage |-> "idle", changes |-> 0, version |-> 0]

TypeOK ==
    /\ step \in 1..(N + 1)
    /\ phase \in {"starting", "serving", "draining", "exited"}
    /\ exit \in {"none", "killed"} \cup DOMAIN ExitCodes
    /\ handler \in BOOLEAN /\ pid1 \in BOOLEAN /\ configFound \in BOOLEAN
    /\ signal \in {"none", "caught", "ignored", "fatal"}
    /\ enabled \in [BackgroundTasks -> BOOLEAN]
    /\ task \in [BackgroundTasks -> {"off", "running", "crashed"}]
    /\ inflight \subseteq Reqs /\ answered \subseteq Reqs /\ cut \subseteq Reqs
    /\ crashes \in 0..MaxCrashes
    /\ partners \in 0..MaxPartnerEdits /\ changes \in 0..MaxPartnerEdits
    /\ editing \in BOOLEAN
    /\ built \in [changes : 0..MaxPartnerEdits, version : 0..MaxPartnerEdits]
    /\ rb \in [stage : {"idle", "noted", "read", "ready"},
              changes : 0..MaxPartnerEdits, version : 0..MaxPartnerEdits]

Init ==
    /\ step = 1
    /\ phase = "starting"
    /\ exit = "none"
    /\ handler = FALSE
    /\ pid1 \in BOOLEAN
    /\ configFound \in BOOLEAN
    /\ signal = "none"
    /\ enabled \in {e \in [BackgroundTasks -> BOOLEAN] : \A t \in AlwaysStarted : e[t]}
    /\ task = [t \in BackgroundTasks |-> "off"]
    /\ inflight = {} /\ answered = {} /\ cut = {}
    /\ crashes = 0
    /\ partners = 0 /\ changes = 0 /\ editing = FALSE
    /\ built = [changes |-> 0, version |-> 0]
    /\ rb = NoRebuild

\* The next startup step runs. Without a config file `serve` cannot go on:
\* resolve_config returns the error that lists where it looked.
Step ==
    /\ phase = "starting"
    /\ step <= N
    /\ LET s == StartupSteps[step] IN
       IF s = "resolve_config" /\ "serve" \notin ConfigFreeCommands /\ ~configFound
       THEN /\ phase' = "exited"
            /\ exit' = "error"
            /\ UNCHANGED <<idpVars, step, handler, task>>
       ELSE /\ handler' = (handler \/ s = "install_signals")
            /\ task' = IF s = "spawn_workers"
                       THEN [t \in BackgroundTasks |-> IF enabled[t] THEN "running" ELSE "off"]
                       ELSE task
            /\ phase' = IF s = "serve" THEN "serving" ELSE phase
            /\ step' = step + 1
            /\ UNCHANGED exit
    /\ UNCHANGED <<idpVars, pid1, configFound, signal, enabled, inflight, answered, cut, crashes>>

\* A fallible step fails: the error reaches main, which exits non-zero.
Fail ==
    /\ phase = "starting"
    /\ step <= N
    /\ StartupSteps[step] \in FallibleSteps
    /\ phase' = "exited"
    /\ exit' = "error"
    /\ UNCHANGED <<idpVars, step, handler, pid1, configFound, signal, enabled, task,
                   inflight, answered, cut, crashes>>

\* `docker stop` / systemd / Ctrl-C. Caught once a handler exists; before
\* that the default disposition applies: ignored as PID 1, fatal otherwise.
\* The first step is the process's first statement for `serve`; a signal
\* that lands before it is the exec window (see the header), not modelled.
SendSignal ==
    /\ signal = "none"
    /\ step > 1
    /\ phase # "exited"
    /\ IF handler
       THEN /\ signal' = "caught"
            /\ UNCHANGED <<idpVars, phase, exit, inflight, cut>>
       ELSE IF pid1
       THEN /\ signal' = "ignored"
            /\ UNCHANGED <<idpVars, phase, exit, inflight, cut>>
       ELSE /\ signal' = "fatal"
            /\ phase' = "exited"
            /\ exit' = "killed"
            /\ cut' = cut \cup inflight
            /\ inflight' = {}
    /\ UNCHANGED <<idpVars, step, handler, pid1, configFound, enabled, task, answered, crashes>>

Arrive(r) ==
    /\ phase = "serving"
    /\ r \notin inflight \cup answered \cup cut
    /\ inflight' = inflight \cup {r}
    /\ UNCHANGED <<idpVars, step, phase, exit, handler, pid1, configFound, signal, enabled, task,
                   answered, cut, crashes>>

Answer(r) ==
    /\ r \in inflight
    /\ phase \in {"serving", "draining"}
    /\ inflight' = inflight \ {r}
    /\ answered' = answered \cup {r}
    /\ UNCHANGED <<idpVars, step, phase, exit, handler, pid1, configFound, signal, enabled, task,
                   cut, crashes>>

\* The graceful-shutdown future resolves: stop accepting, keep answering.
BeginDrain ==
    /\ phase = "serving"
    /\ signal = "caught"
    /\ phase' = "draining"
    /\ UNCHANGED <<idpVars, step, exit, handler, pid1, configFound, signal, enabled, task,
                   inflight, answered, cut, crashes>>

\* axum::serve returns once every connection is done; main returns Ok.
Exit ==
    /\ phase = "draining"
    /\ inflight = {}
    /\ phase' = "exited"
    /\ exit' = "ok"
    /\ UNCHANGED <<idpVars, step, handler, pid1, configFound, signal, enabled, task,
                   inflight, answered, cut, crashes>>

\* A worker panics, or its loop returns.
Crash(t) ==
    /\ task[t] = "running"
    /\ phase # "exited"
    /\ crashes < MaxCrashes
    /\ task' = [task EXCEPT ![t] = "crashed"]
    /\ crashes' = crashes + 1
    /\ UNCHANGED <<idpVars, step, phase, exit, handler, pid1, configFound, signal, enabled,
                   inflight, answered, cut>>

\* The supervisor sees the task end and starts it again after a delay.
Restart(t) ==
    /\ Supervised
    /\ task[t] = "crashed"
    /\ phase # "exited"
    /\ task' = [task EXCEPT ![t] = "running"]
    /\ UNCHANGED <<idpVars, step, phase, exit, handler, pid1, configFound, signal, enabled,
                   inflight, answered, cut, crashes>>

\* ---- SSO partners and the live IdP routes ----------------------------------

\* An admin adds, edits, disables or deletes a partner: the row is written...
EditPartner ==
    /\ phase = "serving"
    /\ ~editing
    /\ partners < MaxPartnerEdits
    /\ partners' = partners + 1
    /\ editing' = TRUE
    /\ UNCHANGED <<coreVars, changes, built, rb>>

\* ...then the handler calls the SSO invalidator hook.
Announce ==
    /\ editing
    /\ editing' = FALSE
    /\ changes' = changes + 1
    /\ UNCHANGED <<coreVars, partners, built, rb>>

\* A request finds the routes built from an older change count and rebuilds
\* them before it is answered (requests keep arriving: weak fairness). The
\* count and the partner rows are read in two steps, in either order.
RebuildBegin ==
    /\ phase \in {"serving", "draining"}
    /\ rb.stage = "idle"
    /\ built.changes # changes
    /\ rb' = IF ChangeCountReadFirst
             THEN [stage |-> "noted", changes |-> changes, version |-> 0]
             ELSE [stage |-> "read", changes |-> 0, version |-> partners]
    /\ UNCHANGED <<coreVars, partners, changes, editing, built>>

RebuildRead ==
    /\ rb.stage \in {"noted", "read"}
    /\ rb' = IF rb.stage = "noted"
             THEN [rb EXCEPT !.stage = "ready", !.version = partners]
             ELSE [rb EXCEPT !.stage = "ready", !.changes = changes]
    /\ UNCHANGED <<coreVars, partners, changes, editing, built>>

RebuildInstall ==
    /\ rb.stage = "ready"
    /\ built' = [changes |-> rb.changes, version |-> rb.version]
    /\ rb' = NoRebuild
    /\ UNCHANGED <<coreVars, partners, changes, editing>>

Next ==
    \/ Step \/ Fail \/ SendSignal \/ BeginDrain \/ Exit
    \/ \E r \in Reqs : Arrive(r) \/ Answer(r)
    \/ \E t \in BackgroundTasks : Crash(t) \/ Restart(t)
    \/ EditPartner \/ Announce \/ RebuildBegin \/ RebuildRead \/ RebuildInstall

Fairness ==
    /\ WF_vars(Step) /\ WF_vars(BeginDrain) /\ WF_vars(Exit)
    /\ \A r \in Reqs : WF_vars(Answer(r))
    /\ \A t \in BackgroundTasks : WF_vars(Restart(t))
    /\ WF_vars(Announce) /\ WF_vars(RebuildBegin) /\ WF_vars(RebuildRead)
    /\ WF_vars(RebuildInstall)

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---- Properties ------------------------------------------------------------

\* Nothing is served from a half-built process.
ReadyBeforeServing ==
    (inflight \cup answered # {}) =>
        Done("migrate") /\ Done("wire_state") /\ Done("spawn_workers")

\* The listener never accepts work a configured worker is not draining.
WorkersStartBeforeListener ==
    phase = "serving" => \A t \in BackgroundTasks : enabled[t] => task[t] # "off"

NoRequestCut == cut = {}

\* Exit 0 only after a stop signal and a full drain.
CleanExitIsDrained == exit = "ok" => (signal = "caught" /\ inflight = {})

StartupResolves == <>(phase \in {"serving", "exited"})

\* A stop request always ends the process.
SignalHonoured == (signal # "none") ~> (phase = "exited")

EveryRequestAnswered == \A r \in Reqs : (r \in inflight) ~> (r \in answered)

\* A partner change reaches SAML, OIDC, Clever and ClassLink without a
\* restart (they used to keep the boot-time list until one).
PartnerChangesReachTheIdp ==
    (phase = "serving" /\ built.version # partners)
        ~> (built.version = partners \/ phase # "serving")

\* A crashed worker is running again while the server is up.
WorkersRecover ==
    \A t \in BackgroundTasks :
        (task[t] = "crashed" /\ phase = "serving") ~> (task[t] = "running" \/ phase # "serving")
=============================================================================
