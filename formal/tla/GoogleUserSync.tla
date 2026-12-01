------------------------------ MODULE GoogleUserSync ------------------------------
(***************************************************************************)
(* Google Workspace user provisioning: GoogleSyncEngine::run_sync in       *)
(* crates/google-sync/src/sync.rs, its state and run records              *)
(* (crates/core/src/models/google_sync.rs), the Directory payloads it     *)
(* sends (models.rs, client.rs) and the `chalk google-sync` command that  *)
(* starts it (crates/cli/src/commands/google_sync.rs).                     *)
(*                                                                         *)
(* A live run inserts its run row, then refuses to go on if another live  *)
(* run is still running (the single-live-run guard). It snapshots the     *)
(* roster and the stored per-user states, plans one action per user       *)
(* (Plan, gated by provision_users / suspend_inactive), and executes them *)
(* one at a time: the Google write first, then the local state write.     *)
(* Any failure stops the run (fail fast), which is recorded as failed     *)
(* WITH the work already done. Meanwhile the SIS roster changes freely,   *)
(* and two `chalk google-sync` processes may start at once.               *)
(*                                                                         *)
(* History, all found by TLC against the previous code:                    *)
(*  - ConvergedAfterCleanRun: a returning student whose stored state was  *)
(*    "suspended" and whose fields had not changed was planned "nothing", *)
(*    so their account stayed suspended for good.                         *)
(*  - LocalMatchesGoogle: if their fields HAD changed, the update payload *)
(*    carried no `suspended`, so Google kept the account suspended while  *)
(*    the stored state said "synced".                                     *)
(*  - RecordedCountsHonest: a failed run recorded 0/0/0/0 even after it   *)
(*    had created or suspended accounts.                                  *)
(*  - FlagsRespected: provision_users = false still created accounts.     *)
(*  - AtMostOneWorking: two concurrent runs could interleave a stale      *)
(*    update with a suspension and leave the stored state wrong.          *)
(*                                                                         *)
(* Abstractions: a user's synced fields are a version number (the field   *)
(* hash); the guard's 12h stale-run reclaim is modelled as reclaiming     *)
(* only runs that crashed (the lease assumption: a live run finishes well *)
(* within it). A local write that fails after its Google write leaves the *)
(* user "dirty" (Google ahead of Chalk) until a later run rewrites it.    *)
(***************************************************************************)
\* @covers crates/google-sync/src/sync.rs
\* @covers crates/core/src/models/google_sync.rs
\* @covers crates/google-sync/src/models.rs
\* @covers crates/google-sync/src/client.rs
\* @covers crates/cli/src/commands/google_sync.rs
EXTENDS Integers, FiniteSets, Sequences

\* ---- Conformance definitions: literal, and read by the Rust test --------
SyncStatuses == {"pending", "synced", "error", "suspended"}
\* The statuses the engine itself writes.
EngineWrites == {"synced", "suspended"}

RunStatuses == {"running", "completed", "failed"}
RunTransitions == {<<"running", "completed">>, <<"running", "failed">>}

Actions == {"create", "update", "reactivate", "suspend", "nothing"}

\* plan_user: "<stored status>/<active|departed>/<changed|same>" -> action.
Plan ==
    { <<"none/active/changed", "create">>,      <<"none/active/same", "create">>,
      <<"none/departed/changed", "nothing">>,   <<"none/departed/same", "nothing">>,
      <<"pending/active/changed", "update">>,   <<"pending/active/same", "nothing">>,
      <<"pending/departed/changed", "suspend">>, <<"pending/departed/same", "suspend">>,
      <<"synced/active/changed", "update">>,    <<"synced/active/same", "nothing">>,
      <<"synced/departed/changed", "suspend">>, <<"synced/departed/same", "suspend">>,
      <<"error/active/changed", "update">>,     <<"error/active/same", "nothing">>,
      <<"error/departed/changed", "suspend">>,  <<"error/departed/same", "suspend">>,
      <<"suspended/active/changed", "reactivate">>, <<"suspended/active/same", "reactivate">>,
      <<"suspended/departed/changed", "nothing">>,  <<"suspended/departed/same", "nothing">> }

\* JSON fields each action's Directory request carries (with an OU mapped).
PayloadFields ==
    [ create     |-> {"primaryEmail", "name", "suspended", "orgUnitPath", "password",
                      "changePasswordAtNextLogin"},
      update     |-> {"primaryEmail", "name", "orgUnitPath"},
      reactivate |-> {"primaryEmail", "name", "orgUnitPath", "suspended"},
      suspend    |-> {"suspended"} ]

\* A live run older than this is presumed crashed and is marked failed.
StaleRunAfterHours == 12

CONSTANTS Users, Runs, MaxVer, MaxChanges

\* The model only ever stores the engine's own statuses (plus "none").
LocalStatuses == {"none"} \cup EngineWrites
PlanOf(key) == CHOOSE a \in Actions : <<key, a>> \in Plan
Key(st, active, changed) ==
    st \o "/" \o (IF active THEN "active" ELSE "departed")
       \o "/" \o (IF changed THEN "changed" ELSE "same")

VARIABLES
    provision, suspendInactive,   \* config flags, fixed per behaviour
    roster, epoch,                \* SIS roster and its change counter
    local, google,                \* stored state / Google account per user
    dirty,                        \* Google written, local write failed
    status, phase, plan, snapVer, todo, pend, ops, rec, snapEpoch, crashed,
    lastClean, created, suspended
vars == <<provision, suspendInactive, roster, epoch, local, google, dirty,
          status, phase, plan, snapVer, todo, pend, ops, rec, snapEpoch, crashed,
          lastClean, created, suspended>>

Vers == 1..MaxVer
RosterRec == [active : BOOLEAN, ver : Vers]
LocalRec == [st : LocalStatuses, ver : 0..MaxVer]
GoogleRec == [acct : {"absent", "active", "suspended"}, ver : 0..MaxVer]
NoPend == [u |-> "none", st |-> "none", ver |-> 0]

\* Stored state and Google agree.
Matches(l, g) ==
    \/ l.st = "none" /\ g.acct = "absent"
    \/ l.st = "synced" /\ g.acct = "active" /\ g.ver = l.ver
    \/ l.st = "suspended" /\ g.acct = "suspended"

Init ==
    /\ provision \in BOOLEAN
    /\ suspendInactive \in BOOLEAN
    /\ roster \in [Users -> RosterRec]
    /\ epoch = 0
    \* Any consistent starting point: no account, synced, or suspended.
    /\ local \in [Users -> {[st |-> "none", ver |-> 0]}
                            \cup [st : EngineWrites, ver : Vers]]
    /\ google = [u \in Users |->
                   [acct |-> CASE local[u].st = "none" -> "absent"
                               [] local[u].st = "synced" -> "active"
                               [] OTHER -> "suspended",
                    ver |-> local[u].ver]]
    /\ dirty = [u \in Users |-> FALSE]
    /\ status = [r \in Runs |-> "idle"]
    /\ phase = [r \in Runs |-> "idle"]
    /\ plan = [r \in Runs |-> [u \in Users |-> "nothing"]]
    /\ snapVer = [r \in Runs |-> [u \in Users |-> 1]]
    /\ todo = [r \in Runs |-> {}]
    /\ pend = [r \in Runs |-> NoPend]
    /\ ops = [r \in Runs |-> 0]
    /\ rec = [r \in Runs |-> 0]
    /\ snapEpoch = [r \in Runs |-> 0]
    /\ crashed = [r \in Runs |-> FALSE]
    /\ lastClean = -1
    /\ created = 0
    /\ suspended = 0

RunVars == <<status, phase, plan, snapVer, todo, pend, ops, rec, snapEpoch, crashed>>

\* ---- the SIS roster changes under the sync --------------------------------
RosterChange(u) ==
    /\ epoch < MaxChanges
    /\ \E r2 \in RosterRec :
         /\ r2 # roster[u]
         /\ roster' = [roster EXCEPT ![u] = r2]
    /\ epoch' = epoch + 1
    /\ UNCHANGED <<provision, suspendInactive, local, google, dirty, RunVars,
                   lastClean, created, suspended>>

\* ---- a run --------------------------------------------------------------
Finish(r, st) ==
    /\ status' = [status EXCEPT ![r] = st]
    /\ phase' = [phase EXCEPT ![r] = "done"]
    /\ rec' = [rec EXCEPT ![r] = ops[r]]   \* partial counts are recorded

\* create_google_sync_run inserts the row.
Start(r) ==
    /\ status[r] = "idle"
    /\ status' = [status EXCEPT ![r] = "running"]
    /\ phase' = [phase EXCEPT ![r] = "check"]
    /\ UNCHANGED <<provision, suspendInactive, roster, epoch, local, google, dirty,
                   plan, snapVer, todo, pend, ops, rec, snapEpoch, crashed, lastClean,
                   created, suspended>>

\* claim_live_run: a crashed run past the stale window is reclaimed (marked
\* failed); any other live run that is still running blocks this one.
Blocker(r) == \E r2 \in Runs : r2 # r /\ status[r2] = "running" /\ ~crashed[r2]

Check(r) ==
    /\ phase[r] = "check"
    /\ ~crashed[r]
    /\ LET stale == {r2 \in Runs : r2 # r /\ status[r2] = "running" /\ crashed[r2]}
       IN IF Blocker(r)
             THEN /\ status' = [r2 \in Runs |-> IF r2 = r \/ r2 \in stale THEN "failed" ELSE status[r2]]
                  /\ phase' = [phase EXCEPT ![r] = "done"]
                  /\ rec' = [r2 \in Runs |-> IF r2 = r \/ r2 \in stale THEN ops[r2] ELSE rec[r2]]
             ELSE /\ status' = [r2 \in Runs |-> IF r2 \in stale THEN "failed" ELSE status[r2]]
                  /\ phase' = [phase EXCEPT ![r] = "snap"]
                  /\ rec' = [r2 \in Runs |-> IF r2 \in stale THEN ops[r2] ELSE rec[r2]]
    /\ UNCHANGED <<provision, suspendInactive, roster, epoch, local, google, dirty,
                   plan, snapVer, todo, pend, ops, snapEpoch, crashed, lastClean, created,
                   suspended>>

\* list_users + list_sync_states, then plan every user.
Gate(a) ==
    IF a = "create" /\ ~provision THEN "nothing"
    ELSE IF a = "suspend" /\ ~suspendInactive THEN "nothing"
    ELSE a

Snapshot(r) ==
    /\ phase[r] = "snap"
    /\ ~crashed[r]
    /\ plan' = [plan EXCEPT ![r] =
                  [u \in Users |->
                     Gate(PlanOf(Key(local[u].st, roster[u].active,
                                     roster[u].ver # local[u].ver)))]]
    \* The run acts on the roster as it read it: remember the versions.
    /\ snapVer' = [snapVer EXCEPT ![r] = [u \in Users |-> roster[u].ver]]
    /\ todo' = [todo EXCEPT ![r] = Users]
    /\ snapEpoch' = [snapEpoch EXCEPT ![r] = epoch]
    /\ pend' = [pend EXCEPT ![r] = NoPend]
    /\ phase' = [phase EXCEPT ![r] = "work"]
    /\ UNCHANGED <<provision, suspendInactive, roster, epoch, local, google, dirty,
                   status, ops, rec, crashed, lastClean, created, suspended>>

\* The Google write the action implies; "suspended" in the payload is what
\* moves an account in or out of suspension.
Effect(a, g, v) ==
    CASE a = "create"     -> [acct |-> "active", ver |-> v]
      [] a = "suspend"    -> [acct |-> "suspended", ver |-> g.ver]
      [] OTHER            -> [acct |-> IF "suspended" \in PayloadFields[a] THEN "active" ELSE g.acct,
                              ver |-> v]
NewLocal(a, l, v) ==
    IF a = "suspend" THEN [st |-> "suspended", ver |-> l.ver] ELSE [st |-> "synced", ver |-> v]
\* Google refuses a create for an address in use, and a change to an
\* account that does not exist.
GoogleAccepts(a, g) == IF a = "create" THEN g.acct = "absent" ELSE g.acct # "absent"

Work(r, u) ==
    /\ phase[r] = "work"
    /\ ~crashed[r]
    /\ u \in todo[r]
    /\ LET a == plan[r][u]
           v == snapVer[r][u]    \* the fields as read at the snapshot
       IN IF a = "nothing"
             THEN /\ todo' = [todo EXCEPT ![r] = todo[r] \ {u}]
                  /\ UNCHANGED <<google, pend, ops, phase, status, rec, created, suspended>>
             ELSE \/ /\ GoogleAccepts(a, google[u])
                     /\ google' = [google EXCEPT ![u] = Effect(a, google[u], v)]
                     /\ pend' = [pend EXCEPT ![r] = [u |-> u, st |-> NewLocal(a, local[u], v).st,
                                                      ver |-> NewLocal(a, local[u], v).ver]]
                     /\ ops' = [ops EXCEPT ![r] = ops[r] + 1]
                     /\ created' = IF a = "create" THEN created + 1 ELSE created
                     /\ suspended' = IF a = "suspend" THEN suspended + 1 ELSE suspended
                     /\ phase' = [phase EXCEPT ![r] = "persist"]
                     /\ UNCHANGED <<todo, status, rec>>
                  \/ /\ Finish(r, "failed")
                     /\ UNCHANGED <<google, pend, ops, todo, created, suspended>>
    /\ UNCHANGED <<provision, suspendInactive, roster, epoch, local, dirty, plan, snapVer,
                   snapEpoch, crashed, lastClean>>

Persist(r) ==
    /\ phase[r] = "persist"
    /\ ~crashed[r]
    /\ LET u == pend[r].u IN
         \/ /\ local' = [local EXCEPT ![u] = [st |-> pend[r].st, ver |-> pend[r].ver]]
            /\ dirty' = [dirty EXCEPT ![u] = FALSE]
            /\ todo' = [todo EXCEPT ![r] = todo[r] \ {u}]
            /\ pend' = [pend EXCEPT ![r] = NoPend]
            /\ phase' = [phase EXCEPT ![r] = "work"]
            /\ UNCHANGED <<status, rec>>
         \/ /\ dirty' = [dirty EXCEPT ![u] = TRUE]
            /\ pend' = [pend EXCEPT ![r] = NoPend]
            /\ Finish(r, "failed")
            /\ UNCHANGED <<local, todo>>
    /\ UNCHANGED <<provision, suspendInactive, roster, epoch, google, plan, snapVer, ops,
                   snapEpoch, crashed, lastClean, created, suspended>>

Complete(r) ==
    /\ phase[r] = "work"
    /\ ~crashed[r]
    /\ todo[r] = {}
    /\ Finish(r, "completed")
    /\ lastClean' = snapEpoch[r]
    /\ UNCHANGED <<provision, suspendInactive, roster, epoch, local, google, dirty,
                   plan, snapVer, todo, pend, ops, snapEpoch, crashed, created, suspended>>

\* The process dies mid-run: its row stays "running" until reclaimed.
Crash(r) ==
    /\ phase[r] \in {"snap", "work", "persist"}
    /\ ~crashed[r]
    /\ crashed' = [crashed EXCEPT ![r] = TRUE]
    \* Dying between the Google write and the local write leaves that user
    \* dirty, exactly like a failed local write.
    /\ dirty' = IF phase[r] = "persist" THEN [dirty EXCEPT ![pend[r].u] = TRUE] ELSE dirty
    /\ UNCHANGED <<provision, suspendInactive, roster, epoch, local, google,
                   status, phase, plan, snapVer, todo, pend, ops, rec, snapEpoch, lastClean,
                   created, suspended>>

RunStep(r) ==
    Start(r) \/ Check(r) \/ Snapshot(r) \/ (\E u \in Users : Work(r, u))
    \/ Persist(r) \/ Complete(r)

Next ==
    \/ \E u \in Users : RosterChange(u)
    \/ \E r \in Runs : RunStep(r) \/ Crash(r)

Spec == Init /\ [][Next]_vars /\ \A r \in Runs : WF_vars(RunStep(r))

\* ---- properties -----------------------------------------------------------
TypeOK ==
    /\ provision \in BOOLEAN /\ suspendInactive \in BOOLEAN
    /\ roster \in [Users -> RosterRec]
    /\ local \in [Users -> LocalRec]
    /\ google \in [Users -> GoogleRec]
    /\ dirty \in [Users -> BOOLEAN]
    /\ status \in [Runs -> {"idle"} \cup RunStatuses]
    /\ phase \in [Runs -> {"idle", "check", "snap", "work", "persist", "done"}]
    /\ plan \in [Runs -> [Users -> Actions]]
    /\ \A r \in Runs : todo[r] \subseteq Users
    /\ \A r \in Runs : rec[r] <= ops[r]

Working(r) == phase[r] \in {"snap", "work", "persist"} /\ ~crashed[r]

\* The single-live-run guard: two runs never plan and write at once.
AtMostOneWorking == Cardinality({r \in Runs : Working(r)}) <= 1

Pending(u) == \E r \in Runs : pend[r].u = u /\ phase[r] = "persist" /\ ~crashed[r]

\* Outside the window between a Google write and its local write (and
\* except after a failed local write), the stored state tells the truth.
LocalMatchesGoogle ==
    \A u \in Users : (~dirty[u] /\ ~Pending(u)) => Matches(local[u], google[u])

\* After a run that completed against the current roster, every user is
\* where the roster and the config say they should be.
Converged(u) ==
    /\ (roster[u].active /\ (local[u].st # "none" \/ provision)) =>
           /\ local[u] = [st |-> "synced", ver |-> roster[u].ver]
           /\ google[u] = [acct |-> "active", ver |-> roster[u].ver]
    /\ (~roster[u].active /\ local[u].st # "none" /\ suspendInactive) =>
           /\ local[u].st = "suspended"
           /\ google[u].acct = "suspended"

ConvergedAfterCleanRun ==
    (lastClean = epoch /\ ~\E r \in Runs : Working(r))
        => \A u \in Users : dirty[u] \/ Converged(u)

\* A finished run's row carries exactly the work it did, failed or not.
RecordedCountsHonest ==
    \A r \in Runs : status[r] \in {"completed", "failed"} => rec[r] = ops[r]

FlagsRespected ==
    /\ ~provision => created = 0
    /\ ~suspendInactive => suspended = 0

\* A run row only ever moves along RunTransitions.
RunStatusesMoveForward ==
    [][\A r \in Runs :
         \/ status'[r] = status[r]
         \/ <<status[r], status'[r]>> = <<"idle", "running">>
         \/ <<status[r], status'[r]>> \in RunTransitions]_vars

\* Every run that is not crashed reaches a terminal status.
RunsFinish ==
    \A r \in Runs : (status[r] = "running" /\ ~crashed[r])
                        ~> (status[r] \in {"completed", "failed"} \/ crashed[r])
=============================================================================
