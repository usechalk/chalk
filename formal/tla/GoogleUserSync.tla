------------------------------ MODULE GoogleUserSync ------------------------------
(***************************************************************************)
(* Google Workspace user provisioning, user by user: what                  *)
(* GoogleSyncEngine::run_sync (crates/google-sync/src/sync.rs) plans and   *)
(* does for each roster user, the stored state it keeps                    *)
(* (crates/core/src/models/google_sync.rs), and the Directory payloads it  *)
(* sends (models.rs, client.rs).                                           *)
(*                                                                         *)
(* Runs happen one after another (GoogleSyncRunGuard proves two live runs  *)
(* never work at once). A run snapshots the roster and the stored states,  *)
(* plans one action per user (Plan, then the provision_users /            *)
(* suspend_inactive gates) and executes them in order: the Google write,  *)
(* then the local write. Any failure stops the run (fail fast), which is  *)
(* recorded as failed WITH the work already done. The SIS roster changes  *)
(* at any time, including mid-run.                                         *)
(*                                                                         *)
(* History, all found by TLC against the previous code:                    *)
(*  - ConvergedAfterCleanRun: a returning student whose stored state was  *)
(*    "suspended" and whose fields had not changed was planned "nothing", *)
(*    so the account stayed suspended for good.                           *)
(*  - LocalMatchesGoogle: when their fields HAD changed, the update       *)
(*    payload carried no `suspended`, so Google kept the account          *)
(*    suspended while the stored state said "synced".                     *)
(*  - RecordedCountsHonest: a failed run recorded 0/0/0/0 even after it   *)
(*    had created or suspended accounts.                                  *)
(*  - FlagsRespected: provision_users = false still created accounts.     *)
(*                                                                         *)
(* Abstractions: a user's synced fields are a version (the field hash).   *)
(* A local write that fails (or a crash) after its Google write leaves    *)
(* the user "dirty", Google ahead of Chalk, until a later write brings the *)
(* two back into agreement (see Persist for the case that does not).      *)
(***************************************************************************)
\* @covers crates/google-sync/src/sync.rs
\* @covers crates/core/src/models/google_sync.rs
\* @covers crates/google-sync/src/models.rs
\* @covers crates/google-sync/src/client.rs
EXTENDS Integers, FiniteSets, Sequences

\* ---- Conformance definitions: literal, and read by the Rust test --------
SyncStatuses == {"pending", "synced", "error", "suspended"}
\* The statuses the engine itself writes.
EngineWrites == {"synced", "suspended"}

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

\* The action each config flag switches off when false.
GatedBy == [provision_users |-> "create", suspend_inactive |-> "suspend"]

\* JSON fields each action's Directory request carries (with an OU mapped).
PayloadFields ==
    [ create     |-> {"primaryEmail", "name", "suspended", "orgUnitPath", "password",
                      "changePasswordAtNextLogin"},
      update     |-> {"primaryEmail", "name", "orgUnitPath"},
      reactivate |-> {"primaryEmail", "name", "orgUnitPath", "suspended"},
      suspend    |-> {"suspended"} ]

CONSTANTS Users, MaxVer, MaxChanges, MaxRuns

LocalStatuses == {"none"} \cup EngineWrites
Vers == 1..MaxVer
RosterRec == [active : BOOLEAN, ver : Vers]
LocalRec == [st : LocalStatuses, ver : 0..MaxVer]
GoogleRec == [acct : {"absent", "active", "suspended"}, ver : 0..MaxVer]

PlanOf(key) == CHOOSE a \in Actions : <<key, a>> \in Plan
Key(st, active, changed) ==
    st \o "/" \o (IF active THEN "active" ELSE "departed")
       \o "/" \o (IF changed THEN "changed" ELSE "same")

VARIABLES
    provision, suspendInactive,   \* config flags, fixed per behaviour
    roster, epoch,                \* the SIS roster and its change counter
    local, google, dirty,         \* stored state, Google account, drift
    runs, phase, plan, snapVer, snapEpoch, todo, pend, ops, rec, outcome,
    lastClean, created, suspended
vars == <<provision, suspendInactive, roster, epoch, local, google, dirty,
          runs, phase, plan, snapVer, snapEpoch, todo, pend, ops, rec, outcome,
          lastClean, created, suspended>>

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
    /\ local \in [Users -> {[st |-> "none", ver |-> 0]} \cup [st : EngineWrites, ver : Vers]]
    /\ google = [u \in Users |->
                   [acct |-> CASE local[u].st = "none" -> "absent"
                               [] local[u].st = "synced" -> "active"
                               [] OTHER -> "suspended",
                    ver |-> local[u].ver]]
    /\ dirty = [u \in Users |-> FALSE]
    /\ runs = 0
    /\ phase = "idle"
    /\ plan = [u \in Users |-> "nothing"]
    /\ snapVer = [u \in Users |-> 1]
    /\ snapEpoch = 0
    /\ todo = {}
    /\ pend = "none"
    /\ ops = 0
    /\ rec = 0
    /\ outcome = "none"
    /\ lastClean = -1
    /\ created = FALSE
    /\ suspended = FALSE

\* ---- the SIS roster changes under the sync --------------------------------
RosterChange(u) ==
    /\ epoch < MaxChanges
    /\ \E r2 \in RosterRec :
         /\ r2 # roster[u]
         /\ roster' = [roster EXCEPT ![u] = r2]
    /\ epoch' = epoch + 1
    /\ UNCHANGED <<provision, suspendInactive, local, google, dirty, runs, phase,
                   plan, snapVer, snapEpoch, todo, pend, ops, rec, outcome,
                   lastClean, created, suspended>>

\* ---- one run --------------------------------------------------------------
Gate(a) ==
    IF a = GatedBy.provision_users /\ ~provision THEN "nothing"
    ELSE IF a = GatedBy.suspend_inactive /\ ~suspendInactive THEN "nothing"
    ELSE a

\* list_users + list_sync_states, then plan every user from that snapshot.
Start ==
    /\ phase = "idle"
    /\ runs < MaxRuns
    /\ runs' = runs + 1
    /\ plan' = [u \in Users |->
                  Gate(PlanOf(Key(local[u].st, roster[u].active,
                                  roster[u].ver # local[u].ver)))]
    /\ snapVer' = [u \in Users |-> roster[u].ver]
    /\ snapEpoch' = epoch
    /\ todo' = Users
    /\ ops' = 0
    /\ rec' = 0
    /\ outcome' = "running"
    /\ phase' = "work"
    /\ UNCHANGED <<provision, suspendInactive, roster, epoch, local, google, dirty,
                   pend, lastClean, created, suspended>>

\* The Google write each action implies. Whether an account leaves (or
\* enters) suspension is decided by "suspended" being in the payload.
Effect(a, g, v) ==
    CASE a = "create"  -> [acct |-> "active", ver |-> v]
      [] a = "suspend" -> [acct |-> "suspended", ver |-> g.ver]
      [] OTHER         -> [acct |-> IF "suspended" \in PayloadFields[a] THEN "active" ELSE g.acct,
                           ver |-> v]
NewLocal(a, l, v) ==
    IF a = "suspend" THEN [st |-> "suspended", ver |-> l.ver] ELSE [st |-> "synced", ver |-> v]
\* Google refuses a create for an address in use, and a change to an account
\* that does not exist.
GoogleAccepts(a, g) == IF a = "create" THEN g.acct = "absent" ELSE g.acct # "absent"

Fail ==
    /\ outcome' = "failed"
    /\ rec' = ops        \* the run row records the work done so far
    /\ phase' = "idle"

Work(u) ==
    /\ phase = "work"
    /\ u \in todo
    /\ LET a == plan[u] IN
         IF a = "nothing"
            THEN /\ todo' = todo \ {u}
                 /\ UNCHANGED <<google, pend, ops, rec, outcome, phase, created, suspended>>
            ELSE \/ /\ GoogleAccepts(a, google[u])
                    /\ google' = [google EXCEPT ![u] = Effect(a, google[u], snapVer[u])]
                    /\ pend' = u
                    /\ ops' = ops + 1
                    /\ created' = (created \/ a = "create")
                    /\ suspended' = (suspended \/ a = "suspend")
                    /\ phase' = "persist"
                    /\ UNCHANGED <<todo, rec, outcome>>
                 \/ /\ Fail
                    /\ UNCHANGED <<google, pend, ops, todo, created, suspended>>
    /\ UNCHANGED <<provision, suspendInactive, roster, epoch, local, dirty, runs,
                   plan, snapVer, snapEpoch, lastClean>>

\* upsert_sync_state after the Google write; it can fail, or the process
\* can die here, leaving Google ahead of Chalk for that user.
Persist ==
    /\ phase = "persist"
    /\ \/ /\ local' = [local EXCEPT ![pend] = NewLocal(plan[pend], local[pend], snapVer[pend])]
          \* Drift from an earlier failed write survives a write that does not
          \* reconcile it: e.g. a suspend whose local write failed, then the
          \* user returns with changed fields; a plain update (like ad-sync's
          \* and Entra's) never touches suspension, so the account stays
          \* suspended. A user who was NOT dirty must come out matching.
          /\ dirty' = [dirty EXCEPT ![pend] =
                          dirty[pend] /\ ~Matches(NewLocal(plan[pend], local[pend], snapVer[pend]),
                                                  google[pend])]
          /\ todo' = todo \ {pend}
          /\ phase' = "work"
          /\ UNCHANGED <<rec, outcome>>
       \/ /\ dirty' = [dirty EXCEPT ![pend] = TRUE]
          /\ Fail
          /\ UNCHANGED <<local, todo>>
    /\ pend' = "none"
    /\ UNCHANGED <<provision, suspendInactive, roster, epoch, google, runs, plan,
                   snapVer, snapEpoch, ops, lastClean, created, suspended>>

Complete ==
    /\ phase = "work"
    /\ todo = {}
    /\ outcome' = "completed"
    /\ rec' = ops
    /\ phase' = "idle"
    /\ lastClean' = snapEpoch
    /\ UNCHANGED <<provision, suspendInactive, roster, epoch, local, google, dirty,
                   runs, plan, snapVer, snapEpoch, todo, pend, ops, created, suspended>>

RunStep == Start \/ (\E u \in Users : Work(u)) \/ Persist \/ Complete

Next == RunStep \/ \E u \in Users : RosterChange(u)
Spec == Init /\ [][Next]_vars /\ WF_vars(RunStep)

\* ---- properties -----------------------------------------------------------
TypeOK ==
    /\ provision \in BOOLEAN /\ suspendInactive \in BOOLEAN
    /\ roster \in [Users -> RosterRec]
    /\ local \in [Users -> LocalRec]
    /\ google \in [Users -> GoogleRec]
    /\ dirty \in [Users -> BOOLEAN]
    /\ phase \in {"idle", "work", "persist"}
    /\ plan \in [Users -> Actions]
    /\ todo \subseteq Users
    /\ pend \in Users \cup {"none"}
    /\ outcome \in {"none", "running", "completed", "failed"}
    /\ rec <= ops

\* Outside the window between a Google write and its local write (and
\* except where a local write failed), the stored state tells the truth.
LocalMatchesGoogle ==
    \A u \in Users : (~dirty[u] /\ pend # u) => Matches(local[u], google[u])

\* Where the roster and the config say a user belongs.
Converged(u) ==
    /\ (roster[u].active /\ (local[u].st # "none" \/ provision)) =>
           /\ local[u] = [st |-> "synced", ver |-> roster[u].ver]
           /\ google[u] = [acct |-> "active", ver |-> roster[u].ver]
    /\ (~roster[u].active /\ local[u].st # "none" /\ suspendInactive) =>
           /\ local[u].st = "suspended"
           /\ google[u].acct = "suspended"

\* After a run that completed against the current roster, everyone not
\* left dirty by an earlier failure is where they belong.
ConvergedAfterCleanRun ==
    (lastClean = epoch /\ phase = "idle") => \A u \in Users : dirty[u] \/ Converged(u)

\* A finished run's row carries exactly the work it did, failed or not.
RecordedCountsHonest == outcome \in {"completed", "failed"} => rec = ops

FlagsRespected ==
    /\ ~provision => ~created
    /\ ~suspendInactive => ~suspended

\* A run in progress always reaches a recorded outcome.
RunsFinish == (phase # "idle") ~> (phase = "idle")
=============================================================================
