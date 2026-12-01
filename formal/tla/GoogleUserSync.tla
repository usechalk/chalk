------------------------------ MODULE GoogleUserSync ------------------------------
(***************************************************************************)
(* Google Workspace user provisioning, user by user: what                  *)
(* GoogleSyncEngine::run_sync (crates/google-sync/src/sync.rs) plans and   *)
(* does for each roster user, how it treats an account that already holds *)
(* the address it means to create (crates/google-sync/src/adopt.rs), the   *)
(* stored state it keeps (crates/model/src/models/google_sync.rs), and the  *)
(* Directory payloads it sends (models.rs, client.rs).                     *)
(*                                                                         *)
(* Runs happen one after another (GoogleSyncRunGuard proves two live runs  *)
(* never work at once). A run snapshots the roster and the stored states,  *)
(* plans one action per user (Plan, then the provision_users /            *)
(* suspend_inactive gates) and executes them in order: the Google write,  *)
(* then the local write. An API or database error stops the run, which is *)
(* recorded as failed WITH the work already done. The SIS roster changes  *)
(* at any time, including mid-run, and so does Google: an administrator   *)
(* can create an account at an address Chalk is about to use.             *)
(*                                                                         *)
(* Adoption. A planned create first looks at what holds the address       *)
(* (Holders): the engine lists the directory at the start of the run, and *)
(* if an account appears after that the create gets a 409 and the engine  *)
(* reads the address again, so deciding on the holder at the moment of    *)
(* the write covers both paths. Resolve says what happens: an account      *)
(* carrying Chalk's identity marker for this user (MarkerField) is        *)
(* adopted, an unmarked one only with adopt_existing = "email", and       *)
(* anything else (another user's marker, a group or an alias) is a        *)
(* conflict: recorded on the user, and the run carries on. An adoption is *)
(* an update: it never mentions suspension, so an administrator's own     *)
(* suspension ("held") stands, and it writes the marker when the account  *)
(* lacks it. Dry runs read but write nothing.                             *)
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
(*  - RunNeverStopsOnOneConflict: a create for an address that already    *)
(*    existed (a pre-Chalk account, or one Chalk created whose local      *)
(*    write failed) got a 409 that failed the run, on every run, so no    *)
(*    user after it was ever provisioned and the lost create was never    *)
(*    recovered.                                                          *)
(*                                                                         *)
(* Abstractions: a user's synced fields are a version (the field hash).   *)
(* google[u] is whatever holds u's planned address, or the account Chalk  *)
(* linked for u. Its marker is "own" (Chalk's, for u), "foreign" (Chalk's, *)
(* for another roster user) or "none". A local write that fails (or a     *)
(* crash) after its Google write leaves the user "dirty", Google ahead of *)
(* Chalk, until a later write brings the two back into agreement. Errors  *)
(* are bounded (MaxErrors) so that "once no more errors happen, runs       *)
(* complete" can be checked.                                               *)
(***************************************************************************)
\* @covers crates/google-sync/src/sync.rs
\* @covers crates/google-sync/src/adopt.rs
\* @covers crates/model/src/models/google_sync.rs
\* @covers crates/google-sync/src/models.rs
\* @covers crates/google-sync/src/client.rs
EXTENDS Integers, FiniteSets, Sequences

\* ---- Conformance definitions: literal, and read by the Rust test --------
SyncStatuses == {"pending", "synced", "error", "suspended", "conflict"}
\* The statuses the engine itself writes.
EngineWrites == {"synced", "suspended", "conflict"}

Actions == {"create", "update", "reactivate", "suspend", "nothing"}

\* plan_user: "<stored status>/<active|departed>/<changed|same>" -> action.
\* A user whose last create was a conflict holds no account: while active
\* the create is retried (at the address it planned), and departed there
\* is nothing to suspend.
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
      <<"suspended/departed/changed", "nothing">>,  <<"suspended/departed/same", "nothing">>,
      <<"conflict/active/changed", "create">>,  <<"conflict/active/same", "create">>,
      <<"conflict/departed/changed", "nothing">>, <<"conflict/departed/same", "nothing">> }

\* The action each config flag switches off when false. Adoption happens
\* only on the way to a create, so provision_users = false turns it off too.
GatedBy == [provision_users |-> "create", suspend_inactive |-> "suspend"]

\* [google_sync] adopt_existing, and its default.
AdoptModes == {"marker", "email"}
DefaultAdoptMode == "marker"

\* Chalk's identity marker: one entry of the account's externalIds, whose
\* value is the roster user's sourcedId.
MarkerField == [field |-> "externalIds", type |-> "custom", customType |-> "chalk_sourced_id"]

\* What holds the address a create is for. "other": a group, or an alias
\* of an account that carries no marker.
Holders == {"absent", "own_marker", "foreign_marker", "unmarked", "other"}

\* "<holder>/<adopt_existing>" -> what the run does.
Resolve ==
    { <<"absent/marker", "create">>,           <<"absent/email", "create">>,
      <<"own_marker/marker", "adopt">>,        <<"own_marker/email", "adopt">>,
      <<"foreign_marker/marker", "conflict">>, <<"foreign_marker/email", "conflict">>,
      <<"unmarked/marker", "conflict">>,       <<"unmarked/email", "adopt">>,
      <<"other/marker", "conflict">>,          <<"other/email", "conflict">> }

\* JSON fields each request carries (with an OU mapped). "mark" is what an
\* update or adoption adds when the account lacks Chalk's marker.
PayloadFields ==
    [ create     |-> {"primaryEmail", "name", "suspended", "orgUnitPath", "password",
                      "changePasswordAtNextLogin", "externalIds"},
      update     |-> {"primaryEmail", "name", "orgUnitPath"},
      reactivate |-> {"primaryEmail", "name", "orgUnitPath", "suspended"},
      suspend    |-> {"suspended"},
      mark       |-> {"externalIds"} ]

CONSTANTS Users, MaxVer, MaxChanges, MaxRuns, MaxErrors, MaxAppear

LocalStatuses == {"none"} \cup EngineWrites
Linked == {"synced", "suspended"}
Vers == 1..MaxVer
Marks == {"none", "own", "foreign"}
\* "held": suspended by an administrator, not by Chalk.
Accts == {"absent", "active", "held", "suspended", "other"}
RosterRec == [active : BOOLEAN, ver : Vers]
LocalRec == [st : LocalStatuses, ver : 0..MaxVer]
GoogleRec == [acct : Accts, ver : 0..MaxVer, mark : Marks]
Doings == {"none", "create", "adopt", "update", "reactivate", "suspend", "conflict"}

PlanOf(key) == CHOOSE a \in Actions : <<key, a>> \in Plan
Key(st, active, changed) ==
    st \o "/" \o (IF active THEN "active" ELSE "departed")
       \o "/" \o (IF changed THEN "changed" ELSE "same")
ResolveOf(h, m) == CHOOSE r \in {"create", "adopt", "conflict"} : <<h \o "/" \o m, r>> \in Resolve

HolderOf(g) ==
    CASE g.acct = "absent"  -> "absent"
      [] g.acct = "other"   -> "other"
      [] g.mark = "own"     -> "own_marker"
      [] g.mark = "foreign" -> "foreign_marker"
      [] OTHER              -> "unmarked"

VARIABLES
    provision, suspendInactive, mode, \* config, fixed per behaviour
    roster, epoch,                \* the SIS roster and its change counter
    local, google, dirty,         \* stored state, Google, drift
    origin, appeared, errors,     \* what held each address first; env budgets
    runs, dry, phase, plan, doing, snapVer, snapEpoch, todo, pend, ops, rec, outcome,
    lastClean, created, adopted, suspended
vars == <<provision, suspendInactive, mode, roster, epoch, local, google, dirty,
          origin, appeared, errors, runs, dry, phase, plan, doing, snapVer, snapEpoch,
          todo, pend, ops, rec, outcome, lastClean, created, adopted, suspended>>

\* Whether the stored state tells the truth about Google. A user Chalk
\* holds no account for (none, conflict) must not have one of Chalk's
\* accounts sitting unlinked in Google.
Matches(l, g) ==
    \/ l.st \in {"none", "conflict"} /\ (g.acct = "absent" \/ g.mark # "own")
    \/ l.st = "synced" /\ g.acct \in {"active", "held"} /\ g.ver = l.ver
    \/ l.st = "suspended" /\ g.acct = "suspended"

\* What can hold an address before Chalk has state for its user: nothing,
\* a group or alias, or an account with Chalk's marker for this user (a
\* create whose local write failed), another user's marker, or none (made
\* before Chalk); one of ours or an unmarked one may be held by an
\* administrator.
Unlinked ==
    {[acct |-> "absent", ver |-> 0, mark |-> "none"], [acct |-> "other", ver |-> 0, mark |-> "none"]}
    \cup [acct : {"active"}, ver : {0}, mark : Marks]
    \cup [acct : {"held"}, ver : {0}, mark : {"none", "own"}]
\* <<Google, stored>>: an unlinked address, or an account Chalk manages
\* (marked, or unmarked because Chalk created it before it wrote markers).
StartPairs ==
    (Unlinked \X {[st |-> "none", ver |-> 0]})
    \cup {<<[acct |-> IF s = "synced" THEN "active" ELSE "suspended", ver |-> v, mark |-> m],
            [st |-> s, ver |-> v]>> : s \in Linked, v \in Vers, m \in {"own", "none"}}

Init ==
    /\ provision \in BOOLEAN
    /\ suspendInactive \in BOOLEAN
    /\ mode \in AdoptModes
    /\ roster \in [Users -> RosterRec]
    /\ epoch = 0
    /\ \E start \in [Users -> StartPairs] :
          /\ google = [u \in Users |-> start[u][1]]
          /\ local = [u \in Users |-> start[u][2]]
    /\ dirty = [u \in Users |-> ~Matches(local[u], google[u])]
    /\ origin = [u \in Users |-> IF local[u].st \in Linked THEN "linked" ELSE HolderOf(google[u])]
    /\ appeared = 0
    /\ errors = 0
    /\ runs = 0
    /\ dry = FALSE
    /\ phase = "idle"
    /\ plan = [u \in Users |-> "nothing"]
    /\ doing = "none"
    /\ snapVer = [u \in Users |-> 1]
    /\ snapEpoch = 0
    /\ todo = {}
    /\ pend = "none"
    /\ ops = 0
    /\ rec = 0
    /\ outcome = "none"
    /\ lastClean = -1
    /\ created = FALSE
    /\ adopted = {}
    /\ suspended = FALSE

\* ---- the world changes under the sync -------------------------------------
RosterChange(u) ==
    /\ epoch < MaxChanges
    /\ \E r2 \in RosterRec :
         /\ r2 # roster[u]
         /\ roster' = [roster EXCEPT ![u] = r2]
    /\ epoch' = epoch + 1
    /\ UNCHANGED <<provision, suspendInactive, mode, local, google, dirty, origin, appeared,
                   errors, runs, dry, phase, plan, doing, snapVer, snapEpoch, todo, pend,
                   ops, rec, outcome, lastClean, created, adopted, suspended>>

\* An administrator (or another tool) takes a free address after the run's
\* directory listing: the engine's create then gets a 409. (One taken
\* between runs is the same as one Init starts with.)
AccountAppears(u) ==
    /\ appeared < MaxAppear
    /\ phase # "idle"
    /\ google[u].acct = "absent"
    /\ \E g2 \in {[acct |-> "active", ver |-> 0, mark |-> "none"],
                  [acct |-> "active", ver |-> 0, mark |-> "foreign"]} :
         /\ google' = [google EXCEPT ![u] = g2]
         /\ origin' = [origin EXCEPT ![u] = HolderOf(g2)]
    /\ appeared' = appeared + 1
    /\ UNCHANGED <<provision, suspendInactive, mode, roster, epoch, local, dirty, errors,
                   runs, dry, phase, plan, doing, snapVer, snapEpoch, todo, pend, ops, rec,
                   outcome, lastClean, created, adopted, suspended>>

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
    \* A dry run writes nothing, so one anywhere but last would hand the next
    \* run the state it found: only the last run of a behaviour need be one.
    /\ dry' \in IF runs + 1 = MaxRuns THEN BOOLEAN ELSE {FALSE}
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
    /\ UNCHANGED <<provision, suspendInactive, mode, roster, epoch, local, google, dirty,
                   origin, appeared, errors, doing, pend, lastClean, created, adopted,
                   suspended>>

\* What the run does for u: a planned create is resolved against whatever
\* holds the address now.
Doing(u) == IF plan[u] = "create" THEN ResolveOf(HolderOf(google[u]), mode) ELSE plan[u]

\* The Google write each action implies. Whether an account leaves (or
\* enters) suspension is decided by "suspended" being in the payload, and
\* whether it gains Chalk's marker by the marker's field being in it. An
\* adoption is an update.
Effect(d, g, v) ==
    CASE d = "create"  -> [acct |-> "active", ver |-> v,
                           mark |-> IF MarkerField.field \in PayloadFields.create
                                       THEN "own" ELSE "none"]
      [] d = "suspend" -> [g EXCEPT !.acct = "suspended"]
      [] OTHER         ->
           LET f == IF d = "reactivate" THEN PayloadFields.reactivate ELSE PayloadFields.update
           IN [acct |-> IF "suspended" \in f THEN "active" ELSE g.acct,
               ver |-> v,
               mark |-> IF g.mark = "none" /\ MarkerField.field \in PayloadFields.mark
                           THEN "own" ELSE g.mark]
NewLocal(d, l, v) ==
    CASE d = "suspend"  -> [st |-> "suspended", ver |-> l.ver]
      [] d = "conflict" -> [st |-> "conflict", ver |-> l.ver]
      [] OTHER          -> [st |-> "synced", ver |-> v]
\* Google refuses a create for an address in use, and a change to an
\* account that does not exist.
GoogleAccepts(d, g) ==
    IF d = "create" THEN g.acct = "absent" ELSE g.acct \in {"active", "held", "suspended"}
\* u's turn can be taken without an error: nothing to do, a dry run, a
\* conflict to record, or a write Google accepts.
CanStep(u) == plan[u] = "nothing" \/ dry \/ Doing(u) = "conflict" \/ GoogleAccepts(Doing(u), google[u])

Fail ==
    /\ errors < MaxErrors
    /\ errors' = errors + 1
    /\ outcome' = "failed"
    /\ rec' = ops        \* the run row records the work done so far
    /\ phase' = "idle"

Work(u) ==
    /\ phase = "work"
    /\ u \in todo
    /\ LET d == Doing(u) IN
         \* Nothing to do, or a dry run: count what would be written, write nothing.
         \/ /\ plan[u] = "nothing" \/ dry
            /\ todo' = todo \ {u}
            /\ ops' = ops + (IF plan[u] # "nothing" /\ d # "conflict" THEN 1 ELSE 0)
            /\ UNCHANGED <<google, errors, pend, doing, rec, outcome, phase, created, adopted,
                           suspended>>
         \* The Google write, or for a conflict none: either way the user's
         \* outcome is then stored and the run moves on.
         \/ /\ plan[u] # "nothing" /\ ~dry
            /\ CanStep(u)
            /\ google' = IF d = "conflict" THEN google
                         ELSE [google EXCEPT ![u] = Effect(d, google[u], snapVer[u])]
            /\ pend' = u
            /\ doing' = d
            /\ ops' = ops + (IF d = "conflict" THEN 0 ELSE 1)
            /\ created' = (created \/ d = "create")
            /\ adopted' = IF d = "adopt" THEN adopted \cup {u} ELSE adopted
            /\ suspended' = (suspended \/ d = "suspend")
            /\ phase' = "persist"
            /\ UNCHANGED <<todo, errors, rec, outcome>>
         \* An API error (on the write, or on the read a 409 leads to).
         \/ /\ plan[u] # "nothing" /\ ~dry
            /\ Fail
            /\ UNCHANGED <<google, pend, doing, ops, todo, created, adopted, suspended>>
    /\ UNCHANGED <<provision, suspendInactive, mode, roster, epoch, local, dirty, origin,
                   appeared, runs, dry, plan, snapVer, snapEpoch, lastClean>>

\* upsert_sync_state after the Google write (or the conflict); it can fail,
\* or the process can die here, leaving Google ahead of Chalk for that user.
Persist ==
    /\ phase = "persist"
    /\ LET new == NewLocal(doing, local[pend], snapVer[pend]) IN
         \/ /\ local' = [local EXCEPT ![pend] = new]
            \* Drift from an earlier failed write survives a write that does
            \* not reconcile it: e.g. a suspend whose local write failed, then
            \* the user returns with changed fields; a plain update never
            \* touches suspension, so the account stays suspended. A user who
            \* was NOT dirty must come out matching.
            /\ dirty' = [dirty EXCEPT ![pend] = dirty[pend] /\ ~Matches(new, google[pend])]
            /\ todo' = todo \ {pend}
            /\ phase' = "work"
            /\ UNCHANGED <<errors, rec, outcome>>
         \/ /\ dirty' = [dirty EXCEPT ![pend] = dirty[pend] \/ ~Matches(local[pend], google[pend])]
            /\ Fail
            /\ UNCHANGED <<local, todo>>
    /\ pend' = "none"
    /\ doing' = "none"
    /\ UNCHANGED <<provision, suspendInactive, mode, roster, epoch, google, origin, appeared,
                   runs, dry, plan, snapVer, snapEpoch, ops, lastClean, created, adopted,
                   suspended>>

Complete ==
    /\ phase = "work"
    /\ todo = {}
    /\ outcome' = "completed"
    /\ rec' = ops
    /\ phase' = "idle"
    /\ lastClean' = IF dry THEN lastClean ELSE snapEpoch
    /\ UNCHANGED <<provision, suspendInactive, mode, roster, epoch, local, google, dirty,
                   origin, appeared, errors, runs, dry, plan, doing, snapVer, snapEpoch,
                   todo, pend, ops, created, adopted, suspended>>

RunStep == Start \/ (\E u \in Users : Work(u)) \/ Persist \/ Complete

Next == RunStep \/ \E u \in Users : RosterChange(u) \/ AccountAppears(u)
Spec == Init /\ [][Next]_vars /\ WF_vars(RunStep)

\* ---- properties -----------------------------------------------------------
TypeOK ==
    /\ provision \in BOOLEAN /\ suspendInactive \in BOOLEAN /\ mode \in AdoptModes
    /\ roster \in [Users -> RosterRec]
    /\ local \in [Users -> LocalRec]
    /\ google \in [Users -> GoogleRec]
    /\ dirty \in [Users -> BOOLEAN]
    /\ origin \in [Users -> Holders \cup {"linked"}]
    /\ errors \in 0..MaxErrors
    /\ dry \in BOOLEAN
    /\ phase \in {"idle", "work", "persist"}
    /\ plan \in [Users -> Actions]
    /\ doing \in Doings
    /\ todo \subseteq Users
    /\ pend \in Users \cup {"none"}
    /\ outcome \in {"none", "running", "completed", "failed"}
    /\ adopted \subseteq Users
    /\ rec <= ops

\* Outside the window between a Google write and its local write (and
\* except where a local write failed), the stored state tells the truth.
LocalMatchesGoogle ==
    \A u \in Users : (~dirty[u] /\ pend # u) => Matches(local[u], google[u])

\* The address cannot be used for this user, whatever the run does.
Blocked(u) == ResolveOf(HolderOf(google[u]), mode) = "conflict"

\* Where the roster and the config say a user belongs.
Converged(u) ==
    /\ (roster[u].active /\ (local[u].st \in Linked \/ provision)) =>
           IF local[u].st \notin Linked /\ Blocked(u)
              THEN local[u].st = "conflict"
              ELSE /\ local[u] = [st |-> "synced", ver |-> roster[u].ver]
                   \* Only an adopted account can be held by an administrator.
                   /\ google[u].acct \in IF u \in adopted THEN {"active", "held"} ELSE {"active"}
                   /\ google[u].ver = roster[u].ver
    /\ (~roster[u].active /\ local[u].st \in Linked /\ suspendInactive) =>
           /\ local[u].st = "suspended"
           /\ google[u].acct = "suspended"

\* After a live run that completed against the current roster, everyone not
\* left dirty by an earlier failure is where they belong, or has their
\* conflict recorded.
ConvergedAfterCleanRun ==
    (lastClean = epoch /\ phase = "idle") => \A u \in Users : dirty[u] \/ Converged(u)

\* A finished run's row carries exactly the work it did, failed or not.
RecordedCountsHonest == outcome \in {"completed", "failed"} => rec = ops

FlagsRespected ==
    /\ ~provision => ~created /\ adopted = {}
    /\ ~suspendInactive => ~suspended

\* An account carrying another roster user's marker, a group and an alias
\* are never linked to this user and never written to.
NeverAdoptsForeignAccount ==
    \A u \in Users : origin[u] \in {"foreign_marker", "other"} =>
        /\ local[u].st \notin Linked
        /\ HolderOf(google[u]) = origin[u]
        /\ google[u].ver = 0

\* An account Chalk did not create, carrying no marker, is adopted only when
\* the operator opted in to adoption by address.
EmailAdoptionOnlyWhenOptedIn ==
    \A u \in Users : (origin[u] = "unmarked" /\ local[u].st \in Linked) => mode = "email"

\* Every account Chalk created or adopted carries its marker, so a later
\* lost local write can always be recovered.
AdoptedAccountsCarryMarker ==
    \A u \in Users : (u \in adopted \/ (origin[u] = "absent" /\ local[u].st \in Linked))
                        => google[u].mark = "own"

\* An administrator's own suspension is never lifted by Chalk. (Once Chalk
\* suspends a departed user's account the suspension is Chalk's, and a
\* return lifts it, as for any account Chalk suspended.)
AdminHoldRespected ==
    [][\A u \in Users : google[u].acct = "held" => google'[u].acct \in {"held", "suspended"}]_vars

\* A dry run changes nothing: no stored state, no account (only the outside
\* world takes free addresses, and never with Chalk's marker).
DryRunsWriteNothing ==
    [][(dry /\ phase = "work") =>
         /\ local' = local
         /\ phase' # "persist"
         /\ \A u \in Users : google'[u] # google[u] =>
                (google[u].acct = "absent" /\ google'[u].mark # "own")]_vars

\* One user's conflict never stops the run: whatever holds the addresses it
\* creates, every user still to do can be done without an error, so only
\* an API or database error ends a run early.
RunNeverStopsOnOneConflict ==
    phase = "work" => \A u \in todo : CanStep(u)

\* A run in progress always reaches a recorded outcome.
RunsFinish == (phase # "idle") ~> (phase = "idle")
=============================================================================
