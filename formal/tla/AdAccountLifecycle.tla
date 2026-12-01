------------------------------ MODULE AdAccountLifecycle ------------------------------
(***************************************************************************)
(* Active Directory account lifecycle under the delta sync: create,       *)
(* update, OU move, deprovision (disable / move_to_ou / delete),          *)
(* re-enable of a returning user, and role-group membership, with LDAP    *)
(* operations failing part-way through a user's plan.                     *)
(*                                                                         *)
(* Models: AdSyncEngine::execute_sync and manage_groups                    *)
(* (crates/ad-sync/src/sync.rs): classify each roster user / sync-state    *)
(* pair into a Situation, run that situation's plan of directory Steps in *)
(* order, persist the state; then reconcile group membership. The         *)
(* directory operations are the Directory trait (crates/ad-sync/src/      *)
(* client.rs); DNs are built and re-parented by crates/ad-sync/src/ou.rs; *)
(* the persisted per-user state is AdSyncUserState                         *)
(* (crates/core/src/models/ad_sync.rs, crates/ad-sync/src/models.rs is    *)
(* the LDAP-side attribute DTO).                                           *)
(*                                                                         *)
(* Abstractions: an account is identified by its owner; its DN is its OU  *)
(* (the RDN never changes under a move). `want` is the OU the role's      *)
(* template yields with {school} = the first org's NAME (its id when it   *)
(* has none) and {grade} = the first grade; a roster edit that changes   *)
(* either is a RosterEdit that moves `want`. The engine addresses an account  *)
(* only through the DN its sync state records, so an operation on a DN    *)
(* the state got wrong fails exactly as LDAP would (noSuchObject). Roster *)
(* edits and transient LDAP failures are bounded so runs can converge.    *)
(* One run at a time (DirectorySyncRun proves the claim guard).           *)
(* Properties: an account Chalk did not create is never modified, moved,  *)
(* disabled or removed from a group; the sync state always names the      *)
(* account's real location; synced => enabled, disabled => disabled;      *)
(* every account Chalk made is tracked; and once the roster settles,      *)
(* every user converges (active: synced, enabled, in its OU and group;    *)
(* departed: disabled or deleted, out of the group).                      *)
(***************************************************************************)
\* @covers crates/ad-sync/src/sync.rs
\* @covers crates/ad-sync/src/client.rs
\* @covers crates/ad-sync/src/ou.rs
\* @covers crates/ad-sync/src/models.rs
\* @covers crates/core/src/models/ad_sync.rs
EXTENDS Naturals, FiniteSets, Sequences

\* ---- Conformance definitions: literal, and read by the Rust tests --------
UserStatuses       == {"pending", "synced", "error", "disabled"}
WrittenStatuses    == {"synced", "disabled"}
DeprovisionActions == {"disable", "move_to_ou", "delete"}
Steps              == {"create", "modify", "move", "enable", "disable", "delete"}
Plans ==
    [ new             |-> <<"create">>,
      not_provisioned |-> <<>>,
      unchanged       |-> <<>>,
      changed         |-> <<"modify">>,
      changed_moved   |-> <<"modify", "move">>,
      returning       |-> <<"modify", "enable">>,
      returning_moved |-> <<"modify", "move", "enable">>,
      departed_disable |-> <<"disable">>,
      departed_move   |-> <<"move", "disable">>,
      departed_delete |-> <<"delete">>,
      retired         |-> <<>> ]
\* What a fully applied plan leaves in the sync state ("none": row deleted,
\* "keep": untouched).
PlanOutcome ==
    [ new             |-> "synced",
      not_provisioned |-> "keep",
      unchanged       |-> "keep",
      changed         |-> "synced",
      changed_moved   |-> "synced",
      returning       |-> "synced",
      returning_moved |-> "synced",
      departed_disable |-> "disabled",
      departed_move   |-> "disabled",
      departed_delete |-> "none",
      retired         |-> "keep" ]

CONSTANTS Users,        \* roster users Chalk may provision
          Unmanaged,    \* accounts already in the directory that Chalk did not create
          OUs,          \* OUs the roster can map a user to
          RetiredOu,    \* the deprovision_ou of move_to_ou
          Provision,    \* options.provision_users
          MaxChanges,   \* roster edits allowed in a behaviour
          MaxFailures   \* transient LDAP failures allowed in a behaviour

Accounts == Users \cup Unmanaged
AllOUs   == OUs \cup {RetiredOu}
Account(e, on, o) == [exists |-> e, enabled |-> on, ou |-> o]
NoState == [status |-> "none", ou |-> RetiredOu]
SomeOu == CHOOSE o \in OUs : TRUE

VARIABLES active,    \* roster: user is active and enabled
          want,      \* roster: the OU the user's role/school/grade maps to
          dirty,     \* roster fields differ from the field hash in the state
          st,        \* sync state per user: [status, ou] (ou = where the state's DN points)
          dir,       \* the directory: per account [exists, enabled, ou]
          members,   \* the managed role group's members
          action,    \* options.deprovision_action
          phase,     \* "users" (per-user loop) or "groups" (manage_groups)
          todo,      \* users the current run has not visited yet
          changes,   \* roster edits left
          fails      \* transient LDAP failures left

vars == <<active, want, dirty, st, dir, members, action, phase, todo, changes, fails>>

InitDir == [a \in Accounts |->
              IF a \in Unmanaged THEN Account(TRUE, TRUE, SomeOu)
              ELSE Account(FALSE, FALSE, SomeOu)]
InitMembers == Unmanaged

TypeOK ==
    /\ active \in [Users -> BOOLEAN]
    /\ want \in [Users -> OUs]
    /\ dirty \in [Users -> BOOLEAN]
    /\ st \in [Users -> [status : {"none"} \cup WrittenStatuses, ou : AllOUs]]
    /\ WrittenStatuses \subseteq UserStatuses
    /\ dir \in [Accounts -> [exists : BOOLEAN, enabled : BOOLEAN, ou : AllOUs]]
    /\ members \subseteq Accounts
    /\ action \in DeprovisionActions
    /\ phase \in {"users", "groups"}
    /\ todo \subseteq Users
    /\ changes \in 0..MaxChanges
    /\ fails \in 0..MaxFailures

Init ==
    /\ active \in [Users -> BOOLEAN]
    /\ want \in [Users -> OUs]
    /\ dirty = [u \in Users |-> FALSE]
    /\ st = [u \in Users |-> NoState]
    /\ dir = InitDir
    /\ members = InitMembers
    /\ action \in DeprovisionActions
    /\ phase = "users"
    /\ todo = Users
    /\ changes = MaxChanges
    /\ fails = MaxFailures

\* ---- Classification (sync.rs: classify_active / classify_departed) -------
Classify(u) ==
    IF active[u] THEN
        IF st[u].status = "none" THEN (IF Provision THEN "new" ELSE "not_provisioned")
        ELSE IF st[u].status = "disabled" THEN
            (IF want[u] # st[u].ou THEN "returning_moved" ELSE "returning")
        \* The OU is compared on every run, not only when the field hash moved:
        \* a move that landed while the rest of a plan failed (a departure
        \* interrupted after its move, then the user came back) leaves the
        \* account in the wrong OU with an unchanged hash.
        ELSE IF want[u] # st[u].ou THEN "changed_moved"
        ELSE IF dirty[u] THEN "changed" ELSE "unchanged"
    ELSE IF st[u].status = "disabled" THEN "retired"
    ELSE IF action = "delete" THEN "departed_delete"
    ELSE IF action = "move_to_ou" /\ st[u].ou # RetiredOu THEN "departed_move"
    ELSE "departed_disable"

\* Where a move in this situation goes.
Target(u) == IF active[u] THEN want[u] ELSE RetiredOu

\* ---- One directory step on the per-user record --------------------------
\* rec = [acct |-> dir[u], state |-> st[u], grp |-> u \in members]
\* The engine reaches the account only through the state's DN (rec.state.ou).
Reachable(rec) == rec.acct.exists /\ rec.acct.ou = rec.state.ou

Possible(s, rec, tgt) ==
    CASE s = "create" -> ~rec.acct.exists
      [] s = "move"   -> Reachable(rec) /\ tgt # rec.acct.ou
      [] OTHER        -> Reachable(rec)

\* A successful move is persisted at once (state DN follows the account);
\* everything else is persisted when the whole plan has succeeded.
Apply(s, rec, tgt) ==
    CASE s = "create"  -> [rec EXCEPT !.acct = Account(TRUE, TRUE, tgt)]
      [] s = "modify"  -> rec
      [] s = "move"    -> [rec EXCEPT !.acct.ou = tgt, !.state.ou = tgt]
      [] s = "enable"  -> [rec EXCEPT !.acct.enabled = TRUE]
      [] s = "disable" -> [rec EXCEPT !.acct.enabled = FALSE]
      [] s = "delete"  -> [rec EXCEPT !.acct.exists = FALSE, !.grp = FALSE]

RECURSIVE RunSteps(_, _, _, _)
\* Apply the first k steps of plan p.
RunSteps(p, k, rec, tgt) ==
    IF k = 0 THEN rec ELSE RunSteps(Tail(p), k - 1, Apply(Head(p), rec, tgt), tgt)

RECURSIVE AllPossible(_, _, _, _)
\* The first k steps of plan p each succeed when attempted in order.
AllPossible(p, k, rec, tgt) ==
    IF k = 0 THEN TRUE
    ELSE Possible(Head(p), rec, tgt)
         /\ AllPossible(Tail(p), k - 1, Apply(Head(p), rec, tgt), tgt)

Finalize(sit, rec) ==
    LET out == PlanOutcome[sit] IN
    IF out = "keep" THEN rec.state
    ELSE IF out = "none" THEN NoState
    ELSE [status |-> out, ou |-> rec.acct.ou]

Absent(u) == ~active[u] /\ st[u].status = "none"

\* The run visits user u: classify, then the first k steps succeed and step
\* k+1 (if any) fails, either because LDAP refuses it outright or because of
\* a transient failure.
Visit(u) ==
    /\ phase = "users"
    /\ u \in todo
    /\ todo' = todo \ {u}
    /\ IF Absent(u) THEN UNCHANGED <<st, dir, members, dirty, fails>>
       ELSE
       LET sit == Classify(u)
           p   == Plans[sit]
           tgt == Target(u)
           rec == [acct |-> dir[u], state |-> st[u], grp |-> u \in members]
       IN \E k \in 0..Len(p) :
            /\ AllPossible(p, k, rec, tgt)
            /\ LET r2 == RunSteps(p, k, rec, tgt)
                   complete == k = Len(p)
                   transient == ~complete /\ Possible(p[k + 1], r2, tgt)
               IN /\ transient => fails > 0
                  /\ fails' = IF transient THEN fails - 1 ELSE fails
                  /\ dir' = [dir EXCEPT ![u] = r2.acct]
                  /\ members' = IF r2.grp THEN members ELSE members \ {u}
                  /\ st' = [st EXCEPT ![u] = IF complete THEN Finalize(sit, r2) ELSE r2.state]
                  /\ dirty' = [dirty EXCEPT ![u] =
                                 IF complete /\ PlanOutcome[sit] = "synced" THEN FALSE ELSE dirty[u]]
    /\ UNCHANGED <<active, want, action, phase, changes>>

EndUsers ==
    /\ phase = "users"
    /\ todo = {}
    /\ phase' = "groups"
    /\ UNCHANGED <<active, want, dirty, st, dir, members, action, todo, changes, fails>>

\* ---- manage_groups (run after the user loop, against the states it left) -
Desired == {u \in Users : active[u] /\ st[u].status = "synced"}
Managed == {u \in Users : st[u].status # "none"}
Adds    == Desired \ members
Removes == (members \cap Managed) \ Desired

GroupSync ==
    /\ phase = "groups"
    /\ \E applied \in SUBSET (Adds \cup Removes) :
         /\ applied # Adds \cup Removes => fails > 0
         /\ fails' = IF applied # Adds \cup Removes THEN fails - 1 ELSE fails
         /\ members' = (members \cup (applied \cap Adds)) \ (applied \cap Removes)
    /\ phase' = "users"
    /\ todo' = Users
    /\ UNCHANGED <<active, want, dirty, st, dir, action, changes>>

\* ---- The roster changes under the sync (bounded) --------------------------
RosterEdit ==
    /\ changes > 0
    /\ changes' = changes - 1
    /\ \E u \in Users :
         \/ /\ active' = [active EXCEPT ![u] = ~active[u]]
            /\ UNCHANGED <<want, dirty>>
         \/ \E o \in OUs :
              /\ o # want[u]
              /\ want' = [want EXCEPT ![u] = o]
              /\ dirty' = [dirty EXCEPT ![u] = TRUE]
              /\ UNCHANGED active
         \/ /\ dirty' = [dirty EXCEPT ![u] = TRUE]
            /\ UNCHANGED <<active, want>>
    /\ UNCHANGED <<st, dir, members, action, phase, todo, fails>>

SyncStep == (\E u \in Users : Visit(u)) \/ EndUsers \/ GroupSync

Next == SyncStep \/ RosterEdit

Spec == Init /\ [][Next]_vars /\ WF_vars(SyncStep)

\* ---- Safety ---------------------------------------------------------------
UnmanagedUntouched ==
    \A x \in Unmanaged : dir[x] = InitDir[x] /\ (x \in members <=> x \in InitMembers)

StateTracksDirectory ==
    \A u \in Users : st[u].status # "none" => dir[u].exists /\ dir[u].ou = st[u].ou

SyncedMeansEnabled == \A u \in Users : st[u].status = "synced" => dir[u].enabled

DisabledMeansDisabled == \A u \in Users : st[u].status = "disabled" => ~dir[u].enabled

NoUntrackedAccounts == \A u \in Users : dir[u].exists => st[u].status # "none"

\* ---- Liveness -------------------------------------------------------------
Converged(u) ==
    IF active[u]
    THEN /\ st[u].status = "synced" /\ ~dirty[u]
         /\ dir[u].enabled /\ dir[u].ou = want[u]
         /\ u \in members
    ELSE /\ ~dir[u].exists \/ ~dir[u].enabled
         /\ u \notin members

Convergence == <>[](\A u \in Users : Converged(u))
=============================================================================
