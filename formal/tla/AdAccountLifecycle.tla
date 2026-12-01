------------------------------ MODULE AdAccountLifecycle ------------------------------
(***************************************************************************)
(* Directory account lifecycle under the delta sync, on Active Directory  *)
(* and on OpenLDAP: create, update, OU move, deprovision (disable /        *)
(* move_to_ou / delete), re-enable of a returning user, and role-group    *)
(* membership, with LDAP operations failing part-way through a user's     *)
(* plan.                                                                   *)
(*                                                                         *)
(* Models: AdSyncEngine::execute_sync and manage_groups                    *)
(* (crates/ad-sync/src/sync.rs): check the server can lock accounts, then *)
(* classify each roster user / sync-state pair into a Situation, run that *)
(* situation's plan of directory Steps in order, persist the state; then  *)
(* reconcile group membership. The directory operations are the Directory *)
(* trait (crates/ad-sync/src/client.rs), built from the per-server schema *)
(* tables of DirectoryFlavor (crates/ad-sync/src/flavor.rs), chosen by    *)
(* `[ad_sync] directory` (DirectoryKind, crates/model/src/models/ad_sync.rs,*)
(* read by crates/model/src/config.rs); DNs are built and re-parented by   *)
(* crates/ad-sync/src/ou.rs; the persisted per-user state is              *)
(* AdSyncUserState (crates/model/src/models/ad_sync.rs; crates/ad-sync/    *)
(* src/models.rs is the LDAP-side attribute DTO).                         *)
(*                                                                         *)
(* The flavour is fixed for a behaviour and TLC explores both. They       *)
(* differ in exactly these places, each read from the tables below: the   *)
(* lock attribute and its values (AD userAccountControl 512/514; OpenLDAP  *)
(* ppolicy's pwdAccountLockedTime, absent / 000001010000Z); whether a run *)
(* must first prove the server can enforce that lock (OpenLDAP: without   *)
(* the ppolicy module the attribute is refused, and without a policy with *)
(* pwdLockout it is stored but not enforced; a run on such a server fails *)
(* before changing anything); and the group object class (AD's            *)
(* `group` may be empty; groupOfNames must have a member, so it is        *)
(* created with its first member and its last member is never removed).  *)
(*                                                                         *)
(* Abstractions: an account is identified by its owner; its DN is its OU  *)
(* (the RDN never changes under a move). Group membership is by account:  *)
(* AD's `member` is a linked attribute, and on OpenLDAP the refint        *)
(* overlay (docs/ad-sync.md requires it) rewrites or removes a member DN  *)
(* on a move or delete, leaving its olcRefintNothing placeholder when it  *)
(* removes a groupOfNames' last member. `want` is the OU the role's       *)
(* template yields with {school} = the first org's NAME (its id when it   *)
(* has none) and {grade} = the first grade; a roster edit that changes   *)
(* either is a RosterEdit that moves `want`. The engine addresses an      *)
(* account only through the DN its sync state records, so an operation on *)
(* a DN the state got wrong fails exactly as LDAP would (noSuchObject).   *)
(* Roster edits and transient LDAP failures are bounded so runs can       *)
(* converge. One run at a time (DirectorySyncRun proves the claim guard). *)
(* Properties, for both flavours: an account Chalk did not create is      *)
(* never modified, moved, locked or removed from a group; the sync state  *)
(* always names the account's real location; synced => unlocked,         *)
(* disabled => locked with the flavour's own lock value; every account    *)
(* Chalk made is tracked; a groupOfNames is never emptied; a server that  *)
(* would reject the lock attribute is left untouched; and once the roster *)
(* settles on a server that can lock, every user converges (active:       *)
(* synced, unlocked, in its OU and group; departed: locked or deleted,    *)
(* out of the group unless it is a groupOfNames' last member).            *)
(***************************************************************************)
\* @covers crates/ad-sync/src/sync.rs
\* @covers crates/ad-sync/src/client.rs
\* @covers crates/ad-sync/src/flavor.rs
\* @covers crates/ad-sync/src/ou.rs
\* @covers crates/ad-sync/src/models.rs
\* @covers crates/model/src/models/ad_sync.rs
\* @covers crates/model/src/config.rs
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

\* ---- The directory flavours (`[ad_sync] directory`) and their schema -----
\* DirectoryFlavor's tables, one field per flavour. An empty string is an
\* absent attribute. The actions below read LockAttr, LockedValue,
\* UnlockedValue, VerifiesLockSchema and GroupClasses (through
\* GroupNeedsMember); the class, password and member attribute names are
\* schema facts the Rust conformance test pins to the same tables.
Directories   == {"active_directory", "openldap"}
UserClasses   == [active_directory |-> <<"top", "person", "organizationalPerson", "user">>,
                  openldap         |-> <<"top", "person", "organizationalPerson", "inetOrgPerson">>]
PasswordAttr  == [active_directory |-> "unicodePwd", openldap |-> "userPassword"]
LockAttr      == [active_directory |-> "userAccountControl", openldap |-> "pwdAccountLockedTime"]
LockedValue   == [active_directory |-> "514", openldap |-> "000001010000Z"]
UnlockedValue == [active_directory |-> "512", openldap |-> ""]
\* A live run first checks the server can enforce the lock: AD's is built
\* in; OpenLDAP's needs the ppolicy module and a policy with pwdLockout.
VerifiesLockSchema == [active_directory |-> FALSE, openldap |-> TRUE]
GroupClasses  == [active_directory |-> <<"top", "group">>, openldap |-> <<"top", "groupOfNames">>]
MemberAttr    == [active_directory |-> "member", openldap |-> "member"]
\* Object classes whose schema makes `member` mandatory (RFC 4519).
ClassesRequiringMember == {"groupOfNames"}

CONSTANTS Users,        \* roster users Chalk may provision
          Unmanaged,    \* accounts already in the directory that Chalk did not create
          OUs,          \* OUs the roster can map a user to
          RetiredOu,    \* the deprovision_ou of move_to_ou
          Provision,    \* options.provision_users
          RefintNothing, \* OpenLDAP refint's placeholder member (olcRefintNothing)
          MaxChanges,   \* roster edits allowed in a behaviour
          MaxFailures   \* transient LDAP failures allowed in a behaviour

Accounts == Users \cup Unmanaged
AllOUs   == OUs \cup {RetiredOu}
NoState == [status |-> "none", ou |-> RetiredOu]
SomeOu == CHOOSE o \in OUs : TRUE

VARIABLES kind,      \* `[ad_sync] directory`: fixed for the behaviour
          lockSchema, \* the server can enforce the lock (OpenLDAP: the lock attribute in
                     \* its schema, the ppolicy module running, a pwdLockout policy): fixed
          seeded,    \* the managed group existed before Chalk, holding the unmanaged accounts: fixed
          active,    \* roster: user is active and enabled
          want,      \* roster: the OU the user's role/school/grade maps to
          dirty,     \* roster fields differ from the field hash in the state
          st,        \* sync state per user: [status, ou] (ou = where the state's DN points)
          dir,       \* the directory: per account [exists, attrs (the lock attribute), ou]
          gexists,   \* the managed role group exists
          members,   \* the managed role group's members
          action,    \* options.deprovision_action
          phase,     \* "start" (the schema check), "users" (per-user loop), "groups" (manage_groups)
          todo,      \* users the current run has not visited yet
          changes,   \* roster edits left
          fails      \* transient LDAP failures left

vars == <<kind, lockSchema, seeded, active, want, dirty, st, dir, gexists, members,
          action, phase, todo, changes, fails>>

\* An account as the flavour stores it: its lock attribute holds v.
Account(e, v, o) == [exists |-> e, attrs |-> [a \in {LockAttr[kind]} |-> v], ou |-> o]
Locked(acct) == acct.attrs[LockAttr[kind]] = LockedValue[kind]
GroupNeedsMember ==
    \E i \in 1..Len(GroupClasses[kind]) : GroupClasses[kind][i] \in ClassesRequiringMember
\* The engine runs only against a server that can take its lock changes.
CanLock == ~VerifiesLockSchema[kind] \/ lockSchema

InitDir == [a \in Accounts |->
              IF a \in Unmanaged THEN Account(TRUE, UnlockedValue[kind], SomeOu)
              ELSE Account(FALSE, UnlockedValue[kind], SomeOu)]
InitMembers == IF seeded THEN Unmanaged ELSE {}

TypeOK ==
    /\ kind \in Directories
    /\ lockSchema \in BOOLEAN
    /\ seeded \in BOOLEAN
    /\ active \in [Users -> BOOLEAN]
    /\ want \in [Users -> OUs]
    /\ dirty \in [Users -> BOOLEAN]
    /\ st \in [Users -> [status : {"none"} \cup WrittenStatuses, ou : AllOUs]]
    /\ WrittenStatuses \subseteq UserStatuses
    /\ dir \in [Accounts -> [exists : BOOLEAN,
                             attrs : [{LockAttr[kind]} -> {LockedValue[kind], UnlockedValue[kind]}],
                             ou : AllOUs]]
    /\ gexists \in BOOLEAN
    /\ members \subseteq Accounts \cup {RefintNothing}
    /\ action \in DeprovisionActions
    /\ phase \in {"start", "users", "groups"}
    /\ todo \subseteq Users
    /\ changes \in 0..MaxChanges
    /\ fails \in 0..MaxFailures

Init ==
    /\ kind \in Directories
    /\ lockSchema \in (IF VerifiesLockSchema[kind] THEN BOOLEAN ELSE {TRUE})
    /\ seeded \in BOOLEAN
    /\ active \in [Users -> BOOLEAN]
    /\ want \in [Users -> OUs]
    /\ dirty = [u \in Users |-> FALSE]
    /\ st = [u \in Users |-> NoState]
    /\ dir = InitDir
    /\ gexists = seeded
    /\ members = InitMembers
    /\ action \in DeprovisionActions
    /\ phase = "start"
    /\ todo = {}
    /\ changes = MaxChanges
    /\ fails = MaxFailures

Fixed == <<kind, lockSchema, seeded>>

\* ---- The schema check (sync.rs: Directory::verify_schema) ----------------
\* A live run first confirms the server can lock accounts. If it cannot,
\* the run fails before it changes anything: it used to provision accounts
\* and then fail every departure one user at a time, leaving leavers able
\* to sign in.
StartRun ==
    /\ phase = "start"
    /\ IF CanLock
       THEN /\ phase' = "users"
            /\ todo' = Users
            /\ UNCHANGED <<Fixed, active, want, dirty, st, dir, gexists, members,
                           action, changes, fails>>
       ELSE UNCHANGED vars   \* the run fails up front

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

\* The server refuses a lock change outright when its schema lacks the lock
\* attribute (undefinedAttributeType). (Stored but unenforced, the other way
\* a server cannot lock, is ruled out by the same up-front check.)
Possible(s, rec, tgt) ==
    CASE s = "create" -> ~rec.acct.exists
      [] s = "move"   -> Reachable(rec) /\ tgt # rec.acct.ou
      [] s \in {"enable", "disable"} -> Reachable(rec) /\ CanLock
      [] OTHER        -> Reachable(rec)

\* A successful move is persisted at once (state DN follows the account);
\* everything else is persisted when the whole plan has succeeded. Enable and
\* disable write the flavour's lock attribute (the "" of OpenLDAP's enable
\* is the attribute removed).
Apply(s, rec, tgt) ==
    CASE s = "create"  -> [rec EXCEPT !.acct = Account(TRUE, UnlockedValue[kind], tgt)]
      [] s = "modify"  -> rec
      [] s = "move"    -> [rec EXCEPT !.acct.ou = tgt, !.state.ou = tgt]
      [] s = "enable"  -> [rec EXCEPT !.acct.attrs[LockAttr[kind]] = UnlockedValue[kind]]
      [] s = "disable" -> [rec EXCEPT !.acct.attrs[LockAttr[kind]] = LockedValue[kind]]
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

\* The group after account a is deleted: AD drops the linked value; OpenLDAP's
\* refint drops the DN, leaving its placeholder rather than an empty group.
WithoutDeleted(m, a) ==
    IF GroupNeedsMember /\ m = {a} THEN {RefintNothing} ELSE m \ {a}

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
                  /\ members' = IF r2.grp THEN members ELSE WithoutDeleted(members, u)
                  /\ st' = [st EXCEPT ![u] = IF complete THEN Finalize(sit, r2) ELSE r2.state]
                  /\ dirty' = [dirty EXCEPT ![u] =
                                 IF complete /\ PlanOutcome[sit] = "synced" THEN FALSE ELSE dirty[u]]
    /\ UNCHANGED <<Fixed, active, want, gexists, action, phase, changes>>

EndUsers ==
    /\ phase = "users"
    /\ todo = {}
    /\ phase' = "groups"
    /\ UNCHANGED <<Fixed, active, want, dirty, st, dir, gexists, members, action, todo,
                   changes, fails>>

\* ---- manage_groups (run after the user loop, against the states it left) -
Desired == {u \in Users : active[u] /\ st[u].status = "synced"}
Managed == {u \in Users : st[u].status # "none"}
Adds    == Desired \ members
Removes == (members \cap Managed) \ Desired

\* Starting from the members `from`, the adds go in, then the removes; an
\* operation that does not go through costs the run's transient failure.
\* Where groups need a member the engine never removes the last one: that
\* member stays (and the run records it) instead of the server refusing an
\* empty groupOfNames.
Reconcile(from, adds, removes) ==
    \E okAdds \in SUBSET adds, gone \in SUBSET removes :
       LET after == from \cup okAdds
           left  == after \ gone
           kept  == IF GroupNeedsMember /\ Cardinality(left) = 1 /\ left \subseteq removes
                    THEN left ELSE {}
           short == (adds \ okAdds) \cup ((removes \ gone) \ kept)
       IN /\ GroupNeedsMember /\ after # {} => left # {}
          /\ short # {} => fails > 0
          /\ fails' = IF short # {} THEN fails - 1 ELSE fails
          /\ members' = left

GroupSync ==
    /\ phase = "groups"
    /\ \/ /\ gexists
          /\ Reconcile(members, Adds, Removes)
          /\ UNCHANGED gexists
       \/ \* Missing, and nobody to put in a group that needs a member: it
          \* waits for its first member.
          /\ ~gexists /\ GroupNeedsMember /\ Adds = {}
          /\ UNCHANGED <<gexists, members, fails>>
       \/ \* Missing: the create fails, and nothing else is tried this run.
          /\ ~gexists /\ ~(GroupNeedsMember /\ Adds = {})
          /\ fails > 0 /\ fails' = fails - 1
          /\ UNCHANGED <<gexists, members>>
       \/ \* Missing: created (AD: empty; groupOfNames: with its first member).
          /\ ~gexists /\ ~(GroupNeedsMember /\ Adds = {})
          /\ gexists' = TRUE
          /\ IF GroupNeedsMember
             THEN \E first \in Adds : Reconcile({first}, Adds \ {first}, Removes)
             ELSE Reconcile({}, Adds, Removes)
    /\ phase' = "start"
    /\ UNCHANGED <<Fixed, active, want, dirty, st, dir, action, todo, changes>>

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
    /\ UNCHANGED <<Fixed, st, dir, gexists, members, action, phase, todo, fails>>

SyncStep == StartRun \/ (\E u \in Users : Visit(u)) \/ EndUsers \/ GroupSync

Next == SyncStep \/ RosterEdit

Spec == Init /\ [][Next]_vars /\ WF_vars(SyncStep)

\* ---- Safety ---------------------------------------------------------------
UnmanagedUntouched ==
    \A x \in Unmanaged : dir[x] = InitDir[x] /\ (x \in members <=> x \in InitMembers)

StateTracksDirectory ==
    \A u \in Users : st[u].status # "none" => dir[u].exists /\ dir[u].ou = st[u].ou

SyncedMeansEnabled == \A u \in Users : st[u].status = "synced" => ~Locked(dir[u])

\* Per flavour: a disabled state means the account holds that flavour's lock
\* value (userAccountControl 514; pwdAccountLockedTime 000001010000Z).
DisabledMeansLocked == \A u \in Users : st[u].status = "disabled" => Locked(dir[u])

NoUntrackedAccounts == \A u \in Users : dir[u].exists => st[u].status # "none"

\* A groupOfNames is never left without a member.
GroupsNeverEmptied == GroupNeedsMember /\ gexists => members # {}

\* A server that would reject the lock attribute is never changed at all.
NothingWithoutLockSchema ==
    ~CanLock => /\ st = [u \in Users |-> NoState]
                /\ dir = InitDir
                /\ gexists = seeded
                /\ members = InitMembers

\* ---- Liveness -------------------------------------------------------------
Converged(u) ==
    IF active[u]
    THEN /\ st[u].status = "synced" /\ ~dirty[u]
         /\ ~Locked(dir[u]) /\ dir[u].ou = want[u]
         /\ u \in members
    ELSE /\ ~dir[u].exists \/ Locked(dir[u])
         \* A groupOfNames keeps a departed account when it is the last one.
         /\ u \notin members \/ (GroupNeedsMember /\ members = {u})

Convergence == CanLock => <>[](\A u \in Users : Converged(u))
=============================================================================
