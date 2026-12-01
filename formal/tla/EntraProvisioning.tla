------------------------------ MODULE EntraProvisioning ------------------------------
(***************************************************************************)
(* Entra ID (Graph) account provisioning under the delta sync: adopt or   *)
(* create, update, disable on departure, re-enable on return, with Graph  *)
(* calls failing part-way (including a create that lands but whose        *)
(* response is lost).                                                      *)
(*                                                                         *)
(* Models: EntraSyncEngine::execute (crates/ad-sync/src/entra.rs):         *)
(* classify each roster user / state pair (entra_situation), run the      *)
(* situation's Graph calls, persist EntraUserState                         *)
(* (crates/model/src/models/entra.rs). The CLI front end is                 *)
(* crates/cli/src/commands/entra_sync.rs.                                  *)
(*                                                                         *)
(* Abstractions: Graph enforces one account per UPN, so an account is     *)
(* identified by its roster user; the state's object id is either known   *)
(* (it names that account) or empty. Accounts made by hand before Chalk   *)
(* are adopted by UPN, by design. One run at a time (DirectorySyncRun).   *)
(* Roster edits and transient Graph failures are bounded.                 *)
(* Properties: no Graph request is ever addressed to an empty object id;  *)
(* a known object id names an existing account; synced => enabled,       *)
(* disabled => not enabled; a create never collides with an existing      *)
(* account; once the roster settles every user converges.                 *)
(***************************************************************************)
\* @covers crates/ad-sync/src/entra.rs
\* @covers crates/model/src/models/entra.rs
\* @covers crates/cli/src/commands/entra_sync.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
UserStatuses == {"pending", "synced", "error", "disabled"}
Situations   == {"provision", "skip", "update", "reenable", "disable", "disable_unknown", "retired"}
\* The Graph calls each situation makes, in order.
Calls ==
    [ provision       |-> <<"lookup", "adopt_or_create">>,
      skip            |-> <<>>,
      update          |-> <<"patch">>,
      reenable        |-> <<"patch_enable">>,
      disable         |-> <<"patch_disable">>,
      disable_unknown |-> <<"lookup", "patch_disable">>,
      retired         |-> <<>> ]
\* The status a failed situation leaves behind: a failed re-enable stays
\* "disabled" so the next run re-enables again instead of patching names
\* onto an account that is still switched off.
StatusOnError ==
    [ provision |-> "error", update |-> "error", reenable |-> "disabled",
      disable |-> "keep", disable_unknown |-> "keep",
      skip |-> "keep", retired |-> "keep" ]

CONSTANTS Users,        \* roster users
          Preexisting,  \* users whose UPN already has a hand-made account
          MaxChanges,   \* roster edits allowed in a behaviour
          MaxFailures   \* transient Graph failures allowed in a behaviour

States == {"none"} \cup UserStatuses

VARIABLES active, dirty, status, oid, acct, enabled, todo, badRequest, changes, fails
vars == <<active, dirty, status, oid, acct, enabled, todo, badRequest, changes, fails>>

TypeOK ==
    /\ active \in [Users -> BOOLEAN]
    /\ dirty \in [Users -> BOOLEAN]
    /\ status \in [Users -> States]
    /\ oid \in [Users -> BOOLEAN]       \* the state's object id is known (non-empty)
    /\ acct \in [Users -> BOOLEAN]      \* Graph has an account at the user's UPN
    /\ enabled \in [Users -> BOOLEAN]   \* that account's accountEnabled
    /\ todo \subseteq Users
    /\ badRequest \in BOOLEAN
    /\ changes \in 0..MaxChanges
    /\ fails \in 0..MaxFailures

Init ==
    /\ active \in [Users -> BOOLEAN]
    /\ dirty = [u \in Users |-> FALSE]
    /\ status = [u \in Users |-> "none"]
    /\ oid = [u \in Users |-> FALSE]
    /\ acct = [u \in Users |-> u \in Preexisting]
    /\ enabled = [u \in Users |-> u \in Preexisting]
    /\ todo = Users
    /\ badRequest = FALSE
    /\ changes = MaxChanges
    /\ fails = MaxFailures

\* entra_situation in entra.rs.
Situation(u) ==
    IF active[u] THEN
        IF status[u] = "none" \/ ~oid[u] THEN "provision"
        ELSE IF status[u] = "disabled" THEN "reenable"
        ELSE IF status[u] = "synced" /\ ~dirty[u] THEN "skip"
        ELSE "update"
    ELSE IF status[u] \in {"none", "disabled"} THEN "retired"
    ELSE IF oid[u] THEN "disable"
    ELSE "disable_unknown"

Fail(u, sit) ==
    /\ fails > 0
    /\ fails' = fails - 1
    /\ status' = IF StatusOnError[sit] = "keep" THEN status
                 ELSE [status EXCEPT ![u] = StatusOnError[sit]]
    /\ dirty' = IF StatusOnError[sit] = "keep" THEN dirty ELSE [dirty EXCEPT ![u] = TRUE]

Done(u, st) ==
    /\ status' = [status EXCEPT ![u] = st]
    /\ dirty' = [dirty EXCEPT ![u] = FALSE]
    /\ UNCHANGED fails

\* A request addressed to the state's object id.
Addressed(u) == badRequest' = (badRequest \/ ~oid[u])

Visit(u) ==
    /\ u \in todo
    /\ todo' = todo \ {u}
    /\ LET sit == Situation(u) IN
       CASE sit \in {"skip", "retired"} ->
              UNCHANGED <<status, dirty, oid, acct, enabled, badRequest, fails>>
         [] sit = "provision" ->
              \/ \* the lookup fails: the state records the error, no id learnt
                 /\ Fail(u, sit) /\ UNCHANGED <<oid, acct, enabled, badRequest>>
              \/ \* found: adopt (PATCH names); the id is learnt either way
                 /\ acct[u]
                 /\ oid' = [oid EXCEPT ![u] = TRUE]
                 /\ \/ Done(u, "synced")
                    \/ Fail(u, sit)
                 /\ UNCHANGED <<acct, enabled, badRequest>>
              \/ \* not found: create
                 /\ ~acct[u]
                 /\ \/ /\ Done(u, "synced")
                       /\ oid' = [oid EXCEPT ![u] = TRUE]
                       /\ acct' = [acct EXCEPT ![u] = TRUE]
                       /\ enabled' = [enabled EXCEPT ![u] = TRUE]
                    \/ \* refused: nothing was created
                       /\ Fail(u, sit) /\ UNCHANGED <<oid, acct, enabled>>
                    \/ \* created, but the response was lost
                       /\ Fail(u, sit) /\ UNCHANGED oid
                       /\ acct' = [acct EXCEPT ![u] = TRUE]
                       /\ enabled' = [enabled EXCEPT ![u] = TRUE]
                 /\ UNCHANGED badRequest
         [] sit = "update" ->
              /\ Addressed(u)
              /\ \/ Done(u, "synced")
                 \/ Fail(u, sit)
              /\ UNCHANGED <<oid, acct, enabled>>
         [] sit = "reenable" ->
              /\ Addressed(u)
              /\ \/ /\ Done(u, "synced")
                    /\ enabled' = [enabled EXCEPT ![u] = TRUE]
                 \/ /\ Fail(u, sit) /\ UNCHANGED enabled
              /\ UNCHANGED <<oid, acct>>
         [] sit = "disable" ->
              /\ Addressed(u)
              /\ \/ /\ Done(u, "disabled")
                    /\ enabled' = [enabled EXCEPT ![u] = FALSE]
                 \/ /\ Fail(u, sit) /\ UNCHANGED enabled
              /\ UNCHANGED <<oid, acct>>
         [] sit = "disable_unknown" ->
              \* look the UPN up first; only a found account is patched
              /\ \/ /\ acct[u]
                    /\ Done(u, "disabled")
                    /\ oid' = [oid EXCEPT ![u] = TRUE]
                    /\ enabled' = [enabled EXCEPT ![u] = FALSE]
                 \/ /\ ~acct[u]
                    /\ Done(u, "disabled")
                    /\ UNCHANGED <<oid, enabled>>
                 \/ /\ Fail(u, sit) /\ UNCHANGED <<oid, enabled>>
              /\ UNCHANGED <<acct, badRequest>>
    /\ UNCHANGED <<active, changes>>

NewRun ==
    /\ todo = {}
    /\ todo' = Users
    /\ UNCHANGED <<active, dirty, status, oid, acct, enabled, badRequest, changes, fails>>

RosterEdit ==
    /\ changes > 0
    /\ changes' = changes - 1
    /\ \E u \in Users :
         \/ /\ active' = [active EXCEPT ![u] = ~active[u]] /\ UNCHANGED dirty
         \/ /\ dirty' = [dirty EXCEPT ![u] = TRUE] /\ UNCHANGED active
    /\ UNCHANGED <<status, oid, acct, enabled, todo, badRequest, fails>>

SyncStep == (\E u \in Users : Visit(u)) \/ NewRun
Next == SyncStep \/ RosterEdit
Spec == Init /\ [][Next]_vars /\ WF_vars(SyncStep)

\* ---- Safety ---------------------------------------------------------------
NoRequestToEmptyObjectId == ~badRequest
KnownIdNamesAnAccount   == \A u \in Users : oid[u] => acct[u]
SyncedMeansEnabled      == \A u \in Users : status[u] = "synced" => oid[u] /\ enabled[u]
DisabledMeansOff        == \A u \in Users : status[u] = "disabled" => ~enabled[u]
\* Chalk never switches off an account it has not provisioned or adopted.
UnadoptedUntouched      == \A u \in Preexisting : status[u] = "none" => enabled[u]

\* ---- Liveness -------------------------------------------------------------
Converged(u) ==
    IF active[u] THEN status[u] = "synced" /\ ~dirty[u] /\ enabled[u]
    \* A departed user Chalk never provisioned or adopted is not Chalk's to
    \* touch: a hand-made account at their UPN stays as its owner left it.
    ELSE status[u] = "none" \/ ~acct[u] \/ ~enabled[u]

Convergence == <>[](\A u \in Users : Converged(u))
=============================================================================
