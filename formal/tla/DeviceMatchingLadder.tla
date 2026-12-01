------------------------------ MODULE DeviceMatchingLadder ------------------------------
(***************************************************************************)
(* Who a device belongs to: the matching ladder, the sync engines that    *)
(* apply its verdict, and the operators who resolve and ignore devices in *)
(* the unmatched queue, all racing over the same rows.                    *)
(*                                                                         *)
(* Models: the ladder and the roster index (crates/devices/src/matching.rs:*)
(* match_device_to_user, RosterIndex, plan_assignment,                     *)
(* AUTOMATIC_MATCH_STATES); the assignment half of both engines' merges   *)
(* (crates/devices/src/sync.rs write_assignment, crates/devices/src/mdm.rs);*)
(* the queue's resolve and ignore (crates/console/src/unmatched.rs:        *)
(* RESOLVABLE_FROM, IGNORABLE_FROM); and the audit events they write,     *)
(* which the history renders (crates/console/src/history.rs).             *)
(*                                                                         *)
(* A sync run reads the whole fleet once (its snapshot) and then walks it *)
(* for minutes. For each device it plans an assignment from the snapshot  *)
(* and the ladder's verdict, and writes it with its audit event in ONE    *)
(* transaction guarded on the row still being exactly what the snapshot   *)
(* saw (apply_patch_guarded with an AssetGuard on match_state and         *)
(* assignee). The queue's actions are guarded too: resolve only over an   *)
(* undecided row, ignore only over an unmatched one.                      *)
(*                                                                         *)
(* TLC found, against the code as it was: a run's unguarded write from its *)
(* stale snapshot overwrote a human's resolve or ignore made mid-run      *)
(* (HumanDecisionIsFinal); an ignore from a stale page turned a device a  *)
(* sync had just matched into "shared" with an owner, under an audit row  *)
(* claiming it had been unmatched (OwnerMatchesState, IgnoreEventsTell-   *)
(* TheTruth); and a second tab's resolve silently replaced the first's.   *)
(* A guard on match_state alone was not enough either: two runs whose     *)
(* snapshots disagreed left a row `unmatched` with an owner (the patch    *)
(* carries only fields that differ from the snapshot), and writing both   *)
(* fields instead still wrote "assigned" history rows for assignments     *)
(* another run had already made (NoAuditWithoutAChange). Guarding on the  *)
(* assignee too is what makes the snapshot and the row the same thing.    *)
(*                                                                         *)
(* Abstractions: a device's evidence is, per rule, the set of LIVE roster *)
(* users its address resolves to (an address two users share resolves to *)
(* both; a `tobedeleted` user is not in the index at all). The roster can *)
(* change under a run (RosterChange). Rule 2's walk over recent sign-ins  *)
(* is collapsed to its first in-domain managed address.                   *)
(***************************************************************************)
\* @covers crates/devices/src/matching.rs
\* @covers crates/devices/src/sync.rs
\* @covers crates/devices/src/mdm.rs
\* @covers crates/console/src/unmatched.rs
\* @covers crates/console/src/history.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
MatchStates     == {"matched", "unmatched", "manual", "ignored"}
AutomaticStates == {"matched", "unmatched"}
HumanOwned      == {"manual", "ignored"}
ResolvableFrom  == {"matched", "unmatched"}
IgnorableFrom   == {"unmatched"}
\* The ladder's person rules, highest priority first (MatchRule::as_str).
LadderOrder     == <<"annotated_user", "recent_user">>
\* Rule names an assignment event may carry; "manual" is the queue's own.
AssignedRules   == {"annotated_user", "recent_user", "manual"}

CONSTANTS Devices, Users, Syncs, Tabs, MaxRosterChanges

None == "none"
Owners == Users \cup {None}

\* RosterIndex::lookup: exactly one live claimant, or nobody.
Resolve1(claimants) == IF Cardinality(claimants) = 1
                       THEN CHOOSE u \in claimants: TRUE ELSE None
\* match_device_to_user: the first rule in LadderOrder that resolves.
Verdict(ann, rec) == IF Resolve1(ann) # None THEN Resolve1(ann) ELSE Resolve1(rec)
RuleFired(ann, rec) == IF Resolve1(ann) # None THEN LadderOrder[1]
                       ELSE IF Resolve1(rec) # None THEN LadderOrder[2] ELSE None

VARIABLES state,      \* device -> match_state
          owner,      \* device -> assigned_user_sourced_id (None = NULL)
          ann, rec,   \* device -> live roster users rule 1 / rule 2 resolve to
          sync,       \* engine -> [walking, snap, todo]
          view,       \* tab -> devices shown in its (possibly stale) queue page
          decided,    \* device -> a human decided it through the queue
          lastEvent,  \* device -> the latest audit event written for it
          evTick,     \* device -> flips on every audit event (so repeats show)
          rosterChanges

vars == <<state, owner, ann, rec, sync, view, decided, lastEvent, evTick, rosterChanges>>

Row == [state: MatchStates, owner: Owners]
EventKinds == {"none", "imported", "assigned", "unassigned", "field_changed"}
NoEvent == [kind |-> "none", rule |-> None, claimedOld |-> None, actualOld |-> None]

TypeOK ==
    /\ state \in [Devices -> MatchStates]
    /\ owner \in [Devices -> Owners]
    /\ ann \in [Devices -> SUBSET Users]
    /\ rec \in [Devices -> SUBSET Users]
    /\ sync \in [Syncs -> [walking: BOOLEAN, snap: [Devices -> Row], todo: SUBSET Devices]]
    /\ view \in [Tabs -> SUBSET Devices]
    /\ decided \in [Devices -> BOOLEAN]
    /\ \A d \in Devices: lastEvent[d].kind \in EventKinds
    /\ evTick \in [Devices -> {0, 1}]
    /\ rosterChanges \in 0..MaxRosterChanges

\* Devices arrive from a first sync: matched to the verdict, or queued.
Init ==
    /\ ann \in [Devices -> SUBSET Users]
    /\ rec \in [Devices -> SUBSET Users]
    /\ owner = [d \in Devices |-> Verdict(ann[d], rec[d])]
    /\ state = [d \in Devices |-> IF owner[d] # None THEN "matched" ELSE "unmatched"]
    /\ sync = [s \in Syncs |-> [walking |-> FALSE,
                                snap |-> [d \in Devices |-> [state |-> "unmatched", owner |-> None]],
                                todo |-> {}]]
    /\ view = [t \in Tabs |-> {}]
    /\ decided = [d \in Devices |-> FALSE]
    /\ lastEvent = [d \in Devices |-> [NoEvent EXCEPT !.kind = "imported"]]
    /\ evTick = [d \in Devices |-> 0]
    /\ rosterChanges = MaxRosterChanges

Emit(d, e) ==
    /\ lastEvent' = [lastEvent EXCEPT ![d] = e]
    /\ evTick' = [evTick EXCEPT ![d] = 1 - @]

\* ---- plan_assignment ----------------------------------------------------
\* The row the verdict asks for. A human-owned snapshot plans nothing (see
\* `writes` below); otherwise the plan is written only when it differs from
\* the snapshot.
PlannedRow(snap, v) ==
    IF v # None THEN [state |-> "matched", owner |-> v]
    ELSE [state |-> "unmatched", owner |-> None]

\* The write lands only on the row the snapshot saw: same match_state, same
\* assignee (AssetGuard { match_states: [snapshot state], assignee }). A row a
\* human decided, or another engine re-assigned, since the snapshot is left
\* for the next run to judge afresh.
RowGuard(d, snap) == state[d] = snap.state /\ owner[d] = snap.owner

\* The patch carries only the fields that differ from the snapshot (the
\* guard makes "the snapshot" and "the row" the same thing when it lands).
PatchedState(d, snap, plan) == IF plan.state # snap.state THEN plan.state ELSE state[d]
PatchedOwner(d, snap, plan) == IF plan.owner # snap.owner THEN plan.owner ELSE owner[d]

\* ---- Sync engines -------------------------------------------------------

SyncStart(s) ==
    /\ ~sync[s].walking
    /\ sync' = [sync EXCEPT ![s] = [walking |-> TRUE,
                                    snap |-> [d \in Devices |-> [state |-> state[d], owner |-> owner[d]]],
                                    todo |-> Devices]]
    /\ UNCHANGED <<state, owner, ann, rec, view, decided, lastEvent, evTick, rosterChanges>>

SyncDevice(s, d) ==
    LET snap == sync[s].snap[d]
        v    == Verdict(ann[d], rec[d])
        plan == PlannedRow(snap, v)
        writes == snap.state \in AutomaticStates /\ plan # snap
    IN
    /\ sync[s].walking
    /\ d \in sync[s].todo
    /\ IF writes /\ RowGuard(d, snap)                \* the guard, on the CURRENT row
       THEN /\ state' = [state EXCEPT ![d] = PatchedState(d, snap, plan)]
            /\ owner' = [owner EXCEPT ![d] = PatchedOwner(d, snap, plan)]
            /\ IF plan.owner # snap.owner
               THEN Emit(d, [kind |-> IF plan.owner # None THEN "assigned" ELSE "unassigned",
                             rule |-> RuleFired(ann[d], rec[d]),
                             claimedOld |-> None, actualOld |-> None])
               ELSE UNCHANGED <<lastEvent, evTick>>
       ELSE UNCHANGED <<state, owner, lastEvent, evTick>>
    /\ sync' = [sync EXCEPT ![s].todo = @ \ {d},
                            ![s].walking = (sync[s].todo \ {d}) # {}]
    /\ UNCHANGED <<ann, rec, view, decided, rosterChanges>>

\* ---- Operators in the unmatched queue ----------------------------------

\* GET /devices/unmatched: the page shows what is unmatched right now.
LoadQueue(t) ==
    /\ view' = [view EXCEPT ![t] = {d \in Devices: state[d] = "unmatched"}]
    /\ UNCHANGED <<state, owner, ann, rec, sync, decided, lastEvent, evTick, rosterChanges>>

\* POST /devices/{id}/resolve from a row on that page.
ResolveDevice(t, d, u) ==
    /\ d \in view[t]
    /\ IF state[d] \in ResolvableFrom
       THEN /\ state' = [state EXCEPT ![d] = "manual"]
            /\ owner' = [owner EXCEPT ![d] = u]
            /\ decided' = [decided EXCEPT ![d] = TRUE]
            /\ Emit(d, [kind |-> "assigned", rule |-> "manual",
                        claimedOld |-> None, actualOld |-> None])
       ELSE UNCHANGED <<state, owner, decided, lastEvent, evTick>>
    /\ UNCHANGED <<ann, rec, sync, view, rosterChanges>>

\* POST /devices/{id}/ignore (or a ticked row of bulk-ignore).
IgnoreDevice(t, d) ==
    /\ d \in view[t]
    /\ IF state[d] \in IgnorableFrom
       THEN /\ state' = [state EXCEPT ![d] = "ignored"]
            /\ decided' = [decided EXCEPT ![d] = TRUE]
            /\ Emit(d, [kind |-> "field_changed", rule |-> None,
                        claimedOld |-> "unmatched", actualOld |-> state[d]])
            /\ UNCHANGED owner
       ELSE UNCHANGED <<state, owner, decided, lastEvent, evTick>>
    /\ UNCHANGED <<ann, rec, sync, view, rosterChanges>>

\* ---- Environment: the roster changes under a run -----------------------
RosterChange(d) ==
    /\ rosterChanges > 0
    /\ rosterChanges' = rosterChanges - 1
    /\ \E a, r \in SUBSET Users:
          /\ <<a, r>> # <<ann[d], rec[d]>>
          /\ ann' = [ann EXCEPT ![d] = a]
          /\ rec' = [rec EXCEPT ![d] = r]
    /\ UNCHANGED <<state, owner, sync, view, decided, lastEvent, evTick>>

Next ==
    \/ \E s \in Syncs: SyncStart(s) \/ \E d \in Devices: SyncDevice(s, d)
    \/ \E t \in Tabs: LoadQueue(t)
                      \/ \E d \in Devices: IgnoreDevice(t, d) \/ \E u \in Users: ResolveDevice(t, d, u)
    \/ \E d \in Devices: RosterChange(d)

Spec == Init /\ [][Next]_vars /\ \A s \in Syncs, d \in Devices: WF_vars(SyncDevice(s, d))

\* ---- Properties ---------------------------------------------------------

\* The ladder: only ever a claimant, never an ambiguous address, rule 1 first.
LadderIsSound ==
    \A a, r \in SUBSET Users:
        /\ Verdict(a, r) \in Owners
        /\ Verdict(a, r) # None => Verdict(a, r) \in a \cup r
        /\ Cardinality(a) = 1 => Verdict(a, r) \in a
        /\ (Cardinality(a) # 1 /\ Cardinality(r) # 1) => Verdict(a, r) = None

\* Owner and state agree: a matched or manual device has someone; a queued
\* or shared ("ignored") device has no one.
OwnerMatchesState ==
    \A d \in Devices:
        /\ state[d] \in {"matched", "manual"} => owner[d] # None
        /\ state[d] \in {"unmatched", "ignored"} => owner[d] = None

\* An automatic match is always to the person the ladder names for the
\* evidence the run saw, never to someone the ladder could not name.
AutomaticOwnerIsAClaimant ==
    \A d \in Devices: state[d] = "matched" /\ ~decided[d] => owner[d] \in Users

DecidedIsHumanOwned == \A d \in Devices: decided[d] => state[d] \in HumanOwned

\* The audit row an ignore writes says the device was unmatched; it was.
IgnoreEventsTellTheTruth ==
    \A d \in Devices: lastEvent[d].kind = "field_changed" =>
        lastEvent[d].claimedOld = lastEvent[d].actualOld

AssignedEventsNameARule ==
    \A d \in Devices: lastEvent[d].kind = "assigned" => lastEvent[d].rule \in AssignedRules

\* Once a human decided a device in the queue, nothing in this protocol (no
\* sync, no stale tab) changes it again.
HumanDecisionIsFinal ==
    [][\A d \in Devices: decided[d] =>
          /\ state'[d] = state[d]
          /\ owner'[d] = owner[d]]_vars

\* Every change of who owns a device is written to the history in the same
\* step, and no history row is written for a change that did not happen.
EveryOwnerChangeIsAudited ==
    [][\A d \in Devices: owner'[d] # owner[d] => evTick'[d] # evTick[d]]_vars
NoAuditWithoutAChange ==
    [][\A d \in Devices: evTick'[d] # evTick[d] =>
          <<state'[d], owner'[d]>> # <<state[d], owner[d]>>]_vars

\* Every run that starts walking finishes its walk.
SyncRunsFinish == \A s \in Syncs: sync[s].walking ~> ~sync[s].walking
=============================================================================
