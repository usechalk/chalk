------------------------------ MODULE DeviceServiceLifecycle ------------------------------
(***************************************************************************)
(* A device's lifecycle status and the device page's desk actions: open    *)
(* and close a repair, mark lost (with the replacement fee), mark found.   *)
(*                                                                         *)
(* Models: crates/model/src/models/asset.rs (AssetStatus, DeskAction,       *)
(* AssetPatch::require_status, the status compare-and-set),                *)
(* crates/model/src/models/repair.rs (RepairRecord), crates/console/src/    *)
(* fees.rs (open_repair, close_repair, mark_lost, mark_found), and the     *)
(* repository's guarded UPDATE and atomic create_repair.                   *)
(*                                                                         *)
(* Two requests race on one device (two technicians, or one double-click). *)
(* Each is the handler's advisory read (which picks the refusal's words)   *)
(* followed by the writes. The edit form may set any status at any time:   *)
(* the desk actions' rules are about the buttons, not the form.            *)
(*                                                                         *)
(* History, each a TLC counterexample against the code as it was:          *)
(*  - mark_found wrote "active" unconditionally, and the button is on every *)
(*    device page: a retired device was put back into service              *)
(*    (DeskMovesFollowTheTable);                                           *)
(*  - mark_lost assessed the replacement fee before an unguarded status    *)
(*    write, so a double-click charged the family twice                    *)
(*    (OneLossFeePerEpisode);                                              *)
(*  - open_repair checked for an open repair and then inserted: a          *)
(*    double-click left two open repairs (AtMostOneOpenRepair);            *)
(*  - close_repair set "active" whatever the status was, resurrecting a    *)
(*    device retired while it was at the vendor.                           *)
(*                                                                         *)
(* Abstractions: one device; repairs are ids; a lost "episode" counts the  *)
(* times the device entered Lost, and fees are tagged with their episode.  *)
(***************************************************************************)
\* @covers crates/model/src/models/asset.rs
\* @covers crates/model/src/models/repair.rs
\* @covers crates/console/src/fees.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, read by the Rust test ------------
Statuses   == {"active", "repair", "storage", "retired", "deprovisioned", "lost"}
DeskActions == {"open_repair", "close_repair", "mark_lost", "mark_found"}
\* DeskAction::from_statuses
OpenRepairFrom  == {"active", "storage"}
CloseRepairFrom == {"repair"}
MarkLostFrom    == {"active", "repair", "storage", "retired", "deprovisioned"}
MarkFoundFrom   == {"lost"}
\* DeskAction::to_status
Target == [open_repair |-> "repair", close_repair |-> "active",
           mark_lost |-> "lost", mark_found |-> "active"]

CONSTANTS Techs, MaxRepairs, MaxEpisodes, EditTargets

From(a) == CASE a = "open_repair"  -> OpenRepairFrom
             [] a = "close_repair" -> CloseRepairFrom
             [] a = "mark_lost"    -> MarkLostFrom
             [] OTHER              -> MarkFoundFrom

VARIABLES
    status,     \* the device's status
    repairs,    \* repair id -> open?
    nextRepair,
    episode,    \* how many times the device has entered Lost
    fees,       \* episode -> replacement fees assessed for it
    deskMoves,  \* ghost: <<action, from, to>> for every status write a desk action made
    pc          \* tech -> in-flight request

vars == <<status, repairs, nextRepair, episode, fees, deskMoves, pc>>

Idle == [op |-> "idle"]
RepairIds == 1..(MaxRepairs + Cardinality(Techs))
\* Reads passed under the bound may still commit after it is spent.
Episodes == 0..(MaxEpisodes + Cardinality(Techs))
Requests ==
    {Idle}
    \cup [op: {"open"}, step: {"create", "cas"}, repair: RepairIds]
    \cup [op: {"close"}, step: {"close", "cas"}, repair: RepairIds]
    \cup [op: {"lost"}, step: {"cas", "fee"}, episode: Episodes]
    \cup [op: {"found"}]

OpenRepairs == {r \in DOMAIN repairs : repairs[r]}

TypeOK ==
    /\ status \in Statuses
    /\ DOMAIN repairs \subseteq RepairIds /\ repairs \in [DOMAIN repairs -> BOOLEAN]
    /\ nextRepair \in 1..(MaxRepairs + Cardinality(Techs) + 1)
    /\ episode \in Episodes
    /\ fees \in [Episodes -> Nat]
    /\ deskMoves \subseteq DeskActions \X Statuses \X Statuses
    /\ pc \in [Techs -> Requests]

Init ==
    /\ status = "active"
    /\ repairs = [r \in {} |-> FALSE]
    /\ nextRepair = 1
    /\ episode = 0
    /\ fees = [e \in Episodes |-> 0]
    /\ deskMoves = {}
    /\ pc = [t \in Techs |-> Idle]

\* The repository's guarded UPDATE: writes Target[a] only when the current
\* status is one of From(a), in the same statement. Returns whether it wrote.
CasStatus(a) ==
    IF status \in From(a)
      THEN /\ status' = Target[a]
           /\ deskMoves' = deskMoves \cup {<<a, status, Target[a]>>}
      ELSE UNCHANGED <<status, deskMoves>>

SetRepair(r, open) ==
    repairs' = [x \in DOMAIN repairs \cup {r} |-> IF x = r THEN open ELSE repairs[x]]

\* ---- open_repair ----------------------------------------------------------
ReadOpen(t) ==
    /\ pc[t] = Idle
    /\ nextRepair <= MaxRepairs
    /\ OpenRepairs = {}                  \* else "repair_open"
    /\ status \in OpenRepairFrom         \* else "wrong_status"
    /\ pc' = [pc EXCEPT ![t] = [op |-> "open", step |-> "create", repair |-> nextRepair]]
    /\ nextRepair' = nextRepair + 1      \* the handler mints the record's id here
    /\ UNCHANGED <<status, repairs, episode, fees, deskMoves>>

\* create_repair: atomic behind the asset row lock.
CreateRepair(t) ==
    LET r == pc[t] IN
    /\ r.op = "open" /\ r.step = "create"
    /\ IF OpenRepairs = {}
         THEN /\ SetRepair(r.repair, TRUE)
              /\ pc' = [pc EXCEPT ![t].step = "cas"]
         ELSE /\ UNCHANGED repairs                  \* Ok(false): "repair_open"
              /\ pc' = [pc EXCEPT ![t] = Idle]
    /\ UNCHANGED <<status, nextRepair, episode, fees, deskMoves>>

\* The status compare-and-set; if the status moved meanwhile, the record is
\* withdrawn rather than left open on a device that is not in repair.
OpenCas(t) ==
    LET r == pc[t] IN
    /\ r.op = "open" /\ r.step = "cas"
    /\ CasStatus("open_repair")
    /\ IF status \in OpenRepairFrom THEN UNCHANGED repairs
       ELSE SetRepair(r.repair, FALSE)
    /\ pc' = [pc EXCEPT ![t] = Idle]
    /\ UNCHANGED <<nextRepair, episode, fees>>

\* ---- close_repair ---------------------------------------------------------
ReadClose(t) ==
    /\ pc[t] = Idle
    /\ \E r \in OpenRepairs :
         pc' = [pc EXCEPT ![t] = [op |-> "close", step |-> "close", repair |-> r]]
    /\ UNCHANGED <<status, repairs, nextRepair, episode, fees, deskMoves>>

\* close_repair(id): "WHERE closed_at IS NULL".
CloseRecord(t) ==
    LET r == pc[t] IN
    /\ r.op = "close" /\ r.step = "close"
    /\ IF repairs[r.repair]
         THEN /\ SetRepair(r.repair, FALSE)
              /\ pc' = [pc EXCEPT ![t].step = "cas"]
         ELSE /\ UNCHANGED repairs                  \* "failed": closed by the other
              /\ pc' = [pc EXCEPT ![t] = Idle]
    /\ UNCHANGED <<status, nextRepair, episode, fees, deskMoves>>

CloseCas(t) ==
    /\ pc[t].op = "close" /\ pc[t].step = "cas"
    /\ CasStatus("close_repair")
    /\ pc' = [pc EXCEPT ![t] = Idle]
    /\ UNCHANGED <<repairs, nextRepair, episode, fees>>

\* ---- mark_lost: the status CAS first; only its winner assesses the fee ----
ReadLost(t) ==
    /\ pc[t] = Idle
    /\ episode <= MaxEpisodes
    /\ status \in MarkLostFrom           \* else "wrong_status"
    /\ pc' = [pc EXCEPT ![t] = [op |-> "lost", step |-> "cas", episode |-> 0]]
    /\ UNCHANGED <<status, repairs, nextRepair, episode, fees, deskMoves>>

LostCas(t) ==
    /\ pc[t].op = "lost" /\ pc[t].step = "cas"
    /\ CasStatus("mark_lost")
    /\ IF status \in MarkLostFrom
         THEN /\ episode' = episode + 1
              /\ pc' = [pc EXCEPT ![t] = [op |-> "lost", step |-> "fee", episode |-> episode + 1]]
         ELSE /\ UNCHANGED episode                  \* Ok(false): "wrong_status", no fee
              /\ pc' = [pc EXCEPT ![t] = Idle]
    /\ UNCHANGED <<repairs, nextRepair, fees>>

AssessLossFee(t) ==
    /\ pc[t].op = "lost" /\ pc[t].step = "fee"
    /\ fees' = [fees EXCEPT ![pc[t].episode] = @ + 1]
    /\ pc' = [pc EXCEPT ![t] = Idle]
    /\ UNCHANGED <<status, repairs, nextRepair, episode, deskMoves>>

\* ---- mark_found: Lost -> Active only -------------------------------------
ReadFound(t) ==
    /\ pc[t] = Idle
    /\ pc' = [pc EXCEPT ![t] = [op |-> "found"]]
    /\ UNCHANGED <<status, repairs, nextRepair, episode, fees, deskMoves>>

FoundCas(t) ==
    /\ pc[t].op = "found"
    /\ CasStatus("mark_found")
    /\ pc' = [pc EXCEPT ![t] = Idle]
    /\ UNCHANGED <<repairs, nextRepair, episode, fees>>

\* ---- the edit form: any status, by hand -----------------------------------
EditStatus(s) ==
    /\ status' = s
    /\ UNCHANGED <<repairs, nextRepair, episode, fees, deskMoves, pc>>

Step(t) ==
    \/ CreateRepair(t) \/ OpenCas(t) \/ CloseRecord(t) \/ CloseCas(t)
    \/ LostCas(t) \/ AssessLossFee(t) \/ FoundCas(t)

Next ==
    \/ \E t \in Techs :
         \/ ReadOpen(t) \/ ReadClose(t) \/ ReadLost(t) \/ ReadFound(t)
         \/ Step(t)
    \/ \E s \in EditTargets : EditStatus(s)

\* No fairness or liveness: every in-flight step is enabled from its own pc
\* and returns the request to Idle or to its next step unconditionally, so
\* progress holds by construction; the safety properties are the point.
Spec == Init /\ [][Next]_vars

\* ---- Properties ----------------------------------------------------------
\* Every status a desk action wrote started from one of its From statuses
\* and landed on its Target: no button resurrects a retired device.
DeskMovesFollowTheTable ==
    \A m \in deskMoves : m[2] \in From(m[1]) /\ m[3] = Target[m[1]]

AtMostOneOpenRepair == Cardinality(OpenRepairs) <= 1

\* However many times "Mark lost" is clicked, each time the device actually
\* goes missing is billed at most once.
OneLossFeePerEpisode == \A e \in DOMAIN fees : fees[e] <= 1

=============================================================================
