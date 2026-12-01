------------------------------ MODULE StockLedger ------------------------------
(***************************************************************************)
(* Quantity items: accessories and consumables, issued at the desk,        *)
(* consumed by repairs, adjusted, returned, deleted, and the low-stock     *)
(* alert.                                                                  *)
(*                                                                         *)
(* Models: crates/model/src/models/item.rs (ItemType, Item::available,      *)
(* is_low, StockLevel::crossed_low, RepairPart), crates/console/src/       *)
(* items.rs (issue, adjust, return, delete, alert_on_low_stock_crossing),  *)
(* crates/console/src/fees.rs add_repair_part, and the repository's        *)
(* create_holding / consume_for_repair / adjust_item_total / delete_item / *)
(* return_holding, each one transaction behind the item row lock.          *)
(*                                                                         *)
(* Two desks issue concurrently: each request is an advisory pre-check     *)
(* (the handler's "not_enough" words) followed by the atomic repository    *)
(* call that re-checks availability. A repair consumes parts while it is   *)
(* open; an admin adjusts the total or deletes the item; returns raise     *)
(* stock.                                                                  *)
(*                                                                         *)
(* History, each a TLC counterexample against the code as it was:          *)
(*  - issue checked availability in the handler and then inserted blindly: *)
(*    two desks pass the check together and NeverOverdrawn fails;          *)
(*  - return_holding ignored the item in the URL: a consumable's holding   *)
(*    "returned" under an accessory's URL breaks ConsumablesNeverReturn;   *)
(*  - only repair consumption sent the low-stock email, re-reading stock   *)
(*    afterwards: issues and adjustments crossed silently and racing       *)
(*    consumptions alerted twice or never (AlertedOncePerCrossing).        *)
(*                                                                         *)
(* Abstractions: quantities 1..2; one repair; stock bounded by MaxStock.   *)
(***************************************************************************)
\* @covers crates/model/src/models/item.rs
\* @covers crates/console/src/items.rs
\* @covers crates/console/src/fees.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, read by the Rust test ------------
ItemTypes  == {"accessory", "consumable"}
\* ItemType::is_returnable: an accessory comes back; a consumable's holding
\* is the permanent record of where stock went.
Returnable == {"accessory"}
\* StockLevel::crossed_low with threshold 1, over available levels 0..3:
\* the pairs <<before, after>> that send the alert.
Threshold  == 1
CrossesLow == {<<2, 1>>, <<2, 0>>, <<3, 1>>, <<3, 0>>}

CONSTANTS Desks, MaxIds, MaxStock

Items == {"charger", "stylus"}
\* The cfg-free item catalogue: one of each type.
TypeOf == [i \in Items |-> IF i = "charger" THEN "accessory" ELSE "consumable"]
Qtys == 1..2

VARIABLES
    total,      \* item -> quantity_total
    deleted,    \* item -> deleted?
    holdings,   \* set of [id, item, qty, open]
    parts,      \* set of [id, item, qty, repairWasOpen]
    repairOpen, \* the one repair: open?
    nextId,     \* id counter, and the model's budget of stock movements
    alerts,     \* item -> low-stock emails sent
    crossings,  \* item -> ghost: times available went from above to at/below the threshold
    pc          \* desk -> in-flight issue request

vars == <<total, deleted, holdings, parts, repairOpen, nextId, alerts, crossings, pc>>

Idle == [op |-> "idle"]
Ids == 1..(MaxIds + Cardinality(Desks))

RECURSIVE SumQ(_)
SumQ(S) == IF S = {} THEN 0 ELSE LET x == CHOOSE x \in S : TRUE IN x.qty + SumQ(S \ {x})

Issued(i)    == SumQ({h \in holdings : h.item = i /\ h.open})
Consumed(i)  == SumQ({p \in parts : p.item = i})
\* Item::available
Available(i) == total[i] - Issued(i) - Consumed(i)
IsLow(n)     == n <= Threshold
Crossed(before, after) == <<before, after>> \in CrossesLow

TypeOK ==
    /\ total \in [Items -> 0..MaxStock]
    /\ deleted \in [Items -> BOOLEAN]
    /\ holdings \subseteq [id: Ids, item: Items, qty: Qtys, open: BOOLEAN]
    /\ parts \subseteq [id: Ids, item: Items, qty: Qtys, repairWasOpen: BOOLEAN]
    /\ repairOpen \in BOOLEAN
    /\ nextId \in 1..(MaxIds + Cardinality(Desks) + 1)
    /\ alerts \in [Items -> Nat]
    /\ crossings \in [Items -> Nat]
    /\ pc \in [Desks -> {Idle} \cup [op: {"issue"}, item: Items, qty: Qtys]]

Init ==
    /\ total = [i \in Items |-> 2]
    /\ deleted = [i \in Items |-> FALSE]
    /\ holdings = {}
    /\ parts = {}
    /\ repairOpen = TRUE
    /\ nextId = 1
    /\ alerts = [i \in Items |-> 0]
    /\ crossings = [i \in Items |-> 0]
    /\ pc = [k \in Desks |-> Idle]

\* Every step updates the ghost from what actually happened to the shelf.
Ghost(i, before, after) ==
    crossings' = [crossings EXCEPT ![i] = @ + (IF ~IsLow(before) /\ IsLow(after) THEN 1 ELSE 0)]

\* alert_on_low_stock_crossing, fed the StockLevel the transaction read.
Alert(i, before, after) ==
    alerts' = [alerts EXCEPT ![i] = @ + (IF Crossed(before, after) THEN 1 ELSE 0)]

\* -- issue_item: the handler's advisory availability check ---------------
PreIssue(k, i, q) ==
    /\ pc[k] = Idle
    /\ ~deleted[i]
    /\ nextId <= MaxIds
    /\ q <= Available(i)                     \* else "not_enough"
    /\ pc' = [pc EXCEPT ![k] = [op |-> "issue", item |-> i, qty |-> q]]
    /\ UNCHANGED <<total, deleted, holdings, parts, repairOpen, nextId, alerts, crossings>>

\* -- create_holding: one transaction behind the item lock ----------------
CommitIssue(k) ==
    LET r == pc[k]
        i == r.item
        before == Available(i)
    IN
    /\ r.op = "issue"
    /\ pc' = [pc EXCEPT ![k] = Idle]
    /\ IF ~deleted[i] /\ r.qty <= before
         THEN /\ holdings' = holdings \cup {[id |-> nextId, item |-> i, qty |-> r.qty, open |-> TRUE]}
              /\ nextId' = nextId + 1
              /\ Alert(i, before, before - r.qty)
              /\ Ghost(i, before, before - r.qty)
         ELSE UNCHANGED <<holdings, nextId, alerts, crossings>>   \* Ok(None): "not_enough"
    /\ UNCHANGED <<total, deleted, parts, repairOpen>>

\* -- consume_for_repair: atomic; refuses on a closed repair ---------------
Consume(i, q) ==
    LET before == Available(i) IN
    /\ ~deleted[i]
    /\ nextId <= MaxIds
    /\ repairOpen
    /\ q <= before
    /\ parts' = parts \cup {[id |-> nextId, item |-> i, qty |-> q, repairWasOpen |-> repairOpen]}
    /\ nextId' = nextId + 1
    /\ Alert(i, before, before - q)
    /\ Ghost(i, before, before - q)
    /\ UNCHANGED <<total, deleted, holdings, repairOpen, pc>>

CloseRepair ==
    /\ repairOpen
    /\ repairOpen' = FALSE
    /\ UNCHANGED <<total, deleted, holdings, parts, nextId, alerts, crossings, pc>>

\* -- adjust_item_total: atomic; never below what is out ------------------
Adjust(i, t) ==
    LET before == Available(i)
        after  == t - Issued(i) - Consumed(i)
    IN
    /\ ~deleted[i]
    /\ nextId <= MaxIds                     \* adjustments spend the move budget too
    /\ t # total[i]
    /\ t >= Issued(i) + Consumed(i)
    /\ total' = [total EXCEPT ![i] = t]
    /\ nextId' = nextId + 1
    /\ Alert(i, before, after)
    /\ Ghost(i, before, after)
    /\ UNCHANGED <<deleted, holdings, parts, repairOpen, pc>>

\* -- return_item: any holding id can be posted under any item's URL ------
Return(i, h) ==
    LET before == Available(i) IN
    /\ h \in holdings
    /\ TypeOf[i] \in Returnable              \* the handler's item-type check
    /\ h.item = i /\ h.open                   \* return_holding(item_id, id)
    /\ holdings' = (holdings \ {h}) \cup {[h EXCEPT !.open = FALSE]}
    /\ Ghost(i, before, before + h.qty)
    /\ UNCHANGED <<total, deleted, parts, repairOpen, nextId, alerts, pc>>

\* -- delete_item: atomic; refused while stock is out ----------------------
Delete(i) ==
    /\ ~deleted[i]
    /\ Issued(i) = 0
    /\ deleted' = [deleted EXCEPT ![i] = TRUE]
    /\ UNCHANGED <<total, holdings, parts, repairOpen, nextId, alerts, crossings, pc>>

Next ==
    \/ \E k \in Desks, i \in Items, q \in Qtys : PreIssue(k, i, q)
    \/ \E k \in Desks : CommitIssue(k)
    \/ \E i \in Items, q \in Qtys : Consume(i, q)
    \/ CloseRepair
    \/ \E i \in Items, t \in 0..MaxStock : Adjust(i, t)
    \/ \E i \in Items, h \in holdings : Return(i, h)
    \/ \E i \in Items : Delete(i)

Spec == Init /\ [][Next]_vars /\ \A k \in Desks : WF_vars(CommitIssue(k))

\* ---- Properties ----------------------------------------------------------
NeverOverdrawn == \A i \in Items : Available(i) >= 0

ConsumablesNeverReturn ==
    \A h \in holdings : TypeOf[h.item] \notin Returnable => h.open

PartsOnlyOnOpenRepairs == \A p \in parts : p.repairWasOpen

\* A deleted item took no one's stock with it (its holdings would cascade).
NothingOutOfADeletedItem == \A i \in Items : deleted[i] => Issued(i) = 0

\* The low-stock email fires once per downward crossing of the threshold:
\* never twice for one crossing, never zero, whichever movement caused it.
AlertedOncePerCrossing == \A i \in Items : alerts[i] = crossings[i]

IssueRequestsFinish == \A k \in Desks : (pc[k] # Idle) ~> (pc[k] = Idle)

StateBound == nextId <= MaxIds + 1
=============================================================================
