------------------------------ MODULE ProcurementRecords ------------------------------
(***************************************************************************)
(* Procurement (GP-3): the managed funding-source list and purchase        *)
(* orders, matched to devices by name and by PO number.                    *)
(*                                                                         *)
(* Models: crates/model/src/models/procurement.rs (FundingSource,           *)
(* PurchaseOrder, PurchaseOrderRow) and crates/console/src/procurement.rs  *)
(* (create/delete of each, and the notices they land on), with the         *)
(* repository's single-statement guarded deletes and UNIQUE names.         *)
(*                                                                         *)
(* Two operators work the lists while the device edit form (and the CSV    *)
(* import) keep writing free-text funding_source and po_number values onto *)
(* devices. A delete is refused while any device carries the value; the    *)
(* check and the delete are one statement.                                 *)
(*                                                                         *)
(* History: the repository answers `false` both for "still in use" and     *)
(* "no such row", and the handler mapped both to "in_use" — a stale page's *)
(* second delete told the operator devices still referenced a record that  *)
(* no longer existed (NoticesTellTheTruth). The handler now tells them     *)
(* apart.                                                                  *)
(*                                                                         *)
(* Abstractions: two names, two PO numbers, one device.                    *)
(***************************************************************************)
\* @covers crates/model/src/models/procurement.rs
\* @covers crates/console/src/procurement.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, read by the Rust test ------------
\* notice_message's codes: each renders a sentence; anything else renders none.
Notices == {"created", "deleted", "in_use", "duplicate", "bad_input", "failed"}

Names == {"esser", "title1"}
PoNumbers == {"po1", "po2"}
None == "none"

CONSTANTS Operators

VARIABLES
    sources,    \* set of managed funding-source names (UNIQUE)
    pos,        \* set of PO numbers on file (UNIQUE)
    devFunding, \* the device's funding_source text, or None
    devPo,      \* the device's po_number text, or None
    orphaned,   \* ghost: a delete removed a value a device carried at that instant
    notice,     \* operator -> the notice their last request landed on
    lied        \* ghost: an operator was told "in_use" about a row that did not exist

vars == <<sources, pos, devFunding, devPo, orphaned, notice, lied>>

TypeOK ==
    /\ sources \subseteq Names
    /\ pos \subseteq PoNumbers
    /\ devFunding \in Names \cup {None}
    /\ devPo \in PoNumbers \cup {None}
    /\ orphaned \in BOOLEAN
    /\ notice \in [Operators -> Notices \cup {None}]
    /\ lied \in BOOLEAN

Init ==
    /\ sources = {}
    /\ pos = {}
    /\ devFunding = None
    /\ devPo = None
    /\ orphaned = FALSE
    /\ notice = [o \in Operators |-> None]
    /\ lied = FALSE

Say(o, n) == notice' = [notice EXCEPT ![o] = n]

CreateSource(o, n) ==
    /\ IF n \in sources
         THEN /\ Say(o, "duplicate") /\ UNCHANGED sources     \* UNIQUE refuses
         ELSE /\ sources' = sources \cup {n} /\ Say(o, "created")
    /\ UNCHANGED <<pos, devFunding, devPo, orphaned, lied>>

\* delete_funding_source: "DELETE ... WHERE NOT EXISTS (device carries it)",
\* then the handler tells "in use" from "no such row".
DeleteSource(o, n) ==
    /\ IF n \in sources /\ devFunding # n
         THEN /\ sources' = sources \ {n}
              /\ orphaned' = (orphaned \/ devFunding = n)
              /\ Say(o, "deleted")
         ELSE /\ UNCHANGED <<sources, orphaned>>
              /\ Say(o, IF n \in sources THEN "in_use" ELSE "failed")
    /\ lied' = (lied \/ (notice'[o] = "in_use" /\ n \notin sources))
    /\ UNCHANGED <<pos, devFunding, devPo>>

CreatePo(o, p) ==
    /\ IF p \in pos
         THEN /\ Say(o, "duplicate") /\ UNCHANGED pos
         ELSE /\ pos' = pos \cup {p} /\ Say(o, "created")
    /\ UNCHANGED <<sources, devFunding, devPo, orphaned, lied>>

DeletePo(o, p) ==
    /\ IF p \in pos /\ devPo # p
         THEN /\ pos' = pos \ {p}
              /\ orphaned' = (orphaned \/ devPo = p)
              /\ Say(o, "deleted")
         ELSE /\ UNCHANGED <<pos, orphaned>>
              /\ Say(o, IF p \in pos THEN "in_use" ELSE "failed")
    /\ lied' = (lied \/ (notice'[o] = "in_use" /\ p \notin pos))
    /\ UNCHANGED <<sources, devFunding, devPo>>

\* The edit form / CSV import: free text, managed or not.
EditDevice(f, p) ==
    /\ devFunding' = f
    /\ devPo' = p
    /\ UNCHANGED <<sources, pos, orphaned, notice, lied>>

\* A blank name or PO number is refused before anything is written.
BlankInput(o) ==
    /\ Say(o, "bad_input")
    /\ UNCHANGED <<sources, pos, devFunding, devPo, orphaned, lied>>

Next ==
    \/ \E o \in Operators, n \in Names : CreateSource(o, n) \/ DeleteSource(o, n)
    \/ \E o \in Operators, p \in PoNumbers : CreatePo(o, p) \/ DeletePo(o, p)
    \/ \E o \in Operators : BlankInput(o)
    \/ \E f \in Names \cup {None}, p \in PoNumbers \cup {None} : EditDevice(f, p)

Spec == Init /\ [][Next]_vars

\* ---- Properties ----------------------------------------------------------
\* A delete never removes a name or PO number a device carries at that moment.
DeletesNeverOrphan == ~orphaned
\* "Devices still reference that" is only ever said about a row that exists.
NoticesTellTheTruth == ~lied
=============================================================================
