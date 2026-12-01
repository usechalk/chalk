------------------------------ MODULE AssetCsvImportPlan ------------------------------
(***************************************************************************)
(* Planning a device CSV import as a change set (plan_csv_import).         *)
(*                                                                         *)
(* Models: crates/services/src/csv_import.rs: rows are matched serial first, *)
(* then asset tag; a key seen earlier in the file, a tag on several        *)
(* devices, or a device another row already claimed is rejected; a row     *)
(* matching nothing creates one item, a matched row one item per changed   *)
(* field (none: unchanged); the plan never carries more than PlanCap       *)
(* items and says when it stopped short.                                   *)
(*                                                                         *)
(* Abstractions: devices d1, d2 with fixed serials and tags (tag "t2" is   *)
(* on both); each row names a serial, a tag, or nothing, and changes 0..   *)
(* MaxFieldsPerRow fields of the device it matches. PlanCap stands for     *)
(* MAX_PLAN_ITEMS (5000) at a size TLC can reach. A registrar may enrol a  *)
(* device with serial "s3" while the planner runs (the planner reads the   *)
(* inventory row by row, not as a snapshot).                               *)
(*                                                                         *)
(* Properties: the plan never exceeds PlanCap items; no device is the      *)
(* target of two rows; an ambiguous tag never updates anything; every row  *)
(* before the stopping point has exactly one outcome; planning ends.       *)
(*                                                                         *)
(* History: before the fix TLC found ItemsWithinCap violated (the cap was  *)
(* checked before a row, and one row can add a dozen field items: a plan   *)
(* of MAX_PLAN_ITEMS + 12, beyond what the preview's destructive count     *)
(* reads) and OneRowPerDevice violated (row 1 by serial and row 2 by tag   *)
(* both resolved to d1, so the commit outcome depended on row order).      *)
(* Keys compare exactly (k \in seenKeys), as the repository lookups behind *)
(* Matches and the serial unique index do; the code once case-folded its   *)
(* seen-set, refusing a row whose key named a different device.            *)
(***************************************************************************)
\* @covers crates/services/src/csv_import.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
MatchKeyOrder == <<"serial_number", "asset_tag">>
RowOutcomes == {"created", "updated", "unchanged", "rejected"}
\* Fields one row can change on a matched device (one item each).
MaxFieldsPerRow == 13

CONSTANTS Rows, PlanCap, MaxChanges

ASSUME MaxChanges <= MaxFieldsPerRow

Devices == {"d1", "d2"}
SerialOf == [d1 |-> "s1", d2 |-> "s2"]
TagsOf == [d1 |-> {"t1", "t2"}, d2 |-> {"t2"}]
Serials == {"s1", "s2", "s3"}
Tags == {"t1", "t2"}
Keys == {<<"serial_number", s>> : s \in Serials} \cup {<<"asset_tag", t>> : t \in Tags}
          \cup {<<"none", "">>}

VARIABLES
    rowKey,     \* [Rows -> Keys]: the match key each row yields
    changes,    \* [Rows -> 0..MaxChanges]: fields it would change if matched
    enrolled,   \* whether the registrar has enrolled the "s3" device
    pos,        \* next row to plan
    items,      \* items in the plan so far
    seenKeys, claimed, updates, outcome, truncated, done

vars == <<rowKey, changes, enrolled, pos, items, seenKeys, claimed, updates,
          outcome, truncated, done>>

NumRows == Cardinality(Rows)

\* Devices a key matches, as the repository answers right now.
Matches(k) ==
    IF k[1] = "serial_number"
      THEN {d \in Devices : SerialOf[d] = k[2]}
           \cup (IF k[2] = "s3" /\ enrolled THEN {"d3"} ELSE {})
      ELSE IF k[1] = "asset_tag" THEN {d \in Devices : k[2] \in TagsOf[d]}
      ELSE {}

TypeOK ==
    /\ rowKey \in [Rows -> Keys] /\ changes \in [Rows -> 0..MaxChanges]
    /\ enrolled \in BOOLEAN
    /\ pos \in 1..(NumRows + 1) /\ items \in Nat
    /\ seenKeys \subseteq Keys /\ claimed \subseteq Devices \cup {"d3"}
    /\ updates \in [Devices \cup {"d3"} -> 0..NumRows]
    /\ outcome \in [Rows -> RowOutcomes \cup {"none"}]
    /\ truncated \in BOOLEAN /\ done \in BOOLEAN

Init ==
    /\ rowKey \in [Rows -> Keys] /\ changes \in [Rows -> 0..MaxChanges]
    /\ enrolled = FALSE
    /\ pos = 1 /\ items = 0
    /\ seenKeys = {} /\ claimed = {}
    /\ updates = [d \in Devices \cup {"d3"} |-> 0]
    /\ outcome = [r \in Rows |-> "none"]
    /\ truncated = FALSE /\ done = FALSE

Settle(r, o) == outcome' = [outcome EXCEPT ![r] = o]

\* The row would add `need` items; stop short instead of overshooting.
Add(r, need, o, dev) ==
    IF items + need > PlanCap
      THEN /\ truncated' = TRUE /\ done' = TRUE
           /\ UNCHANGED <<items, outcome, claimed, updates, pos>>
      ELSE /\ items' = items + need
           /\ Settle(r, o)
           /\ claimed' = IF dev = "none" THEN claimed ELSE claimed \cup {dev}
           /\ updates' = IF o = "updated" THEN [updates EXCEPT ![dev] = @ + 1] ELSE updates
           /\ pos' = r + 1
           /\ done' = (r = NumRows)
           /\ UNCHANGED truncated

Reject(r) ==
    /\ Settle(r, "rejected") /\ pos' = r + 1 /\ done' = (r = NumRows)
    /\ UNCHANGED <<items, claimed, updates, truncated>>

PlanRow ==
    /\ ~done
    /\ LET r == pos
           k == rowKey[r]
           m == Matches(k)
       IN /\ seenKeys' = seenKeys \cup {k}
          /\ IF k[1] = "none" \/ k \in seenKeys THEN Reject(r)
             ELSE IF m = {} THEN Add(r, 1, "created", "none")
             ELSE IF Cardinality(m) > 1 THEN Reject(r)
             ELSE LET d == CHOOSE x \in m : TRUE
                  IN IF d \in claimed THEN Reject(r)
                     ELSE IF changes[r] = 0 THEN Add(r, 0, "unchanged", d)
                     ELSE Add(r, changes[r], "updated", d)
    /\ UNCHANGED <<rowKey, changes, enrolled>>

Enrol ==
    /\ ~done /\ ~enrolled
    /\ enrolled' = TRUE
    /\ UNCHANGED <<rowKey, changes, pos, items, seenKeys, claimed, updates,
                   outcome, truncated, done>>

Finished == done /\ UNCHANGED vars

Next == PlanRow \/ Enrol \/ Finished

Spec == Init /\ [][Next]_vars /\ WF_vars(PlanRow)

\* ---- Properties -----------------------------------------------------------

ItemsWithinCap == items <= PlanCap

OneRowPerDevice == \A d \in DOMAIN updates : updates[d] <= 1

AmbiguousTagNeverUpdates ==
    \A r \in Rows : rowKey[r] = <<"asset_tag", "t2">> => outcome[r] \in {"none", "rejected"}

EveryRowAccounted ==
    done => \A r \in Rows :
        (outcome[r] # "none") <=> (r < pos \/ (~truncated /\ r <= NumRows))

PlanningEnds == <>done
=============================================================================
