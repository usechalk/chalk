---------------------------- MODULE ChangePlanPaging ----------------------------
(***************************************************************************)
(* The two loops that must see a whole change set through a clamped page: *)
(* the planner's selection (every asset matching the filter, up to the    *)
(* plan ceiling, and whether there were more) and the preview's           *)
(* destructive-item count (every item, so the number an operator types    *)
(* back is the number the commit handler checks).                         *)
(*                                                                         *)
(* Models: crates/services/src/change_plan.rs (select_for_plan),          *)
(* crates/console/src/preview.rs (destructive_items), against the         *)
(* repository rule that one PageRequest returns at most PageLimit rows.   *)
(*                                                                         *)
(* Abstractions: rows are counted, not named. The selection sizes are the *)
(* boundaries that matter, around one page and around the ceiling.        *)
(*                                                                         *)
(* Properties: no request asks for more than one page; the plan covers    *)
(* min(matching, ceiling) assets and says truncated exactly when more     *)
(* matched; the count covers every item; both loops terminate.            *)
(***************************************************************************)
\* @covers crates/services/src/change_plan.rs
\* @covers crates/console/src/preview.rs
EXTENDS Naturals

\* ---- Conformance definitions: literal, and read by the Rust tests --------
\* change_plan::MAX_PLAN_ITEMS: the most assets one plan may cover.
MaxPlanItems == 5000
\* page::MAX_PAGE_LIMIT: PageRequest clamps every request to this.
PageLimit == 500

CONSTANT Sizes   \* how many rows match, chosen per behaviour

Min(a, b) == IF a < b THEN a ELSE b

VARIABLES
    matching,   \* assets the filter matches
    got,        \* assets the planner has read so far
    planPc,     \* "paging" | "done"
    truncated,  \* the plan's flag
    items,      \* items in the change set the preview counts
    counted,    \* items the count loop has seen
    countPc,    \* "paging" | "done"
    maxAsk      \* ghost: the largest page size any request asked for

vars == <<matching, got, planPc, truncated, items, counted, countPc, maxAsk>>

TypeOK ==
    /\ matching \in Sizes
    /\ got \in 0..(MaxPlanItems + 1)
    /\ planPc \in {"paging", "done"}
    /\ truncated \in BOOLEAN
    /\ items \in Sizes
    /\ counted \in Nat
    /\ countPc \in {"paging", "done"}
    /\ maxAsk \in 0..PageLimit

Init ==
    /\ matching \in Sizes
    /\ got = 0
    /\ planPc = "paging"
    /\ truncated = FALSE
    /\ items \in Sizes
    /\ counted = 0
    /\ countPc = "paging"
    /\ maxAsk = 0

\* What the repository returns for one request: at most PageLimit rows,
\* starting at `offset`, out of `total`.
Rows(want, offset, total) ==
    LET asked == Min(want, PageLimit) IN
    IF total > offset THEN Min(asked, total - offset) ELSE 0

\* select_for_plan: ask for what is still needed (one past the ceiling, so
\* "more than the ceiling" is observable), a page at a time.
PlanPage ==
    LET want     == Min(MaxPlanItems + 1 - got, PageLimit)
        returned == Rows(want, got, matching)
        now      == got + returned
    IN /\ planPc = "paging"
       /\ got' = now
       /\ maxAsk' = IF want > maxAsk THEN want ELSE maxAsk
       /\ IF returned < want \/ now > MaxPlanItems
             THEN /\ planPc' = "done"
                  /\ truncated' = (now > MaxPlanItems)
             ELSE UNCHANGED <<planPc, truncated>>
       /\ UNCHANGED <<matching, items, counted, countPc>>

\* destructive_items: page through to the end, by offset against the total.
CountPage ==
    LET returned == Rows(PageLimit, counted, items)
        now      == counted + returned
    IN /\ countPc = "paging"
       /\ counted' = now
       /\ maxAsk' = IF PageLimit > maxAsk THEN PageLimit ELSE maxAsk
       /\ IF returned = 0 \/ now >= items
             THEN countPc' = "done"
             ELSE UNCHANGED countPc
       /\ UNCHANGED <<matching, got, planPc, truncated, items>>

Next == PlanPage \/ CountPage

Spec == Init /\ [][Next]_vars /\ WF_vars(PlanPage) /\ WF_vars(CountPage)

\* The plan is exactly as wide as it says it is.
Planned == Min(got, MaxPlanItems)

PlanCoversSelection ==
    planPc = "done" => /\ Planned = Min(matching, MaxPlanItems)
                       /\ truncated = (matching > MaxPlanItems)

CountCoversEveryItem == countPc = "done" => counted = items

NoRequestExceedsAPage == maxAsk <= PageLimit

\* The cfg turns TLC's deadlock check off for the finished state only.
OnlyFinishedStops == ~(planPc = "done" /\ countPc = "done") => ENABLED Next

BothLoopsFinish == <>(planPc = "done" /\ countPc = "done")
=============================================================================
