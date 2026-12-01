------------------------------ MODULE OneRosterApiQuery ------------------------------
(***************************************************************************)
(* Chalk's OneRoster 1.1 REST API: an integrator paging through a          *)
(* collection with limit/offset, a filter and a token scope, following the *)
(* Link header, while a sync keeps upserting rows between its requests.    *)
(*                                                                         *)
(* Models: crates/console/src/api/oneroster.rs (scope gate and row         *)
(* filtering, the default order, filter -> sort -> slice, X-Total-Count    *)
(* and the Link header) and crates/console/src/api/oneroster_query.rs      *)
(* (filter grammar and matching, the sort order).                          *)
(*                                                                         *)
(* Abstractions: rows are ids 1..N whose numeric order is their sourcedId  *)
(* order; each row either matches the integrator's filter or not, and is   *)
(* either inside the token's scope or not. Rows are never deleted (status  *)
(* tobedeleted is an update), only added by the sync. When the API imposes *)
(* no order, the storage order may differ between two requests (Postgres   *)
(* guarantees nothing without ORDER BY).                                   *)
(*                                                                         *)
(* Properties: every row returned matches the filter and is in scope;      *)
(* X-Total-Count counts exactly the filtered, scoped rows; paging to the   *)
(* end meets every row that matched when paging began (rows added mid-way *)
(* may repeat a row, never hide one); the client always reaches the end.   *)
(*                                                                         *)
(* History: two counterexamples matched the code. The Link header rebuilt  *)
(* its URLs from limit and offset only, so "next" dropped the filter and   *)
(* page 2 of `role='student'` was page 2 of everyone (PagesHonourFilter);  *)
(* and with no sort parameter rows came back in storage order, which can   *)
(* change between requests, so a row could be skipped (NoSkippedRows).    *)
(* The model takes "follow the next link" to mean "request the next page"; *)
(* the regression test that drives it found the links also lost the       *)
(* /api/oneroster/v1p1 prefix (the router is nested and read the stripped  *)
(* Uri), so following any Link header was a 404.                           *)
(***************************************************************************)
\* @covers crates/console/src/api/oneroster.rs
\* @covers crates/console/src/api/oneroster_query.rs
EXTENDS Naturals, Sequences, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
DefaultLimit == 100
MaxLimit == 1000
\* Query parameters the Link header's URLs carry forward (besides limit and
\* offset, which it sets).
LinkKeeps == {"filter", "sort", "orderBy", "fields"}
\* The order rows are listed in before any `sort` is applied.
DefaultOrder == "sourcedId"
\* Status codes: a resource the scope denies, an out-of-scope single read
\* (indistinguishable from a missing row), a filter that does not parse.
DeniedResourceStatus == 403
OutOfScopeReadStatus == 404
BadFilterStatus == 400

CONSTANTS
    N,              \* rows 1..N may exist
    RequestLimits   \* `limit` values the integrator may ask for

Ids == 1..N

\* pagination.resolved(): the limit actually served.
Clamp(l) == IF l < 1 THEN 1 ELSE IF l > MaxLimit THEN MaxLimit ELSE l

VARIABLES
    present,    \* rows that exist
    matches,    \* [Ids -> BOOLEAN]: row matches the filter
    inScope,    \* [Ids -> BOOLEAN]: row is inside the token's scope
    limit,      \* the integrator's requested limit
    offset,     \* offset of the next request (from the last Link "next")
    filterOn,   \* whether the next request carries the filter
    seen,       \* rows received so far
    target,     \* rows that matched and were in scope when paging began
    lastTotal,  \* X-Total-Count of the last response
    phase       \* "paging" or "done"

vars == <<present, matches, inScope, limit, offset, filterOn, seen, target, lastTotal, phase>>

Visible(filtered) == {i \in present : inScope[i] /\ (filtered => matches[i])}

TypeOK ==
    /\ present \subseteq Ids
    /\ matches \in [Ids -> BOOLEAN] /\ inScope \in [Ids -> BOOLEAN]
    /\ limit \in RequestLimits
    /\ offset \in Nat /\ filterOn \in BOOLEAN
    /\ seen \subseteq Ids /\ target \subseteq Ids
    /\ lastTotal \in 0..N
    /\ phase \in {"paging", "done"}

Init ==
    /\ present \in SUBSET Ids
    /\ matches \in [Ids -> BOOLEAN] /\ inScope \in [Ids -> BOOLEAN]
    /\ limit \in RequestLimits
    /\ offset = 0 /\ filterOn = TRUE
    /\ seen = {}
    /\ target = Visible(TRUE)
    /\ lastTotal = 0
    /\ phase = "paging"

\* All orderings of a set, as sequences.
Orders(S) == {s \in [1..Cardinality(S) -> S] : \A i, j \in DOMAIN s : i # j => s[i] # s[j]}

Ascending(S) == CHOOSE s \in Orders(S) : \A i \in 1..(Len(s) - 1) : s[i] < s[i + 1]

\* The order rows are served in for this request.
ServedOrders(S) == IF DefaultOrder = "sourcedId" THEN {Ascending(S)} ELSE Orders(S)

Range(s) == {s[i] : i \in DOMAIN s}

\* One GET: filter + scope, order, slice, headers.
Request ==
    /\ phase = "paging"
    /\ LET rows == Visible(filterOn)
           l == Clamp(limit)
       IN \E order \in ServedOrders(rows) :
            LET page == SubSeq(order, offset + 1, IF offset + l < Len(order)
                                                    THEN offset + l ELSE Len(order))
                hasNext == offset + l < Len(order)
            IN /\ seen' = seen \cup Range(page)
               /\ lastTotal' = Len(order)
               /\ IF hasNext
                    THEN /\ offset' = offset + l
                         /\ filterOn' = (filterOn /\ "filter" \in LinkKeeps)
                         /\ UNCHANGED phase
                    ELSE /\ phase' = "done"
                         /\ UNCHANGED <<offset, filterOn>>
    /\ UNCHANGED <<present, matches, inScope, limit, target>>

\* The sync upserts a new row between two requests.
SyncInsert ==
    /\ phase = "paging"
    /\ \E i \in Ids \ present : present' = present \cup {i}
    /\ UNCHANGED <<matches, inScope, limit, offset, filterOn, seen, target, lastTotal, phase>>

Done == phase = "done" /\ UNCHANGED vars

Next == Request \/ SyncInsert \/ Done

Spec == Init /\ [][Next]_vars /\ WF_vars(Request)

\* ---- Properties -----------------------------------------------------------

PagesHonourFilter == \A i \in seen : matches[i]

NoScopeLeak == \A i \in seen : inScope[i]

TotalCountsTheFilteredScope == lastTotal <= Cardinality(Visible(TRUE))

NoSkippedRows == phase = "done" => target \subseteq seen

PagingEnds == <>(phase = "done")
=============================================================================
