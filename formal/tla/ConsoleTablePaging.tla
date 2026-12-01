------------------------------ MODULE ConsoleTablePaging ------------------------------
(***************************************************************************)
(* The console shell's list chrome: page-size snapping, the paging         *)
(* window, the page-link strip, and the sidebar's module gating.           *)
(*                                                                         *)
(* Models: crates/console/src/table.rs (clamp_page_size, TableNav:         *)
(* total_pages, displayed_page, range_start/range_end, page_links,         *)
(* prev/next, the SQL window from page_request) and                        *)
(* crates/console/src/nav.rs (Nav: a sidebar link is drawn from the same   *)
(* flag that registers its routes).                                        *)
(*                                                                         *)
(* Concurrency: rows are added and removed while an operator pages, and a  *)
(* stale bookmark asks for any page and any page size; each render is one  *)
(* step over the state it sees.                                            *)
(*                                                                         *)
(* Abstractions: totals and page numbers are bounded integers.             *)
(*                                                                         *)
(* Properties: a requested size always snaps into PageSizes; the reported  *)
(* range never runs backwards or past the total; the link strip always     *)
(* holds the first and last page, the current one when it exists, and at   *)
(* most five pages; prev/next stay inside the result; the SQL window is    *)
(* the window the summary describes; a module's link is shown exactly      *)
(* when its routes are served.                                             *)
(***************************************************************************)
\* @covers crates/console/src/table.rs
\* @covers crates/console/src/nav.rs
EXTENDS Integers, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
PageSizes == {50, 100, 250}
DefaultPageSize == 100
FilterHashLen == 16
MaxPageLinks == 5
Modules == {"devices", "helpdesk", "roster_sso"}

CONSTANTS MaxRequestedPage

\* Totals on and either side of every page boundary the sizes produce.
Totals == {0, 1, 49, 50, 51, 99, 100, 101, 249, 250, 251, 520}

\* Requested sizes: below, between, on and above the offered rungs.
RequestedSizes == {-5, 0, 75, 100, 249, 10000}
\* No `per_page` in the query at all.
NoSize == -1000

VARIABLES total, page, requested, enabled

vars == <<total, page, requested, enabled>>

TypeOK ==
    /\ total \in Totals
    /\ page \in -1..MaxRequestedPage
    /\ requested \in RequestedSizes \cup {NoSize}
    /\ enabled \subseteq Modules

Min(S) == CHOOSE x \in S : \A y \in S : x <= y
Max(S) == CHOOSE x \in S : \A y \in S : x >= y

\* clamp_page_size: the largest offered size not above the request, the
\* smallest when the request is below them all, the default when absent.
Clamp(r) ==
    IF r = NoSize THEN DefaultPageSize
    ELSE IF \E s \in PageSizes : s <= r THEN Max({s \in PageSizes : s <= r})
    ELSE Min(PageSizes)

PerPage == Clamp(requested)
TotalPages == IF total <= 0 THEN 1 ELSE (total + PerPage - 1) \div PerPage
\* Callers floor the requested page at 1 (page_number) and PageRequest does
\* too; nothing caps it, because the query runs before the total is known.
Requested == IF page < 1 THEN 1 ELSE page
\* A stale bookmark or a shrunken result: the SQL window is empty.
PastEnd == Requested > TotalPages
\* The page the summary and the strip describe.
Displayed == IF Requested > TotalPages THEN TotalPages ELSE Requested
RangeStart == IF total = 0 \/ PastEnd THEN 0 ELSE (Displayed - 1) * PerPage + 1
RangeEnd == IF total = 0 \/ PastEnd THEN 0
            ELSE IF Displayed * PerPage < total THEN Displayed * PerPage ELSE total
Links == {n \in {1, TotalPages, page - 1, page, page + 1} : n >= 1 /\ n <= TotalPages}
\* A link to page n <= 1 is the bare URL, i.e. page 1.
Dest(n) == IF n > 1 THEN n ELSE 1
\* From past the end, "previous" is the last page there is.
Prev == IF PastEnd THEN TotalPages ELSE Dest(page - 1)
Next == Dest(IF page + 1 > TotalPages THEN TotalPages ELSE page + 1)
\* PageRequest::from_page_number(page, per_page): the SQL window's offset.
Offset == (Requested - 1) * PerPage

Init ==
    /\ total \in Totals
    /\ page \in -1..MaxRequestedPage
    /\ requested \in RequestedSizes \cup {NoSize}
    /\ enabled \in SUBSET Modules

\* Rows arrive or go; a bookmark asks for any page or size; a district's
\* plan turns modules on or off.
Change ==
    \/ /\ total' \in Totals /\ UNCHANGED <<page, requested, enabled>>
    \/ /\ page' \in -1..MaxRequestedPage /\ UNCHANGED <<total, requested, enabled>>
    \/ /\ requested' \in RequestedSizes \cup {NoSize} /\ UNCHANGED <<total, page, enabled>>
    \/ /\ enabled' \in SUBSET Modules /\ UNCHANGED <<total, page, requested>>

Spec == Init /\ [][Change]_vars

\* The sidebar draws `nav.<module>` from config.modules; the router merges
\* the module's routes on the same flag.
LinkShown(m) == m \in enabled
RoutesServed(m) == m \in enabled

\* ---- Properties ----------------------------------------------------------

SizeSnapsIntoOffered == PerPage \in PageSizes

RangeNeverReversed ==
    (total > 0 /\ ~PastEnd) => (1 <= RangeStart /\ RangeStart <= RangeEnd /\ RangeEnd <= total)

EmptyResultReadsZero == total = 0 => (RangeStart = 0 /\ RangeEnd = 0 /\ TotalPages = 1)

LinkStripIsBounded ==
    /\ 1 \in Links /\ TotalPages \in Links
    /\ (page >= 1 /\ page <= TotalPages) => page \in Links
    /\ Cardinality(Links) <= MaxPageLinks

PrevNextStayInside == 1 <= Prev /\ Prev <= TotalPages /\ 1 <= Next /\ Next <= TotalPages

\* The summary describes the SQL window: it starts at the first row the
\* summary names, and a window past the end is reported as holding nothing
\* (it used to be described as the last page's rows while showing none).
WindowMatchesSummary ==
    total > 0 =>
        IF PastEnd THEN Offset >= total /\ RangeStart = 0 /\ RangeEnd = 0
        ELSE Offset + 1 = RangeStart

LinkIffServed == \A m \in Modules : LinkShown(m) <=> RoutesServed(m)
=============================================================================
