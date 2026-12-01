------------------------------ MODULE Pagination ------------------------------
(***************************************************************************)
(* The paging contract every inventory listing shares: a PageRequest is   *)
(* a LIMIT/OFFSET window clamped into range, a Page carries its rows plus *)
(* the total matching the same filter, and has_more / next_offset walk a  *)
(* listing page by page. Anything that wants more than one window (a      *)
(* label sheet, an audit scope, an export) reads windows until it has its *)
(* cap or the listing ends (repository::fetch_window).                    *)
(*                                                                         *)
(* Models: crates/model/src/models/page.rs (PageRequest::new and its       *)
(* clamp, from_page_number, Page::has_more, Page::next_offset), and the   *)
(* window loop that consumes the clamp (fetch_window, used through        *)
(* AssetRepository::list_assets_window).                                   *)
(*                                                                         *)
(* Concurrency: a listing is two statements, COUNT then SELECT, with no   *)
(* transaction around them, and a walk is many listings. A writer may     *)
(* add or remove a matching row between any two statements. Offset paging *)
(* cannot promise exactness across such a write (a row before the offset *)
(* shifts every later one), so the exactness properties are stated for    *)
(* walks no write interleaved with (the ghost `quiet`); the safety ones   *)
(* (no request beyond a window, never past the cap, termination) hold     *)
(* under every interleaving.                                               *)
(*                                                                         *)
(* Abstractions: rows are counted, not named: a page at offset o holds    *)
(* rows o+1 .. o+len of the listing's sort order (id is the tiebreaker,   *)
(* so the order is total). Sizes sit at the boundaries that matter.       *)
(*                                                                         *)
(* History: the label sheet and the audit scope each asked ONE request    *)
(* for their cap (1,000 and 5,000 rows). PageRequest::new clamped it to   *)
(* 500, the truncation notice compared the total against the cap, and a   *)
(* 501-1,000 device sheet printed 500 labels while claiming to be whole   *)
(* (WindowCoversItsCap). Both now read through the window loop.           *)
(***************************************************************************)
\* @covers crates/model/src/models/page.rs
EXTENDS Integers

\* ---- Conformance definitions: literal, and read by the Rust test --------
\* page::MAX_PAGE_LIMIT and page::DEFAULT_PAGE_LIMIT.
MaxPageLimit     == 500
DefaultPageLimit == 50
\* PageRequest::new(asked, _).limit() for the limits callers send:
\* <<asked, served>>. Oversized is clamped, never rejected; zero and
\* negative become one row.
LimitClamp == {<<-5, 1>>, <<0, 1>>, <<1, 1>>, <<50, 50>>, <<499, 499>>,
               <<500, 500>>, <<501, 500>>, <<1000, 500>>, <<5000, 500>>}
\* PageRequest::from_page_number(page, per_page).offset() for 1-based page
\* numbers: <<page, per_page, offset>>. Page 0 is page 1.
PageNumberOffset == {<<0, 50, 0>>, <<1, 50, 0>>, <<2, 50, 50>>, <<3, 500, 1000>>}

CONSTANTS Sizes,      \* how many rows match the filter, per behaviour
          WalkAsks,   \* limits a page-by-page walker asks for
          Caps,       \* caps a window reader asks for (label sheet, audit)
          MaxWrites   \* concurrent writes a behaviour may contain

Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b
Served(asked) == (CHOOSE p \in LimitClamp : p[1] = asked)[2]
\* What one SELECT returns: rows offset+1 .. offset+limit that exist.
Len(limit, offset, rows) == IF rows > offset THEN Min(limit, rows - offset) ELSE 0

VARIABLES
    n,          \* rows matching the filter right now
    writes,     \* concurrent writes so far
    \* the page-by-page walker (has_more / next_offset)
    wAsk, wOff, wTotal, wPc, wSeen, wQuiet, wPages,
    \* the window reader (fetch_window up to a cap)
    cCap, cGot, cTotal, cPc, cQuiet, cFirst,
    maxServed   \* ghost: the largest LIMIT any SELECT carried

vars == <<n, writes, wAsk, wOff, wTotal, wPc, wSeen, wQuiet, wPages,
          cCap, cGot, cTotal, cPc, cQuiet, cFirst, maxServed>>

Pcs == {"count", "select", "done"}

TypeOK ==
    /\ n \in Nat /\ writes \in 0..MaxWrites
    /\ wAsk \in WalkAsks /\ wOff \in Nat /\ wTotal \in Nat /\ wPc \in Pcs
    /\ wSeen \in Nat /\ wQuiet \in BOOLEAN /\ wPages \in Nat
    /\ cCap \in Caps /\ cGot \in Nat /\ cTotal \in Nat /\ cPc \in Pcs
    /\ cQuiet \in BOOLEAN /\ cFirst \in BOOLEAN
    /\ maxServed \in 0..MaxPageLimit

Init ==
    /\ n \in Sizes /\ writes = 0
    /\ wAsk \in WalkAsks /\ wOff = 0 /\ wTotal = 0 /\ wPc = "count"
    /\ wSeen = 0 /\ wQuiet = TRUE /\ wPages = 0
    /\ cCap \in Caps /\ cGot = 0 /\ cTotal = 0 /\ cPc = "count"
    /\ cQuiet = TRUE /\ cFirst = TRUE
    /\ maxServed = 0

Served2(l) == IF l > maxServed THEN l ELSE maxServed

\* ---- the walker: one page per COUNT+SELECT, then has_more / next_offset ---
WalkCount ==
    /\ wPc = "count"
    /\ wTotal' = n /\ wPc' = "select"
    /\ UNCHANGED <<n, writes, wAsk, wOff, wSeen, wQuiet, wPages,
                   cCap, cGot, cTotal, cPc, cQuiet, cFirst, maxServed>>

WalkSelect ==
    LET limit == Served(wAsk)
        len   == Len(limit, wOff, n)
        \* Page::has_more: offset + items.len() < total
        more  == wOff + len < wTotal
    IN /\ wPc = "select"
       /\ wSeen' = wSeen + len
       /\ wPages' = wPages + 1
       /\ maxServed' = Served2(limit)
       \* Page::next_offset: offset + limit while has_more
       /\ IF more THEN /\ wOff' = wOff + limit /\ wPc' = "count"
                  ELSE /\ wPc' = "done" /\ UNCHANGED wOff
       /\ UNCHANGED <<n, writes, wAsk, wTotal, wQuiet,
                      cCap, cGot, cTotal, cPc, cQuiet, cFirst>>

\* ---- the window reader: fetch_window(0, cap) ----------------------------
ReadCount ==
    /\ cPc = "count"
    /\ cTotal' = IF cFirst THEN n ELSE cTotal   \* the total from the first window
    /\ cPc' = "select"
    /\ UNCHANGED <<n, writes, wAsk, wOff, wTotal, wPc, wSeen, wQuiet, wPages,
                   cCap, cGot, cQuiet, cFirst, maxServed>>

ReadSelect ==
    LET want  == Min(cCap - cGot, MaxPageLimit)
        limit == Max(1, Min(want, MaxPageLimit))  \* PageRequest::new(want, got)
        got   == Len(limit, cGot, n)
    IN /\ cPc = "select"
       /\ cGot' = cGot + got
       /\ cFirst' = FALSE
       /\ maxServed' = Served2(limit)
       \* a short window is the end; an exact one may not be
       /\ cPc' = IF got < want \/ cGot + got >= cCap THEN "done" ELSE "count"
       /\ UNCHANGED <<n, writes, wAsk, wOff, wTotal, wPc, wSeen, wQuiet, wPages,
                      cCap, cTotal, cQuiet>>

\* ---- a concurrent writer: a matching row added or removed -----------------
Write ==
    /\ writes < MaxWrites
    /\ \E d \in {-1, 1} :
          /\ n + d >= 0
          /\ n' = n + d
    /\ writes' = writes + 1
    \* A write before a read starts or after it ends leaves it quiet.
    /\ wQuiet' = (wQuiet /\ (wPc = "done" \/ (wPc = "count" /\ wPages = 0)))
    /\ cQuiet' = (cQuiet /\ (cPc = "done" \/ (cPc = "count" /\ cFirst)))
    /\ UNCHANGED <<wAsk, wOff, wTotal, wPc, wSeen, wPages,
                   cCap, cGot, cTotal, cPc, cFirst, maxServed>>

Next == WalkCount \/ WalkSelect \/ ReadCount \/ ReadSelect \/ Write

Spec == Init /\ [][Next]_vars
        /\ WF_vars(WalkCount) /\ WF_vars(WalkSelect)
        /\ WF_vars(ReadCount) /\ WF_vars(ReadSelect)

\* ---- Properties ------------------------------------------------------------

\* Every entry of the clamp table is a real window, and an in-range limit is
\* served as asked.
ClampIsAWindow ==
    \A p \in LimitClamp :
        /\ p[2] \in 1..MaxPageLimit
        /\ (p[1] \in 1..MaxPageLimit => p[2] = p[1])
        /\ (p[1] > MaxPageLimit => p[2] = MaxPageLimit)

\* Page numbers are 1-based and windows of a fixed size tile the listing.
PageNumbersTile ==
    \A t \in PageNumberOffset : t[3] = (Max(t[1], 1) - 1) * Served(t[2])

NoRequestExceedsAPage == maxServed <= MaxPageLimit

\* A walk nothing wrote under (so every COUNT read the same n, wTotal) sees
\* every row exactly once: the windows are contiguous (next_offset = offset
\* + limit only while a full page came back) and it stops exactly at the
\* end, in ceil(n / limit) pages (at least one).
WalkVisitsEveryRowOnce ==
    (wPc = "done" /\ wQuiet) =>
        /\ wSeen = wTotal
        /\ wPages = Max(1, (wTotal + Served(wAsk) - 1) \div Served(wAsk))

\* A window read nothing wrote under (so the first window's total is the
\* listing's n throughout) holds min(n, cap) rows, so "truncated" (total >
\* cap) is said exactly when rows were left out.
WindowCoversItsCap ==
    (cPc = "done" /\ cQuiet) =>
        /\ cGot = Min(cTotal, cCap)
        /\ (cTotal > cCap) = (cTotal > cGot)

\* Under any interleaving a window read never exceeds its cap.
NeverPastTheCap == cGot <= cCap

ReadsFinish == <>(wPc = "done" /\ cPc = "done")

\* The cfg turns TLC's deadlock check off for the finished state only.
OnlyFinishedStops == ~(wPc = "done" /\ cPc = "done") => ENABLED Next
=============================================================================
