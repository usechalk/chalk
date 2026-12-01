------------------------------ MODULE DeviceInventoryScope ------------------------------
(***************************************************************************)
(* What a caller may see and touch in the device inventory: the console's *)
(* site boundary (GP-2) and the API token's school scope, across every     *)
(* listing, count, export, by-id page and by-id write; plus the paging    *)
(* contract of the listings that return more than one repository window.  *)
(*                                                                         *)
(* Models: the inventory, its counts and CSV export                        *)
(* (crates/console/src/devices.rs); the device REST API                    *)
(* (crates/console/src/api/devices.rs); the district history and device   *)
(* page (crates/console/src/history.rs); the unmatched queue's page,      *)
(* counts, resolve picker, resolve, ignore and bulk ignore                 *)
(* (crates/console/src/unmatched.rs).                                      *)
(*                                                                         *)
(* A principal sees a device iff its school is inside the principal's     *)
(* scope (the unassigned pool, school NULL, only with that grant). Lists   *)
(* push the scope into SQL so counts agree with rows; a by-id handler      *)
(* loads its target and answers not-found when it is out of scope, the    *)
(* same answer as for an id that does not exist. Writes record the        *)
(* principal who made them.                                                *)
(*                                                                         *)
(* Repository listings are clamped to Cap rows; anything that promises     *)
(* more (the export, an API page up to its documented limit) reads         *)
(* windows until it has them. Abstraction: Cap = 2 stands for 500, and the *)
(* limits scale with it.                                                   *)
(*                                                                         *)
(* TLC found, against the code as it was: the district history, the       *)
(* resolve picker, resolve, ignore and bulk ignore had no site check at    *)
(* all (NoCrossSiteRead, NoCrossSiteWrite); the queue's "N of M attached"  *)
(* and the inventory's unmatched and first-run counts were district-wide   *)
(* (CountsStayInScope); every queue write was attributed to               *)
(* "console:admin" whoever made it (WritesNameTheirAuthor); the export     *)
(* stopped at one window (ExportIsComplete); and the API answered a       *)
(* limit above the window with one window, which ends the walk of a        *)
(* client that stops at a short page (ApiClientsSeeEverything). Later, the *)
(* history's event filter named one school, so a scoped log read one       *)
(* granted school at a time and never the unassigned pool its grant        *)
(* covered (HistoryShowsWholeBoundary: it now carries the whole boundary). *)
(***************************************************************************)
\* @covers crates/console/src/devices.rs
\* @covers crates/console/src/api/devices.rs
\* @covers crates/console/src/history.rs
\* @covers crates/console/src/unmatched.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
\* Every handler that takes a device id, loads it, and must answer
\* not-found when it is outside the caller's scope.
ByIdHandlers   == {"device_detail", "resolve_picker", "resolve_submit", "ignore_submit",
                   "bulk_ignore", "api_get_device", "api_device_events"}
\* Every listing that must return only in-scope rows.
ScopedListings == {"inventory", "export", "unmatched_queue", "history", "api_devices"}
\* Every count rendered beside those listings.
ScopedCounts   == {"inventory_total_unfiltered", "inventory_matched", "inventory_unmatched",
                   "queue_total_devices", "queue_matched_devices"}
\* Handlers that write, and so must record who did it.
WritingHandlers == {"resolve_submit", "ignore_submit", "bulk_ignore"}

CONSTANTS Cap,          \* rows one repository listing returns
          ExportMax,    \* rows an export carries
          ApiMaxLimit   \* largest API page

NoSchool == "none"
\* A small district: two schools and the unassigned pool.
School  == [d1 |-> "A", d2 |-> "B", d3 |-> NoSchool, d4 |-> "A", d5 |-> "A"]
Matched == {"d1", "d2"}
Devices == DOMAIN School
Ids     == Devices \cup {"ghost"}               \* "ghost" does not exist
\* Principals: the district, a site technician, one also granted the pool,
\* and a technician whose grant names no school.
Scope == [district |-> {"A", "B", NoSchool}, site |-> {"A"},
          sitepool |-> {"A", NoSchool}, nobody |-> {}]
Principals == DOMAIN Scope

Visible(p) == {d \in Devices: School[d] \in Scope[p]}

Min(a, b) == IF a <= b THEN a ELSE b
Remaining(n, offset) == IF offset >= n THEN 0 ELSE n - offset

\* fetch_window over a result set of n rows: listings of at most Cap rows
\* from `offset`, until `want` rows have come back or one comes back short.
RECURSIVE Served(_, _, _)
Served(n, offset, want) ==
    LET w   == Min(want, Cap)
        got == Min(w, Remaining(n, offset))
    IN IF got < w \/ got = want THEN got ELSE got + Served(n, offset + got, want - got)

\* The actor an audit row records for a write by principal p
\* (principal.actor.audit_actor()).
RecordedActor(p) == p

VARIABLES resp,      \* the last response: what was shown, to whom
          lastWrite, \* the last write: device, who made it, who the audit row names
          client     \* an API client's walk: rows collected, done?

vars == <<resp, lastWrite, client>>

NoWrite == [device |-> "none", writer |-> "district", recorded |-> "district"]
\* Each step is one request; the state keeps only what that request did, so
\* the three kinds of request add to the state space rather than multiply it.
NoWalk  == [principal |-> "district", limit |-> 1, offset |-> 0, got |-> 0, done |-> TRUE]

NoResp == [principal |-> "district", kind |-> "none", rows |-> {}, count |-> 0, found |-> FALSE]

TypeOK ==
    /\ resp.principal \in Principals
    /\ resp.rows \subseteq Devices
    /\ lastWrite \in [device: Devices \cup {"none"}, writer: Principals, recorded: Principals]
    /\ client \in [principal: Principals, limit: 1..ApiMaxLimit, offset: 0..Cardinality(Devices) + ApiMaxLimit,
                   got: 0..Cardinality(Devices), done: BOOLEAN]

Init ==
    /\ resp = NoResp
    /\ lastWrite = NoWrite
    /\ client = NoWalk

\* ---- Listings and counts ------------------------------------------------
List(p, l) ==
    /\ l \in ScopedListings
    /\ LET rows == CASE l = "unmatched_queue" -> Visible(p) \ Matched
                     [] OTHER                 -> Visible(p)
           k     == IF l = "export" THEN Served(Cardinality(rows), 0, ExportMax)
                    ELSE Cardinality(rows)
           shown == CHOOSE S \in SUBSET rows: Cardinality(S) = k
       IN resp' = [principal |-> p, kind |-> l, rows |-> shown, count |-> Cardinality(shown), found |-> FALSE]
    /\ lastWrite' = NoWrite /\ client' = NoWalk

Count(p, c) ==
    /\ c \in ScopedCounts
    /\ LET n == CASE c \in {"inventory_matched", "queue_matched_devices"} -> Cardinality(Visible(p) \cap Matched)
                  [] c = "inventory_unmatched" -> Cardinality(Visible(p) \ Matched)
                  [] OTHER -> Cardinality(Visible(p))
       IN resp' = [principal |-> p, kind |-> c, rows |-> {}, count |-> n, found |-> FALSE]
    /\ lastWrite' = NoWrite /\ client' = NoWalk

\* ---- By id --------------------------------------------------------------
ById(p, h, id) ==
    /\ h \in ByIdHandlers
    /\ LET found == id \in Devices /\ School[id] \in Scope[p] IN
       /\ resp' = [principal |-> p, kind |-> h, rows |-> IF found THEN {id} ELSE {},
                   count |-> 0, found |-> found]
       /\ IF found /\ h \in WritingHandlers
          THEN lastWrite' = [device |-> id, writer |-> p, recorded |-> RecordedActor(p)]
          ELSE lastWrite' = NoWrite
    /\ client' = NoWalk

\* ---- An API client walking every page -----------------------------------
ApiStart(p, limit) ==
    /\ client.done
    /\ client' = [principal |-> p, limit |-> limit, offset |-> 0, got |-> 0, done |-> FALSE]
    /\ resp' = NoResp /\ lastWrite' = NoWrite

\* One request: the server reads windows of Cap until it has `limit` rows;
\* the client stops at the first short page.
ApiPage ==
    /\ ~client.done
    /\ LET n    == Cardinality(Visible(client.principal))
           page == Served(n, client.offset, client.limit)
       IN client' = [client EXCEPT !.got = @ + page, !.offset = @ + client.limit,
                                   !.done = page < client.limit]
    /\ resp' = NoResp /\ lastWrite' = NoWrite

Next ==
    \/ \E p \in Principals:
          \/ \E l \in ScopedListings: List(p, l)
          \/ \E c \in ScopedCounts: Count(p, c)
          \/ \E h \in ByIdHandlers, id \in Ids: ById(p, h, id)
          \/ \E lim \in 1..ApiMaxLimit: ApiStart(p, lim)
    \/ ApiPage

Spec == Init /\ [][Next]_vars /\ WF_vars(ApiPage)

\* ---- Properties ---------------------------------------------------------

NoCrossSiteRead == resp.rows \subseteq Visible(resp.principal)

\* A count is a count of what the caller may see, never more.
CountsStayInScope == resp.kind \in ScopedCounts => resp.count <= Cardinality(Visible(resp.principal))

\* Only a principal who may see a device writes to it.
NoCrossSiteWrite == lastWrite.device # "none" => lastWrite.device \in Visible(lastWrite.writer)

\* An out-of-scope device answers exactly like a missing one.
OutOfScopeIsNotFound ==
    resp.kind \in ByIdHandlers => (resp.found <=> resp.rows # {})

\* The audit rows name the principals who made the changes, not one shared
\* administrator for everyone.
WritesNameTheirAuthor == lastWrite.recorded = lastWrite.writer

\* The district history reads the whole boundary at once: every granted
\* school, and the unassigned pool exactly when it is granted (the event
\* filter's school IN-list, scope_event_filter).
HistoryShowsWholeBoundary ==
    resp.kind = "history" => resp.rows = Visible(resp.principal)

ExportIsComplete ==
    resp.kind = "export" /\ Cardinality(Visible(resp.principal)) <= ExportMax
        => resp.rows = Visible(resp.principal)

\* A client that pages with any limit up to the documented maximum and stops
\* at the first short page has, when it stops, every row it may see.
ApiClientsSeeEverything ==
    client.done => client.got = Cardinality(Visible(client.principal)) \/ client.offset = 0

ApiWalksEnd == []<>client.done
=============================================================================
