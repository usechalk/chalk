------------------------------ MODULE MdmInventoryPaging ------------------------------
(***************************************************************************)
(* Reading a whole MDM fleet: the Intune (Graph) and Jamf Pro walks.      *)
(*                                                                         *)
(* Models: IntuneConnector::fetch_devices (crates/devices/src/intune.rs):  *)
(* one client-credentials token, then @odata.nextLink pages, following a   *)
(* link only when it stays on the Graph host (follows_from) and has not    *)
(* been followed before; and JamfConnector::fetch_devices                  *)
(* (crates/devices/src/jamf.rs): a token from /api/oauth/token, then       *)
(* page-numbered pages sorted by id until walk_is_done.                    *)
(*                                                                         *)
(* Both walks are all-or-nothing: any refused token, refused or unreadable *)
(* page, or untrustworthy link fails the whole fetch, and the engine       *)
(* writes nothing (it fetches before it touches a row). A half-fleet       *)
(* returned as a whole one would mark the missing half unmatched.         *)
(*                                                                         *)
(* The servers are adversarial within what real ones do: Jamf may cap the *)
(* page size below what was asked (short pages that are not the last),    *)
(* report the right total, omit it, or report one too many; Graph may end  *)
(* the chain, link onwards, link off-host, or link back to a page already *)
(* read. Any request may fail transiently.                                 *)
(*                                                                         *)
(* TLC found, against the code as it was: a Jamf response without          *)
(* `totalCount` read as total 0 and ended the walk after page one          *)
(* (CompleteWhenDone); and a Graph next link to another host would have   *)
(* been sent the bearer token (TokenStaysOnGraph). Stopping on a short    *)
(* page, which looks like a harmless optimisation, also fails             *)
(* CompleteWhenDone against a server that caps page size, so the walk      *)
(* does not do it.                                                         *)
(***************************************************************************)
\* @covers crates/devices/src/intune.rs
\* @covers crates/devices/src/jamf.rs
EXTENDS Naturals, FiniteSets, Sequences

\* ---- Conformance definitions: literal, and read by the Rust tests --------
JamfTokenPath  == "/api/oauth/token"
JamfPageSize   == 200
IntunePageSize == 200
\* What ends a Jamf walk (walk_is_done): an empty page, or a reported total
\* reached. Never a short page, never a missing total.
JamfStopsOn    == {"empty_page", "total_reached"}
\* What a Graph page's next link may be, and which of them the walk follows.
LinkKinds      == {"none", "onwards", "off_host", "repeat"}
\* follows_from: a link is followed iff it stays on the Graph host. A repeat
\* is on the host, so it is followed, and the visited check refuses it.
FollowedLinks  == {"onwards", "repeat"}

CONSTANTS NumDevices,    \* devices in the fleet (both consoles)
          MaxFailures    \* transient request failures available

Devices == 1..NumDevices

\* ---- Jamf ---------------------------------------------------------------
\* The server caps page size at `cap` and reports `total` per TotalModes.
TotalModes == {"exact", "missing", "high"}
ReportedTotal(mode) == CASE mode = "exact"   -> NumDevices
                         [] mode = "high"    -> NumDevices + 1
                         [] mode = "missing" -> 0  \* unused: see walk_is_done
PageOf(k, cap) == {d \in Devices: d > k * cap /\ d <= (k + 1) * cap}

\* walk_is_done(got, seen, total)
JamfDone(got, seen, mode) ==
    \/ ("empty_page" \in JamfStopsOn /\ got = 0)
    \/ ("total_reached" \in JamfStopsOn /\ mode # "missing" /\ seen >= ReportedTotal(mode))

\* ---- Graph --------------------------------------------------------------
\* The chain is pages 1..NumDevices, one device each; page i's link is
\* chosen by the server when the page is served.

VARIABLES jamf,       \* [phase, cap, mode, page, got: SUBSET Devices, count]
          intune,     \* [phase, page, visited: SUBSET 1..NumDevices, got, offHost]
          failures

vars == <<jamf, intune, failures>>

Phases == {"token", "paging", "done", "failed"}

TypeOK ==
    /\ jamf \in [phase: Phases, cap: 1..NumDevices, mode: TotalModes,
                 page: 0..NumDevices + 1, got: SUBSET Devices, count: 0..2 * NumDevices]
    /\ intune \in [phase: Phases, page: 1..NumDevices, visited: SUBSET (1..NumDevices),
                   got: SUBSET Devices, offHost: BOOLEAN]
    /\ failures \in 0..MaxFailures

Init ==
    /\ jamf \in [phase: {"token"}, cap: 1..NumDevices, mode: TotalModes,
                 page: {0}, got: {{}}, count: {0}]
    /\ intune = [phase |-> "token", page |-> 1, visited |-> {}, got |-> {}, offHost |-> FALSE]
    /\ failures = MaxFailures

Fail == failures > 0 /\ failures' = failures - 1

\* ---- Jamf actions -------------------------------------------------------
JamfToken ==
    /\ jamf.phase = "token"
    /\ \/ jamf' = [jamf EXCEPT !.phase = "paging"] /\ UNCHANGED failures
       \/ Fail /\ jamf' = [jamf EXCEPT !.phase = "failed"]
    /\ UNCHANGED intune

JamfPage ==
    LET page == PageOf(jamf.page, jamf.cap)
        got  == Cardinality(page)
        seen == jamf.count + got
    IN
    /\ jamf.phase = "paging"
    /\ \/ /\ jamf' = [jamf EXCEPT !.got = @ \cup page, !.count = seen,
                                  !.page = @ + 1,
                                  !.phase = IF JamfDone(got, seen, jamf.mode) THEN "done" ELSE "paging"]
          /\ UNCHANGED failures
       \/ Fail /\ jamf' = [jamf EXCEPT !.phase = "failed"]
    /\ UNCHANGED intune

\* ---- Intune actions -----------------------------------------------------
IntuneToken ==
    /\ intune.phase = "token"
    /\ \/ intune' = [intune EXCEPT !.phase = "paging"] /\ UNCHANGED failures
       \/ Fail /\ intune' = [intune EXCEPT !.phase = "failed"]
    /\ UNCHANGED jamf

\* Fetch the current page (the visited check runs before the request) and
\* act on the link the server returns with it.
IntunePage ==
    LET p == intune.page IN
    /\ intune.phase = "paging"
    /\ IF p \in intune.visited
       THEN \* A link already followed: refuse rather than loop.
            intune' = [intune EXCEPT !.phase = "failed"] /\ UNCHANGED failures
       ELSE \/ /\ failures' = failures
               /\ \E link \in LinkKinds:
                    \* Graph's chain is the only record of what exists: it
                    \* ends exactly at the last page (a truncated chain is
                    \* indistinguishable from a small fleet to any client).
                    /\ (link = "onwards" => p < NumDevices)
                    /\ (link = "none" => p = NumDevices)
                    /\ (link = "repeat" => p > 1)
                    /\ LET seen == intune.visited \cup {p}
                           got  == intune.got \cup {p}
                       IN CASE link = "none" ->
                                 intune' = [intune EXCEPT !.visited = seen, !.got = got, !.phase = "done"]
                            [] link \in FollowedLinks ->
                                 \* The next request goes wherever the link points.
                                 intune' = [intune EXCEPT !.visited = seen, !.got = got,
                                                          !.page = IF link = "repeat" \/ p = NumDevices
                                                                   THEN 1 ELSE p + 1,
                                                          !.offHost = @ \/ link = "off_host"]
                            [] OTHER ->
                                 \* Refused, never requested.
                                 intune' = [intune EXCEPT !.visited = seen, !.phase = "failed"]
            \/ Fail /\ intune' = [intune EXCEPT !.phase = "failed"]
    /\ UNCHANGED jamf

Terminal == jamf.phase \in {"done", "failed"} /\ intune.phase \in {"done", "failed"}

\* Both fetches have returned: the intended end (deadlock checking stays on
\* for every other state, so a walk stuck mid-fleet is still caught).
Returned == Terminal /\ UNCHANGED vars

Next == JamfToken \/ JamfPage \/ IntuneToken \/ IntunePage \/ Returned

Spec == Init /\ [][Next]_vars /\ WF_vars(JamfToken \/ JamfPage) /\ WF_vars(IntuneToken \/ IntunePage)

\* ---- Properties ---------------------------------------------------------

\* A walk that reports success returned every device, once.
CompleteWhenDone ==
    /\ jamf.phase = "done" => jamf.got = Devices /\ jamf.count = NumDevices
    /\ intune.phase = "done" => intune.got = Devices

\* The bearer token is only ever sent to the Graph host: no request is made
\* to an off-host link.
TokenStaysOnGraph == ~intune.offHost

\* Every walk ends, however the servers behave.
WalksTerminate == <>Terminal
=============================================================================
