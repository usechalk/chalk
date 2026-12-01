------------------------------ MODULE SisConnectorFetch ------------------------------
(***************************************************************************)
(* Fetching a full roster from a OneRoster 1.1 REST SIS (PowerSchool,      *)
(* Infinite Campus, Skyward) through the shared OneRosterClient.           *)
(*                                                                         *)
(* Models: crates/services/src/connectors/oneroster_client.rs (OAuth client *)
(* credentials, the shared bearer-token slot, get_all's offset pagination  *)
(* with its stop / advance / malformed-body rules, re-authentication on a  *)
(* 401), crates/services/src/connectors/mod.rs (fetch_oneroster_payload: the *)
(* fixed endpoint order and the all-or-nothing SyncPayload), and the three *)
(* REST connectors that drive it (their full_sync is that one function).   *)
(*                                                                         *)
(* Abstractions: every endpoint holds Size records and a record's identity *)
(* is its offset, so "records [0, covered) received" is the whole state of *)
(* a fetch. The server may cap pages below the requested PageLimit (Cap),  *)
(* may or may not send X-Total-Count, and may answer any page with an      *)
(* error status or a 200 whose body lacks its wrapper array (bounded by    *)
(* MaxFaults). The token may expire at any moment (the Clock). Two sync    *)
(* runs share one client and therefore one token slot: a run's re-auth     *)
(* refreshes the token the other run is using.                             *)
(*                                                                         *)
(* Properties: a run that returns a payload has every record of every      *)
(* endpoint -- a capped, failed or malformed page can never pass for a     *)
(* complete roster; the offset never jumps past a record not received;     *)
(* re-authentication per page is bounded; every run terminates.           *)
(*                                                                         *)
(* History: with the pre-fix rules (StopWhen.shortPage = TRUE, AdvanceBy = *)
(* "limit", MissingWrapperKey = "end") TLC finds OkMeansComplete violated  *)
(* in three steps: Cap = 50 < PageLimit, the first page carries 50 of 150  *)
(* records, "fewer than the limit" is read as "last page", and the run     *)
(* returns a third of the roster as if it were all of it.                  *)
(***************************************************************************)
\* @covers crates/services/src/connectors/mod.rs
\* @covers crates/services/src/connectors/oneroster_client.rs
\* @covers crates/services/src/connectors/powerschool/mod.rs
\* @covers crates/services/src/connectors/powerschool/models.rs
\* @covers crates/services/src/connectors/infinite_campus/mod.rs
\* @covers crates/services/src/connectors/skyward/mod.rs
EXTENDS Naturals, Sequences, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
\* Every collection a full sync reads, in the order it reads them.
Endpoints == <<"/orgs", "/academicSessions", "/users", "/courses", "/classes",
               "/enrollments", "/demographics">>
\* The `limit` get_all asks for on every page.
PageLimit == 100
\* Which observations end pagination (next_page in oneroster_client.rs).
\* A short page is NOT one of them: servers cap page sizes below `limit`.
StopWhen == [emptyPage |-> TRUE, totalReached |-> TRUE, shortPage |-> FALSE]
\* The next offset is this offset plus the records the page carried.
AdvanceBy == "received"
\* A 200 whose body has no wrapper array fails the run rather than ending it.
MissingWrapperKey == "error"
\* Statuses that trigger one re-authentication and a retry of the page.
ReauthStatuses == {401}
MaxReauthPerPage == 1

CONSTANTS
    Syncs,          \* concurrent sync runs sharing one client
    Sizes,          \* possible records per endpoint
    Caps,           \* possible server-side page-size caps
    MaxFaults,      \* server faults (error status / malformed body / auth outage)
    MaxExpiries     \* token expiries the Clock may cause

ASSUME PageLimit \in Caps   \* a server that honours the limit is one of the cases

NumEndpoints == Len(Endpoints)
Phases == {"auth", "fetch", "ok", "failed"}

VARIABLES
    size, cap, sendsTotal,      \* the server, fixed for the run
    token,                      \* the shared bearer-token slot
    faults, expiries,           \* environment budgets used so far
    phase, ep, offset, covered, short, reauths

vars == <<size, cap, sendsTotal, token, faults, expiries,
          phase, ep, offset, covered, short, reauths>>

Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b

TypeOK ==
    /\ size \in Sizes /\ cap \in Caps /\ sendsTotal \in BOOLEAN
    /\ token \in {"none", "valid", "expired"}
    /\ faults \in 0..MaxFaults /\ expiries \in 0..MaxExpiries
    /\ phase \in [Syncs -> Phases]
    /\ ep \in [Syncs -> 1..NumEndpoints]
    /\ offset \in [Syncs -> Nat] /\ covered \in [Syncs -> Nat]
    /\ short \in [Syncs -> BOOLEAN]
    /\ reauths \in [Syncs -> 0..MaxReauthPerPage]

Init ==
    /\ size \in Sizes /\ cap \in Caps /\ sendsTotal \in BOOLEAN
    /\ token = "none" /\ faults = 0 /\ expiries = 0
    /\ phase = [s \in Syncs |-> "auth"]
    /\ ep = [s \in Syncs |-> 1]
    /\ offset = [s \in Syncs |-> 0]
    /\ covered = [s \in Syncs |-> 0]
    /\ short = [s \in Syncs |-> FALSE]
    /\ reauths = [s \in Syncs |-> 0]

ServerUnchanged == UNCHANGED <<size, cap, sendsTotal>>

Fail(s) ==
    /\ phase' = [phase EXCEPT ![s] = "failed"]
    /\ UNCHANGED <<ep, offset, covered, short, reauths>>

\* full_sync starts with authenticate().
Authenticate(s) ==
    /\ phase[s] = "auth"
    /\ token' = "valid"
    /\ phase' = [phase EXCEPT ![s] = "fetch"]
    /\ UNCHANGED <<faults, expiries, ep, offset, covered, short, reauths>>
    /\ ServerUnchanged

AuthOutage(s) ==
    /\ phase[s] = "auth"
    /\ faults < MaxFaults
    /\ faults' = faults + 1
    /\ Fail(s)
    /\ UNCHANGED <<token, expiries>>
    /\ ServerUnchanged

\* Records the server puts on the page at offset o.
PageCount(o) == IF o < size THEN Min(Min(PageLimit, cap), size - o) ELSE 0

\* next_page: is this endpoint finished after a page of c records at offset o?
Stops(o, c) ==
    \/ (c = 0 /\ StopWhen.emptyPage)
    \/ (sendsTotal /\ o + c >= size /\ StopWhen.totalReached)
    \/ (c < PageLimit /\ StopWhen.shortPage)

NextOffset(o, c) == IF AdvanceBy = "received" THEN o + c ELSE o + PageLimit

\* Finish the current endpoint (with what it has) and move on, or return.
FinishEndpoint(s, got) ==
    /\ short' = [short EXCEPT ![s] = short[s] \/ got < size]
    /\ IF ep[s] = NumEndpoints
         THEN /\ phase' = [phase EXCEPT ![s] = "ok"]
              /\ UNCHANGED ep
         ELSE /\ ep' = [ep EXCEPT ![s] = ep[s] + 1]
              /\ UNCHANGED phase
    /\ offset' = [offset EXCEPT ![s] = 0]
    /\ covered' = [covered EXCEPT ![s] = 0]
    /\ reauths' = [reauths EXCEPT ![s] = 0]

\* A 200 carrying the page at offset[s].
PageOk(s) ==
    /\ phase[s] = "fetch" /\ token = "valid"
    /\ LET o == offset[s]
           c == PageCount(o)
           got == IF o <= covered[s] THEN Max(covered[s], o + c) ELSE covered[s]
       IN IF Stops(o, c)
            THEN FinishEndpoint(s, got)
            ELSE /\ offset' = [offset EXCEPT ![s] = NextOffset(o, c)]
                 /\ covered' = [covered EXCEPT ![s] = got]
                 /\ reauths' = [reauths EXCEPT ![s] = 0]
                 /\ UNCHANGED <<phase, ep, short>>
    /\ UNCHANGED <<token, faults, expiries>>
    /\ ServerUnchanged

\* A 200 whose body has no wrapper array (an error envelope, a proxy page).
PageMalformed(s) ==
    /\ phase[s] = "fetch" /\ token = "valid"
    /\ faults < MaxFaults
    /\ faults' = faults + 1
    /\ IF MissingWrapperKey = "error"
         THEN Fail(s)
         ELSE FinishEndpoint(s, covered[s])
    /\ UNCHANGED <<token, expiries>>
    /\ ServerUnchanged

\* 429 / 5xx / any non-success status that is not a re-auth status.
PageError(s) ==
    /\ phase[s] = "fetch" /\ token = "valid"
    /\ faults < MaxFaults
    /\ faults' = faults + 1
    /\ Fail(s)
    /\ UNCHANGED <<token, expiries>>
    /\ ServerUnchanged

\* The token in the shared slot has expired, so the page comes back 401.
Page401(s) ==
    /\ phase[s] = "fetch" /\ token = "expired"
    /\ 401 \in ReauthStatuses
    /\ IF reauths[s] < MaxReauthPerPage
         THEN \/ /\ token' = "valid"             \* re-authenticate, retry the page
                 /\ reauths' = [reauths EXCEPT ![s] = reauths[s] + 1]
                 /\ UNCHANGED <<phase, ep, offset, covered, short, faults>>
              \/ /\ faults < MaxFaults           \* the token endpoint is down
                 /\ faults' = faults + 1
                 /\ Fail(s)
                 /\ UNCHANGED token
         ELSE /\ Fail(s)
              /\ UNCHANGED <<token, faults>>
    /\ UNCHANGED expiries
    /\ ServerUnchanged

Expire ==
    /\ token = "valid" /\ expiries < MaxExpiries
    /\ token' = "expired"
    /\ expiries' = expiries + 1
    /\ UNCHANGED <<faults, phase, ep, offset, covered, short, reauths>>
    /\ ServerUnchanged

Step(s) ==
    \/ Authenticate(s) \/ AuthOutage(s)
    \/ PageOk(s) \/ PageMalformed(s) \/ PageError(s) \/ Page401(s)

Finished == \A s \in Syncs : phase[s] \in {"ok", "failed"}

\* Both runs returned: the terminal state, kept as explicit stuttering so
\* deadlock checking stays on for every other state.
Done == Finished /\ UNCHANGED vars

Next == Expire \/ Done \/ \E s \in Syncs : Step(s)

Spec == Init /\ [][Next]_vars /\ \A s \in Syncs : WF_vars(Step(s))

\* ---- Properties -----------------------------------------------------------

\* A payload is only ever returned whole.
OkMeansComplete == \A s \in Syncs : phase[s] = "ok" => ~short[s]

\* The offset never runs past a record that was not received.
NoSkippedRecords == \A s \in Syncs : phase[s] = "fetch" => offset[s] <= covered[s]

\* Received records never exceed what the server holds (no double counting).
CoveredWithinCollection == \A s \in Syncs : covered[s] <= size

EveryRunTerminates == \A s \in Syncs : <>(phase[s] \in {"ok", "failed"})
=============================================================================
