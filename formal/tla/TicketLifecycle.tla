------------------------------ MODULE TicketLifecycle ------------------------------
(***************************************************************************)
(* Helpdesk tickets: status workflow, resolution/close stamps, the SLA     *)
(* target, first-response stamping, and a requester reply bringing a      *)
(* finished ticket back to IT.                                             *)
(*                                                                         *)
(* Models: crates/model/src/models/ticket.rs (TicketStatus, the status     *)
(* patch builder, the first-response rule, the requester-reply reopen      *)
(* rule), crates/console/src/tickets.rs (set_status, reclassify,           *)
(* add_comment: each a read of the row followed by a separate              *)
(* update_ticket), crates/services/src/ticket_service.rs (the response and *)
(* resolution targets derived from the priority at creation) and           *)
(* crates/console/src/api/tickets.rs (which only reads the same rows, a    *)
(* page of up to its documented limit served in full through fetch_window, *)
(* the walk DeviceInventoryScope's ApiClientsSeeEverything checks).        *)
(*                                                                         *)
(* Abstractions: one ticket; timestamps are "set or NULL"; a stored        *)
(* deadline is represented by the priority it was computed from, so the   *)
(* SLA is honest exactly when slaFor = priority. Two technicians work the *)
(* ticket from two console tabs, and the requester replies through the    *)
(* portal or by email, so every handler's read-then-write can interleave  *)
(* with every other's.                                                     *)
(*                                                                         *)
(* Properties: the stamps always agree with the status; the deadline       *)
(* always belongs to the current priority; first_response_at is set       *)
(* exactly when a technician has said something the requester can see;    *)
(* a requester's reply never leaves the ticket parked in waiting/resolved *)
(* /closed unless a technician moved it afterwards; every in-flight       *)
(* request finishes.                                                       *)
(***************************************************************************)
\* @covers crates/model/src/models/ticket.rs
\* @covers crates/services/src/ticket_service.rs
\* @covers crates/console/src/tickets.rs
\* @covers crates/console/src/api/tickets.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
Statuses        == {"open", "in_progress", "waiting", "resolved", "closed"}
ClockRuns       == {"open", "in_progress"}
SettledStatuses == {"resolved", "closed"}
WorkflowRank    == [open |-> 0, in_progress |-> 1, waiting |-> 2, resolved |-> 3, closed |-> 4]
Priorities      == {"low", "normal", "high", "urgent"}
SeverityRank    == [low |-> 0, normal |-> 1, high |-> 2, urgent |-> 3]
\* HelpdeskConfig defaults, hours from created_at.
ResponseHours   == [low |-> 72, normal |-> 24, high |-> 8, urgent |-> 2]
ResolutionHours == [low |-> 168, normal |-> 72, high |-> 24, urgent |-> 8]
\* What entering each status does to resolved_at / closed_at.
ResolvedAtOnEnter == [open |-> "clear", in_progress |-> "clear", waiting |-> "clear",
                      resolved |-> "set", closed |-> "keep"]
ClosedAtOnEnter   == [open |-> "clear", in_progress |-> "clear", waiting |-> "clear",
                      resolved |-> "clear", closed |-> "set"]
\* Where a requester's reply leaves the ticket: anything parked on them or
\* finished comes back to IT; a ticket IT is already on stays where it is.
AfterRequesterReply == [open |-> "open", in_progress |-> "in_progress", waiting |-> "open",
                        resolved |-> "open", closed |-> "open"]
\* Comment sources that can carry a technician's first response. Inbound
\* mail is always from outside IT, so it never can.
FirstResponseSources == {"portal", "api", "agent"}

CONSTANTS Techs, ModelPriorities
ASSUME ModelPriorities \subseteq Priorities /\ ModelPriorities # {}

\* Who wrote a comment, and the source column each kind is stored with.
CommentKinds  == {"staff", "requester_portal", "requester_email", "third_party_email"}
CommentSource == [staff |-> "portal", requester_portal |-> "portal",
                  requester_email |-> "email", third_party_email |-> "email"]
\* How the requester is identified on the row: a roster id, or only an
\* address (mailed in by someone with no roster row, or unauthenticated).
ReqKinds == {"roster", "email_only"}

VARIABLES
    status, priority, slaFor,       \* the row
    resolvedSet, closedSet,          \* resolved_at / closed_at non-NULL
    reqKind,                         \* which requester columns are set (ReqKinds)
    staffReplied, firstResp,         \* a visible staff comment exists / first_response_at set
    tpc, tsnap,                      \* per technician: in-flight request and what it read
    lastEvt                          \* last completed status-relevant event: "none" | "tech" | "reply"

vars == <<status, priority, slaFor, resolvedSet, closedSet, reqKind, staffReplied,
          firstResp, tpc, tsnap, lastEvt>>

TypeOK ==
    /\ status \in Statuses
    /\ priority \in Priorities /\ slaFor \in Priorities
    /\ resolvedSet \in BOOLEAN /\ closedSet \in BOOLEAN
    /\ reqKind \in ReqKinds
    /\ staffReplied \in BOOLEAN /\ firstResp \in BOOLEAN
    /\ tpc \in [Techs -> {"idle", "status", "reclass"}]
    /\ tsnap \in [Techs -> Statuses \cup Priorities \cup {"none"}]
    /\ lastEvt \in {"none", "tech", "reply"}

Init ==
    /\ status = "open"
    /\ priority \in ModelPriorities /\ slaFor = priority
    /\ resolvedSet = FALSE /\ closedSet = FALSE
    /\ reqKind \in ReqKinds
    /\ staffReplied = FALSE /\ firstResp = FALSE
    /\ tpc = [x \in Techs |-> "idle"] /\ tsnap = [x \in Techs |-> "none"]
    /\ lastEvt = "none"

\* ---- TicketPatch::status_change(from, to): one atomic UPDATE -------------
\* `from` is what the handler read. Asking for the status it already has is
\* no write at all, so re-submitting "Resolved" cannot move resolved_at.
Stamp(cur, effect) == IF effect = "set" THEN TRUE ELSE IF effect = "clear" THEN FALSE ELSE cur

ApplyStatus(from, to) ==
    IF from = to
    THEN UNCHANGED <<status, resolvedSet, closedSet>>
    ELSE /\ status' = to
         /\ resolvedSet' = Stamp(resolvedSet, ResolvedAtOnEnter[to])
         /\ closedSet' = Stamp(closedSet, ClosedAtOnEnter[to])

\* ---- set_status: in_scope reads the row, then a separate update ---------
TechBeginStatus(x) ==
    /\ tpc[x] = "idle"
    /\ tpc' = [tpc EXCEPT ![x] = "status"]
    /\ tsnap' = [tsnap EXCEPT ![x] = status]
    /\ UNCHANGED <<status, priority, slaFor, resolvedSet, closedSet, reqKind, staffReplied,
                   firstResp, lastEvt>>

TechFinishStatus(x, to) ==
    /\ tpc[x] = "status"
    /\ ApplyStatus(tsnap[x], to)
    /\ tpc' = [tpc EXCEPT ![x] = "idle"]
    /\ tsnap' = [tsnap EXCEPT ![x] = "none"]
    /\ lastEvt' = "tech"
    /\ UNCHANGED <<priority, slaFor, reqKind, staffReplied, firstResp>>

\* ---- reclassify: get_ticket, then update_ticket ---------------------------
TechBeginReclassify(x) ==
    /\ tpc[x] = "idle"
    /\ tpc' = [tpc EXCEPT ![x] = "reclass"]
    /\ tsnap' = [tsnap EXCEPT ![x] = priority]
    /\ UNCHANGED <<status, priority, slaFor, resolvedSet, closedSet, reqKind, staffReplied,
                   firstResp, lastEvt>>

\* The priority is written only when it moved from what the handler read,
\* and then always together with the deadline it implies, so the two are
\* one UPDATE. (Writing the unchanged priority alone let a concurrent
\* reclassify's deadline survive under the old priority.)
TechFinishReclassify(x, p) ==
    /\ tpc[x] = "reclass"
    /\ IF p # tsnap[x]
       THEN priority' = p /\ slaFor' = p
       ELSE UNCHANGED <<priority, slaFor>>
    /\ tpc' = [tpc EXCEPT ![x] = "idle"]
    /\ tsnap' = [tsnap EXCEPT ![x] = "none"]
    /\ UNCHANGED <<status, resolvedSet, closedSet, reqKind, staffReplied, firstResp, lastEvt>>

\* ---- append_comment: the comment and the first-response stamp in one tx --
\* is_first_response(comment, requester): both drivers read the requester
\* columns inside the transaction and ask this one rule. (They used to each
\* carry their own SQL, and disagreed: Postgres' `IS DISTINCT FROM` never
\* stamped a console reply on an email-only ticket, and both stamped the
\* requester's own emailed follow-up.)
\* The requester has roster row "u" and address "u@x" (the row's
\* requester_email, else the roster user's own address, so a roster ticket
\* raised without an address still recognises its requester's mail); a
\* console reply has neither; the portal reply carries the signed-in user's
\* id and address; an email reply carries its address and, only when the
\* domain authenticated, the roster id.
ReqSid   == IF reqKind = "email_only" THEN "null" ELSE "u"
ReqEmail == "u@x"
AuthorSid(kind, auth) ==
    CASE kind = "staff"             -> "null"
      [] kind = "requester_portal"  -> "u"
      [] kind = "requester_email"   -> IF auth THEN "u" ELSE "null"
      [] kind = "third_party_email" -> IF auth THEN "v" ELSE "null"
AuthorEmail(kind) ==
    CASE kind = "staff"             -> "null"
      [] kind = "requester_portal"  -> "u@x"
      [] kind = "requester_email"   -> "u@x"
      [] kind = "third_party_email" -> "v@x"

AuthoredByRequester(kind, auth) ==
    \/ AuthorSid(kind, auth) # "null" /\ AuthorSid(kind, auth) = ReqSid
    \/ AuthorEmail(kind) # "null" /\ AuthorEmail(kind) = ReqEmail

Stamps(kind, auth) ==
    /\ CommentSource[kind] \in FirstResponseSources
    /\ ~AuthoredByRequester(kind, auth)

AppendVisible(kind, auth) ==
    /\ firstResp' = (firstResp \/ Stamps(kind, auth))
    /\ staffReplied' = (staffReplied \/ kind = "staff")

TechReply(x) ==
    /\ tpc[x] = "idle"
    /\ AppendVisible("staff", FALSE)
    /\ UNCHANGED <<status, priority, slaFor, resolvedSet, closedSet, reqKind, tpc, tsnap, lastEvt>>

ThirdPartyEmail(auth) ==
    /\ AppendVisible("third_party_email", auth)
    /\ UNCHANGED <<status, priority, slaFor, resolvedSet, closedSet, reqKind, tpc, tsnap, lastEvt>>

\* ---- a requester reply ----------------------------------------------------
\* Same append_comment transaction: a visible comment by the requester moves
\* the ticket by AfterRequesterReply, so "reply and it will come back to IT"
\* cannot be undone by a status change landing between two writes. (A
\* re-read followed by a second update raced exactly that way.)
RequesterReply(kind, auth) ==
    /\ kind \in {"requester_portal", "requester_email"}
    /\ AppendVisible(kind, auth)
    /\ IF AuthoredByRequester(kind, auth)
       THEN ApplyStatus(status, AfterRequesterReply[status])
       ELSE UNCHANGED <<status, resolvedSet, closedSet>>
    /\ lastEvt' = "reply"
    /\ UNCHANGED <<priority, slaFor, reqKind, tpc, tsnap>>

Next ==
    \/ \E x \in Techs :
        \/ TechBeginStatus(x)
        \/ \E to \in Statuses : TechFinishStatus(x, to)
        \/ TechBeginReclassify(x)
        \/ \E p \in ModelPriorities : TechFinishReclassify(x, p)
        \/ TechReply(x)
    \/ \E auth \in BOOLEAN :
        \/ ThirdPartyEmail(auth)
        \/ \E k \in {"requester_portal", "requester_email"} : RequesterReply(k, auth)

Spec == Init /\ [][Next]_vars
        /\ (\A x \in Techs : WF_vars(\E to \in Statuses : TechFinishStatus(x, to)))
        /\ (\A x \in Techs : WF_vars(\E p \in ModelPriorities : TechFinishReclassify(x, p)))

\* ---- Properties -----------------------------------------------------------
\* resolved_at / closed_at never describe a status the ticket is not in.
StampsConsistent ==
    /\ (status = "resolved" => resolvedSet)
    /\ (resolvedSet => status \in SettledStatuses)
    /\ (closedSet <=> status = "closed")

\* The deadline on the row is the one the current priority promises.
SlaMatchesPriority == slaFor = priority

\* first_response_at is set exactly when a technician has answered.
FirstResponseSound    == firstResp => staffReplied
FirstResponseComplete == staffReplied => firstResp

\* "If it happens again, reply and it will come back to IT": a requester's
\* reply is never left parked unless a technician moved the ticket since.
ReplyNotStranded == lastEvt = "reply" => status \in ClockRuns

\* A paused or finished clock cannot run out.
Breachable == ClockRuns
SettledNeverBreachable == status \in Breachable => status \notin SettledStatuses \cup {"waiting"}

\* ---- The site boundary: the queue's SQL and the by-id routes -------------
\* A console principal's SiteScope is bridged to TicketScope for the queue
\* (include_unscoped has no TicketScope form, so school-less tickets stay
\* hidden), and the queue filters `school_org_sourced_id IN (...)`, which
\* never matches NULL. The by-id routes (detail, status, assign,
\* reclassify, tags, comment) and the API's single-ticket reads ask
\* TicketScope::permits of the bridged scope. (They used to ask
\* SiteScope::permits, which honours include_unscoped: such an account could
\* open and change school-less tickets its queue never showed it.)
SiteScopes == [kind : {"unrestricted", "schools"}, schools : SUBSET {"a"}, unscoped : BOOLEAN]
TicketSchools == {"a", "b", "none"}
QueueShows(sc, school) ==
    sc.kind = "unrestricted" \/ (school # "none" /\ school \in sc.schools)
ByIdPermits(sc, school) ==
    IF sc.kind = "unrestricted" THEN TRUE ELSE school # "none" /\ school \in sc.schools
ScopeAgreement ==
    \A sc \in SiteScopes, school \in TicketSchools :
        QueueShows(sc, school) <=> ByIdPermits(sc, school)

\* Every in-flight console request finishes.
RequestsFinish == \A x \in Techs : tpc[x] # "idle" ~> tpc[x] = "idle"
=============================================================================
