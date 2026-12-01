------------------------------ MODULE TicketLifecycle ------------------------------
(***************************************************************************)
(* Helpdesk tickets: status workflow, resolution/close stamps, the SLA     *)
(* target, first-response stamping, and a requester reply bringing a      *)
(* finished ticket back to IT.                                             *)
(*                                                                         *)
(* Models: crates/core/src/models/ticket.rs (TicketStatus, the status      *)
(* patch builder, the first-response rule, the requester-reply reopen      *)
(* rule), crates/console/src/tickets.rs (set_status, reclassify,           *)
(* add_comment: each a read of the row followed by a separate              *)
(* update_ticket), crates/core/src/ticket_service.rs (the response and     *)
(* resolution targets derived from the priority at creation) and           *)
(* crates/console/src/api/tickets.rs (which only reads the same rows).     *)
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
\* @covers crates/core/src/models/ticket.rs
\* @covers crates/core/src/ticket_service.rs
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
                      resolved |-> "keep", closed |-> "set"]
\* Where a requester's reply leaves the ticket.
AfterRequesterReply == [open |-> "open", in_progress |-> "in_progress", waiting |-> "waiting",
                        resolved |-> "resolved", closed |-> "closed"]

CONSTANTS Techs, ModelPriorities
ASSUME ModelPriorities \subseteq Priorities /\ ModelPriorities # {}

\* Who wrote a comment, as the first-response rule sees it.
CommentKinds == {"staff", "requester_portal", "requester_email", "third_party_email"}

VARIABLES
    status, priority, slaFor,       \* the row
    resolvedSet, closedSet,          \* resolved_at / closed_at non-NULL
    reqKind,                         \* "roster": requester_user_sourced_id set; "email": address only
    staffReplied, firstResp,         \* a visible staff comment exists / first_response_at set
    tpc, tsnap,                      \* per technician: in-flight request and what it read
    rpc, rsnap,                      \* the requester's in-flight reply and what its re-read saw
    lastEvt,                         \* last completed status-relevant event: "none" | "tech" | "reply"
    driver                           \* "sqlite" | "postgres"

vars == <<status, priority, slaFor, resolvedSet, closedSet, reqKind, staffReplied,
          firstResp, tpc, tsnap, rpc, rsnap, lastEvt, driver>>

TypeOK ==
    /\ status \in Statuses
    /\ priority \in Priorities /\ slaFor \in Priorities
    /\ resolvedSet \in BOOLEAN /\ closedSet \in BOOLEAN
    /\ reqKind \in {"roster", "email"}
    /\ staffReplied \in BOOLEAN /\ firstResp \in BOOLEAN
    /\ tpc \in [Techs -> {"idle", "status", "reclass"}]
    /\ tsnap \in [Techs -> Statuses \cup Priorities \cup {"none"}]
    /\ rpc \in {"idle", "appended", "read"}
    /\ rsnap \in Statuses \cup {"none"}
    /\ lastEvt \in {"none", "tech", "reply"}
    /\ driver \in {"sqlite", "postgres"}

Init ==
    /\ status = "open"
    /\ priority \in ModelPriorities /\ slaFor = priority
    /\ resolvedSet = FALSE /\ closedSet = FALSE
    /\ reqKind \in {"roster", "email"}
    /\ staffReplied = FALSE /\ firstResp = FALSE
    /\ tpc = [x \in Techs |-> "idle"] /\ tsnap = [x \in Techs |-> "none"]
    /\ rpc = "idle" /\ rsnap = "none"
    /\ lastEvt = "none"
    /\ driver \in {"sqlite", "postgres"}

\* ---- update_ticket with a status patch: one atomic UPDATE ----------------
Stamp(cur, effect) == IF effect = "set" THEN TRUE ELSE IF effect = "clear" THEN FALSE ELSE cur

ApplyStatus(from, to) ==
    /\ status' = to
    /\ resolvedSet' = Stamp(resolvedSet, ResolvedAtOnEnter[to])
    /\ closedSet' = Stamp(closedSet, ClosedAtOnEnter[to])

\* ---- set_status: in_scope reads the row, then a separate update ---------
TechBeginStatus(x) ==
    /\ tpc[x] = "idle"
    /\ tpc' = [tpc EXCEPT ![x] = "status"]
    /\ tsnap' = [tsnap EXCEPT ![x] = status]
    /\ UNCHANGED <<status, priority, slaFor, resolvedSet, closedSet, reqKind, staffReplied,
                   firstResp, rpc, rsnap, lastEvt, driver>>

TechFinishStatus(x, to) ==
    /\ tpc[x] = "status"
    /\ ApplyStatus(tsnap[x], to)
    /\ tpc' = [tpc EXCEPT ![x] = "idle"]
    /\ tsnap' = [tsnap EXCEPT ![x] = "none"]
    /\ lastEvt' = "tech"
    /\ UNCHANGED <<priority, slaFor, reqKind, staffReplied, firstResp, rpc, rsnap, driver>>

\* ---- reclassify: get_ticket, then update_ticket ---------------------------
TechBeginReclassify(x) ==
    /\ tpc[x] = "idle"
    /\ tpc' = [tpc EXCEPT ![x] = "reclass"]
    /\ tsnap' = [tsnap EXCEPT ![x] = priority]
    /\ UNCHANGED <<status, priority, slaFor, resolvedSet, closedSet, reqKind, staffReplied,
                   firstResp, rpc, rsnap, lastEvt, driver>>

\* The handler always writes the submitted priority, and recomputes the
\* deadline only when that differs from what it read.
TechFinishReclassify(x, p) ==
    /\ tpc[x] = "reclass"
    /\ priority' = p
    /\ slaFor' = IF p # tsnap[x] THEN p ELSE slaFor
    /\ tpc' = [tpc EXCEPT ![x] = "idle"]
    /\ tsnap' = [tsnap EXCEPT ![x] = "none"]
    /\ UNCHANGED <<status, resolvedSet, closedSet, reqKind, staffReplied, firstResp,
                   rpc, rsnap, lastEvt, driver>>

\* ---- append_comment: the comment and the first-response stamp in one tx --
\* The roster ids the first-response UPDATE compares. The requester always
\* has a roster row "u" for the portal; an email reply is attributed to it
\* only when the sending domain authenticated.
ReqSid == IF reqKind = "roster" THEN "u" ELSE "null"
AuthorSid(kind, auth) ==
    CASE kind = "staff"             -> "null"
      [] kind = "requester_portal"  -> "u"
      [] kind = "requester_email"   -> IF auth THEN "u" ELSE "null"
      [] kind = "third_party_email" -> IF auth THEN "v" ELSE "null"

\* SQLite: requester IS NULL OR requester IS NOT author.
\* Postgres: requester IS DISTINCT FROM author.
Stamps(kind, auth) ==
    IF driver = "sqlite"
    THEN ReqSid = "null" \/ ReqSid # AuthorSid(kind, auth)
    ELSE ReqSid # AuthorSid(kind, auth)

AppendVisible(kind, auth) ==
    /\ firstResp' = (firstResp \/ Stamps(kind, auth))
    /\ staffReplied' = (staffReplied \/ kind = "staff")

TechReply(x) ==
    /\ tpc[x] = "idle"
    /\ AppendVisible("staff", FALSE)
    /\ UNCHANGED <<status, priority, slaFor, resolvedSet, closedSet, reqKind, tpc, tsnap,
                   rpc, rsnap, lastEvt, driver>>

ThirdPartyEmail(auth) ==
    /\ AppendVisible("third_party_email", auth)
    /\ UNCHANGED <<status, priority, slaFor, resolvedSet, closedSet, reqKind, tpc, tsnap,
                   rpc, rsnap, lastEvt, driver>>

\* ---- a requester reply: append, re-read, maybe move the status -----------
RequesterAppend(kind, auth) ==
    /\ rpc = "idle"
    /\ kind \in {"requester_portal", "requester_email"}
    /\ AppendVisible(kind, auth)
    /\ rpc' = "appended"
    /\ UNCHANGED <<status, priority, slaFor, resolvedSet, closedSet, reqKind, tpc, tsnap,
                   rsnap, lastEvt, driver>>

RequesterReread ==
    /\ rpc = "appended"
    /\ rpc' = "read" /\ rsnap' = status
    /\ UNCHANGED <<status, priority, slaFor, resolvedSet, closedSet, reqKind, staffReplied,
                   firstResp, tpc, tsnap, lastEvt, driver>>

RequesterFinish ==
    /\ rpc = "read"
    /\ IF AfterRequesterReply[rsnap] # rsnap
       THEN ApplyStatus(rsnap, AfterRequesterReply[rsnap])
       ELSE UNCHANGED <<status, resolvedSet, closedSet>>
    /\ rpc' = "idle" /\ rsnap' = "none"
    /\ lastEvt' = "reply"
    /\ UNCHANGED <<priority, slaFor, reqKind, staffReplied, firstResp, tpc, tsnap, driver>>

Next ==
    \/ \E x \in Techs :
        \/ TechBeginStatus(x)
        \/ \E to \in Statuses : TechFinishStatus(x, to)
        \/ TechBeginReclassify(x)
        \/ \E p \in ModelPriorities : TechFinishReclassify(x, p)
        \/ TechReply(x)
    \/ \E auth \in BOOLEAN :
        \/ ThirdPartyEmail(auth)
        \/ \E k \in {"requester_portal", "requester_email"} : RequesterAppend(k, auth)
    \/ RequesterReread
    \/ RequesterFinish

Spec == Init /\ [][Next]_vars
        /\ (\A x \in Techs : WF_vars(\E to \in Statuses : TechFinishStatus(x, to)))
        /\ (\A x \in Techs : WF_vars(\E p \in ModelPriorities : TechFinishReclassify(x, p)))
        /\ WF_vars(RequesterReread) /\ WF_vars(RequesterFinish)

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

\* Every in-flight request finishes.
RequestsFinish ==
    /\ (\A x \in Techs : tpc[x] # "idle" ~> tpc[x] = "idle")
    /\ rpc # "idle" ~> rpc = "idle"
=============================================================================
