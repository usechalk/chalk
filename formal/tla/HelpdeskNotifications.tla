--------------------------- MODULE HelpdeskNotifications ---------------------------
(***************************************************************************)
(* What the helpdesk sends: the reply notification, the CSAT survey on     *)
(* resolve with its one-click rating links, and the SMTP transport that    *)
(* carries both.                                                           *)
(*                                                                         *)
(* Models: crates/console/src/csat.rs (send_survey_on_resolve: create the *)
(* row, then send; rate: first click wins), crates/model/src/models/       *)
(* csat.rs (the score scale), crates/model/src/mail.rs (Notifier,          *)
(* SmtpSecurity) and the reply notification in crates/console/src/        *)
(* tickets.rs (add_comment -> notify_requester_of_reply).                  *)
(*                                                                         *)
(* Abstractions: one ticket. Two technicians may resolve it from two tabs *)
(* at once, each request doing update_ticket and then the survey step;    *)
(* the requester's reply may reopen it and it may be resolved again. Two  *)
(* clickers hit rating links concurrently (the requester and a mail       *)
(* scanner prefetching links). Whether mail can go at all (a mailer, an   *)
(* absolute public_url and a requester address) is fixed per run. A send  *)
(* can fail after the survey row exists; the row is then withdrawn.      *)
(*                                                                         *)
(* Properties: at most one survey row and one survey email per ticket,    *)
(* however many times or tabs resolve it; the first recorded score never  *)
(* changes; scores stay on the scale; nothing is mailed when links could  *)
(* not be absolute; internal notes are never mailed; every outbound       *)
(* subject threads a reply back to its ticket; plaintext SMTP only when   *)
(* named; every survey step finishes.                                      *)
(***************************************************************************)
\* @covers crates/console/src/csat.rs
\* @covers crates/model/src/models/csat.rs
\* @covers crates/model/src/mail.rs
\* @covers crates/console/src/tickets.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
CsatMin == 1
CsatMax == 5
\* Every spelling `security` accepts, and the mode it selects. Anything
\* else is STARTTLS.
SmtpSpellings == {<<"starttls", "starttls">>, <<"implicit", "implicit">>,
                  <<"tls", "implicit">>, <<"ssl", "implicit">>,
                  <<"none", "plaintext">>, <<"plaintext", "plaintext">>}
DefaultSmtpSecurity == "starttls"
DefaultSmtpPort     == 587
\* The token outbound subjects carry and inbound threading reads back.
SubjectTagOpen  == "[#"
SubjectTagClose == "]"

CONSTANTS Techs, Clickers, MaxReplies

VARIABLES
    canMail,        \* mailer + absolute public_url + an address, fixed per run
    status,         \* "open" | "resolved"
    tpc,            \* per technician: "idle" | "surveying" (resolve done) | "sending" (row made)
    surveyRows,     \* rows in csat_responses for the ticket
    surveyMails,    \* survey emails handed to the transport
    score,          \* 0 = unanswered
    cpc, cscore,    \* per clicker: "idle" | "clicked" | "done", and the score they chose
    publicReplies, replyMails, internalMailed

vars == <<canMail, status, tpc, surveyRows, surveyMails, score, cpc, cscore,
          publicReplies, replyMails, internalMailed>>

Scale == CsatMin..CsatMax

TypeOK ==
    /\ canMail \in BOOLEAN
    /\ status \in {"open", "resolved"}
    /\ tpc \in [Techs -> {"idle", "surveying", "sending"}]
    /\ surveyRows \in 0..2 /\ surveyMails \in 0..2
    /\ score \in {0} \cup Scale
    /\ cpc \in [Clickers -> {"idle", "clicked", "done"}]
    /\ cscore \in [Clickers -> {0, CsatMax + 1} \cup Scale]
    /\ publicReplies \in 0..MaxReplies /\ replyMails \in 0..MaxReplies
    /\ internalMailed \in BOOLEAN

Init ==
    /\ canMail \in BOOLEAN
    /\ status = "open"
    /\ tpc = [x \in Techs |-> "idle"]
    /\ surveyRows = 0 /\ surveyMails = 0 /\ score = 0
    /\ cpc = [c \in Clickers |-> "idle"] /\ cscore = [c \in Clickers |-> 0]
    /\ publicReplies = 0 /\ replyMails = 0 /\ internalMailed = FALSE

\* set_status: the patch for "resolved" is empty when it already is, and
\* only a real move to resolved goes on to the survey step.
Resolve(x) ==
    /\ tpc[x] = "idle"
    /\ IF status # "resolved"
       THEN status' = "resolved" /\ tpc' = [tpc EXCEPT ![x] = "surveying"]
       ELSE UNCHANGED <<status, tpc>>
    /\ UNCHANGED <<canMail, surveyRows, surveyMails, score, cpc, cscore, publicReplies,
                   replyMails, internalMailed>>

\* send_survey_on_resolve: nothing without mail; otherwise create_csat is
\* INSERT OR IGNORE / ON CONFLICT (ticket_id) DO NOTHING, and only the
\* request whose insert landed goes on to send.
Survey(x) ==
    /\ tpc[x] = "surveying"
    /\ IF canMail /\ surveyRows = 0
       THEN /\ surveyRows' = 1
            /\ tpc' = [tpc EXCEPT ![x] = "sending"]
       ELSE /\ tpc' = [tpc EXCEPT ![x] = "idle"]
            /\ UNCHANGED surveyRows
    /\ UNCHANGED <<canMail, status, surveyMails, score, cpc, cscore, publicReplies,
                   replyMails, internalMailed>>

\* The transport takes the email, or refuses it and the row is withdrawn
\* (withdraw_csat), so the next resolve asks again. (The row used to stay:
\* counted as sent, blocking every later attempt, its links in nobody's
\* inbox.)
Send(x) ==
    /\ tpc[x] = "sending"
    /\ tpc' = [tpc EXCEPT ![x] = "idle"]
    /\ \/ surveyMails' = surveyMails + 1 /\ UNCHANGED surveyRows
       \/ surveyRows' = 0 /\ UNCHANGED surveyMails     \* refused; withdrawn
    /\ UNCHANGED <<canMail, status, score, cpc, cscore, publicReplies, replyMails,
                   internalMailed>>

\* The requester's reply reopens it (TicketLifecycle); IT may resolve again.
Reopen ==
    /\ status = "resolved" /\ status' = "open"
    /\ UNCHANGED <<canMail, tpc, surveyRows, surveyMails, score, cpc, cscore, publicReplies,
                   replyMails, internalMailed>>

\* add_comment: a public reply is notified (best effort), a note never is.
PublicReply ==
    /\ publicReplies < MaxReplies
    /\ publicReplies' = publicReplies + 1
    /\ replyMails' = IF canMail THEN replyMails + 1 ELSE replyMails
    /\ UNCHANGED <<canMail, status, tpc, surveyRows, surveyMails, score, cpc, cscore,
                   internalMailed>>

InternalNote ==
    /\ internalMailed' = internalMailed   \* notify_requester_of_reply is not called
    /\ UNCHANGED <<canMail, status, tpc, surveyRows, surveyMails, score, cpc, cscore,
                   publicReplies, replyMails>>

\* GET /csat/{token}/{score}: valid_score first, then one UPDATE ... WHERE
\* responded_at IS NULL; a loser reads the row back and is told it was
\* already recorded. Only a delivered email puts a token in anyone's hands.
Click(c, s) ==
    /\ cpc[c] = "idle" /\ surveyMails = 1
    /\ cpc' = [cpc EXCEPT ![c] = "clicked"] /\ cscore' = [cscore EXCEPT ![c] = s]
    /\ UNCHANGED <<canMail, status, tpc, surveyRows, surveyMails, score, publicReplies,
                   replyMails, internalMailed>>

Record(c) ==
    /\ cpc[c] = "clicked"
    /\ score' = IF score = 0 /\ cscore[c] \in Scale THEN cscore[c] ELSE score
    /\ cpc' = [cpc EXCEPT ![c] = "done"]
    /\ UNCHANGED <<canMail, status, tpc, surveyRows, surveyMails, cscore, publicReplies,
                   replyMails, internalMailed>>

Next ==
    \/ \E x \in Techs : Resolve(x) \/ Survey(x) \/ Send(x)
    \/ Reopen \/ PublicReply \/ InternalNote
    \/ \E c \in Clickers : Record(c) \/ \E s \in Scale \cup {0, CsatMax + 1} : Click(c, s)

Spec == Init /\ [][Next]_vars /\ \A x \in Techs : WF_vars(Survey(x)) /\ WF_vars(Send(x))

\* ---- Properties -----------------------------------------------------------
OneSurveyPerTicket == surveyRows <= 1 /\ surveyMails <= surveyRows
\* Outside a send in flight, a survey row exists exactly when its email went:
\* nothing is counted as sent that nobody received, and nothing received
\* lacks its row.
RowMeansSent == (\A x \in Techs : tpc[x] # "sending") => surveyRows = surveyMails
NoMailWithoutMail  == ~canMail => surveyMails = 0 /\ replyMails = 0
ScoreOnScale       == score = 0 \/ score \in Scale
InternalNeverMailed == ~internalMailed
RepliesNotified    == canMail => replyMails = publicReplies
FirstScoreWins     == [][score # 0 => score' = score]_vars
SurveyStepFinishes == \A x \in Techs : tpc[x] # "idle" ~> tpc[x] = "idle"

\* Outbound subjects are "[#N] ..." and ticket_number_in_subject reads N
\* back, for every number a ticket can have (abstracted to a few).
Subject(n) == <<SubjectTagOpen, n, SubjectTagClose>>
ParseSubject(sub) == IF sub[1] = SubjectTagOpen /\ sub[3] = SubjectTagClose THEN sub[2] ELSE 0
SubjectsThread == \A n \in 1..3 : ParseSubject(Subject(n)) = n

\* Plaintext is reachable only through a spelling that names it.
SpellingModes == {p[2] : p \in SmtpSpellings}
PlaintextOnlyByName ==
    /\ SpellingModes = {"starttls", "implicit", "plaintext"}
    /\ \A p \in SmtpSpellings : p[2] = "plaintext" => p[1] \in {"none", "plaintext"}
    /\ DefaultSmtpSecurity # "plaintext"
=============================================================================
