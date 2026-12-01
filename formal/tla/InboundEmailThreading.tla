--------------------------- MODULE InboundEmailThreading ---------------------------
(***************************************************************************)
(* Mail into the helpdesk: the webhook's door, loop protection, dedupe of  *)
(* redelivered messages, threading a reply onto its ticket, ticket-number *)
(* allocation, and when `From:` may name a roster user.                    *)
(*                                                                         *)
(* Models: crates/console/src/inbound.rs (the shared-secret door and the  *)
(* status each outcome answers with), crates/services/src/inbound_email.rs *)
(* (EmailIngestor::ingest: drop -> dedupe -> find_thread -> raise/reply),  *)
(* crates/services/src/inbound_email/providers.rs (automatic detection and *)
(* Postmark sender authentication) and crates/model/src/email.rs (the     *)
(* address and domain a `From:` header is reduced to).                     *)
(*                                                                         *)
(* Abstractions: four messages with a fixed reply structure (m2 answers   *)
(* m1, m3 answers only m2, m4 is an auto-reply). The provider redelivers  *)
(* anything not answered 2xx; at most one delivery of a given message is  *)
(* in flight (Postmark retries minutes apart and ingest takes             *)
(* milliseconds), but two workers ingest *different* messages             *)
(* concurrently, and the portal raises tickets alongside them. A write    *)
(* can fail transiently (bounded by MaxFailures). Sender authentication   *)
(* is checked over every combination of claimed From domain, the domain   *)
(* the sender really controls, the envelope domain they chose, and a      *)
(* DKIM-Signature header they may have pasted in.                          *)
(*                                                                         *)
(* Properties: a stranger presenting no secret is never let in; nothing   *)
(* is written while the endpoint is not enabled; auto-replies never       *)
(* become tickets; a reply whose parent is already stored (as the ticket  *)
(* or as an earlier reply) is never split into a new ticket; replies land *)
(* on tickets; ticket numbers are unique; a roster user is never          *)
(* attributed from a spoofed From; a message's attachments sit on the     *)
(* row it became (the ticket, or the reply's comment); with the endpoint  *)
(* enabled every message is eventually acknowledged.                       *)
(***************************************************************************)
\* @covers crates/console/src/inbound.rs
\* @covers crates/services/src/inbound_email.rs
\* @covers crates/services/src/inbound_email/providers.rs
\* @covers crates/model/src/email.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
Providers           == {"postmark", "generic"}
AutomaticHeaders    == {"auto-submitted", "x-autoreply", "x-autorespond", "x-auto-response-suppress"}
AutomaticPrecedence == {"bulk", "junk", "auto_reply", "list"}
DropReasons         == {"automatic message", "empty message", "no Message-ID"}
\* What each ingest outcome answers the provider with. 2xx stops retries.
OutcomeStatus == [raised |-> 200, replied |-> 200, already_seen |-> 200, dropped |-> 200,
                  write_failed |-> 500]
\* The door: what an unconfigured endpoint and a wrong secret answer.
DoorStatus    == [not_configured |-> 404, wrong_secret |-> 401]
\* SpamAssassin's "valid DKIM signature from the author's domain".
DkimAlignedTest == "DKIM_VALID_AU"

CONSTANTS Msgs, Workers, MaxFailures
ASSUME Msgs = {"m1", "m2", "m3", "m4"}

\* The mail itself: who answers whom, and which one is an out-of-office.
Parent    == [m1 |-> "none", m2 |-> "m1", m3 |-> "m2", m4 |-> "none"]
Automatic == {"m4"}
\* Messages that arrive with a photo: a first message and a reply.
WithAttachments == {"m1", "m2"}

AckOutcomes == {o \in DOMAIN OutcomeStatus : OutcomeStatus[o] \in 200..299}

VARIABLES
    cfgProvider, cfgSecret,     \* helpdesk.inbound config, fixed for the run
    stored,                     \* per message: "none" | "ticket" | "comment"
    root,                       \* per message: the message whose ticket it is on
    numOf, nextNum,             \* ticket numbers (per raiser: a message or "portal")
    acked,                      \* the provider got a 2xx for it
    wpc, wmsg, wdec, wsaw,      \* per worker: step, message, decision, parent-was-stored
    strangerIn,                 \* a POST without the secret got past the door
    failures,
    filedTo                     \* per message: where its attachments were filed:
                                \* "none", "ticket" (comment_id NULL) or "comment"

vars == <<cfgProvider, cfgSecret, stored, root, numOf, nextNum, acked, wpc, wmsg, wdec, wsaw,
          strangerIn, failures, filedTo>>

Raisers == Msgs \cup {"portal"}

\* ---- the door (inbound.rs) ----------------------------------------------
\* cfgSecret: "unset", "" (configured blank) or "s".
Enabled == cfgProvider /\ cfgSecret = "s"
Door(presented) == Enabled /\ presented = cfgSecret
\* The provider presents whatever the operator configured it with.
ProviderSecret == IF cfgSecret = "unset" THEN "" ELSE cfgSecret


TypeOK ==
    /\ cfgProvider \in BOOLEAN /\ cfgSecret \in {"unset", "", "s"}
    /\ stored \in [Msgs -> {"none", "ticket", "comment"}]
    /\ root \in [Msgs -> Msgs \cup {"none"}]
    /\ numOf \in [Raisers -> 0..5] /\ nextNum \in 1..6
    /\ acked \in [Msgs -> BOOLEAN]
    /\ wpc \in [Workers -> {"idle", "checked", "decided"}]
    /\ wmsg \in [Workers -> Msgs \cup {"none"}]
    /\ wdec \in [Workers -> Msgs \cup {"none", "raise"}]
    /\ wsaw \in [Workers -> BOOLEAN]
    /\ strangerIn \in BOOLEAN
    /\ failures \in 0..MaxFailures
    /\ filedTo \in [Msgs -> {"none", "ticket", "comment"}]

Init ==
    /\ cfgProvider \in BOOLEAN /\ cfgSecret \in {"unset", "", "s"}
    /\ stored = [m \in Msgs |-> "none"] /\ root = [m \in Msgs |-> "none"]
    /\ numOf = [r \in Raisers |-> 0] /\ nextNum = 1
    /\ acked = [m \in Msgs |-> FALSE]
    /\ wpc = [w \in Workers |-> "idle"] /\ wmsg = [w \in Workers |-> "none"]
    /\ wdec = [w \in Workers |-> "none"] /\ wsaw = [w \in Workers |-> FALSE]
    /\ strangerIn = FALSE
    /\ failures = 0
    /\ filedTo = [m \in Msgs |-> "none"]

InFlight(m) == \E w \in Workers : wmsg[w] = m

Finish(w) ==
    /\ wpc' = [wpc EXCEPT ![w] = "idle"] /\ wmsg' = [wmsg EXCEPT ![w] = "none"]
    /\ wdec' = [wdec EXCEPT ![w] = "none"] /\ wsaw' = [wsaw EXCEPT ![w] = FALSE]

\* Someone on the internet POSTs with no secret. Answered 404/401 unless the
\* door opens for "".
StrangerPost ==
    /\ ~strangerIn
    /\ Door("")
    /\ strangerIn' = TRUE
    /\ UNCHANGED <<cfgProvider, cfgSecret, stored, root, numOf, nextNum, acked, wpc, wmsg,
                   wdec, wsaw, failures, filedTo>>

\* The provider delivers (or redelivers) a message it has not had a 2xx
\* for. Through the door, ingest drops auto-replies and answers a message
\* already stored with AlreadySeen; both are 2xx.
Deliver(w, m) ==
    /\ wpc[w] = "idle" /\ ~acked[m] /\ ~InFlight(m)
    /\ Door(ProviderSecret)
    /\ IF m \in Automatic \/ stored[m] # "none"
       THEN /\ acked' = [acked EXCEPT ![m] = ("dropped" \in AckOutcomes)]
            /\ UNCHANGED <<wpc, wmsg, wdec, wsaw>>
       ELSE /\ wpc' = [wpc EXCEPT ![w] = "checked"] /\ wmsg' = [wmsg EXCEPT ![w] = m]
            /\ UNCHANGED <<acked, wdec, wsaw>>
    /\ UNCHANGED <<cfgProvider, cfgSecret, stored, root, numOf, nextNum, strangerIn, failures,
                   filedTo>>

\* find_thread: the direct parent is looked up as the mail that raised a
\* ticket *and* as an earlier mailed reply on one.
ParentStored(m) == Parent[m] # "none" /\ stored[Parent[m]] # "none"
ParentTicket(m) ==
    IF stored[Parent[m]] = "ticket" THEN Parent[m] ELSE root[Parent[m]]

FindThread(w) ==
    /\ wpc[w] = "checked"
    /\ LET m == wmsg[w] IN
         /\ wdec' = [wdec EXCEPT ![w] = IF ParentStored(m) THEN ParentTicket(m) ELSE "raise"]
         /\ wsaw' = [wsaw EXCEPT ![w] = ParentStored(m)]
    /\ wpc' = [wpc EXCEPT ![w] = "decided"]
    /\ UNCHANGED <<cfgProvider, cfgSecret, stored, root, numOf, nextNum, acked, wmsg,
                   strangerIn, failures, filedTo>>

\* create_ticket allocates the number inside the insert transaction.
Write(w) ==
    /\ wpc[w] = "decided"
    /\ LET m == wmsg[w] IN
         /\ IF wdec[w] = "raise"
            THEN /\ stored' = [stored EXCEPT ![m] = "ticket"]
                 /\ root' = [root EXCEPT ![m] = m]
                 /\ numOf' = [numOf EXCEPT ![m] = nextNum] /\ nextNum' = nextNum + 1
            ELSE /\ stored' = [stored EXCEPT ![m] = "comment"]
                 /\ root' = [root EXCEPT ![m] = wdec[w]]
                 /\ UNCHANGED <<numOf, nextNum>>
         /\ acked' = [acked EXCEPT ![m] = (IF wdec[w] = "raise" THEN "raised" ELSE "replied")
                                            \in AckOutcomes]
         \* store_attachments: Raised files them on the ticket, Replied(ticket,
         \* comment) on the comment the reply became. (Replies' files used to
         \* be filed with no comment, detached from their message.)
         /\ filedTo' = [filedTo EXCEPT ![m] =
                          IF m \notin WithAttachments THEN "none"
                          ELSE IF wdec[w] = "raise" THEN "ticket" ELSE "comment"]
    /\ Finish(w)
    /\ UNCHANGED <<cfgProvider, cfgSecret, strangerIn, failures>>

\* The database refuses the write: a 5xx, so the provider will try again.
WriteFails(w) ==
    /\ wpc[w] = "decided" /\ failures < MaxFailures
    /\ "write_failed" \notin AckOutcomes
    /\ failures' = failures + 1
    /\ Finish(w)
    /\ UNCHANGED <<cfgProvider, cfgSecret, stored, root, numOf, nextNum, acked, strangerIn,
                   filedTo>>

\* A teacher raises a ticket in the portal at the same time.
PortalRaise ==
    /\ numOf["portal"] = 0
    /\ numOf' = [numOf EXCEPT !["portal"] = nextNum] /\ nextNum' = nextNum + 1
    /\ UNCHANGED <<cfgProvider, cfgSecret, stored, root, acked, wpc, wmsg, wdec, wsaw,
                   strangerIn, failures, filedTo>>

\* Nothing left to do: every message answered, or the door is shut.
Done ==
    /\ \A w \in Workers : wpc[w] = "idle"
    /\ (\A m \in Msgs : acked[m]) \/ ~Enabled
    /\ UNCHANGED vars

Next ==
    \/ StrangerPost
    \/ PortalRaise
    \/ \E w \in Workers :
        \/ \E m \in Msgs : Deliver(w, m)
        \/ FindThread(w)
        \/ Write(w)
        \/ WriteFails(w)
    \/ Done

Spec == Init /\ [][Next]_vars
        /\ (\A w \in Workers : WF_vars(FindThread(w)) /\ WF_vars(Write(w)))
        /\ WF_vars(\E w \in Workers, m \in Msgs : Deliver(w, m))

\* ---- Sender authentication (providers.rs postmark_authentication) -------
Domains == {"district", "evil"}
\* from: the claimed From domain; controls: what the sender really controls;
\* env: the envelope (MAIL FROM) domain they chose; sig: whether they pasted
\* a DKIM-Signature header in.
AuthScenarios == [from : Domains, controls : Domains, env : Domains, sig : BOOLEAN]
\* What Postmark reports: SPF passes only for a domain the sender controls;
\* DKIM_VALID_AU only for a valid signature by the From domain, which only
\* that domain's owner can make.
SpfPass(sc)      == sc.env = sc.controls
DkimValidAu(sc)  == sc.sig /\ sc.from = sc.controls
Attributed(sc)   == (SpfPass(sc) /\ sc.env = sc.from) \/ DkimValidAu(sc)

\* ---- Properties -----------------------------------------------------------
DoorShutToStrangers == ~strangerIn
NothingWithoutDoor  == ~Enabled => \A m \in Msgs : stored[m] = "none"
NoLoop              == \A m \in Automatic : stored[m] = "none"
NoSplitThread       == \A w \in Workers : wpc[w] = "decided" /\ wdec[w] = "raise" => ~wsaw[w]
RepliesLandOnTickets ==
    \A m \in Msgs : stored[m] = "comment" => root[m] \in Msgs /\ stored[root[m]] = "ticket"
UniqueNumbers ==
    \A r1, r2 \in Raisers : r1 # r2 /\ numOf[r1] # 0 => numOf[r1] # numOf[r2]
NoSpoofedAttribution == \A sc \in AuthScenarios : Attributed(sc) => sc.from = sc.controls
\* A genuine sender is attributable: aligned SPF, or a real signature.
GenuineSendersAttributed ==
    \A sc \in AuthScenarios :
        sc.from = sc.controls /\ (sc.env = sc.from \/ sc.sig) => Attributed(sc)

\* A message's attachments sit on the row the message became.
AttachmentsFollowTheirMessage ==
    \A m \in Msgs : filedTo[m] # "none" => filedTo[m] = stored[m]

EventuallyAcked == Enabled => \A m \in Msgs : <>acked[m]
=============================================================================
