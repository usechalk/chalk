------------------------------ MODULE AttestationCampaign ------------------------------
(***************************************************************************)
(* Custody self-attestation (SS-2): campaigns ask every open loan's holder *)
(* "do you still have it?", through a tokened public link answered once.   *)
(*                                                                         *)
(* Models: crates/model/src/models/attestation.rs (Attestation,             *)
(* AttestCondition, answered), crates/console/src/attest.rs                *)
(* (attestations_page, start_campaign, resend_outstanding, attest_form,    *)
(* attest_submit, loan_in_scope) and the repository's create_attestation   *)
(* (one transaction behind the loan row lock) and respond_attestation      *)
(* ("WHERE responded_at IS NULL").                                         *)
(*                                                                         *)
(* Two console principals run campaigns at once: the district (no site     *)
(* boundary) and a building technician scoped to one school. A campaign is *)
(* a snapshot of the open loans it may see, then one create per loan. The  *)
(* holder may submit the form twice; the desk may check a loan in at any   *)
(* time.                                                                   *)
(*                                                                         *)
(* History, each a TLC counterexample against the code as it was:          *)
(*  - create_attestation counted pending asks and then inserted, outside   *)
(*    any transaction: two campaigns started together both created an ask  *)
(*    for the same loan (OnePendingAskPerLoan), and a loan checked in      *)
(*    after the snapshot still got one (AsksOnlyForOpenLoans);             *)
(*  - start, resend and the campaign table ignored the site boundary: a    *)
(*    building technician emailed every holder in the district             *)
(*    (CampaignsStayInScope).                                              *)
(*                                                                         *)
(* Abstractions: two loans at two schools; an ask's token is its id.       *)
(***************************************************************************)
\* @covers crates/model/src/models/attestation.rs
\* @covers crates/console/src/attest.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, read by the Rust test ------------
Conditions   == {"good", "fair", "poor", "broken"}
HaveAnswers  == {"yes", "no"}
MaxNoteChars == 500

CONSTANTS MaxAsks

\* The model's world: the district (no boundary) and a technician granted
\* school A; one loan at each school.
Principals == {"district", "tech"}
Scope      == [district |-> {"sA", "sB"}, tech |-> {"sA"}]
Loans      == {"l1", "l2"}
SchoolOf   == [l1 |-> "sA", l2 |-> "sB"]

VARIABLES
    open,       \* loan -> still checked out?
    asks,       \* ask id -> [loan, answered, has, condition, note, openAtCreate]
    nextAsk,
    emailed,    \* ghost: <<principal, loan>> for every ask a principal created or re-sent
    firstAnswer,\* ghost: ask id -> the first answer recorded, or Unanswered
    pc          \* principal -> loans its running campaign still has to visit

vars == <<open, asks, nextAsk, emailed, firstAnswer, pc>>

AskIds == 1..MaxAsks
\* attest_submit trims the note to MaxNoteChars characters.
Stored(n) == IF n > MaxNoteChars THEN MaxNoteChars ELSE n

InScope(p, l) == SchoolOf[l] \in Scope[p]
Unanswered == <<"none", "none">>
Pending(l) == {a \in DOMAIN asks : asks[a].loan = l /\ ~asks[a].answered}

TypeOK ==
    /\ open \in [Loans -> BOOLEAN]
    /\ DOMAIN asks \subseteq AskIds
    /\ \A a \in DOMAIN asks :
         asks[a] \in [loan: Loans, answered: BOOLEAN, has: HaveAnswers \cup {"none"},
                      condition: Conditions \cup {"none"}, note: 0..MaxNoteChars,
                      openAtCreate: BOOLEAN]
    /\ nextAsk \in 1..(MaxAsks + 1)
    /\ emailed \subseteq Principals \X Loans
    /\ firstAnswer \in [DOMAIN asks -> (HaveAnswers \cup {"none"}) \X (Conditions \cup {"none"})]
    /\ pc \in [Principals -> SUBSET Loans]

Init ==
    /\ open = [l \in Loans |-> TRUE]
    /\ asks = [a \in {} |-> {}]
    /\ nextAsk = 1
    /\ emailed = {}
    /\ firstAnswer = [a \in {} |-> Unanswered]
    /\ pc = [p \in Principals |-> {}]

\* start_campaign: snapshot of scoped_open_loans.
Start(p) ==
    /\ pc[p] = {}
    /\ pc' = [pc EXCEPT ![p] = {l \in Loans : open[l] /\ InScope(p, l)}]
    /\ pc[p]' # {}
    /\ UNCHANGED <<open, asks, nextAsk, emailed, firstAnswer>>

\* create_attestation for one loan of the snapshot: atomic behind the loan
\* row lock; refused for a closed loan or one with a pending ask. Only a
\* created ask is emailed.
CreateAsk(p, l) ==
    /\ l \in pc[p]
    /\ pc' = [pc EXCEPT ![p] = @ \ {l}]
    /\ IF open[l] /\ Pending(l) = {} /\ nextAsk <= MaxAsks
         THEN /\ asks' = [a \in DOMAIN asks \cup {nextAsk} |->
                    IF a = nextAsk
                    THEN [loan |-> l, answered |-> FALSE, has |-> "none",
                          condition |-> "none", note |-> 0, openAtCreate |-> open[l]]
                    ELSE asks[a]]
              /\ firstAnswer' = [a \in DOMAIN firstAnswer \cup {nextAsk} |->
                    IF a = nextAsk THEN Unanswered ELSE firstAnswer[a]]
              /\ nextAsk' = nextAsk + 1
              /\ emailed' = emailed \cup {<<p, l>>}
         ELSE UNCHANGED <<asks, firstAnswer, nextAsk, emailed>>
    /\ UNCHANGED open

\* resend_outstanding: every unanswered ask on an open loan in scope.
Resend(p) ==
    /\ emailed' = emailed \cup
         {<<p, asks[a].loan>> : a \in {x \in DOMAIN asks :
              ~asks[x].answered /\ open[asks[x].loan] /\ InScope(p, asks[x].loan)}}
    /\ UNCHANGED <<open, asks, nextAsk, firstAnswer, pc>>

\* attest_submit: first answer wins; the note is trimmed to MaxNoteChars.
Respond(a, h, c, n) ==
    /\ a \in DOMAIN asks
    /\ IF ~asks[a].answered
         THEN /\ asks' = [asks EXCEPT ![a] = [@ EXCEPT !.answered = TRUE, !.has = h,
                                                 !.condition = c, !.note = Stored(n)]]
              /\ firstAnswer' = [firstAnswer EXCEPT ![a] = <<h, c>>]
         ELSE UNCHANGED <<asks, firstAnswer>>        \* "Already answered"
    /\ UNCHANGED <<open, nextAsk, emailed, pc>>

CheckIn(l) ==
    /\ open[l]
    /\ open' = [open EXCEPT ![l] = FALSE]
    /\ UNCHANGED <<asks, nextAsk, emailed, firstAnswer, pc>>

Next ==
    \/ \E p \in Principals : Start(p) \/ Resend(p)
    \/ \E p \in Principals, l \in Loans : CreateAsk(p, l)
    \* Two different answers are enough to catch an overwrite; the over-long
    \* note exercises the trim.
    \/ \E a \in AskIds, h \in HaveAnswers : Respond(a, h, "broken", MaxNoteChars + 1)
    \/ \E l \in Loans : CheckIn(l)

Spec == Init /\ [][Next]_vars
        /\ \A p \in Principals, l \in Loans : WF_vars(CreateAsk(p, l))

\* ---- Properties ----------------------------------------------------------
OnePendingAskPerLoan == \A l \in Loans : Cardinality(Pending(l)) <= 1
AsksOnlyForOpenLoans == \A a \in DOMAIN asks : asks[a].openAtCreate
\* An answer, once recorded, is the answer: a second submission changes nothing.
AnsweredOnce ==
    \A a \in DOMAIN asks :
        asks[a].answered => firstAnswer[a] = <<asks[a].has, asks[a].condition>>
NotesFit == \A a \in DOMAIN asks : asks[a].note <= MaxNoteChars
CampaignsStayInScope == \A e \in emailed : InScope(e[1], e[2])
CampaignsFinish == \A p \in Principals : (pc[p] # {}) ~> (pc[p] = {})
=============================================================================
