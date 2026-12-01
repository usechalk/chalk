------------------------------ MODULE CustodyCirculation ------------------------------
(***************************************************************************)
(* The circulation desk: device check-out and check-in, loans, overdue.    *)
(*                                                                         *)
(* Models: crates/model/src/models/custody.rs (CustodyRecord, is_overdue,   *)
(* CHECKOUT_STATUSES), crates/console/src/custody.rs (check_out, check_in, *)
(* circulation), and the repository's check_out_custody /                  *)
(* check_in_custody transactions.                                          *)
(*                                                                         *)
(* Each desk request is two steps, as in the handler: an advisory          *)
(* pre-check that reads the loan table and the device status (and picks    *)
(* the words for a refusal), then ONE transaction that re-checks, writes   *)
(* the loan, the assignment and the audit event together, or writes        *)
(* nothing. Two desks interleave freely, and the device's status can be    *)
(* changed underneath them by the edit form or a lost/repair action.       *)
(*                                                                         *)
(* History: the code used to write the loan and then the assignment as two *)
(* separate writes. TLC finds the interleaving (desk A opens a loan, desk  *)
(* B checks it in and clears the assignment, desk A's assignment lands)    *)
(* that leaves a device assigned to someone with no open loan, violating   *)
(* AssignmentFollowsLoan; check_out_custody/check_in_custody made the two  *)
(* writes one transaction.                                                 *)
(*                                                                         *)
(* Abstractions: loans are records with a model-value id counter; time is  *)
(* a bounded tick; a due date is a tick or NoDue.                          *)
(***************************************************************************)
\* @covers crates/model/src/models/custody.rs
\* @covers crates/console/src/custody.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, read by the Rust test ------------
Statuses         == {"active", "repair", "storage", "retired", "deprovisioned", "lost"}
\* CHECKOUT_STATUSES: a device is only handed out from the shelf or service.
CheckoutStatuses == {"active", "storage"}
\* CustodyRecord::is_overdue, as a truth table over (open?, due date?, past?).
OverdueTable ==
    [ open_past_due    |-> TRUE,
      open_future_due  |-> FALSE,
      open_no_due      |-> FALSE,
      closed_past_due  |-> FALSE,
      closed_future_due |-> FALSE,
      closed_no_due    |-> FALSE ]

CONSTANTS Devices, Users, Desks, MaxTime, MaxLoans, NoUser, NoDue,
          StatusMoves   \* statuses ChangeStatus may move a device to (cfg keeps
                        \* one shelf and one off-shelf status: a smaller model,
                        \* the same guard exercised)

VARIABLES
    status,     \* device -> lifecycle status
    assigned,   \* device -> user holding it per the asset row, or NoUser
    loans,      \* set of loan records
    nextId,     \* loan id counter
    now,        \* clock tick
    pc          \* desk -> its in-flight request

vars == <<status, assigned, loans, nextId, now, pc>>

Times == 0..MaxTime
\* Due tick 0 is "future" at now = 0 and "past" after one tick, so with NoDue
\* these two choices reach every row of OverdueTable.
DueChoices == {0, NoDue}
Idle  == [op |-> "idle"]
\* A pre-check passed under the bound may still commit after it is spent.
LoanIds == 1..(MaxLoans + Cardinality(Desks))
LoanRec == [id: LoanIds, dev: Devices, user: Users, open: BOOLEAN,
            due: Times \cup {NoDue}, statusAtOpen: Statuses]
Requests ==
    {Idle}
    \cup [op: {"out"}, dev: Devices, user: Users, due: Times \cup {NoDue}]
    \cup [op: {"in"}, dev: Devices, loan: LoanIds]

TypeOK ==
    /\ status \in [Devices -> Statuses]
    /\ assigned \in [Devices -> Users \cup {NoUser}]
    /\ loans \subseteq LoanRec
    /\ nextId \in 1..(MaxLoans + Cardinality(Desks) + 1)
    /\ now \in Times
    /\ pc \in [Desks -> Requests]

OpenLoans(d) == {l \in loans : l.dev = d /\ l.open}

Case(l) ==
    LET o == IF l.open THEN "open" ELSE "closed"
        t == IF l.due = NoDue THEN "no_due"
             ELSE IF l.due < now THEN "past_due" ELSE "future_due"
    IN  CASE o = "open"   /\ t = "past_due"   -> "open_past_due"
          [] o = "open"   /\ t = "future_due" -> "open_future_due"
          [] o = "open"   /\ t = "no_due"     -> "open_no_due"
          [] o = "closed" /\ t = "past_due"   -> "closed_past_due"
          [] o = "closed" /\ t = "future_due" -> "closed_future_due"
          [] OTHER                            -> "closed_no_due"

IsOverdue(l) == OverdueTable[Case(l)]

Init ==
    /\ status = [d \in Devices |-> "active"]  \* ChangeStatus reaches the rest
    /\ assigned = [d \in Devices |-> NoUser]
    /\ loans = {}
    /\ nextId = 1
    /\ now = 0
    /\ pc = [k \in Desks |-> Idle]

\* -- check_out: pre-check (advisory, picks the refusal's words) ------------
PreCheckOut(k, d, u, due) ==
    /\ pc[k] = Idle
    /\ nextId <= MaxLoans
    /\ OpenLoans(d) = {}                 \* else "custody_open", nothing written
    /\ status[d] \in CheckoutStatuses     \* else "wrong_status", nothing written
    /\ pc' = [pc EXCEPT ![k] = [op |-> "out", dev |-> d, user |-> u, due |-> due]]
    /\ UNCHANGED <<status, assigned, loans, nextId, now>>

\* -- check_out_custody: one transaction; re-checks under the asset lock ---
CommitCheckOut(k) ==
    LET r == pc[k] IN
    /\ r.op = "out"
    /\ IF OpenLoans(r.dev) = {} /\ status[r.dev] \in CheckoutStatuses
         THEN /\ loans' = loans \cup
                   {[id |-> nextId, dev |-> r.dev, user |-> r.user, open |-> TRUE,
                     due |-> r.due, statusAtOpen |-> status[r.dev]]}
              /\ nextId' = nextId + 1
              /\ assigned' = [assigned EXCEPT ![r.dev] = r.user]
         ELSE UNCHANGED <<loans, nextId, assigned>>   \* Ok(false): "custody_open"
    /\ pc' = [pc EXCEPT ![k] = Idle]
    /\ UNCHANGED <<status, now>>

\* -- check_in: pre-check reads the open loan --------------------------------
PreCheckIn(k, d) ==
    /\ pc[k] = Idle
    /\ \E l \in OpenLoans(d) :
         pc' = [pc EXCEPT ![k] = [op |-> "in", dev |-> d, loan |-> l.id]]
    /\ UNCHANGED <<status, assigned, loans, nextId, now>>

\* -- check_in_custody: one transaction; closes only a still-open loan -----
CommitCheckIn(k) ==
    LET r == pc[k] IN
    /\ r.op = "in"
    /\ IF \E l \in loans : l.id = r.loan /\ l.dev = r.dev /\ l.open
         THEN /\ loans' = {IF l.id = r.loan THEN [l EXCEPT !.open = FALSE] ELSE l : l \in loans}
              /\ assigned' = [assigned EXCEPT ![r.dev] = NoUser]
         ELSE UNCHANGED <<loans, assigned>>   \* Ok(false): "custody_none"
    /\ pc' = [pc EXCEPT ![k] = Idle]
    /\ UNCHANGED <<status, nextId, now>>

\* The device's status moves underneath the desks (edit form, mark lost,
\* open repair): any status, at any time.
ChangeStatus(d, s) ==
    /\ status' = [status EXCEPT ![d] = s]
    /\ UNCHANGED <<assigned, loans, nextId, now, pc>>

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<status, assigned, loans, nextId, pc>>

Next ==
    \/ \E k \in Desks, d \in Devices, u \in Users, due \in DueChoices :
         PreCheckOut(k, d, u, due)
    \/ \E k \in Desks : CommitCheckOut(k) \/ CommitCheckIn(k)
    \/ \E k \in Desks, d \in Devices : PreCheckIn(k, d)
    \/ \E d \in Devices, s \in StatusMoves : ChangeStatus(d, s)
    \/ Tick

Spec == Init /\ [][Next]_vars
        /\ \A k \in Desks : WF_vars(CommitCheckOut(k)) /\ WF_vars(CommitCheckIn(k))

\* ---- Properties ----------------------------------------------------------
\* The partial unique index, and the transaction's re-check: never two open
\* loans on one device, however the desks interleave.
AtMostOneOpenLoan == \A d \in Devices : Cardinality(OpenLoans(d)) <= 1

\* The asset row's holder is exactly the open loan's holder; no open loan
\* means nobody (the desk is the only writer of the assignment in this model).
AssignmentFollowsLoan ==
    \A d \in Devices :
        assigned[d] = IF OpenLoans(d) = {} THEN NoUser
                      ELSE (CHOOSE l \in OpenLoans(d) : TRUE).user

\* A loan is only ever opened on a device that was on the shelf or in service
\* at the moment the transaction committed.
LoansOnlyFromTheShelf == \A l \in loans : l.statusAtOpen \in CheckoutStatuses

\* Returned late is history, not overdue.
OverdueOnlyWhileOpen == \A l \in loans : IsOverdue(l) => l.open

\* Every desk request finishes: a transaction either commits or refuses.
DeskRequestsFinish == \A k \in Desks : (pc[k] # Idle) ~> (pc[k] = Idle)

StateBound == nextId <= MaxLoans + 1
=============================================================================
