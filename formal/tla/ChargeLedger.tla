------------------------------ MODULE ChargeLedger ------------------------------
(***************************************************************************)
(* The fees ledger: assessing a charge, waiving it or recording it settled *)
(* elsewhere, and the balance a family is quoted.                          *)
(*                                                                         *)
(* Models: crates/model/src/models/charge.rs (ChargeStatus,                 *)
(* is_outstanding, can_transition_to, outstanding_balance_cents),          *)
(* crates/console/src/fees.rs (parse_dollars_to_cents, assess_charge,      *)
(* close_repair's fee, mark_lost's fee, waive/settle via set_disposition)  *)
(* and the repository's update_charge_status compare-and-set.              *)
(*                                                                         *)
(* Two console tabs act on the same charges: each disposition is the page  *)
(* read (the buttons only show on an outstanding charge) followed later by *)
(* the POST, which may arrive after the other tab's.                       *)
(*                                                                         *)
(* History: update_charge_status wrote the new status unconditionally. TLC *)
(* finds tab A settling and tab B (stale page) then waiving the same       *)
(* charge: settled -> waived, rewriting the record that the money came in  *)
(* (OnlyLedgerMoves, DispositionsAreFinal). It is now a compare-and-set on *)
(* status = 'assessed'. Separately, parse_dollars_to_cents read "-0.50" as *)
(* fifty cents and "1.-5" as ninety-five; ParseDollars pins the fixed      *)
(* behaviour.                                                              *)
(*                                                                         *)
(* Abstractions: typed amounts come from the ParseDollars table; charges   *)
(* are bounded by MaxCharges.                                              *)
(***************************************************************************)
\* @covers crates/model/src/models/charge.rs
\* @covers crates/console/src/fees.rs
EXTENDS Naturals, Integers, FiniteSets

\* ---- Conformance definitions: literal, read by the Rust test ------------
Statuses    == {"assessed", "waived", "settled_externally"}
Outstanding == {"assessed"}
Transitions == {<<"assessed", "waived">>, <<"assessed", "settled_externally">>}
\* parse_dollars_to_cents: typed text -> cents, -1 meaning "refused".
ParseDollars ==
    { <<"129.99", 12999>>, <<"$1,299.00", 129900>>, <<"25", 2500>>,
      <<" 0.50 ", 50>>, <<"0", 0>>, <<"129.9", -1>>, <<"129.999", -1>>,
      <<"-0.50", -1>>, <<"-5", -1>>, <<"1.-5", -1>>, <<"+5", -1>>,
      <<".50", -1>>, <<"abc", -1>>, <<"", -1>>,
      <<"999999999999999999999", -1>> }

CONSTANTS Tabs, MaxCharges

VARIABLES
    charges,    \* id -> [amount, status] (kind, reason and the insurance flag ride
                \* along unchanged and decide nothing here)
    nextId,
    moves,      \* ghost: every <<from, to>> status move ever written
    final,      \* ghost: id -> the status it first settled into, or "none"
    pc          \* tab -> in-flight disposition

vars == <<charges, nextId, moves, final, pc>>

Ids  == 1..MaxCharges
Idle == [op |-> "idle"]
Typed == {e[1] : e \in ParseDollars}
Parse(s) == CHOOSE v \in {e[2] : e \in {x \in ParseDollars : x[1] = s}} : TRUE

ChargeRec == [amount: Nat, status: Statuses]

TypeOK ==
    /\ DOMAIN charges \subseteq Ids
    /\ \A c \in DOMAIN charges : charges[c] \in ChargeRec
    /\ nextId \in 1..(MaxCharges + 1)
    /\ moves \subseteq Statuses \X Statuses
    /\ final \in [DOMAIN charges -> Statuses \cup {"none"}]
    /\ pc \in [Tabs -> {Idle} \cup [op: {"dispose"}, charge: Ids, to: Statuses]]

RECURSIVE SumOutstanding(_)
\* outstanding_balance_cents
SumOutstanding(S) ==
    IF S = {} THEN 0
    ELSE LET c == CHOOSE c \in S : TRUE
         IN (IF charges[c].status \in Outstanding THEN charges[c].amount ELSE 0)
            + SumOutstanding(S \ {c})

Balance == SumOutstanding(DOMAIN charges)

Init ==
    /\ charges = [c \in {} |-> [amount |-> 0, status |-> "assessed"]]
    /\ nextId = 1
    /\ moves = {}
    /\ final = [c \in {} |-> "none"]
    /\ pc = [t \in Tabs |-> Idle]

\* assess_charge / close_repair fee / mark_lost fee: the typed amount must
\* parse exactly and be positive ("bad_amount" otherwise, nothing written).
Assess(s) ==
    /\ nextId <= MaxCharges
    /\ Parse(s) > 0
    /\ charges' = [c \in DOMAIN charges \cup {nextId} |->
                     IF c = nextId
                     THEN [amount |-> Parse(s), status |-> "assessed"]
                     ELSE charges[c]]
    /\ final' = [c \in DOMAIN final \cup {nextId} |-> IF c = nextId THEN "none" ELSE final[c]]
    /\ nextId' = nextId + 1
    /\ UNCHANGED <<moves, pc>>

\* The user page: Waive / Mark settled buttons only on outstanding charges.
ReadPage(t, c, to) ==
    /\ pc[t] = Idle
    /\ c \in DOMAIN charges
    /\ charges[c].status \in Outstanding
    /\ to \in {"waived", "settled_externally"}
    /\ pc' = [pc EXCEPT ![t] = [op |-> "dispose", charge |-> c, to |-> to]]
    /\ UNCHANGED <<charges, nextId, moves, final>>

\* set_disposition + update_charge_status: compare-and-set on the status.
Post(t) ==
    LET r == pc[t]
        from == charges[r.charge].status
    IN
    /\ r.op = "dispose"
    /\ pc' = [pc EXCEPT ![t] = Idle]
    /\ IF <<from, r.to>> \in Transitions
         THEN /\ charges' = [charges EXCEPT ![r.charge].status = r.to]
              /\ moves' = moves \cup {<<from, r.to>>}
              /\ final' = [final EXCEPT ![r.charge] = IF @ = "none" THEN r.to ELSE @]
         ELSE UNCHANGED <<charges, moves, final>>      \* Ok(false): first answer stands
    /\ UNCHANGED nextId

Next ==
    \/ \E s \in Typed : Assess(s)
    \/ \E t \in Tabs, c \in Ids, to \in Statuses : ReadPage(t, c, to)
    \/ \E t \in Tabs : Post(t)

Spec == Init /\ [][Next]_vars /\ \A t \in Tabs : WF_vars(Post(t))

\* ---- Properties ----------------------------------------------------------
OnlyLedgerMoves == moves \subseteq Transitions

\* Waived and settled are final: a charge's status, once it leaves
\* "assessed", is the one it first moved to.
DispositionsAreFinal ==
    \A c \in DOMAIN charges : final[c] # "none" => charges[c].status = final[c]

\* Every recorded amount is a positive number of cents, and the quoted
\* balance never goes negative.
AmountsPositive == \A c \in DOMAIN charges : charges[c].amount > 0
BalanceNeverNegative == Balance >= 0

PostsFinish == \A t \in Tabs : (pc[t] # Idle) ~> (pc[t] = Idle)
=============================================================================
