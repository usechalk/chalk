------------------------------ MODULE WebhookDelivery ------------------------------
(***************************************************************************)
(* Webhook delivery: the outbox row, the attempt/retry state machine, and  *)
(* two retry workers racing over one delivery.                             *)
(*                                                                         *)
(* Models: crates/core/src/webhooks/delivery.rs (deliver, retry_one,       *)
(* status_after_attempt, retry_refusal), crates/core/src/webhooks/models.rs*)
(* (DeliveryStatus and its transitions), the guarded repository writes     *)
(* claim_delivery_attempt / record_delivery_outcome, and                   *)
(* crates/cli/src/commands/webhook.rs (`chalk webhook retry-pending`, the  *)
(* second worker beside `chalk serve`'s).                                  *)
(*                                                                         *)
(* Actors: the Emitter is `deliver()` called from a sync: it writes the    *)
(* row (already leased) and makes attempt 1. Workers are retry loops: each *)
(* claims a due row with a compare-and-set, re-checks the endpoint, sends, *)
(* and records with a compare-and-set on the attempt count. Any actor can  *)
(* crash mid-attempt (bounded), losing what it knew; the row stays.        *)
(* Abstractions: one delivery; time is the Expire action (a lease or retry *)
(* wait running out); the receiver answers with an outcome class.          *)
(*                                                                         *)
(* Properties: nothing is sent that is not recorded; a terminal status     *)
(* never changes (a slow worker cannot undo a recorded outcome); a         *)
(* retrying delivery always has an attempt left; every retry wait comes    *)
(* from the schedule; and every delivery eventually settles.               *)
(***************************************************************************)
\* @covers crates/core/src/webhooks/delivery.rs
\* @covers crates/core/src/webhooks/models.rs
\* @covers crates/cli/src/commands/webhook.rs
EXTENDS Naturals, Sequences, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
Statuses    == {"pending", "retrying", "delivered", "failed"}
Terminal    == {"delivered", "failed"}
Transitions == { <<"pending", "retrying">>, <<"pending", "delivered">>,
                 <<"pending", "failed">>, <<"retrying", "retrying">>,
                 <<"retrying", "delivered">>, <<"retrying", "failed">> }
Classes     == {"success", "permanent", "transient"}
MaxAttempts == 5
\* Status after attempt n ended in a class: before the last attempt, and at it.
AfterAttempt     == [success |-> "delivered", permanent |-> "failed", transient |-> "retrying"]
AfterLastAttempt == [success |-> "delivered", permanent |-> "failed", transient |-> "failed"]
\* Wait after attempt n fails (n = 1..MaxAttempts-1); also the claim lease.
BackoffSeconds == <<60, 300, 1800, 7200>>

CONSTANTS Emitter, Workers, MaxCrashes

Actors == {Emitter} \cup Workers
Idle   == [phase |-> "idle", expected |-> 0, result |-> "none", counted |-> FALSE]

VARIABLES
    row,       \* the webhook_deliveries row
    inflight,  \* what each actor is doing / knows
    enabled,   \* the endpoint's enabled flag
    received,  \* the receiver has acknowledged the event at least once
    crashes

vars == <<row, inflight, enabled, received, crashes>>

Waits == {0} \cup {BackoffSeconds[i] : i \in 1..Len(BackoffSeconds)}

TypeOK ==
    /\ row \in [exists : BOOLEAN, status : Statuses, attempts : 0..MaxAttempts,
                due : BOOLEAN, wait : Waits]
    /\ inflight \in [Actors -> [phase : {"idle", "claimed", "done"},
                                expected : 0..MaxAttempts,
                                result : Statuses \cup {"none"},
                                counted : BOOLEAN]]
    /\ enabled \in BOOLEAN
    /\ received \in BOOLEAN
    /\ crashes \in 0..MaxCrashes

StatusAfter(class, n) ==
    IF n >= MaxAttempts THEN AfterLastAttempt[class] ELSE AfterAttempt[class]

Init ==
    /\ row = [exists |-> FALSE, status |-> "pending", attempts |-> 0, due |-> FALSE, wait |-> 0]
    /\ inflight = [a \in Actors |-> Idle]
    /\ enabled = TRUE
    /\ received = FALSE
    /\ crashes = 0

\* deliver(): deliver_all only calls it for an enabled endpoint. The row is
\* written first, leased (not due), with attempts = 0; then attempt 1.
Emit ==
    /\ ~row.exists
    /\ enabled
    /\ row' = [exists |-> TRUE, status |-> "pending", attempts |-> 0, due |-> FALSE, wait |-> 0]
    /\ inflight' = [inflight EXCEPT ![Emitter] =
                       [phase |-> "claimed", expected |-> 0, result |-> "none", counted |-> FALSE]]
    /\ UNCHANGED <<enabled, received, crashes>>

\* claim_delivery_attempt: only a due, non-terminal row, and only with the
\* attempt count the worker read. Pushes the lease, so a second worker
\* cannot claim until it runs out.
Claim(w) ==
    /\ inflight[w].phase = "idle"
    /\ row.exists /\ row.status \notin Terminal /\ row.due
    /\ row' = [row EXCEPT !.due = FALSE]
    /\ inflight' = [inflight EXCEPT ![w] =
                       [phase |-> "claimed", expected |-> row.attempts, result |-> "none", counted |-> FALSE]]
    /\ UNCHANGED <<enabled, received, crashes>>

\* retry_refusal, then the HTTP attempt. A worker re-checks the endpoint
\* after claiming; the emitter does not (deliver_all checked it).
Decide(a) ==
    /\ inflight[a].phase = "claimed"
    /\ LET n == inflight[a].expected IN
       IF a \in Workers /\ (n >= MaxAttempts \/ ~enabled)
       THEN /\ inflight' = [inflight EXCEPT ![a].phase = "done", ![a].result = "failed",
                                            ![a].counted = FALSE]
            /\ UNCHANGED received
       ELSE \E c \in Classes :
              /\ inflight' = [inflight EXCEPT ![a].phase = "done",
                                              ![a].result = StatusAfter(c, n + 1),
                                              ![a].counted = TRUE]
              /\ received' = (received \/ c = "success")
    /\ UNCHANGED <<row, enabled, crashes>>

\* record_delivery_outcome: one guarded write, applied only if the row is
\* non-terminal and still at the attempt count the actor started from.
Record(a) ==
    /\ inflight[a].phase = "done"
    /\ LET n == inflight[a].expected
           r == inflight[a].result
           k == IF inflight[a].counted THEN n + 1 ELSE n
       IN IF row.attempts = n /\ row.status \notin Terminal
          THEN row' = [row EXCEPT !.status = r, !.attempts = k, !.due = FALSE,
                                  !.wait = IF r = "retrying" THEN BackoffSeconds[k] ELSE 0]
          ELSE UNCHANGED row
    /\ inflight' = [inflight EXCEPT ![a] = Idle]
    /\ UNCHANGED <<enabled, received, crashes>>

\* Time passes: a retry wait or a dead actor's lease runs out.
Expire ==
    /\ row.exists /\ row.status \notin Terminal /\ ~row.due
    /\ row' = [row EXCEPT !.due = TRUE]
    /\ UNCHANGED <<inflight, enabled, received, crashes>>

\* A process dies (or `chalk serve` shuts down) mid-attempt.
Crash(a) ==
    /\ inflight[a].phase # "idle"
    /\ crashes < MaxCrashes
    /\ inflight' = [inflight EXCEPT ![a] = Idle]
    /\ crashes' = crashes + 1
    /\ UNCHANGED <<row, enabled, received>>

\* An admin disables the endpoint at any moment.
Disable ==
    /\ enabled
    /\ enabled' = FALSE
    /\ UNCHANGED <<row, inflight, received, crashes>>

Next ==
    \/ Emit
    \/ \E w \in Workers : Claim(w)
    \/ \E a \in Actors : Decide(a) \/ Record(a) \/ Crash(a)
    \/ Expire
    \/ Disable

Fairness ==
    /\ WF_vars(Emit)
    /\ \A w \in Workers : WF_vars(Claim(w))
    /\ \A a \in Actors : WF_vars(Decide(a)) /\ WF_vars(Record(a))
    /\ WF_vars(Expire)

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---- Safety --------------------------------------------------------------
\* Outbox order: no actor is ever mid-attempt on a delivery with no row.
RecordedBeforeSent == (\E a \in Actors : inflight[a].phase # "idle") => row.exists
AttemptsBounded == row.attempts <= MaxAttempts
\* A retrying delivery always has an attempt left (it used to sit in
\* `retrying` for the last 12-hour wait with no attempt to come).
RetryingHasBudget == row.status = "retrying" => row.attempts < MaxAttempts
RetryWaitFromSchedule ==
    row.status = "retrying" => row.wait = BackoffSeconds[row.attempts]
DeliveredWasReceived == row.status = "delivered" => received

\* Action properties: a terminal outcome is final, and every status change
\* is in the transition table.
TerminalIsFinal ==
    [][row.status \in Terminal => (row'.status = row.status /\ row'.attempts = row.attempts)]_vars
TransitionsRespected ==
    [][(row.exists /\ row'.status # row.status) => <<row.status, row'.status>> \in Transitions]_vars

\* ---- Liveness ------------------------------------------------------------
\* At-least-once with a bound: every recorded delivery ends delivered or
\* failed (and stays so, by TerminalIsFinal). An endpoint disabled before
\* the sync emits anything gets no row at all, which is also correct.
EventuallySettled == row.exists ~> (row.status \in Terminal)
=============================================================================
