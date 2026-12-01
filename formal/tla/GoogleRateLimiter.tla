------------------------------ MODULE GoogleRateLimiter ------------------------------
(***************************************************************************)
(* The client-side token bucket every Google Admin SDK call is paced       *)
(* through: RateLimiter in crates/google-sync/src/backoff.rs. One bucket   *)
(* is shared (Arc) by every clone of a client, so concurrent tasks contend *)
(* for it.                                                                 *)
(*                                                                         *)
(* Algorithm: under the lock, refill lazily from the elapsed time (capped  *)
(* at capacity), then RESERVE one token, letting the balance go negative.  *)
(* A negative balance is a queue of reservations; the caller sleeps for    *)
(* exactly its own deficit without touching the bucket again.              *)
(*                                                                         *)
(* History: the code used to drop the lock when the bucket was empty,      *)
(* sleep, then re-lock and zero the balance. TLC found the trace where a   *)
(* sleeper and a newcomer both spend the single token that refilled while  *)
(* the first slept (NeverOverAdmits violated with 2 tasks). Reserving      *)
(* under the lock is what makes the bound hold.                            *)
(*                                                                         *)
(* Abstractions: one tick = the time one token takes to refill            *)
(* (60s / requests_per_minute), so TokensPerTick is 1; balances are whole  *)
(* tokens. Properties: admissions never exceed capacity plus refill, and  *)
(* every caller is eventually served.                                      *)
(***************************************************************************)
\* @covers crates/google-sync/src/backoff.rs
EXTENDS Naturals, Integers, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
\* A new bucket allows a full minute's budget as an immediate burst.
StartsFull    == TRUE
\* Refill per tick when a tick is 60s / requests_per_minute.
TokensPerTick == 1
\* Production budget (DEFAULT_REQUESTS_PER_MINUTE); the cfg scales it down.
DefaultRequestsPerMinute == 500

CONSTANTS Tasks, Capacity, MaxRequests

VARIABLES now, tokens, last, pc, wakeAt, done, admitted
vars == <<now, tokens, last, pc, wakeAt, done, admitted>>

Min(a, b) == IF a < b THEN a ELSE b
\* The balance after lazily refilling for the time since `last`.
Avail == Min(Capacity, tokens + (now - last) * TokensPerTick)

Init ==
    /\ now = 0
    /\ tokens = IF StartsFull THEN Capacity ELSE 0
    /\ last = 0
    /\ pc = [t \in Tasks |-> "idle"]
    /\ wakeAt = [t \in Tasks |-> 0]
    /\ done = [t \in Tasks |-> 0]
    /\ admitted = 0

\* acquire(): one critical section that refills, reserves, and decides.
Acquire(t) ==
    /\ pc[t] = "idle"
    /\ done[t] < MaxRequests
    /\ last' = now
    /\ tokens' = Avail - 1
    /\ IF Avail - 1 >= 0
          THEN /\ pc' = [pc EXCEPT ![t] = "go"]
               /\ UNCHANGED wakeAt
          ELSE /\ wakeAt' = [wakeAt EXCEPT ![t] = now + (1 - Avail)]
               /\ pc' = [pc EXCEPT ![t] = "sleep"]
    /\ UNCHANGED <<now, done, admitted>>

\* The sleep ends; the reservation was already made, so the bucket is not
\* touched again.
Wake(t) ==
    /\ pc[t] = "sleep"
    /\ now >= wakeAt[t]
    /\ pc' = [pc EXCEPT ![t] = "go"]
    /\ UNCHANGED <<now, tokens, last, wakeAt, done, admitted>>

\* The request goes out to Google.
Send(t) ==
    /\ pc[t] = "go"
    /\ admitted' = admitted + 1
    /\ done' = [done EXCEPT ![t] = done[t] + 1]
    /\ pc' = [pc EXCEPT ![t] = "idle"]
    /\ UNCHANGED <<now, tokens, last, wakeAt>>

\* Time advances while someone sleeps or the bucket is still refilling.
Tick ==
    /\ \/ \E t \in Tasks : pc[t] = "sleep" /\ wakeAt[t] > now
       \/ Avail < Capacity /\ \E t \in Tasks : done[t] < MaxRequests
    /\ now' = now + 1
    /\ UNCHANGED <<tokens, last, pc, wakeAt, done, admitted>>

Next == Tick \/ \E t \in Tasks : Acquire(t) \/ Wake(t) \/ Send(t)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

TypeOK ==
    /\ now \in Nat
    /\ tokens \in Int
    /\ last \in Nat
    /\ pc \in [Tasks -> {"idle", "sleep", "go"}]
    /\ wakeAt \in [Tasks -> Nat]
    /\ done \in [Tasks -> 0..MaxRequests]
    /\ admitted \in Nat

\* The token-bucket contract: by any instant, no more requests have gone out
\* than the initial burst plus what has refilled since.
NeverOverAdmits == admitted <= Capacity + now * TokensPerTick

\* Debt is exactly a queue of reservations: the effective balance is never
\* lower than minus the number of callers still asleep on one.
DebtIsQueued ==
    Avail >= -Cardinality({t \in Tasks : pc[t] = "sleep"})

AllDone == \A t \in Tasks : done[t] = MaxRequests
EventuallyAllServed == <>AllDone
=============================================================================
