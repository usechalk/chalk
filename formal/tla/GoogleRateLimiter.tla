------------------------------ MODULE GoogleRateLimiter ------------------------------
(***************************************************************************)
(* The client-side token bucket every Google Admin SDK call is paced       *)
(* through (RateLimiter in backoff.rs), as the CURRENT code implements it: *)
(* refill lazily under the lock; if no whole token is available, compute   *)
(* the wait, DROP the lock, sleep, then re-lock and zero the bucket.       *)
(***************************************************************************)
\* @covers crates/google-sync/src/backoff.rs
EXTENDS Naturals, Integers

StartsFull   == TRUE
TokensPerTick == 1

CONSTANTS Tasks, Capacity, MaxRequests

VARIABLES now, tokens, last, pc, wakeAt, done, admitted
vars == <<now, tokens, last, pc, wakeAt, done, admitted>>

Min(a, b) == IF a < b THEN a ELSE b
Avail == Min(Capacity, tokens + (now - last) * TokensPerTick)

Init ==
    /\ now = 0
    /\ tokens = IF StartsFull THEN Capacity ELSE 0
    /\ last = 0
    /\ pc = [t \in Tasks |-> "idle"]
    /\ wakeAt = [t \in Tasks |-> 0]
    /\ done = [t \in Tasks |-> 0]
    /\ admitted = 0

Acquire(t) ==
    /\ pc[t] = "idle"
    /\ done[t] < MaxRequests
    /\ last' = now
    /\ IF Avail >= 1
          THEN /\ tokens' = Avail - 1
               /\ pc' = [pc EXCEPT ![t] = "go"]
               /\ UNCHANGED wakeAt
          ELSE /\ tokens' = Avail
               /\ wakeAt' = [wakeAt EXCEPT ![t] = now + 1]
               /\ pc' = [pc EXCEPT ![t] = "sleep"]
    /\ UNCHANGED <<now, done, admitted>>

Wake(t) ==
    /\ pc[t] = "sleep"
    /\ now >= wakeAt[t]
    /\ tokens' = 0
    /\ last' = now
    /\ pc' = [pc EXCEPT ![t] = "go"]
    /\ UNCHANGED <<now, wakeAt, done, admitted>>

Send(t) ==
    /\ pc[t] = "go"
    /\ admitted' = admitted + 1
    /\ done' = [done EXCEPT ![t] = done[t] + 1]
    /\ pc' = [pc EXCEPT ![t] = "idle"]
    /\ UNCHANGED <<now, tokens, last, wakeAt>>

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
    /\ pc \in [Tasks -> {"idle", "sleep", "go"}]
    /\ done \in [Tasks -> 0..MaxRequests]

NeverOverAdmits == admitted <= Capacity + now * TokensPerTick

AllDone == \A t \in Tasks : done[t] = MaxRequests
EventuallyAllServed == <>AllDone
=============================================================================
