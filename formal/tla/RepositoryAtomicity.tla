---------------------------- MODULE RepositoryAtomicity ----------------------------
(***************************************************************************)
(* The repository operations whose correctness depends on atomicity, run   *)
(* by two concurrent requests against either driver.                       *)
(*                                                                         *)
(* Models: crates/core/src/db/repository.rs (the contracts, and the       *)
(* ATOMIC_OPERATIONS table naming each operation's implementation          *)
(* strategy), crates/core/src/db/sqlite.rs and crates/core/src/db/         *)
(* postgres.rs (the implementations).                                      *)
(*                                                                         *)
(* Isolation, as the drivers really provide it:                            *)
(*  - SQLite serialises writers. A transaction opened with a plain BEGIN   *)
(*    that reads and then writes is aborted ("database is locked") if     *)
(*    another writer got in between: safe, but the loser sees an error     *)
(*    instead of an answer. BEGIN IMMEDIATE takes the write lock first.    *)
(*  - Postgres runs READ COMMITTED. A single statement re-checks its WHERE *)
(*    against the latest row version; a transaction that reads and then    *)
(*    writes acts on a stale read unless the read locked the row (FOR      *)
(*    UPDATE) or the transaction's first statement was the write.          *)
(*  - Statements on the pool with no transaction are separate atoms on     *)
(*    both drivers.                                                        *)
(*                                                                         *)
(* Abstractions: every operation reduces to one of three shapes over one   *)
(* contended row: "counter" (allocate the next number), "guard" (check a   *)
(* condition, then flip it: single-use tokens, claims, first-answer-wins)  *)
(* and "budget" (check remaining stock, then consume one unit). A request  *)
(* runs one operation; both requests may pick the same one, which is the  *)
(* race. The change-set status machine is modelled alongside: two commit   *)
(* workers and an operator re-arming, with a worker able to die.           *)
(*                                                                         *)
(* Properties: numbers are never shared; a guard is won at most once;      *)
(* stock is never overdrawn; no request fails merely because it raced;     *)
(* at most one commit loop runs per change set and a discarded set stays   *)
(* discarded; every request finishes.                                      *)
(***************************************************************************)
\* @covers crates/core/src/db/repository.rs
\* @covers crates/core/src/db/sqlite.rs
\* @covers crates/core/src/db/postgres.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
\* How each operation is implemented, identically in both drivers:
\*   "single_statement" one SQL statement (conditional UPDATE/DELETE ...
\*                      RETURNING, INSERT ... ON CONFLICT DO NOTHING)
\*   "write_first"      a transaction whose first statement writes the
\*                      contended row, locking it until commit
\*   "locked_read"      a transaction whose first statement reads the row
\*                      with a lock: SELECT ... FOR UPDATE on Postgres, a
\*                      BEGIN IMMEDIATE transaction on SQLite
Strategy == [
    create_ticket             |-> "write_first",
    consume_reset_token       |-> "single_statement",
    consume_magic_login_token |-> "single_statement",
    take_totp_challenge       |-> "single_statement",
    respond_attestation       |-> "single_statement",
    record_csat_score         |-> "single_statement",
    create_csat               |-> "single_statement",
    revoke_badge              |-> "single_statement",
    claim                     |-> "single_statement",
    discard_change_set        |-> "single_statement",
    finish_commit             |-> "single_statement",
    claim_for_commit          |-> "locked_read",
    mark_absent_records       |-> "locked_read",
    rearm_failed_items        |-> "write_first",
    create_attestation        |-> "write_first",
    create_repair             |-> "write_first",
    consume_for_repair        |-> "write_first",
    create_holding            |-> "write_first",
    adjust_item_total         |-> "write_first"
]
Shape == [
    create_ticket             |-> "counter",
    consume_reset_token       |-> "guard",
    consume_magic_login_token |-> "guard",
    take_totp_challenge       |-> "guard",
    respond_attestation       |-> "guard",
    record_csat_score         |-> "guard",
    create_csat               |-> "guard",
    revoke_badge              |-> "guard",
    claim                     |-> "guard",
    discard_change_set        |-> "guard",
    finish_commit             |-> "guard",
    claim_for_commit          |-> "guard",
    mark_absent_records       |-> "guard",
    rearm_failed_items        |-> "guard",
    create_attestation        |-> "guard",
    create_repair             |-> "guard",
    consume_for_repair        |-> "budget",
    create_holding            |-> "budget",
    adjust_item_total         |-> "budget"
]
\* Change-set status moves, each a conditional write on the stored status:
\* <<operation, from, to>>. "committing*" is a committing set whose commit
\* loop has outlived the liveness window (interrupted): the only committing
\* set a human may re-arm.
CommitTransitions == {
    <<"claim_for_commit", "planned", "committing">>,
    <<"finish_commit", "committing", "committed">>,
    <<"discard_change_set", "planned", "discarded">>,
    <<"rearm_failed_items", "committed", "planned">>,
    <<"rearm_failed_items", "committing*", "planned">>
}
Drivers == {"sqlite", "postgres"}

CONSTANTS Requests, Workers, Capacity

Ops        == DOMAIN Strategy
AtomicOn(d, s) == s \in {"single_statement", "write_first", "locked_read"}
Outcomes   == {"none", "won", "lost", "aborted"}
CsStatuses == {"planned", "committing", "committed", "discarded"}

VARIABLES
    driver,     \* which driver this behaviour runs on
    pc,         \* [Requests -> {"idle", "read", "done"}]
    op,         \* [Requests -> Ops]
    snap,       \* [Requests -> Nat] what the first read saw (a guard reads 0/1)
    snapVer,    \* [Requests -> Nat] the row version that read saw
    outcome,    \* [Requests -> Outcomes]
    counter,    \* next ticket number
    numbers,    \* [Requests -> Nat] number each create_ticket got (0 = none)
    used,       \* [Ops -> BOOLEAN] guard rows already flipped
    wins,       \* [Ops -> 0..2]    how many requests won each guard
    consumed,   \* [Ops -> Nat]     units consumed per budget row
    ver,        \* [Ops -> Nat]     row version, bumped by every write
    cs,         \* change-set stored status
    loop,       \* [Workers -> {"none", "alive", "dead"}] commit loops
    rearmed     \* re-arms performed (bounded)

reqVars == <<pc, op, snap, snapVer, outcome, counter, numbers, used, wins, consumed, ver>>
csVars  == <<cs, loop, rearmed>>
vars    == <<driver, reqVars, csVars>>

TypeOK ==
    /\ driver \in Drivers
    /\ pc \in [Requests -> {"idle", "read", "done"}]
    /\ op \in [Requests -> Ops]
    /\ snap \in [Requests -> Nat]
    /\ snapVer \in [Requests -> Nat]
    /\ outcome \in [Requests -> Outcomes]
    /\ counter \in Nat /\ numbers \in [Requests -> Nat]
    /\ used \in [Ops -> BOOLEAN] /\ wins \in [Ops -> 0..2]
    /\ consumed \in [Ops -> Nat] /\ ver \in [Ops -> Nat]
    /\ cs \in CsStatuses
    /\ loop \in [Workers -> {"none", "alive", "dead"}]
    /\ rearmed \in 0..1

Init ==
    /\ driver \in Drivers
    /\ pc = [r \in Requests |-> "idle"]
    /\ op \in [Requests -> Ops]
    /\ snap = [r \in Requests |-> 0]
    /\ snapVer = [r \in Requests |-> 0]
    /\ outcome = [r \in Requests |-> "none"]
    /\ counter = 1
    /\ numbers = [r \in Requests |-> 0]
    /\ used = [o \in Ops |-> FALSE]
    /\ wins = [o \in Ops |-> 0]
    /\ consumed = [o \in Ops |-> 0]
    /\ ver = [o \in Ops |-> 0]
    /\ cs = "planned"
    /\ loop = [w \in Workers |-> "none"]
    /\ rearmed = 0

\* ---- The three shapes: what an operation's read sees, and its write -------

Read(o) ==
    CASE Shape[o] = "counter" -> counter
      [] Shape[o] = "guard"   -> IF used[o] THEN 1 ELSE 0
      [] Shape[o] = "budget"  -> consumed[o]

\* Apply operation o for request r, deciding on the value `seen`. When the
\* operation is atomic, `seen` is the current value; when not, it may be
\* stale. Writes go to the live row (an INSERT adds a row to whatever is
\* there; a counter UPDATE written from a stale read stores seen + 1).
Write(r, o, seen) ==
    /\ ver' = [ver EXCEPT ![o] = @ + 1]
    /\ CASE Shape[o] = "counter" ->
              /\ numbers' = [numbers EXCEPT ![r] = seen]
              /\ counter' = seen + 1
              /\ outcome' = [outcome EXCEPT ![r] = "won"]
              /\ UNCHANGED <<used, wins, consumed>>
         [] Shape[o] = "guard" ->
              /\ IF seen = 0
                 THEN /\ used' = [used EXCEPT ![o] = TRUE]
                      /\ wins' = [wins EXCEPT ![o] = @ + 1]
                      /\ outcome' = [outcome EXCEPT ![r] = "won"]
                 ELSE /\ outcome' = [outcome EXCEPT ![r] = "lost"]
                      /\ UNCHANGED <<used, wins>>
              /\ UNCHANGED <<counter, numbers, consumed>>
         [] Shape[o] = "budget" ->
              /\ IF seen + 1 <= Capacity
                 THEN /\ consumed' = [consumed EXCEPT ![o] = @ + 1]
                      /\ outcome' = [outcome EXCEPT ![r] = "won"]
                 ELSE /\ outcome' = [outcome EXCEPT ![r] = "lost"]
                      /\ UNCHANGED consumed
              /\ UNCHANGED <<counter, numbers, used, wins>>

\* A request starts its operation. An atomic one completes in this step.
Begin(r) ==
    LET o == op[r] IN
    /\ pc[r] = "idle"
    /\ IF AtomicOn(driver, Strategy[o])
       THEN /\ Write(r, o, Read(o))
            /\ pc' = [pc EXCEPT ![r] = "done"]
            /\ UNCHANGED <<snap, snapVer>>
       ELSE /\ snap' = [snap EXCEPT ![r] = Read(o)]
            /\ snapVer' = [snapVer EXCEPT ![r] = ver[o]]
            /\ pc' = [pc EXCEPT ![r] = "read"]
            /\ UNCHANGED <<outcome, counter, numbers, used, wins, consumed, ver>>
    /\ UNCHANGED <<driver, op, csVars>>

\* The write half of a non-atomic operation. Only reachable when Strategy
\* names something weaker than the three atomic strategies ("unlocked_read":
\* a plain transaction reading then writing; "separate_statements": no
\* transaction at all).
Complete(r) ==
    LET o == op[r] IN
    /\ pc[r] = "read"
    /\ IF driver = "sqlite" /\ Strategy[o] = "unlocked_read" /\ ver[o] # snapVer[r]
       THEN /\ outcome' = [outcome EXCEPT ![r] = "aborted"]
            /\ UNCHANGED <<counter, numbers, used, wins, consumed, ver>>
       ELSE Write(r, o, snap[r])
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<driver, op, snap, snapVer, csVars>>

\* ---- The change-set status machine ----------------------------------------

Target(o, from)  == CHOOSE t \in CsStatuses : <<o, from, t>> \in CommitTransitions
Movable(o, from) == \E t \in CsStatuses : <<o, from, t>> \in CommitTransitions

\* The status a re-arm guard sees: a committing set whose loop is dead (the
\* liveness window elapsed) reads as interrupted.
Seen == IF cs = "committing" /\ \A w \in Workers : loop[w] # "alive"
        THEN "committing*" ELSE cs

ClaimForCommit(w) ==
    /\ loop[w] = "none"
    /\ Movable("claim_for_commit", cs)
    /\ cs' = Target("claim_for_commit", cs)
    /\ loop' = [loop EXCEPT ![w] = "alive"]
    /\ UNCHANGED <<driver, reqVars, rearmed>>

FinishCommit(w) ==
    /\ loop[w] = "alive"
    /\ cs' = IF Movable("finish_commit", cs) THEN Target("finish_commit", cs) ELSE cs
    /\ loop' = [loop EXCEPT ![w] = "none"]
    /\ UNCHANGED <<driver, reqVars, rearmed>>

WorkerDies(w) ==
    /\ loop[w] = "alive"
    /\ loop' = [loop EXCEPT ![w] = "dead"]
    /\ UNCHANGED <<driver, reqVars, cs, rearmed>>

Discard ==
    /\ Movable("discard_change_set", cs)
    /\ cs' = Target("discard_change_set", cs)
    /\ UNCHANGED <<driver, reqVars, loop, rearmed>>

Rearm ==
    /\ rearmed = 0
    /\ Movable("rearm_failed_items", Seen)
    /\ cs' = Target("rearm_failed_items", Seen)
    /\ rearmed' = 1
    /\ UNCHANGED <<driver, reqVars, loop>>

Settled ==
    /\ \A r \in Requests : pc[r] = "done"
    /\ \A w \in Workers : loop[w] # "alive"
    /\ UNCHANGED vars

Next ==
    \/ \E r \in Requests : Begin(r) \/ Complete(r)
    \/ \E w \in Workers : ClaimForCommit(w) \/ FinishCommit(w) \/ WorkerDies(w)
    \/ Discard \/ Rearm
    \/ Settled

Spec == Init /\ [][Next]_vars
        /\ \A r \in Requests : WF_vars(Begin(r)) /\ WF_vars(Complete(r))
        /\ \A w \in Workers : WF_vars(FinishCommit(w))

\* ---- Properties ------------------------------------------------------------

\* Two tickets never share a number.
UniqueNumbers ==
    \A r1, r2 \in Requests :
        (r1 # r2 /\ numbers[r1] # 0) => numbers[r1] # numbers[r2]

\* A token, claim or first answer is won at most once.
GuardWonAtMostOnce == \A o \in Ops : wins[o] <= 1

\* Stock is never overdrawn.
BudgetRespected == \A o \in Ops : consumed[o] <= Capacity

\* Racing is not an error: every finished request has a domain answer.
NoSpuriousAbort == \A r \in Requests : outcome[r] # "aborted"

\* One commit loop at a time per change set, and only while committing.
OneCommitLoop ==
    /\ Cardinality({w \in Workers : loop[w] = "alive"}) <= 1
    /\ (\E w \in Workers : loop[w] = "alive") => cs = "committing"

\* A discarded change set is never brought back.
DiscardedIsFinal == [][cs = "discarded" => cs' = "discarded"]_vars

\* Every request gets its answer.
RequestsFinish == <>(\A r \in Requests : pc[r] = "done")
=============================================================================
