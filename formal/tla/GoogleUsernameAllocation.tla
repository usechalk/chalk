------------------------------ MODULE GoogleUsernameAllocation ------------------------------
(***************************************************************************)
(* How a sync run picks Google usernames for the people it creates:        *)
(* crates/google-sync/src/username.rs (username_base, UsernameAllocator)   *)
(* as driven by the creation loop in sync.rs.                              *)
(*                                                                         *)
(* A run seeds the allocator with every address Chalk already holds, then  *)
(* allocates for each new person in roster order. A person's base comes    *)
(* from their name (BaseExamples, the literal table the Rust test checks   *)
(* username_base against); the candidates are the bare base, then base2,  *)
(* base3, ... compared case-insensitively.                                 *)
(*                                                                         *)
(* A person whose last create was a conflict (GoogleUserSync) already      *)
(* holds a stored address: UsernameAllocator::allocate_for lets it go for  *)
(* them, so the retry plans the same address again (or a lower one that   *)
(* came free, or a new base after a name change) and is never moved past  *)
(* the address Google holds, to jdoe2@, by its own reservation. Once let   *)
(* go it stays free for the rest of the run, unless another stored user   *)
(* still holds it too (alsoHeld: Chalk has since adopted that account for *)
(* someone else), when it stays taken.                                     *)
(*                                                                         *)
(* Abstractions: an address is <<base, suffix>> (suffix 1 = no number);    *)
(* "case" stands for any capitalisation of the same address. Cross-run    *)
(* uniqueness is GoogleUserSync's single-live-run guard, not this model.   *)
(* Properties: allocations are unique and never collide with an existing  *)
(* address other than one a retrying person let go; each is the least     *)
(* free candidate (so allocation is deterministic); a retry is never      *)
(* moved past its own address; everyone is eventually allocated.          *)
(***************************************************************************)
\* @covers crates/google-sync/src/username.rs
\* @covers crates/google-sync/src/sync.rs
EXTENDS Naturals, Sequences, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
FirstCollisionSuffix == 2
MaxLocalPartLen == 64
FallbackBase == "user"

\* <<given name, family name, base>>: ASCII folding, punctuation stripped,
\* and the fallback for a name with nothing usable. (SANY's lexer takes
\* Latin-1 only; the non-Latin-script fallback is unit-tested in Rust.)
BaseExamples ==
    { <<"John", "Doe", "jdoe">>,
      <<"Jane", "Doe", "jdoe">>,
      <<"José", "García", "jgarcia">>,
      <<"Mary-Jane", "O'Brien", "mobrien">>,
      <<"Zoë", "Ångström", "zangstrom">>,
      <<"-", "'", "user">>,
      <<"", "", "user">> }

\* People are numbered in roster order: the loop allocates for person 1, then
\* 2, ... (any order is a renaming, since every name assignment is explored).
CONSTANTS NumPeople, MaxSuffix

People == 1..NumPeople

Bases == {e[3] : e \in BaseExamples}
\* Suffix 1 is the bare base; then FirstCollisionSuffix, +1, ...
Suffixes == {1} \cup (FirstCollisionSuffix..MaxSuffix)
Cases == {"lower", "mixed"}
Addr(b, n) == <<b, n>>
\* No stored address: the person has never had a create planned.
NoAddr == <<"", 0>>

VARIABLES nameOf, existing, own, alsoHeld, next, allocated
vars == <<nameOf, existing, own, alsoHeld, next, allocated>>

\* Stored addresses let go so far: those of the people allocated up to and
\* including person p that no other stored user also holds.
Released(p) == ({own[q] : q \in 1..p} \ {NoAddr}) \ alsoHeld

\* An address is taken for person p if it, in any capitalisation, already
\* exists and has not been let go, or was already handed out in this run.
TakenFor(p, a) == (\E c \in Cases : <<a[1], a[2], c>> \in existing /\ a \notin Released(p))
                  \/ (\E q \in DOMAIN allocated : allocated[q] = a)
Taken(a) == TakenFor(next, a)

\* The candidate order: bare base, then increasing numbers.
Before(n, m) == (n = 1 /\ m # 1) \/ (n # 1 /\ m # 1 /\ n < m)

LeastFree(b) ==
    CHOOSE n \in Suffixes :
        /\ ~Taken(Addr(b, n))
        /\ \A m \in Suffixes : Before(m, n) => Taken(Addr(b, m))

Init ==
    /\ nameOf \in [People -> BaseExamples]
    \* Existing Google/Chalk addresses, with arbitrary capitalisation. Kept
    \* to the colliding bases so the model stays small.
    /\ existing \in SUBSET ({<<"jdoe", n, c>> : n \in {1, FirstCollisionSuffix}, c \in Cases}
                            \cup {<<FallbackBase, 1, c>> : c \in Cases})
    \* Some people retry a conflict: each holds a distinct stored address.
    /\ own \in [People -> {NoAddr} \cup {<<e[1], e[2]>> : e \in existing}]
    /\ \A p, q \in People : p # q /\ own[p] # NoAddr => own[p] # own[q]
    /\ alsoHeld \in SUBSET ({own[p] : p \in People} \ {NoAddr})
    /\ next = 1
    /\ allocated = [p \in {} |-> <<>>]

Allocate ==
    /\ next <= NumPeople
    /\ LET p == next
           b == nameOf[p][3]
       IN /\ \E n \in Suffixes : ~Taken(Addr(b, n))
          /\ allocated' = [q \in DOMAIN allocated \cup {p} |->
                              IF q = p THEN Addr(b, LeastFree(b)) ELSE allocated[q]]
    /\ next' = next + 1
    /\ UNCHANGED <<nameOf, existing, own, alsoHeld>>

Next == Allocate
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

TypeOK ==
    /\ nameOf \in [People -> BaseExamples]
    /\ own \in [People -> {NoAddr} \cup (Bases \X Suffixes)]
    /\ next \in 1..(NumPeople + 1)
    /\ DOMAIN allocated \subseteq People
    /\ \A p \in DOMAIN allocated : allocated[p][1] \in Bases /\ allocated[p][2] \in Suffixes

\* No two people share an address, in any capitalisation.
Unique ==
    \A p, q \in DOMAIN allocated : p # q => allocated[p] # allocated[q]

\* Nobody is handed an address that already existed, unless the person it
\* was stored for (them, or someone before them) let it go.
AvoidsExisting ==
    \A p \in DOMAIN allocated, c \in Cases :
        <<allocated[p][1], allocated[p][2], c>> \in existing => allocated[p] \in Released(p)

\* An address another stored user holds is never handed out, even to the
\* person whose conflict reserved it too.
NeverTakesAnotherHoldersAddress ==
    \A p \in DOMAIN allocated : allocated[p] \notin alsoHeld

\* Each address uses the person's own base.
UsesOwnBase ==
    \A p \in DOMAIN allocated : allocated[p][1] = nameOf[p][3]

\* Determinism: every lower candidate for that base was taken when it was
\* chosen (by an existing address not let go, or another person).
LeastCandidate ==
    \A p \in DOMAIN allocated :
        \A m \in Suffixes :
            Before(m, allocated[p][2]) =>
                \/ \E c \in Cases : /\ <<allocated[p][1], m, c>> \in existing
                                    /\ Addr(allocated[p][1], m) \notin Released(p)
                \/ \E q \in DOMAIN allocated : q # p /\ allocated[q] = Addr(allocated[p][1], m)

\* A retry with the same base is never moved past its own stored address
\* (jdoe@ to jdoe2@): the address Google holds is retried, and recorded as
\* a conflict again if it is still held. (An address another stored user
\* also holds is Chalk's for them, and avoided like any other.)
RetryKeepsItsAddress ==
    \A p \in DOMAIN allocated :
        (own[p] # NoAddr /\ own[p] \notin alsoHeld /\ own[p][1] = nameOf[p][3])
            => ~Before(own[p][2], allocated[p][2])

EveryoneAllocated == <>(DOMAIN allocated = People)
=============================================================================
