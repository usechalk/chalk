---------------------------- MODULE PasswordResetLink ----------------------------
(***************************************************************************)
(* The console's password-reset link: one single-use token, redeemed by    *)
(* POST /set-password.                                                     *)
(*                                                                         *)
(* Models: set_password_submit and reset_password in                       *)
(* crates/console/src/auth.rs: validate the form (length, confirmation),   *)
(* hash the new password off-thread, consume the token (one conditional    *)
(* UPDATE ... RETURNING, RepositoryAtomicity's consume_reset_token), then  *)
(* write the hash.                                                         *)
(*                                                                         *)
(* Concurrency: two browsers hold the same link (a double submit, or a     *)
(* forwarded mail) and submit it at once. Hashing can fail; so can the     *)
(* final database write.                                                   *)
(*                                                                         *)
(* History: the token used to be consumed BEFORE the hash, so a hashing    *)
(* failure spent the link and left the person with no password and no way *)
(* to set one (NoLinkLostToHashing). A database failure between consume   *)
(* and write still spends the link; closing that needs the two in one      *)
(* transaction, and is not claimed here.                                   *)
(*                                                                         *)
(* Properties: the link sets at most one password; it is never spent by an *)
(* attempt whose password could not be hashed; every attempt finishes.     *)
(***************************************************************************)
\* @covers crates/console/src/auth.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
\* reset_password hashes before it consumes the token.
ResetHashesBeforeConsuming == TRUE
\* The shortest password the form accepts.
MinPasswordLength == 12

CONSTANTS Browsers

VARIABLES
    link,         \* "live" | "spent"
    pc,           \* [Browsers -> "idle" | "hashed" | "consumed" | "done"]
    sets,         \* passwords written from this link
    lostToHashing \* ghost: an attempt spent the link, then failed to hash

vars == <<link, pc, sets, lostToHashing>>

Pcs == {"idle", "hashed", "consumed", "done"}

TypeOK ==
    /\ link \in {"live", "spent"}
    /\ pc \in [Browsers -> Pcs]
    /\ sets \in 0..Cardinality(Browsers)
    /\ lostToHashing \in BOOLEAN

Init ==
    /\ link = "live"
    /\ pc = [b \in Browsers |-> "idle"]
    /\ sets = 0
    /\ lostToHashing = FALSE

\* A form shorter than MinPasswordLength, or whose confirmation differs, is
\* refused before anything else happens.
RefuseForm(b) ==
    /\ pc[b] = "idle"
    /\ \E len \in {MinPasswordLength - 1, MinPasswordLength} :
         /\ len < MinPasswordLength
         /\ pc' = [pc EXCEPT ![b] = "done"]
    /\ UNCHANGED <<link, sets, lostToHashing>>

\* The consume: UPDATE ... WHERE consumed_at IS NULL ... RETURNING. Exactly
\* one of two racing attempts sees the row change.
Consume(b, next) ==
    IF link = "live"
    THEN /\ link' = "spent"
         /\ pc' = [pc EXCEPT ![b] = next]
    ELSE /\ pc' = [pc EXCEPT ![b] = "done"]   \* "invalid, expired, or already used"
         /\ UNCHANGED link

\* First step of a valid form.
Begin(b) ==
    /\ pc[b] = "idle"
    /\ IF ResetHashesBeforeConsuming
       THEN \E hashOk \in BOOLEAN :
              /\ pc' = [pc EXCEPT ![b] = IF hashOk THEN "hashed" ELSE "done"]
              /\ UNCHANGED <<link, lostToHashing>>
       ELSE /\ Consume(b, "hashed")   \* consumed first; the hash comes next
            /\ UNCHANGED lostToHashing
    /\ UNCHANGED sets

\* Second step: with the new order, consume; with the old, hash (which can
\* fail after the link was spent).
Second(b) ==
    /\ pc[b] = "hashed"
    /\ IF ResetHashesBeforeConsuming
       THEN /\ Consume(b, "consumed")
            /\ UNCHANGED lostToHashing
       ELSE \E hashOk \in BOOLEAN :
              /\ pc' = [pc EXCEPT ![b] = IF hashOk THEN "consumed" ELSE "done"]
              /\ lostToHashing' = (lostToHashing \/ ~hashOk)
              /\ UNCHANGED link
    /\ UNCHANGED sets

\* set_password_hash: succeeds, or fails (the link stays spent).
Write(b) ==
    /\ pc[b] = "consumed"
    /\ \E writeOk \in BOOLEAN : sets' = IF writeOk THEN sets + 1 ELSE sets
    /\ pc' = [pc EXCEPT ![b] = "done"]
    /\ UNCHANGED <<link, lostToHashing>>

Done == \A b \in Browsers : pc[b] = "done"

Next ==
    \/ \E b \in Browsers : RefuseForm(b) \/ Begin(b) \/ Second(b) \/ Write(b)
    \/ (Done /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars
        /\ \A b \in Browsers : WF_vars(Begin(b) \/ Second(b) \/ Write(b) \/ RefuseForm(b))

\* ---- Properties -----------------------------------------------------------

\* One link, at most one password.
LinkSetsOnePassword == sets <= 1

\* Spending the link is never the only effect of an attempt whose password
\* could not be hashed.
NoLinkLostToHashing == ~lostToHashing

\* Every submission is answered.
EveryAttemptFinishes == <>Done
=============================================================================
