------------------------------ MODULE SecretSealing ------------------------------
(***************************************************************************)
(* Secrets at rest: the sealing wrapper around tenant configuration.      *)
(*                                                                         *)
(* Models: crates/core/src/db/sealing.rs (SealingConfigRepo: seal on put,  *)
(* unseal on get, empty is unset, a wrong key or tampering is an error,    *)
(* load_key's exact length) over crates/model/src/crypto.rs (AES-256-GCM:   *)
(* a fresh nonce per encryption, nonce || ciphertext || tag).              *)
(*                                                                         *)
(* Concurrency: two console tabs save a secret through the wrapper while   *)
(* a reader loads it; an operator may restart the process with a          *)
(* different master key (a restore with the wrong chalk.key); hand-written *)
(* SQL may leave an empty or tampered cell.                                *)
(*                                                                         *)
(* Abstractions: one secret column; a ciphertext is the record of the key *)
(* and plaintext it seals plus a nonce counter; the database stores rows   *)
(* atomically.                                                             *)
(*                                                                         *)
(* Properties: the database never holds a plaintext; a read through the   *)
(* right key returns exactly the last value saved; an unreadable secret is *)
(* an error, never "not configured" (which would invite an overwrite of a  *)
(* recoverable credential); an empty secret is stored as nothing; no two  *)
(* seals reuse a nonce.                                                    *)
(***************************************************************************)
\* @covers crates/core/src/db/sealing.rs
\* @covers crates/model/src/crypto.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
KeyBytes == 32
NonceBytes == 12
TagBytes == 16
\* A real ciphertext is at least a nonce and a tag; shorter is "unset" only
\* when it is empty, otherwise an error.
MinSealedBytes == 28

CONSTANTS Keys, Values, Writers, MaxNonce

Empty == ""
Absent == "absent"
VARIABLES
    key,        \* the master key the running process loaded
    cell,       \* the stored column: [kind, key, value, nonce]
    nonces,     \* nonces used under each key so far
    lastSaved,  \* the plaintext of the last successful save (Absent = none)
    savedKey,   \* the key that save sealed under
    lastRead    \* the outcome of the most recent read

vars == <<key, cell, nonces, lastSaved, savedKey, lastRead>>

Cells == [kind: {"null"}, key: {"none"}, value: {Absent}, nonce: {0}]
         \cup [kind: {"sealed"}, key: Keys, value: Values, nonce: 1..MaxNonce]
         \cup [kind: {"empty_bytes", "tampered"}, key: {"none"}, value: {Absent}, nonce: {0}]
\* A read outcome, with what had last been saved (and under which key) and
\* the key the reading process held.
Reads == [kind: {"none_yet", "absent", "value", "error"}, value: Values \cup {Absent},
          saved: Values \cup {Absent, Empty}, savedUnder: Keys \cup {"none"},
          readUnder: Keys \cup {"none"}]

TypeOK ==
    /\ key \in Keys
    /\ cell \in Cells
    /\ nonces \in [Keys -> SUBSET (1..MaxNonce)]
    /\ lastSaved \in Values \cup {Absent, Empty}
    /\ savedKey \in Keys \cup {"none"}
    /\ lastRead \in Reads

NullCell == [kind |-> "null", key |-> "none", value |-> Absent, nonce |-> 0]

Init ==
    /\ key \in Keys
    /\ cell = NullCell
    /\ nonces = [k \in Keys |-> {}]
    /\ lastSaved = Absent
    /\ savedKey = "none"
    /\ lastRead = [kind |-> "none_yet", value |-> Absent, saved |-> Absent,
                    savedUnder |-> "none", readUnder |-> "none"]

\* SealingConfigRepo::seal + put: None or b"" is unset; anything else is
\* encrypted under the loaded key with a nonce never used before.
Save(w, v) ==
    /\ IF v = Empty
       THEN /\ cell' = NullCell
            /\ UNCHANGED nonces
       ELSE \E n \in (1..MaxNonce) \ nonces[key] :
              /\ cell' = [kind |-> "sealed", key |-> key, value |-> v, nonce |-> n]
              /\ nonces' = [nonces EXCEPT ![key] = @ \cup {n}]
    /\ lastSaved' = v
    /\ savedKey' = key
    /\ UNCHANGED <<key, lastRead>>

\* SealingConfigRepo::unseal + get.
Load ==
    /\ LET outcome ==
         CASE cell.kind = "null" -> [kind |-> "absent", value |-> Absent]
           [] cell.kind = "empty_bytes" -> [kind |-> "absent", value |-> Absent]
           [] cell.kind = "sealed" /\ cell.key = key -> [kind |-> "value", value |-> cell.value]
           [] OTHER -> [kind |-> "error", value |-> Absent]
       IN lastRead' = [kind |-> outcome.kind, value |-> outcome.value, saved |-> lastSaved,
                       savedUnder |-> savedKey, readUnder |-> key]
    /\ UNCHANGED <<key, cell, nonces, lastSaved, savedKey>>

\* The process restarts with whatever chalk.key is on disk.
Restart ==
    /\ \E k \in Keys : key' = k
    /\ UNCHANGED <<cell, nonces, lastSaved, savedKey, lastRead>>

\* Hand-written SQL or a migration bug writes the raw column.
RawWrite ==
    /\ \E kind \in {"empty_bytes", "tampered"} :
          cell' = [kind |-> kind, key |-> "none", value |-> Absent, nonce |-> 0]
    /\ lastSaved' = Absent
    /\ savedKey' = "none"
    /\ UNCHANGED <<key, nonces, lastRead>>

Next ==
    \/ \E w \in Writers, v \in Values \cup {Empty} : Save(w, v)
    \/ Load \/ Restart \/ RawWrite

Spec == Init /\ [][Next]_vars

\* ---- Properties ----------------------------------------------------------

\* What sits in the column is never a plaintext secret.
NoPlaintextAtRest == cell.kind \in {"null", "sealed", "empty_bytes", "tampered"}

\* Read back through the key it was saved under, the last save is what
\* comes out, byte for byte.
RoundTrip ==
    (lastRead.saved \in Values /\ lastRead.savedUnder = lastRead.readUnder)
        => (lastRead.kind = "value" /\ lastRead.value = lastRead.saved)

\* A secret on file that the running key cannot open is an error, never
\* "absent": that would render as "not configured" and invite an operator
\* to overwrite a credential that is merely unreadable.
UnreadableIsAnError ==
    (lastRead.saved \in Values) => lastRead.kind # "absent"

\* Saving nothing reads back as nothing.
EmptyReadsAbsent ==
    (lastRead.saved = Empty) => lastRead.kind = "absent"

\* An empty secret is stored as nothing at all.
EmptyIsAbsent == (lastSaved = Empty) => cell = NullCell

\* The last save is exactly what is stored.
StoredIsLastSaved ==
    (lastSaved \in Values) => (cell.kind = "sealed" /\ cell.value = lastSaved /\ cell.key = savedKey)
=============================================================================
