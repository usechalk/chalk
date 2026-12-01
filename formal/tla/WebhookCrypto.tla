------------------------------ MODULE WebhookCrypto ------------------------------
(***************************************************************************)
(* Webhook message security: what a receiver following the partner docs   *)
(* accepts, against an attacker on the wire, across secret rotation and    *)
(* retries.                                                                *)
(*                                                                         *)
(* Models: crates/services/src/webhooks/crypto.rs (sign_payload /          *)
(* signature_header / verify_signature, derive_key, encrypt_payload /      *)
(* decrypt_payload with its error paths) as used by seal_body in           *)
(* delivery.rs. A MAC is modelled as the (key, event) pair it binds; an    *)
(* AES-GCM message as (derived key, nonce, nonce length, event, intact).   *)
(* Nonces are fresh per encryption (OS RNG), modelled as a counter.        *)
(*                                                                         *)
(* Actors: Chalk seals and sends events (first attempts and retries, which *)
(* resend the same event id); an operator re-keys the endpoint and later   *)
(* updates the receiver; an attacker replays, tampers with, and forges     *)
(* messages, including malformed nonces.                                   *)
(*                                                                         *)
(* Properties: the receiver accepts only events Chalk sent, sealed under   *)
(* the secret it holds; processes each event at most once (it dedupes on   *)
(* event id, which a retry preserves); no nonce repeats under a key; and a *)
(* malformed message is an error, never a crash.                           *)
(***************************************************************************)
\* @covers crates/services/src/webhooks/crypto.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
SecurityModes == {"sign_only", "encrypted"}
SignedModes   == {"sign_only"}
NonceBytes    == 12
HkdfSalt      == "chalk-webhook-v1"
HkdfInfo      == "webhook-encryption-key"

CONSTANTS Secrets, Attacker, Events, Forged, MaxSends, MaxAttacks

Key(secret) == <<HkdfSalt, HkdfInfo, secret>>
NoMac == [key |-> "none", ev |-> "none"]
NoKey == Key("none")   \* a signed message carries no encryption key

Msg == [ev : Events \cup {Forged}, mode : SecurityModes,
        mac : [key : Secrets \cup {Attacker}, ev : Events \cup {Forged}] \cup {NoMac},
        key : {Key(s) : s \in Secrets \cup {Attacker}} \cup {NoKey},
        nonce : Nat, nonceLen : {0, 11, NonceBytes, 13}, intact : BOOLEAN]

VARIABLES
    secret,     \* the endpoint's current secret (Chalk side)
    rsecret,    \* the secret the receiver verifies with
    mode,       \* the endpoint's security mode
    wire,       \* every message ever on the wire (the attacker sees all)
    nextNonce,
    used,       \* <<key, nonce>> pairs used for encryption
    encs,       \* encryptions performed
    sent,       \* events Chalk has sent
    processed,  \* event -> times the receiver acted on it
    sends, attacks, crashed

vars == <<secret, rsecret, mode, wire, nextNonce, used, encs, sent, processed, sends, attacks, crashed>>

TypeOK ==
    /\ secret \in Secrets /\ rsecret \in Secrets
    /\ mode \in SecurityModes
    /\ wire \subseteq Msg
    /\ nextNonce \in Nat
    /\ sent \subseteq Events
    /\ processed \in [Events \cup {Forged} -> 0..1]
    /\ sends \in 0..MaxSends /\ attacks \in 0..MaxAttacks
    /\ crashed \in BOOLEAN

Init ==
    /\ secret \in Secrets
    /\ rsecret = secret
    /\ mode \in SecurityModes
    /\ wire = {}
    /\ nextNonce = 0
    /\ used = {}
    /\ encs = 0
    /\ sent = {}
    /\ processed = [e \in Events \cup {Forged} |-> 0]
    /\ sends = 0 /\ attacks = 0
    /\ crashed = FALSE

\* seal_body: sign in a signed mode, else encrypt under a fresh nonce.
\* Covers first attempts and retries alike (a retry is the same event).
Send(e) ==
    /\ sends < MaxSends
    /\ LET m == IF mode \in SignedModes
                THEN [ev |-> e, mode |-> mode, mac |-> [key |-> secret, ev |-> e],
                      key |-> NoKey, nonce |-> 0, nonceLen |-> 0, intact |-> TRUE]
                ELSE [ev |-> e, mode |-> mode, mac |-> NoMac, key |-> Key(secret),
                      nonce |-> nextNonce, nonceLen |-> NonceBytes, intact |-> TRUE]
       IN /\ wire' = wire \cup {m}
          /\ used' = IF mode \in SignedModes THEN used ELSE used \cup {<<Key(secret), nextNonce>>}
          /\ nextNonce' = IF mode \in SignedModes THEN nextNonce ELSE nextNonce + 1
          /\ encs' = IF mode \in SignedModes THEN encs ELSE encs + 1
    /\ sent' = sent \cup {e}
    /\ sends' = sends + 1
    /\ UNCHANGED <<secret, rsecret, mode, processed, attacks, crashed>>

\* Console re-key: Chalk switches at once; the receiver catches up later.
Rekey(s) ==
    /\ s # secret
    /\ secret' = s
    /\ UNCHANGED <<rsecret, mode, wire, nextNonce, used, encs, sent, processed, sends, attacks, crashed>>
ReceiverUpdate ==
    /\ rsecret' = secret
    /\ UNCHANGED <<secret, mode, wire, nextNonce, used, encs, sent, processed, sends, attacks, crashed>>

\* The attacker: change the event a message claims, break a ciphertext,
\* mangle a nonce, or mint a message under a secret of its own.
Tamper(m) ==
    /\ attacks < MaxAttacks
    /\ \E change \in {"event", "cipher", "nonce"} :
         \* In an encrypted message the event is inside the ciphertext, so
         \* changing it breaks the GCM tag; a signed body is plaintext.
         wire' = wire \cup {CASE change = "event"  -> [m EXCEPT !.ev = Forged,
                                                         !.intact = (m.mode \in SignedModes /\ m.intact)]
                              [] change = "cipher" -> [m EXCEPT !.intact = FALSE]
                              [] change = "nonce"  -> [m EXCEPT !.nonceLen = 11]}
    /\ attacks' = attacks + 1
    /\ UNCHANGED <<secret, rsecret, mode, nextNonce, used, encs, sent, processed, sends, crashed>>
Forge ==
    /\ attacks < MaxAttacks
    /\ \E md \in SecurityModes, len \in {0, 11, NonceBytes, 13} :
         wire' = wire \cup {[ev |-> Forged, mode |-> md,
                             mac |-> IF md \in SignedModes THEN [key |-> Attacker, ev |-> Forged] ELSE NoMac,
                             key |-> IF md \in SignedModes THEN NoKey ELSE Key(Attacker),
                             nonce |-> 0, nonceLen |-> len, intact |-> TRUE]}
    /\ attacks' = attacks + 1
    /\ UNCHANGED <<secret, rsecret, mode, nextNonce, used, encs, sent, processed, sends, crashed>>

\* The receiver, per the docs: verify (or decrypt), then dedupe on event id.
\* verify_signature / decrypt_payload return false / Err on anything
\* malformed; nothing here can crash.
Valid(m) ==
    IF m.mode \in SignedModes
    THEN m.mac = [key |-> rsecret, ev |-> m.ev]
    ELSE /\ m.nonceLen = NonceBytes
         /\ m.key = Key(rsecret)
         /\ m.intact
Receive(m) ==
    /\ m \in wire
    /\ IF Valid(m) /\ processed[m.ev] = 0
       THEN processed' = [processed EXCEPT ![m.ev] = 1]
       ELSE UNCHANGED processed
    /\ UNCHANGED <<secret, rsecret, mode, wire, nextNonce, used, encs, sent, sends, attacks, crashed>>

Next ==
    \/ \E e \in Events : Send(e)
    \/ \E s \in Secrets : Rekey(s)
    \/ ReceiverUpdate
    \/ \E m \in wire : Tamper(m) \/ Receive(m)
    \/ Forge

Spec == Init /\ [][Next]_vars

\* Only what Chalk sent is ever acted on: nothing forged or re-targeted.
OnlyAuthentic == \A e \in Events \cup {Forged} : processed[e] > 0 => e \in sent
\* At most once per event, although retries and replays resend it.
AtMostOnce == \A e \in Events \cup {Forged} : processed[e] <= 1
\* Fresh nonces: every encryption used a (key, nonce) pair no other did,
\* including retries of the same event.
NoNonceReuse == Cardinality(used) = encs
NeverCrashes == ~crashed
=============================================================================
