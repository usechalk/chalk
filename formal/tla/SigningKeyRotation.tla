--------------------------- MODULE SigningKeyRotation ---------------------------
(***************************************************************************)
(* The IdP's signing key, the JWKS documents that publish it, and a        *)
(* relying party that caches them.                                         *)
(*                                                                         *)
(* Models: crates/idp/src/certs.rs (keypair generation; parsing the PEM in *)
(* either PKCS#1 or PKCS#8; the JWK and its key-derived kid; and          *)
(* sign_id_token, the one id_token signer), and the JWKS and the id_tokens *)
(* served by crates/idp/src/oidc.rs and clever_compat.rs.                  *)
(*                                                                         *)
(* The key is a file read at boot; rotating it means replacing the file    *)
(* and restarting. A relying party caches the JWKS by kid and refetches    *)
(* only when it sees a kid it does not know (the standard RP behaviour).   *)
(* So the kid must change exactly when the key does: a constant kid made   *)
(* every RP verify new tokens against the old cached key after a rotation. *)
(*                                                                         *)
(* Abstractions: keys are model values; Kid is injective (an RFC 7638      *)
(* thumbprint); "pkcs1" / "pkcs8" are the two PEM encodings of a key.      *)
(***************************************************************************)
\* @covers crates/idp/src/certs.rs
\* @covers crates/idp/src/oidc.rs
\* @covers crates/idp/src/clever_compat.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
\* PEM encodings the IdP accepts for its signing key (chalk init writes PKCS#8).
KeyEncodings == {"pkcs1", "pkcs8"}
\* The algorithm, key use and key type every published JWK carries.
JwkFields == [kty |-> "RSA", use |-> "sig", alg |-> "RS256"]
\* The kid is derived from the key (RFC 7638 thumbprint), not a constant.
KidDerivedFromKey == TRUE
\* Size of a generated key, in bits.
GeneratedKeyBits == 2048

CONSTANTS Keys, Rps, MaxBoots, NONE

\* RFC 7638: distinct keys have distinct thumbprints.
Kid(k) == IF KidDerivedFromKey THEN k ELSE "chalk-oidc-1"

VARIABLES
    key,        \* the key this boot signs with
    encoding,   \* how its file is encoded
    boots,      \* restarts so far
    tokens,     \* id_tokens issued: set of [kid, signer]
    cache,      \* [Rps -> set of <<kid, key>> | NONE]: each RP's JWKS cache
    checked     \* last verification: [token, usedKey, current] | NONE, where
                \* current is the key the server was signing with at the time

vars == <<key, encoding, boots, tokens, cache, checked>>

TypeOK ==
    /\ key \in Keys
    /\ encoding \in KeyEncodings
    /\ boots \in 0..MaxBoots
    /\ \A t \in tokens : t.signer \in Keys
    /\ \A r \in Rps : cache[r] = NONE \/ cache[r] \subseteq ({Kid(k) : k \in Keys} \X Keys)

Init ==
    /\ key \in Keys
    /\ encoding \in KeyEncodings
    /\ boots = 0
    /\ tokens = {}
    /\ cache = [r \in Rps |-> NONE]
    /\ checked = NONE

(* Whatever the encoding, the server parses the same key from it           *)
(* (certs::parse_rsa_private_key): the JWKS and the signer agree.          *)
Published == {<<Kid(key), key>>}

(* The operator swaps the key file (any encoding) and restarts.            *)
Rotate(k, enc) ==
    /\ boots < MaxBoots
    /\ k # key
    /\ key' = k
    /\ encoding' = enc
    /\ boots' = boots + 1
    /\ UNCHANGED <<tokens, cache, checked>>

(* The token endpoint signs an id_token, putting Kid(key) in its header.   *)
Sign ==
    /\ tokens' = tokens \cup {[kid |-> Kid(key), signer |-> key]}
    /\ UNCHANGED <<key, encoding, boots, cache, checked>>

(* A relying party verifies token t: a known kid uses the cached key; an   *)
(* unknown kid makes it refetch /jwks first.                               *)
Verify(r, t) ==
    /\ t \in tokens
    /\ LET known == cache[r] # NONE /\ \E p \in cache[r] : p[1] = t.kid
           jwks == IF known THEN cache[r] ELSE Published
       IN /\ cache' = [cache EXCEPT ![r] = jwks]
          /\ \/ /\ \E p \in jwks : p[1] = t.kid
                /\ checked' = [token |-> t, current |-> key,
                               usedKey |-> (CHOOSE p \in jwks : p[1] = t.kid)[2]]
             \/ /\ ~\E p \in jwks : p[1] = t.kid
                /\ checked' = [token |-> t, current |-> key, usedKey |-> NONE]
    /\ UNCHANGED <<key, encoding, boots, tokens>>

Next ==
    \/ \E k \in Keys, enc \in KeyEncodings : Rotate(k, enc)
    \/ Sign
    \/ \E r \in Rps, t \in tokens : Verify(r, t)

Spec == Init /\ [][Next]_vars

\* ---- Properties -----------------------------------------------------------
\* A relying party never checks a signature against a key other than the
\* one that made it: either it uses the signer's key, or it finds no key for
\* the kid (a token from a retired key, correctly refused).
NeverWrongKey ==
    checked # NONE => checked.usedKey \in {checked.token.signer, NONE}
\* A token signed with the key in service always verifies at any RP, whatever
\* that RP cached from an earlier boot.
CurrentTokensVerify ==
    checked # NONE /\ checked.token.signer = checked.current
        => checked.usedKey = checked.current
\* What the JWKS publishes is the key the server signs with.
JwksMatchesSigner == \A p \in Published : p[2] = key
=============================================================================
