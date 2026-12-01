------------------------- MODULE OidcAuthorizationCode -------------------------
(***************************************************************************)
(* The OAuth 2.0 authorization-code grant Chalk's IdP speaks three ways:   *)
(* plain OIDC (/idp/oidc), Clever-compatible and ClassLink-compatible.     *)
(*                                                                         *)
(* Models: authorize (code minting behind a portal session, the partner    *)
(* access check, consent deny), the token endpoint (client auth, atomic    *)
(* single-use redemption, expiry / client / redirect_uri binding, access   *)
(* token issuance into the access_tokens table), and bearer use of those   *)
(* tokens at each protocol's API.                                          *)
(*                                                                         *)
(* Concurrency: two redeemers race on the same code (a client retry, or a  *)
(* replay by whoever saw the code in a URL); browser tabs mint codes       *)
(* concurrently; partners and users can be disabled at any point.          *)
(*                                                                         *)
(* Abstractions: code and token values are opaque ids that are never       *)
(* reused; time is per-row "expired" flags flipped by Expire actions; a    *)
(* redirect_uri is "registered" or "unregistered" for the client named.    *)
(***************************************************************************)
\* @covers crates/idp/src/oidc.rs
\* @covers crates/idp/src/compat_common.rs
\* @covers crates/idp/src/clever_compat.rs
\* @covers crates/idp/src/classlink_compat.rs
\* @covers crates/model/src/models/sso.rs
\* @covers crates/model/src/models/access_token.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
\* SsoProtocol values (Display form) that run the authorization-code grant.
TokenProtocols == {"oidc", "clever-compatible", "classlink-compatible"}
\* The only grant_type any token endpoint accepts.
GrantTypes == {"authorization_code"}
\* Lifetimes (code: minutes, access token: seconds).
CodeTtlMinutes == 10
AccessTokenTtlSeconds == 3600
\* Why a redemption is refused once the client has authenticated.
RedeemRejections == {"not_found", "expired", "client_mismatch", "redirect_mismatch"}

CONSTANTS
    OidcApp, CleverApp,     \* two registered partners, different protocols
    Entitled, Outsider,     \* a user the partners admit, and one they do not
    CodeIds,                \* code values (never reused)
    Redeemers,              \* concurrent token-endpoint requests
    NONE                    \* model value: "no row"

Clients == {OidcApp, CleverApp}
Users == {Entitled, Outsider}
Uris == {"registered", "unregistered"}
Registered == {"registered"}

\* Partner protocol is fixed per boot (the partner list is resolved at serve).
Proto == [c \in Clients |-> IF c = OidcApp THEN "oidc" ELSE "clever-compatible"]
\* Role + audience admission (SsoPartner::is_accessible_by_role /
\* is_within_audience), fixed per user.
Admits == [u \in Users |-> IF u = Entitled THEN Clients ELSE {}]

VARIABLES
    enabled,    \* [Clients -> BOOLEAN]
    active,     \* [Users -> BOOLEAN]: status active and enabled_user
    codes,      \* [CodeIds -> row | NONE]: the oidc_authorization_codes table
    meta,       \* [CodeIds -> row]: every code ever minted (history)
    tokens,     \* set of access_tokens rows
    pc,         \* [Redeemers -> step]
    req,        \* [Redeemers -> what that request presented and read]
    issued,     \* [CodeIds -> Nat]: token responses produced per code
    redirect,   \* the last <<client, uri>> the IdP sent a browser to, or NONE
    grant       \* the last <<protocol, client, partnerEnabled>> a bearer API
                \* accepted, or NONE (the last one suffices: the invariant is
                \* checked in every state, so every grant is inspected)

vars == <<enabled, active, codes, meta, tokens, pc, req, issued, redirect, grant>>

Row == [client: Clients, user: Users, uri: Uris, expired: BOOLEAN, entitled: BOOLEAN]
Steps == {"idle", "looked_up", "consumed", "done"}

TypeOK ==
    /\ enabled \in [Clients -> BOOLEAN]
    /\ active \in [Users -> BOOLEAN]
    /\ codes \in [CodeIds -> Row \cup {NONE}]
    /\ \A k \in CodeIds : meta[k] \in Row \cup {NONE}
    /\ pc \in [Redeemers -> Steps]
    /\ issued \in [CodeIds -> Nat]
    /\ redirect \in (Clients \X Uris) \cup {NONE}
    /\ grant \in (TokenProtocols \X Clients \X BOOLEAN) \cup {NONE}

Init ==
    /\ enabled = [c \in Clients |-> TRUE]
    /\ active = [u \in Users |-> TRUE]
    /\ codes = [k \in CodeIds |-> NONE]
    /\ meta = [k \in CodeIds |-> NONE]
    /\ tokens = {}
    /\ pc = [r \in Redeemers |-> "idle"]
    /\ req = [r \in Redeemers |-> [code |-> NONE, client |-> NONE, uri |-> NONE, row |-> NONE]]
    /\ issued = [k \in CodeIds |-> 0]
    /\ redirect = NONE
    /\ grant = NONE

Fresh == {k \in CodeIds : meta[k] = NONE}

(* authorize, with a live portal session for user u. An unregistered       *)
(* redirect_uri is a 400 with no redirect at all. A user the partner does  *)
(* not admit, or an inactive one, is bounced back with error=access_denied *)
(* and no code; everyone else gets a code (compat_common::partner_access). *)
Authorize(u, c, uri) ==
    /\ enabled[c]
    /\ uri \in Registered
    /\ IF active[u] /\ c \in Admits[u]
       THEN \E k \in Fresh :
            LET row == [client |-> c, user |-> u, uri |-> uri, expired |-> FALSE,
                        entitled |-> active[u] /\ c \in Admits[u]]
            IN /\ codes' = [codes EXCEPT ![k] = row]
               /\ meta' = [meta EXCEPT ![k] = row]
       ELSE UNCHANGED <<codes, meta>>
    /\ redirect' = <<c, uri>>
    /\ UNCHANGED <<enabled, active, tokens, pc, req, issued, grant>>

(* The consent page's deny button: the client and redirect_uri are         *)
(* validated exactly as on approve before anything is redirected.          *)
Deny(c, uri) ==
    /\ enabled[c]
    /\ uri \in Registered
    /\ redirect' = <<c, uri>>
    /\ UNCHANGED <<enabled, active, codes, meta, tokens, pc, req, issued, grant>>

(* Token endpoint step 1: client c authenticated, presents code k with     *)
(* redirect_uri uri; the row is read.                                      *)
Lookup(r, k, c, uri) ==
    /\ pc[r] = "idle"
    /\ k \in CodeIds \ Fresh
    /\ enabled[c]
    /\ req' = [req EXCEPT ![r] = [code |-> k, client |-> c, uri |-> uri, row |-> codes[k]]]
    /\ pc' = [pc EXCEPT ![r] = IF codes[k] = NONE THEN "done" ELSE "looked_up"]
    /\ UNCHANGED <<enabled, active, codes, meta, tokens, issued, redirect, grant>>

(* Step 2: DELETE the row. Only the request whose DELETE removed it may go *)
(* on; one that lost the race is "not_found" (delete_oidc_code's bool).    *)
Consume(r) ==
    /\ pc[r] = "looked_up"
    /\ codes' = [codes EXCEPT ![req[r].code] = NONE]
    /\ pc' = [pc EXCEPT ![r] = IF codes[req[r].code] # NONE THEN "consumed" ELSE "done"]
    /\ UNCHANGED <<enabled, active, meta, tokens, req, issued, redirect, grant>>

(* Step 3: validate against the row read and the clock now, then issue.    *)
Issue(r) ==
    /\ pc[r] = "consumed"
    /\ LET k == req[r].code
           row == req[r].row
       IN IF /\ ~meta[k].expired
             /\ row.client = req[r].client
             /\ row.uri = req[r].uri
          THEN /\ tokens' = tokens \cup
                    {[code |-> k, client |-> row.client, user |-> row.user, expired |-> FALSE]}
               /\ issued' = [issued EXCEPT ![k] = @ + 1]
          ELSE UNCHANGED <<tokens, issued>>
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<enabled, active, codes, meta, req, redirect, grant>>

(* A protocol's API (userinfo, /v3.0/me, /v2/my/info) accepts bearer t     *)
(* only if it is an unexpired access_tokens row issued to an enabled       *)
(* partner of that same protocol.                                          *)
UseToken(p, t) ==
    /\ t \in tokens
    /\ ~t.expired
    /\ Proto[t.client] = p
    /\ enabled[t.client]
    /\ grant' = <<p, t.client, enabled[t.client]>>
    /\ UNCHANGED <<enabled, active, codes, meta, tokens, pc, req, issued, redirect>>

ExpireCode(k) ==
    /\ meta[k] # NONE
    /\ ~meta[k].expired
    /\ meta' = [meta EXCEPT ![k].expired = TRUE]
    /\ codes' = IF codes[k] = NONE THEN codes ELSE [codes EXCEPT ![k].expired = TRUE]
    /\ UNCHANGED <<enabled, active, tokens, pc, req, issued, redirect, grant>>

ExpireToken(t) ==
    /\ t \in tokens
    /\ ~t.expired
    /\ tokens' = (tokens \ {t}) \cup {[t EXCEPT !.expired = TRUE]}
    /\ UNCHANGED <<enabled, active, codes, meta, pc, req, issued, redirect, grant>>

DisablePartner(c) ==
    /\ enabled[c]
    /\ enabled' = [enabled EXCEPT ![c] = FALSE]
    /\ UNCHANGED <<active, codes, meta, tokens, pc, req, issued, redirect, grant>>

DisableUser(u) ==
    /\ active[u]
    /\ active' = [active EXCEPT ![u] = FALSE]
    /\ UNCHANGED <<enabled, codes, meta, tokens, pc, req, issued, redirect, grant>>

Next ==
    \/ \E u \in Users, c \in Clients, uri \in Uris : Authorize(u, c, uri)
    \/ \E c \in Clients, uri \in Uris : Deny(c, uri)
    \/ \E r \in Redeemers, k \in CodeIds, c \in Clients, uri \in Uris : Lookup(r, k, c, uri)
    \/ \E r \in Redeemers : Consume(r) \/ Issue(r)
    \/ \E p \in TokenProtocols, t \in tokens : UseToken(p, t)
    \/ \E k \in CodeIds : ExpireCode(k)
    \/ \E t \in tokens : ExpireToken(t)
    \/ \E c \in Clients : DisablePartner(c)
    \/ \E u \in Users : DisableUser(u)

Spec == Init /\ [][Next]_vars /\ \A r \in Redeemers : WF_vars(Consume(r) \/ Issue(r))

\* ---- Properties -----------------------------------------------------------
\* A code yields at most one token response, however many requests race.
CodeRedeemedAtMostOnce == \A k \in CodeIds : issued[k] <= 1
\* Tokens go only to the client the code was minted for, for its user.
TokenBoundToCode ==
    \A t \in tokens : t.client = meta[t.code].client /\ t.user = meta[t.code].user
\* Codes are minted only for users the partner admits, while active.
CodesOnlyForAdmittedUsers ==
    \A k \in CodeIds : meta[k] # NONE => meta[k].entitled
\* The IdP never sends a browser to a redirect_uri the client did not register.
RedirectsOnlyToRegistered == redirect # NONE => redirect[2] \in Registered
\* A protocol's API accepts only tokens issued to an enabled partner of that
\* protocol: an OIDC client's token is not a Clever API credential.
ApiIsolation == grant # NONE => grant[1] = Proto[grant[2]] /\ grant[3]
\* Every token-endpoint request that read a live row finishes.
RedemptionFinishes == \A r \in Redeemers : (pc[r] = "looked_up") ~> (pc[r] = "done")
=============================================================================
