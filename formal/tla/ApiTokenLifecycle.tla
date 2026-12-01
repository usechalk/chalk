------------------------------ MODULE ApiTokenLifecycle ------------------------------
(***************************************************************************)
(* API bearer tokens: minting, revocation, the bearer gate, and the read  *)
(* scope a token carries.                                                  *)
(*                                                                         *)
(* Models: crates/model/src/models/api_token.rs (ApiToken::mint, the digest *)
(* the gate looks tokens up by, is_active), crates/model/src/models/        *)
(* token_scope.rs (TokenScope: an empty dimension is unrestricted, an      *)
(* absent resource is allowed, an explicit false denies), the bearer gate  *)
(* `oneroster_bearer_middleware` in crates/console/src/auth.rs, and        *)
(* api_tokens_create / api_tokens_revoke in crates/console/src/lib.rs.     *)
(*                                                                         *)
(* Concurrency: two API clients present tokens while an administrator     *)
(* mints and revokes, and the gate's fire-and-forget last_used_at touch    *)
(* lands at any later moment, including after a revoke.                    *)
(*                                                                         *)
(* Abstractions: two tokens; a request asks for one resource at one        *)
(* school; a stored scope is valid, absent, or unparseable.                *)
(*                                                                         *)
(* Properties: a request is admitted only while its token is active, and   *)
(* never on an unparseable scope; a revoked token never becomes active     *)
(* again (the touch cannot undo a revoke) and keeps its first revocation   *)
(* time; an admitted request only sees what its scope allows; the          *)
(* plaintext is shown once.                                                *)
(***************************************************************************)
\* @covers crates/model/src/models/api_token.rs
\* @covers crates/model/src/models/token_scope.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
TokenPrefix == "chk_"
TokenRandomBytes == 32
DisplayPrefixChars == 8
DigestHexChars == 64
\* TokenScope's resource families, as they serialize.
Resources == {"orgs", "academicSessions", "users", "courses", "classes",
              "enrollments", "demographics", "devices", "tickets"}

CONSTANTS Tokens, Clients, Schools, MaxClock

\* The scope fixture each token is minted with: which schools, which
\* resources are explicitly denied, or a column the gate cannot parse.
ScopeKinds == {"unrestricted", "school_a_no_demographics", "corrupt"}
AllowedSchools(k) == IF k = "school_a_no_demographics" THEN {"a"} ELSE {}
DeniedResources(k) == IF k = "school_a_no_demographics" THEN {"demographics"} ELSE {}

\* The resources the model's clients ask for: one the fixture denies, one
\* it does not. (Every family behaves like one of these two.)
AskedResources == {"users", "demographics"}
ASSUME AskedResources \subseteq Resources

\* TokenScope::allows_resource and the org dimension: empty is unrestricted.
Allows(k, res, school) ==
    /\ res \in Resources \ DeniedResources(k)
    /\ (AllowedSchools(k) = {} \/ school \in AllowedSchools(k))

VARIABLES
    tok,        \* [Tokens -> [state, revokedAt, scope, shown]]
    clock,      \* coarse time for revoked_at
    req,        \* [Clients -> [pc, token, res, school]]
    touches,    \* pending fire-and-forget touches (set of tokens)
    breach,     \* a request was admitted that its token's state or scope forbids
    reactivated \* a revoked token was seen active again

vars == <<tok, clock, req, touches, breach, reactivated>>

TokRec == [state: {"unminted", "active", "revoked"}, revokedAt: 0..MaxClock,
           scope: ScopeKinds, shown: 0..2]
ReqRec == [pc: {"idle", "sent"}, token: Tokens, res: AskedResources, school: Schools]

TypeOK ==
    /\ tok \in [Tokens -> TokRec]
    /\ clock \in 0..MaxClock
    /\ req \in [Clients -> ReqRec]
    /\ touches \subseteq Tokens
    /\ reactivated \in BOOLEAN
    /\ breach \in BOOLEAN

Init ==
    /\ tok = [t \in Tokens |-> [state |-> "unminted", revokedAt |-> 0,
                                 scope |-> "unrestricted", shown |-> 0]]
    /\ clock = 0
    /\ req = [c \in Clients |-> [pc |-> "idle", token |-> CHOOSE t \in Tokens : TRUE,
                                  res |-> "users", school |-> CHOOSE s \in Schools : TRUE]]
    /\ touches = {}
    /\ breach = FALSE
    /\ reactivated = FALSE

\* api_tokens_create (or the marketplace) mints: only the digest is stored
\* and the plaintext is rendered in exactly this one response.
Mint(t, k) ==
    /\ tok[t].state = "unminted"
    /\ tok' = [tok EXCEPT ![t] = [state |-> "active", revokedAt |-> 0, scope |-> k,
                                  shown |-> @.shown + 1]]
    /\ UNCHANGED <<clock, req, touches, breach, reactivated>>

\* revoke_api_token: UPDATE ... SET revoked_at WHERE revoked_at IS NULL.
Revoke(t) ==
    /\ tok[t].state # "unminted"
    /\ IF tok[t].state = "active"
       THEN tok' = [tok EXCEPT ![t].state = "revoked", ![t].revokedAt = clock]
       ELSE UNCHANGED tok
    /\ UNCHANGED <<clock, req, touches, breach, reactivated>>

Tick ==
    /\ clock < MaxClock
    /\ clock' = clock + 1
    /\ UNCHANGED <<tok, req, touches, breach, reactivated>>

\* What the OneRoster handlers return for an admitted request: rows the
\* scope's predicates pass (TokenScope::allows_resource, org_in_scope).
Served(k, res, school) == Allows(k, res, school)

Send(c, t, res, s) ==
    /\ req[c].pc = "idle"
    /\ req' = [req EXCEPT ![c] = [pc |-> "sent", token |-> t, res |-> res, school |-> s]]
    /\ UNCHANGED <<tok, clock, touches, breach, reactivated>>

\* The gate: find_active_api_token_by_hash (WHERE revoked_at IS NULL) in one
\* statement. An unparseable scope is an error (500), never unrestricted.
\* Admitted, the handler serves only what the scope allows, and a touch is
\* spawned. `breach` records an admission the token's state or scope at
\* that instant forbids.
Gate(c) ==
    /\ req[c].pc = "sent"
    /\ LET t == req[c].token IN
       IF tok[t].state = "active" /\ tok[t].scope # "corrupt"
       THEN /\ breach' = (breach \/ (~Allows(tok[t].scope, req[c].res, req[c].school)
                                  /\ Served(tok[t].scope, req[c].res, req[c].school)))
            /\ touches' = touches \cup {t}
       ELSE UNCHANGED <<breach, touches>>
    /\ req' = [req EXCEPT ![c].pc = "idle"]
    /\ UNCHANGED <<tok, clock, reactivated>>

\* touch_api_token: UPDATE last_used_at only. It must not resurrect a token.
Touch(t) ==
    /\ t \in touches
    /\ touches' = touches \ {t}
    /\ UNCHANGED tok
    /\ reactivated' = (reactivated \/ (tok[t].state = "revoked" /\ tok'[t].state = "active"))
    /\ UNCHANGED <<clock, req, breach>>

Next ==
    \/ \E t \in Tokens, k \in ScopeKinds : Mint(t, k)
    \/ \E t \in Tokens : Revoke(t) \/ Touch(t)
    \/ Tick
    \/ \E c \in Clients : \/ Gate(c)
                          \/ \E t \in Tokens, res \in AskedResources, s \in Schools : Send(c, t, res, s)

Spec == Init /\ [][Next]_vars

\* ---- Properties ----------------------------------------------------------

\* Nothing is served beyond what an active, readable scope allows.
AdmittedWithinScope == ~breach

RevokedNeverReactivated == ~reactivated

\* Once revoked, a token stays revoked with its first revocation time.
RevocationIsFinal ==
    [][\A t \in Tokens : tok[t].state = "revoked"
         => (tok'[t].state = "revoked" /\ tok'[t].revokedAt = tok[t].revokedAt)]_vars

PlaintextShownOnce == \A t \in Tokens : tok[t].shown <= 1
=============================================================================
