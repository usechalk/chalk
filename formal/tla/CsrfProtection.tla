------------------------------ MODULE CsrfProtection ------------------------------
(***************************************************************************)
(* CSRF protection for the console: the double-submit token.               *)
(*                                                                         *)
(* Models: crates/console/src/csrf.rs (csrf_middleware, needs_token, the   *)
(* exempt lists, the token cookie), the cookie attributes it sets through  *)
(* crates/model/src/cookies.rs, and the layering in                         *)
(* crates/console/src/lib.rs (`router`: the CSRF layer wraps the auth      *)
(* layer, so a mutation is token-checked before anything else runs).       *)
(*                                                                         *)
(* Concurrency: two tabs of the operator's browser render forms and submit *)
(* them in any order, while a hostile site sends any method to any path.   *)
(*                                                                         *)
(* Abstractions: the token is an opaque value; the hostile site can neither *)
(* read the operator's cookie (it is not the console's origin) nor plant   *)
(* one (SameSite=Strict, host-only), so the tokens it can send are its own *)
(* guesses. A path is one row of SamplePaths, classified as the code does. *)
(*                                                                         *)
(* Properties: no mutating request reaches a protected handler without     *)
(* presenting the cookie's token; the cookie is minted once and never      *)
(* rotated under an open form, so a tab rendered earlier still submits;    *)
(* safe methods always surface a token to the handler.                     *)
(***************************************************************************)
\* @covers crates/console/src/csrf.rs
\* @covers crates/console/src/lib.rs
\* @covers crates/model/src/cookies.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
Methods == {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
SafeMethods == {"GET", "HEAD", "OPTIONS"}
ExemptPrefixes == {"/health", "/api/", "/static/", "/inbound/"}
ExemptPaths == {"/login", "/login/totp", "/logout", "/set-password"}
\* <<path, how csrf.rs classifies it>>
SamplePaths == {
    <<"/settings/api-tokens", "protected">>,
    <<"/tickets/{id}/status", "protected">>,
    <<"/account/security/totp/disable", "protected">>,
    <<"/login", "exempt_path">>,
    <<"/logout", "exempt_path">>,
    <<"/api/oneroster/v1p1/users", "exempt_prefix">>,
    <<"/inbound/email", "exempt_prefix">>
}
TokenCookie == [name |-> "chalk_csrf", same_site |-> "Strict", http_only |-> FALSE,
                max_age_secs |-> 86400]

CONSTANTS Tabs, OperatorTokens, HostileTokens

NoToken == "none"
Paths == {p[1] : p \in SamplePaths}
ClassOf(path) == CHOOSE c \in {"protected", "exempt_path", "exempt_prefix"} :
                     <<path, c>> \in SamplePaths

VARIABLES
    cookie,     \* the operator's chalk_csrf cookie, or NoToken
    form,       \* [Tabs -> token embedded at render, or NoToken]
    minted,     \* how many times a cookie value was minted
    passed      \* the last request the CSRF layer handed on:
                \* <<origin, method, path, token sent, cookie>>, or <<>>

vars == <<cookie, form, minted, passed>>

TypeOK ==
    /\ cookie \in OperatorTokens \cup {NoToken}
    /\ form \in [Tabs -> OperatorTokens \cup {NoToken}]
    /\ minted \in 0..Cardinality(OperatorTokens)
    /\ passed \in {<<>>} \cup ({"operator", "hostile"} \X Methods \X Paths
                         \X (OperatorTokens \cup HostileTokens \cup {NoToken})
                         \X (OperatorTokens \cup {NoToken}))

Init ==
    /\ cookie = NoToken
    /\ form = [t \in Tabs |-> NoToken]
    /\ minted = 0
    /\ passed = <<>>

\* needs_token: every mutating method on a path that is not exempt.
NeedsToken(method, path) ==
    method \notin SafeMethods /\ ClassOf(path) = "protected"

\* What csrf_middleware does with a request carrying `sent` while the
\* browser's cookie is `jar`: hand it on, or refuse with 403.
Admits(method, path, sent, jar) ==
    IF NeedsToken(method, path)
    THEN jar # NoToken /\ sent = jar
    ELSE TRUE

\* A tab loads a page (any safe method): the middleware mints a cookie only
\* when there is none, and the form embeds the cookie's value.
Render(t) ==
    /\ \/ /\ cookie = NoToken
          /\ \E v \in OperatorTokens :
                /\ minted = 0
                /\ cookie' = v
                /\ form' = [form EXCEPT ![t] = v]
          /\ minted' = minted + 1
       \/ /\ cookie # NoToken
          /\ form' = [form EXCEPT ![t] = cookie]
          /\ UNCHANGED <<cookie, minted>>
    /\ UNCHANGED passed

\* A tab submits its form with any method to any path.
Submit(t, method, path) ==
    /\ form[t] # NoToken
    /\ IF Admits(method, path, form[t], cookie)
       THEN passed' = <<"operator", method, path, form[t], cookie>>
       ELSE UNCHANGED passed
    /\ UNCHANGED <<cookie, form, minted>>

\* The hostile site: no cookie travels cross-site (SameSite=Strict), and it
\* can only send tokens it made up.
Forge(method, path, sent) ==
    /\ IF Admits(method, path, sent, NoToken)
       THEN passed' = <<"hostile", method, path, sent, NoToken>>
       ELSE UNCHANGED passed
    /\ UNCHANGED <<cookie, form, minted>>

Next ==
    \/ \E t \in Tabs : Render(t)
    \/ \E t \in Tabs, m \in Methods, p \in Paths : Submit(t, m, p)
    \/ \E m \in Methods, p \in Paths, s \in HostileTokens \cup {NoToken} : Forge(m, p, s)

Spec == Init /\ [][Next]_vars

\* ---- Properties ----------------------------------------------------------

\* Every mutation on a protected path that got through presented the
\* cookie's own token, so it came from a page the console rendered.
NoForgedMutation ==
    passed # <<>> => LET r == passed IN
        (r[2] \notin SafeMethods /\ ClassOf(r[3]) = "protected")
            => (r[1] = "operator" /\ r[5] # NoToken /\ r[4] = r[5])

\* The cookie is minted once and never rotated under an open form, so a
\* form rendered in one tab still submits after another tab loads a page.
OpenFormsStayValid ==
    \A t \in Tabs : form[t] # NoToken => form[t] = cookie

MintedOnce == minted <= 1

\* Every hostile mutation of a protected path is refused.
HostileMutationsRefused ==
    passed # <<>> => LET r == passed IN r[1] = "hostile" => (r[2] \in SafeMethods \/ ClassOf(r[3]) # "protected")
=============================================================================
