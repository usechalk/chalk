------------------------------ MODULE PlatformSeams ------------------------------
(***************************************************************************)
(* The platform seams: product analytics, the client-IP helper, the error *)
(* type, and the agent and marketplace extension points.                   *)
(*                                                                         *)
(* Models: crates/model/src/analytics.rs (AnalyticsSink/AnalyticsEvent: a   *)
(* console request emits an event only when a deployment wires a sink,     *)
(* and the event type has room for nothing but EventFields);               *)
(* crates/model/src/http.rs (extract_client_ip: the leftmost                *)
(* X-Forwarded-For entry, for audit records only); crates/core/src/        *)
(* error.rs (ChalkError: every kind displays with its prefix, and only     *)
(* Validation's message is written for the person who caused it);          *)
(* crates/agent/src/lib.rs (AgentService has no implementation, so         *)
(* nothing diagnoses, whatever [agent] says; validate_saml_config's       *)
(* checks; guide_saml_setup names only endpoints the IdP serves);         *)
(* crates/marketplace/src/lib.rs (off; contributes no webhook endpoints).  *)
(*                                                                         *)
(* Concurrency: two console requests from any role, any method, any        *)
(* route, any X-Forwarded-For; any operation may fail with any error kind; *)
(* [agent] and [marketplace] may be on or off.                             *)
(*                                                                         *)
(* Abstractions: the model keeps the last event, audit IP and failure;     *)
(* each is decided per request, independently of the others.              *)
(*                                                                         *)
(* Properties: no analytics event on a self-hosted install; events hold    *)
(* only a route template, method, role and name; an audit IP is the        *)
(* table's answer for its header; a person is shown an error's message     *)
(* only for a user-facing kind, and otherwise a generic page; the agent    *)
(* never runs and the marketplace never adds an endpoint.                  *)
(***************************************************************************)
\* @covers crates/model/src/analytics.rs
\* @covers crates/model/src/http.rs
\* @covers crates/model/src/error.rs
\* @covers crates/agent/src/lib.rs
\* @covers crates/marketplace/src/lib.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
\* AnalyticsEvent's fields, and the event names the console emits.
EventFields == {"name", "route", "method", "role"}
EventNames  == {"console_pageview", "console_action"}
\* FALSE: `chalk serve` never wires an analytics sink (hosted-only).
ServeWiresAnalytics == FALSE

\* extract_client_ip, as a table: <<X-Forwarded-For, result>>, where ""
\* is None (no header, an empty one, or an empty leftmost entry).
ClientIpTable == { <<"none", "">>,
                   <<"", "">>,
                   <<"203.0.113.50", "203.0.113.50">>,
                   <<"203.0.113.50, 70.41.3.18, 150.172.238.178", "203.0.113.50">>,
                   <<"  10.0.0.1 , 10.0.0.2", "10.0.0.1">>,
                   <<", 10.0.0.2", "">> }

\* ChalkError: every kind, the prefix its Display puts before the message,
\* and the kinds whose message is safe to show the person who caused it.
DisplayPrefix == [config |-> "configuration error: ", database |-> "database error: ",
                  io |-> "I/O error: ", serialization |-> "serialization error: ",
                  sync |-> "sync error: ", http |-> "HTTP error: ",
                  migration |-> "migration error: ", idp |-> "IDP error: ",
                  google_sync |-> "Google Sync error: ", auth |-> "authentication error: ",
                  saml |-> "SAML error: ", crypto |-> "crypto error: ",
                  platform_migration |-> "platform migration error: ",
                  webhook |-> "webhook error: ", validation |-> "",
                  oidc |-> "OIDC error: ", ad_sync |-> "AD Sync error: "]
UserFacingKinds == {"validation"}

\* chalk_agent::is_enabled, and the shipped AgentService implementations.
AgentEnabled == FALSE
AgentImplementations == {}
\* validate_saml_config: with the IdP off it reports only that; otherwise
\* one issue per missing piece, in this order.
SamlChecks == <<"idp_disabled", "public_url", "saml_cert", "saml_key", "idp_google">>
\* The IdP endpoints guide_saml_setup tells an admin to enter in Google.
GuideIdpPaths == {"/idp/saml/sso", "/idp/saml/metadata"}

\* chalk_marketplace::is_enabled, and what sync_webhook_endpoints returns.
MarketplaceEnabled == FALSE
MarketplaceEndpoints == {}

CONSTANTS Reqs

ErrorKinds  == DOMAIN DisplayPrefix
Roles       == {"admin", "read_only"}
Methods     == {"GET", "POST"}
\* Route templates: what MatchedPath holds, never the path with its ids.
Templates   == {"/devices/:id", "/tickets"}
XffInputs   == {p[1] : p \in ClientIpTable}
ClientIp(x) == (CHOOSE p \in ClientIpTable : p[1] = x)[2]

\* Each header has exactly one answer: the helper is a function.
ASSUME \A p, q \in ClientIpTable : p[1] = q[1] => p = q
\* Every kind has a Display; only user-facing ones show bare messages.
ASSUME \A k \in ErrorKinds : (DisplayPrefix[k] = "") <=> (k \in UserFacingKinds)

VARIABLES
    deployment,  \* "self_hosted" (`chalk serve`) | "hosted"
    agentOn,     \* [agent] enabled
    marketOn,    \* [marketplace] enabled
    pc,          \* Reqs -> "new" | "done"
    event,       \* the last analytics event captured, or NoEvent
    audit,       \* the client IP the last audit record got ("" is none)
    shown,       \* <<error kind, what the person saw>> for the last failure, or NoFailure
    diagnoses,   \* agent diagnoses produced
    endpoints    \* webhook endpoints contributed by the marketplace

vars == <<deployment, agentOn, marketOn, pc, event, audit, shown, diagnoses, endpoints>>

SinkWired == deployment = "hosted" \/ ServeWiresAnalytics
Events == [name : EventNames, route : Templates, method : Methods, role : Roles]
NoEvent == [name |-> "", route |-> "", method |-> "", role |-> ""]
NoFailure == <<"", "">>

TypeOK ==
    /\ deployment \in {"self_hosted", "hosted"}
    /\ agentOn \in BOOLEAN /\ marketOn \in BOOLEAN
    /\ pc \in [Reqs -> {"new", "done"}]
    /\ event \in {NoEvent} \cup Events
    /\ audit \in {ClientIp(x) : x \in XffInputs}
    /\ shown \in {NoFailure} \cup (ErrorKinds \X {"its_message", "generic_page"})
    /\ diagnoses \in Nat

Init ==
    /\ deployment \in {"self_hosted", "hosted"}
    /\ agentOn \in BOOLEAN /\ marketOn \in BOOLEAN
    /\ pc = [q \in Reqs |-> "new"]
    /\ event = NoEvent /\ audit = "" /\ shown = NoFailure
    /\ diagnoses = 0
    /\ endpoints = {}

\* One authenticated console request: audit the client IP, and capture an
\* event if a sink is wired (the auth middleware, after the route gate).
Request(q) ==
    /\ pc[q] = "new"
    /\ \E role \in Roles, m \in Methods, t \in Templates, x \in XffInputs, n \in EventNames :
         /\ audit' = ClientIp(x)
         /\ event' = IF SinkWired
                     THEN [name |-> n, route |-> t, method |-> m, role |-> role]
                     ELSE event
    /\ pc' = [pc EXCEPT ![q] = "done"]
    /\ UNCHANGED <<deployment, agentOn, marketOn, shown, diagnoses, endpoints>>

\* An operation behind a request fails with some ChalkError. The handler
\* renders a user-facing kind's message into the page; anything else is
\* logged and the person gets a generic page.
Fail ==
    /\ \E k \in ErrorKinds :
         shown' = <<k, IF k \in UserFacingKinds THEN "its_message" ELSE "generic_page">>
    /\ UNCHANGED <<deployment, agentOn, marketOn, pc, event, audit, diagnoses, endpoints>>

\* A sync fails and something asks the agent for a diagnosis.
Diagnose ==
    /\ diagnoses = 0
    /\ agentOn /\ AgentEnabled /\ AgentImplementations # {}
    /\ diagnoses' = diagnoses + 1
    /\ UNCHANGED <<deployment, agentOn, marketOn, pc, event, audit, shown, endpoints>>

\* The marketplace's webhook endpoints are folded into the registry.
SyncMarketplace ==
    /\ marketOn /\ MarketplaceEnabled
    /\ endpoints' = endpoints \cup MarketplaceEndpoints
    /\ UNCHANGED <<deployment, agentOn, marketOn, pc, event, audit, shown, diagnoses>>

Next == (\E q \in Reqs : Request(q)) \/ Fail \/ Diagnose \/ SyncMarketplace

\* Safety only: none of these seams makes a progress promise of its own.
Spec == Init /\ [][Next]_vars

\* ---- Properties ------------------------------------------------------------

NoAnalyticsSelfHosted == deployment = "self_hosted" => event = NoEvent

\* An event is a template, a method, a role and a name: nothing else fits.
EventsCarryNoIdentity == DOMAIN event = EventFields

\* A person sees an error's own message only when its Display is that bare
\* message, written for them; a database or upstream error is never shown.
NoInternalErrorShown == shown[2] = "its_message" => DisplayPrefix[shown[1]] = ""

AgentNeverRuns == diagnoses = 0

MarketplaceAddsNothing == endpoints = {}
=============================================================================
