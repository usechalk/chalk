------------------------------ MODULE ConsoleAuthorization ------------------------------
(***************************************************************************)
(* Console authorization (GP-2): what a signed-in console account may do   *)
(* and where, decided before any handler runs.                             *)
(*                                                                         *)
(* Models: crates/console/src/authz.rs (route_authz, Principal,            *)
(* AppState::resolve_principal), the permission gate in                    *)
(* crates/console/src/auth.rs (auth_middleware), the presets in            *)
(* crates/model/src/models/permission.rs, SiteScope in                      *)
(* crates/model/src/models/site_scope.rs, and the admin surfaces that       *)
(* change a user's access in crates/console/src/permissions_ui.rs and      *)
(* crates/console/src/lib.rs (console_users_toggle).                       *)
(*                                                                         *)
(* Concurrency: two requests from the same account's sessions run while an *)
(* administrator re-assigns its permission set and site grants, disables   *)
(* or re-enables it, and creates or deletes permission sets.  Every store  *)
(* read may fail.                                                          *)
(*                                                                         *)
(* Abstractions: one console account (the shared password and SSO-less    *)
(* principals resolve to Principal::unrestricted and need no model; a      *)
(* magic-link principal is unrestricted while the roster still lists its   *)
(* Administrator: ConsoleSession's DemotedAdminServedNothing);             *)
(* a route is one row of RouteTable; a site scope is the set of            *)
(* school values it can see, "null" standing for rows with no school.      *)
(* There is no console surface that edits a set's contents or an account's *)
(* role, so both are fixed once chosen.                                    *)
(*                                                                         *)
(* Properties: a handler only ever runs with permissions and a site scope  *)
(* that the account actually held, while active, at some instant during    *)
(* the request (no widening from a torn read or a store error); a store    *)
(* error resolves to nothing (fail closed); an undeclared mutating route   *)
(* never reaches a handler; an assigned set always exists; every request   *)
(* is decided.                                                             *)
(***************************************************************************)
\* @covers crates/console/src/authz.rs
\* @covers crates/console/src/permissions_ui.rs
\* @covers crates/model/src/models/permission.rs
\* @covers crates/model/src/models/site_scope.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
Roles == {"admin", "technician", "read_only"}

Permissions == {
    "assets.view", "assets.edit", "assets.sync",
    "custody.view", "custody.manage",
    "fees.view", "fees.assess", "fees.waive", "repairs.manage",
    "items.view", "items.manage",
    "tickets.view", "tickets.work", "tickets.configure",
    "kb.view", "kb.edit",
    "reports.view", "reports.build",
    "identity.view", "identity.badges", "identity.sso",
    "settings.sync_config", "webhooks.manage",
    "settings.view", "audit.view", "apitokens.manage", "consoleusers.manage"
}

ReadPermissions == {
    "assets.view", "custody.view", "fees.view", "items.view", "tickets.view",
    "kb.view", "reports.view", "identity.view", "settings.view", "audit.view"
}

\* The built-in presets, computed in code by `preset_for`.
Presets == [
    admin |-> {
        "assets.view", "assets.edit", "assets.sync",
        "custody.view", "custody.manage",
        "fees.view", "fees.assess", "fees.waive", "repairs.manage",
        "items.view", "items.manage",
        "tickets.view", "tickets.work", "tickets.configure",
        "kb.view", "kb.edit",
        "reports.view", "reports.build",
        "identity.view", "identity.badges", "identity.sso",
        "settings.sync_config", "webhooks.manage",
        "settings.view", "audit.view", "apitokens.manage", "consoleusers.manage"
    },
    technician |-> {
        "assets.view", "assets.edit", "assets.sync",
        "custody.view", "custody.manage",
        "fees.view", "fees.assess", "fees.waive", "repairs.manage",
        "items.view", "items.manage",
        "tickets.view", "tickets.work", "tickets.configure",
        "kb.view", "kb.edit",
        "reports.view", "reports.build",
        "identity.view", "identity.badges", "identity.sso",
        "settings.sync_config", "webhooks.manage",
        "settings.view", "audit.view", "apitokens.manage"
    },
    read_only |-> {
        "assets.view", "custody.view", "fees.view", "items.view", "tickets.view",
        "kb.view", "reports.view", "identity.view", "settings.view", "audit.view"
    }
]

\* Methods that never change state; every other method is mutating.
SafeMethods == {"GET", "HEAD", "OPTIONS"}

\* A sample of route_authz, one row per kind of decision:
\* <<method, matched route template, kind, permission>>.
RouteTable == {
    <<"GET", "/tickets", "read", "tickets.view">>,
    <<"POST", "/devices/{id}/checkout", "write", "custody.manage">>,
    <<"GET", "/settings/console-users", "read", "consoleusers.manage">>,
    <<"POST", "/logout", "self", "">>,
    <<"GET", "/login", "public", "">>,
    <<"POST", "/an/undeclared/surface", "undeclared", "">>,
    <<"GET", "/an/undeclared/page", "undeclared", "">>,
    <<"GET", "/attachments/{id}", "read", "tickets.view">>
}

\* Declared routes that sit under a public path (is_public_path), so the
\* gate never runs and the handler must apply the declaration itself
\* (ticket_files::may_see -> console_may_see).
PublicPathRoutes == {"/attachments/{id}"}

\* What a store error resolves to: no permissions, no schools.
FailClosedPermissions == {}

\* ---- Model fixtures (not conformance facts) -----------------------------
\* Two district-defined sets: a circulation desk and an auditor.
CustomSets == [
    desk |-> {"assets.view", "custody.view", "custody.manage"},
    auditor |-> {"audit.view", "settings.view"}
]
SetNames == DOMAIN CustomSets
NoSet == "none"
Schools == {"a"}
Everywhere == Schools \cup {"null"}
MaxSeen == 2

CONSTANTS Reqs     \* concurrent requests carrying the account's session

VARIABLES
    status,     \* "active" | "disabled"           (console_users.status)
    role,       \* fixed once chosen                (console_users.role)
    assigned,   \* a set name or NoSet              (console_users.permission_set_id)
    sites,      \* granted schools                  (console_user_sites)
    unscoped,   \* include_unscoped                 (console_users.include_unscoped)
    setExists,  \* [SetNames -> BOOLEAN]            (permission_sets rows)
    req         \* per-request pipeline state

vars == <<status, role, assigned, sites, unscoped, setExists, req>>

\* What the account may see with these grants (SiteScope::permits).
Visible(si, un) ==
    IF si = {} THEN Everywhere
    ELSE si \cup (IF un THEN {"null"} ELSE {})

LivePerms(ro, as) == IF as = NoSet THEN Presets[ro] ELSE CustomSets[as]

Snap(st, ro, as, si, un) ==
    [status |-> st, perms |-> LivePerms(ro, as), vis |-> Visible(si, un)]

Pcs == {"idle", "read_access", "read_set", "decide", "handler", "denied", "signed_out",
        "unavailable"}

ReqRec == [pc: Pcs, route: RouteTable, target: Everywhere,
           setId: SetNames \cup {NoSet}, ro: Roles,
           perms: SUBSET Permissions, vis: SUBSET Everywhere, err: BOOLEAN,
           seen: SUBSET [status: {"active", "disabled"},
                         perms: SUBSET Permissions, vis: SUBSET Everywhere]]

TypeOK ==
    /\ status \in {"active", "disabled"}
    /\ role \in Roles
    /\ assigned \in SetNames \cup {NoSet}
    /\ sites \subseteq Schools
    /\ unscoped \in BOOLEAN
    /\ setExists \in [SetNames -> BOOLEAN]
    /\ req \in [Reqs -> ReqRec]

Idle == [pc |-> "idle", route |-> <<"GET", "/login", "public", "">>, target |-> "a",
         setId |-> NoSet,
         ro |-> "read_only", perms |-> {}, vis |-> {}, err |-> FALSE, seen |-> {}]

Init ==
    /\ status = "active"
    /\ role \in Roles
    /\ assigned = NoSet
    /\ sites = {}
    /\ unscoped = FALSE
    /\ setExists = [s \in SetNames |-> TRUE]
    /\ req = [r \in Reqs |-> Idle]

\* Each request's history is kept short (a modelling bound, not a code
\* rule): an administrator acts only while every in-flight request has room
\* to record the change. Longer histories add no new interleavings.
HistoryRoom == \A r \in Reqs : req[r].pc = "idle" \/ Cardinality(req[r].seen) < MaxSeen

\* Every in-flight request remembers each state the account passes through,
\* so the invariant can ask "did the account ever hold this, while active?".
Observe(st, as, si, un) ==
    req' = [r \in Reqs |->
              IF req[r].pc = "idle" THEN req[r]
              ELSE [req[r] EXCEPT !.seen = @ \cup {Snap(st, role, as, si, un)}]]

\* ---- Administrator actions (permissions_ui.rs, lib.rs) ------------------

\* access_submit -> set_console_authz: one transaction; the FK on
\* permission_set_id refuses a set that no longer exists.
SetAuthz(as, si, un) ==
    /\ HistoryRoom
    /\ IF as = NoSet THEN TRUE ELSE setExists[as]
    /\ assigned' = as /\ sites' = si /\ unscoped' = un
    /\ Observe(status, as, si, un)
    /\ UNCHANGED <<status, role, setExists>>

\* console_users_toggle.
Toggle ==
    /\ HistoryRoom
    /\ status' = IF status = "active" THEN "disabled" ELSE "active"
    /\ Observe(status', assigned, sites, unscoped)
    /\ UNCHANGED <<role, assigned, sites, unscoped, setExists>>

CreateSet(s) ==
    /\ ~setExists[s]
    /\ setExists' = [setExists EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<status, role, assigned, sites, unscoped, req>>

\* delete_permission_set: DELETE ... WHERE NOT EXISTS (assigned), one statement.
DeleteSet(s) ==
    /\ setExists[s]
    /\ assigned # s
    /\ setExists' = [setExists EXCEPT ![s] = FALSE]
    /\ UNCHANGED <<status, role, assigned, sites, unscoped, req>>

\* ---- The request pipeline (auth_middleware + resolve_principal) ---------

\* A request for route t about a row at school g (only the self-authorizing
\* routes look at a row before the handler; the rest use "a").
Start(r, t, g) ==
    /\ req[r].pc = "idle"
    /\ (t[2] \in PublicPathRoutes) \/ g = "a"
    /\ req' = [req EXCEPT ![r] = [Idle EXCEPT !.pc = "read_access", !.route = t,
                 !.target = g, !.seen = {Snap(status, role, assigned, sites, unscoped)}]]
    /\ UNCHANGED <<status, role, assigned, sites, unscoped, setExists>>

\* get_console_access: role, status, set id and site grants in ONE
\* statement, so they come from one committed state.
ReadAccess(r) ==
    /\ req[r].pc = "read_access"
    /\ \/ \* store error: the account cannot be verified, so nothing is served
          req' = [req EXCEPT ![r].pc = "unavailable", ![r].err = TRUE]
       \/ /\ status = "disabled"       \* the session no longer names an active account
          /\ req' = [req EXCEPT ![r].pc = "signed_out"]
       \/ /\ status = "active"
          /\ assigned = NoSet
          /\ req' = [req EXCEPT ![r].pc = "decide", ![r].ro = role,
                                ![r].perms = Presets[role], ![r].vis = Visible(sites, unscoped)]
       \/ /\ status = "active"
          /\ assigned # NoSet
          /\ req' = [req EXCEPT ![r].pc = "read_set", ![r].ro = role, ![r].setId = assigned,
                                ![r].vis = Visible(sites, unscoped)]
    /\ UNCHANGED <<status, role, assigned, sites, unscoped, setExists>>

\* get_permission_set for the assigned set. Missing or unreadable: nothing.
ReadSet(r) ==
    /\ req[r].pc = "read_set"
    /\ \/ /\ setExists[req[r].setId]
          /\ req' = [req EXCEPT ![r].pc = "decide", ![r].perms = CustomSets[req[r].setId]]
       \/ /\ ~setExists[req[r].setId]
          /\ req' = [req EXCEPT ![r].pc = "decide", ![r].perms = FailClosedPermissions,
                                ![r].vis = {}, ![r].err = TRUE]
       \/ req' = [req EXCEPT ![r].pc = "decide", ![r].perms = FailClosedPermissions,
                             ![r].vis = {}, ![r].err = TRUE]
    /\ UNCHANGED <<status, role, assigned, sites, unscoped, setExists>>

\* The route gate: Read/Write need the permission, an undeclared route is
\* refused unless the method is safe.
Allowed(t, perms) ==
    CASE t[3] \in {"public", "self"} -> TRUE
      [] t[3] \in {"read", "write"} -> t[4] \in perms
      [] OTHER -> t[1] \in SafeMethods

\* The ticket boundary a principal's scope bridges to (to_ticket_scope +
\* TicketScope::permits): a scoped account never sees school-less rows.
TicketVisible(g, vis) == IF vis = Everywhere THEN TRUE ELSE g \in vis \ {"null"}

\* console_may_see: what a self-authorizing handler demands of a console
\* principal — the declared permission and the row inside the boundary.
HandlerAllows(t, perms, vis, g) == t[4] \in perms /\ TicketVisible(g, vis)

Decide(r) ==
    /\ req[r].pc = "decide"
    /\ req' = [req EXCEPT ![r].pc =
                 IF IF req[r].route[2] \in PublicPathRoutes
                    THEN HandlerAllows(req[r].route, req[r].perms, req[r].vis, req[r].target)
                    ELSE Allowed(req[r].route, req[r].perms)
                 THEN "handler" ELSE "denied"]
    /\ UNCHANGED <<status, role, assigned, sites, unscoped, setExists>>

Finish(r) ==
    /\ req[r].pc \in {"handler", "denied", "signed_out", "unavailable"}
    /\ req' = [req EXCEPT ![r] = Idle]
    /\ UNCHANGED <<status, role, assigned, sites, unscoped, setExists>>

Next ==
    \/ \E as \in SetNames \cup {NoSet}, si \in SUBSET Schools, un \in BOOLEAN :
          SetAuthz(as, si, un)
    \/ Toggle
    \/ \E s \in SetNames : CreateSet(s) \/ DeleteSet(s)
    \/ \E r \in Reqs :
          \/ \E t \in RouteTable, g \in Everywhere : Start(r, t, g)
          \/ ReadAccess(r) \/ ReadSet(r) \/ Decide(r) \/ Finish(r)

Fairness == \A r \in Reqs :
    WF_vars(ReadAccess(r)) /\ WF_vars(ReadSet(r)) /\ WF_vars(Decide(r)) /\ WF_vars(Finish(r))

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---- Properties ----------------------------------------------------------

\* A handler runs only with what the account held, while active, at some
\* instant during the request: never a torn mix wider than every state.
NoWidening ==
    \A r \in Reqs : req[r].pc = "handler" =>
        \E sn \in req[r].seen :
            /\ sn.status = "active"
            /\ req[r].perms \subseteq sn.perms
            /\ req[r].vis \subseteq sn.vis

\* A Read/Write route reaches its handler only with its permission.
PermissionRequired ==
    \A r \in Reqs : (req[r].pc = "handler" /\ req[r].route[3] \in {"read", "write"})
        => req[r].route[4] \in req[r].perms

\* A route under a public path still demands its declaration, applied by
\* its handler: a console session reaches an attachment only with
\* tickets.view and the ticket inside its boundary.
PublicPathsAuthorizeThemselves ==
    \A r \in Reqs : (req[r].pc = "handler" /\ req[r].route[2] \in PublicPathRoutes)
        => (req[r].route[4] \in req[r].perms /\ TicketVisible(req[r].target, req[r].vis))

\* A store error grants nothing and sees nothing.
FailClosed ==
    \A r \in Reqs : req[r].err => (req[r].perms = {} /\ req[r].vis = {})

\* A mutating route nobody declared is a route nobody decided about.
UndeclaredMutationRefused ==
    \A r \in Reqs : (req[r].pc = "handler" /\ req[r].route[3] = "undeclared")
        => req[r].route[1] \in SafeMethods

\* An assigned set always exists, so nothing silently widens to the role.
NoDanglingSet == assigned # NoSet => setExists[assigned]

\* Presets are what the code derives: admin is everything, read_only the reads.
PresetsAreDerived ==
    /\ Presets["admin"] = Permissions
    /\ Presets["read_only"] = ReadPermissions
    /\ Presets["technician"] = Permissions \ {"consoleusers.manage"}

\* Every request that starts is decided.
EveryRequestDecided ==
    \A r \in Reqs : req[r].pc = "read_access" ~> req[r].pc = "idle"
=============================================================================
