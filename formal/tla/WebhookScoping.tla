------------------------------ MODULE WebhookScoping ------------------------------
(***************************************************************************)
(* Webhook scoping: which entity changes reach which endpoint, and which   *)
(* fields are stripped first. No change outside an endpoint's scope, and   *)
(* no excluded field, may ever reach it.                                   *)
(*                                                                         *)
(* Models: crates/services/src/webhooks/scoping.rs (apply_scoping,         *)
(* org_association, role_association, exclusion_target) over the entity    *)
(* JSON that crates/model/src/webhooks/models.rs carries, and the delivery *)
(* snapshot taken by deliver_all.                                          *)
(*                                                                         *)
(* Ground truth vs. what the filter can see: every entity belongs to an    *)
(* org (or, for academic sessions, to the whole district) and every        *)
(* person-entity to a role, but demographics carry neither in their JSON.  *)
(* The filter only sees the fields named by the literal tables; the        *)
(* invariants are stated against the ground truth. That is what catches a  *)
(* rule that "passes" an entity it cannot see into (demographics and       *)
(* courses used to pass every org filter).                                 *)
(*                                                                         *)
(* Concurrency: two admins edit two endpoints' scoping while a sync loads  *)
(* a snapshot of the endpoints and delivers under it.                      *)
(* Properties: soundness (ASSUME, over every scoping and change in the     *)
(* domains), completeness for entities the filter can see, totality of the *)
(* rule tables, and no leak in anything delivered (INVARIANT).             *)
(***************************************************************************)
\* @covers crates/services/src/webhooks/scoping.rs
\* @covers crates/model/src/webhooks/models.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
EntityTypes  == {"org", "academic_session", "user", "course", "class", "enrollment", "demographics"}
OrgFields    == [user |-> "orgs", class |-> "school", enrollment |-> "school",
                 org |-> "sourcedId", course |-> "org"]
OrgAgnostic  == {"academic_session"}
OrgUnknown   == {"demographics"}
RoleFields   == [user |-> "role", enrollment |-> "role"]
RoleAgnostic == {"org", "academic_session", "course", "class"}
RoleUnknown  == {"demographics"}
\* Exclusion paths `<entity_type>.<field>` target one type; others, all.
AllTypesTarget == "*"

CONSTANTS Orgs, Roles, Fields, Endpoints, MaxSyncs

District == "district"
\* Types whose entities belong to a person with a role (ground truth).
PersonTypes == {"user", "enrollment", "demographics"}

Paths == [target : EntityTypes \cup {AllTypesTarget}, field : Fields]

\* Every possible change, with its ground-truth owner and role.
ChangeDomain ==
    [type : EntityTypes \ {"academic_session"}, owner : Orgs, role : Roles, fields : SUBSET Fields]
    \cup [type : {"academic_session"}, owner : {District}, role : Roles, fields : SUBSET Fields]

\* Scopings: no type filter or one type; any orgs/roles; zero or one path.
ScopingDomain ==
    [types : {{}} \cup {{t} : t \in EntityTypes}, orgs : SUBSET Orgs,
     roles : SUBSET Roles, excl : {{}} \cup {{p} : p \in Paths}]

\* ---- The filter: what the code can see ----------------------------------
PassType(c, sc) == sc.types = {} \/ c.type \in sc.types
PassOrg(c, sc) ==
    \/ sc.orgs = {}
    \/ c.type \in DOMAIN OrgFields /\ c.owner \in sc.orgs
    \/ c.type \in OrgAgnostic
PassRole(c, sc) ==
    \/ sc.roles = {}
    \/ c.type \in DOMAIN RoleFields /\ c.role \in sc.roles
    \/ c.type \in RoleAgnostic
Applies(p, t) == p.target = AllTypesTarget \/ p.target = t
Strip(c, sc) == [c EXCEPT !.fields = @ \ {p.field : p \in {q \in sc.excl : Applies(q, c.type)}}]
Scope(sc, cs) == {Strip(c, sc) : c \in {x \in cs : PassType(x, sc) /\ PassOrg(x, sc) /\ PassRole(x, sc)}}

\* ---- Ground truth ---------------------------------------------------------
InScope(c, sc) ==
    /\ PassType(c, sc)
    /\ sc.orgs = {} \/ c.owner = District \/ c.owner \in sc.orgs
    /\ sc.roles = {} \/ c.type \notin PersonTypes \/ c.role \in sc.roles
Clean(d, sc) == \A p \in sc.excl : Applies(p, d.type) => p.field \notin d.fields

\* Totality: every type has exactly one org rule and one role rule.
ASSUME DOMAIN OrgFields \cup OrgAgnostic \cup OrgUnknown = EntityTypes
ASSUME DOMAIN OrgFields \cap OrgAgnostic = {} /\ DOMAIN OrgFields \cap OrgUnknown = {}
       /\ OrgAgnostic \cap OrgUnknown = {}
ASSUME DOMAIN RoleFields \cup RoleAgnostic \cup RoleUnknown = EntityTypes
ASSUME DOMAIN RoleFields \cap RoleAgnostic = {} /\ DOMAIN RoleFields \cap RoleUnknown = {}
       /\ RoleAgnostic \cap RoleUnknown = {}
\* Soundness: whatever the filter lets through was in scope, and stripped.
ASSUME \A sc \in ScopingDomain, c \in ChangeDomain :
           \A d \in Scope(sc, {c}) : InScope(c, sc) /\ Clean(d, sc)
\* Completeness: an in-scope change is withheld only when the filter cannot
\* see the org or role a set filter asks about.
ASSUME \A sc \in ScopingDomain, c \in ChangeDomain :
           (/\ InScope(c, sc)
            /\ ~(c.type \in OrgUnknown /\ sc.orgs # {})
            /\ ~(c.type \in RoleUnknown /\ sc.roles # {}))
           => Scope(sc, {c}) # {}

\* ---- The protocol: admins edit, a sync snapshots and delivers -----------
\* A representative changeset: one of each type, owned by the first org,
\* with every field present.
CHOOSE_ORG == CHOOSE o \in Orgs : TRUE
CHOOSE_ROLE == CHOOSE r \in Roles : TRUE
Changes ==
    {[type |-> t, owner |-> IF t = "academic_session" THEN District ELSE o,
      role |-> r, fields |-> Fields] : t \in EntityTypes, o \in Orgs, r \in Roles}

\* The scopings the admins move between in the protocol model.
EditDomain ==
    { [types |-> {}, orgs |-> {}, roles |-> {}, excl |-> {}],
      [types |-> {}, orgs |-> {CHOOSE_ORG}, roles |-> {}, excl |-> {}],
      [types |-> {}, orgs |-> {}, roles |-> {CHOOSE_ROLE}, excl |-> {}],
      [types |-> {"demographics"}, orgs |-> {}, roles |-> {},
       excl |-> {[target |-> "demographics", field |-> CHOOSE f \in Fields : TRUE]}] }

VARIABLES scoping, loaded, pending, inbox, syncs

vars == <<scoping, loaded, pending, inbox, syncs>>

TypeOK ==
    /\ scoping \in [Endpoints -> EditDomain]
    /\ loaded \in [Endpoints -> EditDomain]
    /\ pending \in [Endpoints -> BOOLEAN]
    /\ inbox \in [Endpoints -> SUBSET [orig : ChangeDomain, item : ChangeDomain, under : EditDomain]]
    /\ syncs \in 0..MaxSyncs

Init ==
    /\ scoping \in [Endpoints -> EditDomain]
    /\ loaded = scoping
    /\ pending = [e \in Endpoints |-> FALSE]
    /\ inbox = [e \in Endpoints |-> {}]
    /\ syncs = 0

\* An admin saves an endpoint's scoping (console edit or chalk.toml reload).
Edit(e, sc) ==
    /\ scoping' = [scoping EXCEPT ![e] = sc]
    /\ UNCHANGED <<loaded, pending, inbox, syncs>>

\* load_all_endpoints: the sync snapshots every endpoint.
Load ==
    /\ syncs < MaxSyncs
    /\ \A e \in Endpoints : ~pending[e]
    /\ loaded' = scoping
    /\ pending' = [e \in Endpoints |-> TRUE]
    /\ syncs' = syncs + 1
    /\ UNCHANGED <<scoping, inbox>>

\* deliver_all, for one endpoint, under the snapshot (not the live row).
Deliver(e) ==
    /\ pending[e]
    /\ inbox' = [inbox EXCEPT ![e] = @ \cup
                    {[orig |-> c, item |-> Strip(c, loaded[e]), under |-> loaded[e]] :
                        c \in {x \in Changes : Scope(loaded[e], {x}) # {}}}]
    /\ pending' = [pending EXCEPT ![e] = FALSE]
    /\ UNCHANGED <<scoping, loaded, syncs>>

Next ==
    \/ \E e \in Endpoints, sc \in EditDomain : Edit(e, sc)
    \/ Load
    \/ \E e \in Endpoints : Deliver(e)

Spec == Init /\ [][Next]_vars /\ \A e \in Endpoints : WF_vars(Deliver(e))

\* Nothing delivered was outside the scope it was delivered under, and no
\* excluded field arrived.
NoLeak ==
    \A e \in Endpoints : \A m \in inbox[e] :
        /\ InScope(m.orig, m.under)
        /\ m.item = Strip(m.orig, m.under)
        /\ Clean(m.item, m.under)
\* Demographics never reach an endpoint scoped by org or role.
NoDemographicsUnderOrgOrRole ==
    \A e \in Endpoints : \A m \in inbox[e] :
        m.item.type = "demographics" => (m.under.orgs = {} /\ m.under.roles = {})
\* A loaded snapshot is always delivered.
SnapshotsDelivered == \A e \in Endpoints : pending[e] ~> ~pending[e]
=============================================================================
