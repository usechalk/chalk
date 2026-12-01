------------------------------ MODULE DeviceRegister ------------------------------
(***************************************************************************)
(* Adding and editing devices by hand: the serial's uniqueness, the site   *)
(* boundary, the plan's device-type gate, and what a date field means.     *)
(*                                                                         *)
(* Models: crates/console/src/asset_edit.rs (AssetForm::validate, create,  *)
(* update, may_place_at, changed_fields) over crates/model/src/models/      *)
(* asset.rs (AssetType, Patch's Unchanged/Set/Clear, AssetPatch) and the   *)
(* serial's UNIQUE index.                                                  *)
(*                                                                         *)
(* Two principals work at once — the district and a technician granted one *)
(* school without the unassigned pool. Each request is the handler's       *)
(* checks (validation, boundary, plan gate, "serial already in the         *)
(* inventory") and then one write the database may still refuse on the    *)
(* unique index if the other request got there first.                      *)
(*                                                                         *)
(* History, each a TLC counterexample against the code as it was:          *)
(*  - create took no principal and update only checked the device's        *)
(*    current school: a technician created devices at, or moved devices    *)
(*    to, schools outside their grant (WritesStayInScope);                 *)
(*  - the plan gate (D8) guarded create and import but not edit: a         *)
(*    Chromebook edited to "laptop" on the free tier (TypesWithinPlan);    *)
(*  - an unreadable date parsed to "no date" and the edit wrote a Clear,   *)
(*    erasing the stored purchase date (NoSilentDateClear).                *)
(*                                                                         *)
(* Abstractions: two serials, two schools; one date field stands for both  *)
(* purchase and warranty dates.                                            *)
(***************************************************************************)
\* @covers crates/console/src/asset_edit.rs
\* @covers crates/model/src/models/asset.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, read by the Rust test ------------
Types         == {"chromebook", "laptop", "tablet", "projector", "hotspot", "other"}
\* ModulesConfig::allows_asset_type with the hosted free tier's list.
FreeTierTypes == {"chromebook"}
\* A date field's input, classified, and what an edit does with it.
DateOutcome   == [empty |-> "clear", valid |-> "set", garbage |-> "refuse"]
\* Patch: which kinds write the column (AssetPatch::changes).
PatchWrites   == [unchanged |-> FALSE, set |-> TRUE, clear |-> TRUE]

CONSTANTS MaxDevices

Principals == {"district", "tech"}
\* SiteScope::permits: the district sees everything, NULL school included; the
\* technician sees school A only.
Permits == [district |-> {"sA", "sB", "none"}, tech |-> {"sA"}]
Schools == {"sA", "sB", "none"}
Serials == {"s1", "s2"}
ModelTypes == {"chromebook", "laptop"}   \* one inside the plan, one outside
DateInputs == DOMAIN DateOutcome

VARIABLES
    devices,    \* id -> [serial, school, type, date]
    nextId,
    writes,     \* ghost: <<principal, school>> for every committed placement
    cleared,    \* ghost: a stored date was cleared by a non-empty input
    pc          \* principal -> in-flight write

vars == <<devices, nextId, writes, cleared, pc>>

Idle == [op |-> "idle"]
Ids == 1..(MaxDevices + 2)
Dates == {"none", "set"}

TypeOK ==
    /\ DOMAIN devices \subseteq Ids
    /\ \A d \in DOMAIN devices :
         devices[d] \in [serial: Serials, school: Schools, type: Types, date: Dates]
    /\ nextId \in 1..(MaxDevices + 3)
    /\ writes \subseteq Principals \X Schools
    /\ cleared \in BOOLEAN
    /\ pc \in [Principals -> {Idle}
                 \cup [op: {"create"}, serial: Serials, school: Schools, type: Types]
                 \cup [op: {"edit"}, id: Ids, serial: Serials, school: Schools,
                       type: Types, date: DateInputs]]

SerialTaken(s, except) == \E d \in DOMAIN devices : d # except /\ devices[d].serial = s

\* Patch semantics for one nullable column: Set writes the value, Clear
\* writes NULL, Unchanged writes nothing.
Apply(old, kind, v) == IF ~PatchWrites[kind] THEN old ELSE IF kind = "clear" THEN "none" ELSE v

Init ==
    /\ devices = [d \in {1} |-> [serial |-> "s1", school |-> "sA", type |-> "chromebook", date |-> "set"]]
    /\ nextId = 2
    /\ writes = {}
    /\ cleared = FALSE
    /\ pc = [p \in Principals |-> Idle]

\* create: validate, boundary, plan gate, advisory serial check.
RequestCreate(p, s, sch, t) ==
    /\ pc[p] = Idle
    /\ nextId <= MaxDevices
    /\ sch \in Permits[p]                 \* may_place_at, else OUT_OF_SCOPE
    /\ t \in FreeTierTypes                \* D8, else asset_type_refusal
    /\ ~SerialTaken(s, 0)                 \* else "already in the inventory"
    /\ pc' = [pc EXCEPT ![p] = [op |-> "create", serial |-> s, school |-> sch, type |-> t]]
    /\ UNCHANGED <<devices, nextId, writes, cleared>>

\* update: both the current and the destination school inside the boundary,
\* the plan gate on a type change, a refused (never cleared) bad date.
RequestEdit(p, d, s, sch, t, din) ==
    /\ pc[p] = Idle
    /\ d \in DOMAIN devices
    /\ devices[d].school \in Permits[p]   \* else "not found"
    /\ sch \in Permits[p]
    /\ t = devices[d].type \/ t \in FreeTierTypes
    /\ DateOutcome[din] # "refuse"        \* AssetForm::validate
    /\ ~SerialTaken(s, d)
    /\ pc' = [pc EXCEPT ![p] = [op |-> "edit", id |-> d, serial |-> s, school |-> sch,
                                 type |-> t, date |-> din]]
    /\ UNCHANGED <<devices, nextId, writes, cleared>>

\* The write; the UNIQUE index refuses a serial the other request just took.
Commit(p) ==
    LET r == pc[p] IN
    /\ r # Idle
    /\ pc' = [pc EXCEPT ![p] = Idle]
    /\ IF r.op = "create"
         THEN IF SerialTaken(r.serial, 0)
                THEN UNCHANGED <<devices, nextId, writes, cleared>>   \* "Could not save"
                ELSE /\ devices' = [x \in DOMAIN devices \cup {nextId} |->
                            IF x = nextId
                            THEN [serial |-> r.serial, school |-> r.school,
                                  type |-> r.type, date |-> "none"]
                            ELSE devices[x]]
                     /\ nextId' = nextId + 1
                     /\ writes' = writes \cup {<<p, r.school>>}
                     /\ UNCHANGED cleared
         ELSE IF SerialTaken(r.serial, r.id)
                THEN UNCHANGED <<devices, nextId, writes, cleared>>
                ELSE LET kind == DateOutcome[r.date]
                         newDate == Apply(devices[r.id].date, kind, "set")
                     IN /\ devices' = [devices EXCEPT ![r.id] =
                              [serial |-> r.serial, school |-> r.school,
                               type |-> r.type, date |-> newDate]]
                        /\ writes' = writes \cup {<<p, r.school>>}
                        /\ cleared' = (cleared \/ (newDate = "none" /\ devices[r.id].date = "set"
                                                   /\ r.date # "empty"))
                        /\ UNCHANGED nextId

Next ==
    \/ \E p \in Principals, s \in Serials, sch \in Schools, t \in ModelTypes :
         RequestCreate(p, s, sch, t)
    \/ \E p \in Principals, d \in Ids, s \in Serials, sch \in Schools, t \in ModelTypes,
          din \in DateInputs :
         RequestEdit(p, d, s, sch, t, din)
    \/ \E p \in Principals : Commit(p)

\* No liveness: Commit is enabled whenever a request is pending and every
\* branch returns the principal to Idle; the safety properties are the point.
Spec == Init /\ [][Next]_vars

\* ---- Properties ----------------------------------------------------------
UniqueSerials ==
    \A a, b \in DOMAIN devices : a # b => devices[a].serial # devices[b].serial
WritesStayInScope == \A w \in writes : w[2] \in Permits[w[1]]
TypesWithinPlan == \A d \in DOMAIN devices : devices[d].type \in FreeTierTypes
NoSilentDateClear == ~cleared
=============================================================================
