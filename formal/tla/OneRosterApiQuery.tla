------------------------------ MODULE OneRosterApiQuery ------------------------------
(***************************************************************************)
(* Chalk's OneRoster 1.1 REST API: an integrator paging through a          *)
(* collection with limit/offset, a filter and a token scope, following the *)
(* Link header, while a sync keeps upserting rows between its requests.    *)
(*                                                                         *)
(* Models: crates/console/src/api/oneroster.rs (scope gate and row         *)
(* filtering, the default order, filter -> sort -> slice, X-Total-Count    *)
(* and the Link header) and crates/console/src/api/oneroster_query.rs      *)
(* (filter grammar and matching, the sort order).                          *)
(*                                                                         *)
(* Abstractions: rows are ids 1..N whose numeric order is their sourcedId  *)
(* order; each row has a content value the filter is evaluated on (see     *)
(* "A row on the wire"), and is either inside the token's scope or not.    *)
(* Rows are never deleted (status tobedeleted is an update), only added   *)
(* by the sync. When the API imposes no order, the storage order may      *)
(* differ between two requests (Postgres guarantees nothing without ORDER  *)
(* BY).                                                                    *)
(*                                                                         *)
(* Wire format: each row carries one reference, one list of references    *)
(* and one boolean, written in the configured format                       *)
(* (`[oneroster_api] legacy_format`; the OneRoster 1.1 binding by default, *)
(* Chalk 1.47's bare ids and JSON booleans when set). The operator may     *)
(* flip it and restart between two of the integrator's requests. The       *)
(* per-field tables (which fields are references, their GUIDRef types, the *)
(* booleans) are literal and checked against the real served JSON; the     *)
(* model's row uses one single and one list field from them.               *)
(*                                                                         *)
(* Properties: every row returned matches the filter and is in scope;      *)
(* X-Total-Count counts exactly the filtered, scoped rows; paging to the   *)
(* end meets every row that matched when paging began (rows added mid-way *)
(* may repeat a row, never hide one); the client always reaches the end.   *)
(* Every row served reads back through the readers as the stored record   *)
(* (OutputReadsBack); legacy output is exactly 1.47's (LegacyUnchanged);  *)
(* standard output is GUIDRefs whose href names a served collection and   *)
(* string booleans (StandardIsOneRoster), with Link URLs on the hrefs'    *)
(* base (StandardLinksMatchHrefs; legacy keeps 1.47's root-relative ones); *)
(* and a filter selects the same rows in either format, because it reads  *)
(* the standard shape whatever is served (QueryFormat) and a GUIDRef      *)
(* compares as its sourcedId.                                              *)
(*                                                                         *)
(* History: two counterexamples matched the code. The Link header rebuilt  *)
(* its URLs from limit and offset only, so "next" dropped the filter and   *)
(* page 2 of `role='student'` was page 2 of everyone (PagesHonourFilter);  *)
(* and with no sort parameter rows came back in storage order, which can   *)
(* change between requests, so a row could be skipped (NoSkippedRows).    *)
(* The model takes "follow the next link" to mean "request the next page"; *)
(* the regression test that drives it found the links also lost the       *)
(* /api/oneroster/v1p1 prefix (the router is nested and read the stripped  *)
(* Uri), so following any Link header was a 404. With the standard format, *)
(* a filter run on the served shape missed `school='s1'` (a GUIDRef is an  *)
(* object) and, under legacy, `school.sourcedId='s1'` (a bare id has no    *)
(* fields), and a restart flipping the format mid-paging changed which     *)
(* rows matched between pages (NoSkippedRows): hence QueryFormat and       *)
(* RefComparesAsSourcedId.                                                 *)
(***************************************************************************)
\* @covers crates/console/src/api/oneroster.rs
\* @covers crates/console/src/api/oneroster_query.rs
EXTENDS Naturals, Sequences, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
DefaultLimit == 100
MaxLimit == 1000
\* Query parameters the Link header's URLs carry forward (besides limit and
\* offset, which it sets).
LinkKeeps == {"filter", "sort", "orderBy", "fields"}
\* The order rows are listed in before any `sort` is applied.
DefaultOrder == "sourcedId"
\* Status codes: a resource the scope denies, an out-of-scope single read
\* (indistinguishable from a missing row), a filter that does not parse.
DeniedResourceStatus == 403
OutOfScopeReadStatus == 404
BadFilterStatus == 400

\* ---- The wire format ------------------------------------------------------
Formats == {"standard", "legacy"}
\* What an absent (or false) `legacy_format` serves.
DefaultFormat == "standard"
\* The reference / boolean shape each format writes...
WritesRefForm == [standard |-> "guidRef", legacy |-> "id"]
WritesBoolForm == [standard |-> "string", legacy |-> "bool"]
\* ...and the shapes the readers (models/common.rs `wire`) accept.
ReadsRefForms == {"id", "guidRef"}
ReadsBoolForms == {"bool", "string"}
\* Every reference field the API writes ("entity.field") and its GUIDRef type.
RefFieldTypes == {<<"org.parent", "org">>, <<"org.children", "org">>,
                  <<"academicSession.parent", "academicSession">>,
                  <<"academicSession.children", "academicSession">>,
                  <<"course.schoolYear", "academicSession">>, <<"course.org", "org">>,
                  <<"class.course", "course">>, <<"class.school", "org">>,
                  <<"class.terms", "academicSession">>,
                  <<"user.agents", "user">>, <<"user.orgs", "org">>,
                  <<"enrollment.user", "user">>, <<"enrollment.class", "class">>,
                  <<"enrollment.school", "org">>}
\* The reference fields that hold a list.
ListRefFields == {"org.children", "academicSession.children", "class.terms",
                  "user.agents", "user.orgs"}
\* The boolean fields: "true"/"false" in the standard format.
BoolFields == {"user.enabledUser", "enrollment.primary",
               "demographics.americanIndianOrAlaskaNative", "demographics.asian",
               "demographics.blackOrAfricanAmerican",
               "demographics.nativeHawaiianOrOtherPacificIslander", "demographics.white",
               "demographics.demographicRaceTwoOrMoreRaces",
               "demographics.hispanicOrLatinoEthnicity"}
\* The collection each kind is routed (and listed) under. A GUIDRef's href is
\* <api base>/<Collections[type]>/<sourcedId>.
Collections == [org |-> "orgs", academicSession |-> "academicSessions",
                user |-> "users", course |-> "courses", class |-> "classes",
                enrollment |-> "enrollments", demographics |-> "demographics"]
\* The shape filters and sorts read, whatever the format served.
QueryFormat == "standard"
\* A GUIDRef compares as its sourcedId: `school='s1'` = `school.sourcedId='s1'`.
RefComparesAsSourcedId == TRUE
\* Where URLs start: "public" is chalk.public_url (when set) before the path,
\* "path" the bare root-relative path. Hrefs always take the public base; the
\* Link header takes it in the standard format and stays 1.47's in legacy.
HrefBase == "public"
LinkBase == [standard |-> "public", legacy |-> "path"]

CONSTANTS
    N,              \* rows 1..N may exist
    RequestLimits   \* `limit` values the integrator may ask for

Ids == 1..N

\* Every href points at a collection the API serves, and the list fields are
\* reference fields.
ASSUME \A p \in RefFieldTypes : p[2] \in DOMAIN Collections
ASSUME ListRefFields \subseteq {p[1] : p \in RefFieldTypes}
\* Whatever the format, the readers accept what it writes.
ASSUME \A f \in Formats : WritesRefForm[f] \in ReadsRefForms /\ WritesBoolForm[f] \in ReadsBoolForms

\* ---- A row on the wire -----------------------------------------------------
\* A row's content is one sourcedId: its single reference and every element of
\* its reference list name it, and its boolean is TRUE exactly when it is "a".
\* (Independent in reality; a filter reads one field at a time, so tying them
\* keeps the model small without hiding a case.)
RefIds == {"a", "b"}
OneField == "enrollment.class"
ListField == "user.orgs"
TypeOf(field) == CHOOSE t \in {p[2] : p \in RefFieldTypes} : <<field, t>> \in RefFieldTypes
ASSUME ListField \in ListRefFields /\ OneField \notin ListRefFields

WireRef(fmt, field, id) ==
    IF WritesRefForm[fmt] = "guidRef"
    THEN [form |-> "guidRef", sourcedId |-> id, type |-> TypeOf(field),
          href |-> <<Collections[TypeOf(field)], id>>]
    ELSE [form |-> "id", id |-> id]
WireBool(fmt, b) ==
    IF WritesBoolForm[fmt] = "string"
    THEN [form |-> "string", text |-> IF b THEN "true" ELSE "false"]
    ELSE [form |-> "bool", bool |-> b]
\* Row content v as served in format fmt.
Wire(fmt, v) == [one |-> WireRef(fmt, OneField, v),
                 list |-> <<WireRef(fmt, ListField, v)>>,
                 flag |-> WireBool(fmt, v = "a")]
\* Chalk 1.47's shape, written out on its own.
Legacy147(v) == [one |-> [form |-> "id", id |-> v],
                 list |-> <<[form |-> "id", id |-> v]>>,
                 flag |-> [form |-> "bool", bool |-> v = "a"]]

\* The readers (models/common.rs `wire`).
ReadRef(w) == IF w.form = "guidRef" THEN w.sourcedId ELSE w.id
ReadBool(w) == IF w.form = "string" THEN w.text = "true" ELSE w.bool

\* ---- Filters (oneroster_query.rs) -------------------------------------------
\* The integrator's filter: a field path and a value. Each one asks for the
\* rows whose content is "a".
Filters == {<<"one", "a">>, <<"one.sourcedId", "a">>, <<"list", "a">>,
            <<"list.sourcedId", "a">>, <<"flag", "true">>}
Intended(f, v) == IF f[1] = "flag" THEN (v = "a") = (f[2] = "true") ELSE v = f[2]

\* A value as a comparison sees it: a GUIDRef stands for its sourcedId, a
\* boolean for its text.
Scalar(w) == CASE w.form = "guidRef" -> IF RefComparesAsSourcedId THEN w.sourcedId ELSE "<object>"
               [] w.form = "id"      -> w.id
               [] w.form = "string"  -> w.text
               [] w.form = "bool"    -> IF w.bool THEN "true" ELSE "false"
\* `<path>.sourcedId`: a GUIDRef has one; a bare id has no fields.
SourcedIdOf(w) == IF w.form = "guidRef" THEN w.sourcedId ELSE "<absent>"
\* A path through a list asks about each element.
Eval(f, rec) ==
    CASE f[1] = "one"            -> Scalar(rec.one) = f[2]
      [] f[1] = "one.sourcedId"  -> SourcedIdOf(rec.one) = f[2]
      [] f[1] = "list"           -> \E k \in DOMAIN rec.list : Scalar(rec.list[k]) = f[2]
      [] f[1] = "list.sourcedId" -> \E k \in DOMAIN rec.list : SourcedIdOf(rec.list[k]) = f[2]
      [] f[1] = "flag"           -> Scalar(rec.flag) = f[2]

\* `legacy_format` as the operator left it: unset, true or false.
Configured(setting) == IF setting = "unset" THEN DefaultFormat
                       ELSE IF setting = "true" THEN "legacy" ELSE "standard"
ConfiguredFormats == {Configured(s) : s \in {"unset", "true", "false"}}

\* pagination.resolved(): the limit actually served.
Clamp(l) == IF l < 1 THEN 1 ELSE IF l > MaxLimit THEN MaxLimit ELSE l

VARIABLES
    present,    \* rows that exist
    val,        \* [Ids -> RefIds]: each row's content
    inScope,    \* [Ids -> BOOLEAN]: row is inside the token's scope
    limit,      \* the integrator's requested limit
    offset,     \* offset of the next request (from the last Link "next")
    filterOn,   \* whether the next request carries the filter
    seen,       \* rows received so far
    target,     \* rows that matched and were in scope when paging began
    lastTotal,  \* X-Total-Count of the last response
    phase,      \* "paging" or "done"
    filter,     \* the integrator's filter
    format,     \* the format the server runs with (read at startup)
    received,   \* <<row, format, wire record>> for every row served
    links       \* <<format, base>> of every Link header served

vars == <<present, val, inScope, limit, offset, filterOn, seen, target, lastTotal, phase,
          filter, format, received, links>>

\* Whether the code's filter keeps row i: evaluated on the QueryFormat shape.
Matches(i) == Eval(filter, Wire(QueryFormat, val[i]))

Visible(filtered) == {i \in present : inScope[i] /\ (filtered => Matches(i))}

TypeOK ==
    /\ present \subseteq Ids
    /\ val \in [Ids -> RefIds] /\ inScope \in [Ids -> BOOLEAN]
    /\ limit \in RequestLimits
    /\ offset \in Nat /\ filterOn \in BOOLEAN
    /\ seen \subseteq Ids /\ target \subseteq Ids
    /\ lastTotal \in 0..N
    /\ phase \in {"paging", "done"}
    /\ filter \in Filters /\ format \in Formats
    /\ \A r \in received : r[1] \in Ids /\ r[2] \in Formats
    /\ links \subseteq Formats \X {"public", "path"}

Init ==
    /\ present \in SUBSET Ids
    /\ val \in [Ids -> RefIds] /\ inScope \in [Ids -> BOOLEAN]
    /\ limit \in RequestLimits
    /\ offset = 0 /\ filterOn = TRUE
    /\ seen = {}
    /\ filter \in Filters
    /\ format \in ConfiguredFormats
    \* What the integrator means: in scope, and wanted by the filter.
    /\ target = {i \in present : inScope[i] /\ Intended(filter, val[i])}
    /\ lastTotal = 0
    /\ phase = "paging"
    /\ received = {} /\ links = {}

\* All orderings of a set, as sequences.
Orders(S) == {s \in [1..Cardinality(S) -> S] : \A i, j \in DOMAIN s : i # j => s[i] # s[j]}

Ascending(S) == CHOOSE s \in Orders(S) : \A i \in 1..(Len(s) - 1) : s[i] < s[i + 1]

\* The order rows are served in for this request.
ServedOrders(S) == IF DefaultOrder = "sourcedId" THEN {Ascending(S)} ELSE Orders(S)

Range(s) == {s[i] : i \in DOMAIN s}

\* One GET: filter + scope, order, slice, headers.
Request ==
    /\ phase = "paging"
    /\ LET rows == Visible(filterOn)
           l == Clamp(limit)
       IN \E order \in ServedOrders(rows) :
            LET page == SubSeq(order, offset + 1, IF offset + l < Len(order)
                                                    THEN offset + l ELSE Len(order))
                hasNext == offset + l < Len(order)
            IN /\ seen' = seen \cup Range(page)
               /\ received' = received \cup
                                {<<i, format, Wire(format, val[i])>> : i \in Range(page)}
               /\ links' = links \cup {<<format, LinkBase[format]>>}
               /\ lastTotal' = Len(order)
               /\ IF hasNext
                    THEN /\ offset' = offset + l
                         /\ filterOn' = (filterOn /\ "filter" \in LinkKeeps)
                         /\ UNCHANGED phase
                    ELSE /\ phase' = "done"
                         /\ UNCHANGED <<offset, filterOn>>
    /\ UNCHANGED <<present, val, inScope, limit, target, filter, format>>

\* The sync upserts a new row between two requests.
SyncInsert ==
    /\ phase = "paging"
    /\ \E i \in Ids \ present : present' = present \cup {i}
    /\ UNCHANGED <<val, inScope, limit, offset, filterOn, seen, target, lastTotal, phase,
                   filter, format, received, links>>

\* The operator edits `legacy_format` and restarts `chalk serve` between two
\* of the integrator's requests.
Restart ==
    /\ phase = "paging"
    /\ format' \in ConfiguredFormats \ {format}
    /\ UNCHANGED <<present, val, inScope, limit, offset, filterOn, seen, target, lastTotal,
                   phase, filter, received, links>>

Done == phase = "done" /\ UNCHANGED vars

Next == Request \/ SyncInsert \/ Restart \/ Done

Spec == Init /\ [][Next]_vars /\ WF_vars(Request)

\* ---- Properties -----------------------------------------------------------

PagesHonourFilter == \A i \in seen : Intended(filter, val[i])

NoScopeLeak == \A i \in seen : inScope[i]

TotalCountsTheFilteredScope == lastTotal <= Cardinality(Visible(TRUE))

NoSkippedRows == phase = "done" => target \subseteq seen

\* Whatever the format, the readers decode each served row to what is stored.
OutputReadsBack ==
    \A r \in received :
        LET w == r[3] IN
        /\ w.one.form \in ReadsRefForms /\ w.flag.form \in ReadsBoolForms
        /\ \A k \in DOMAIN w.list : w.list[k].form \in ReadsRefForms
                                    /\ ReadRef(w.list[k]) = val[r[1]]
        /\ ReadRef(w.one) = val[r[1]]
        /\ ReadBool(w.flag) = (val[r[1]] = "a")

\* legacy_format serves exactly what Chalk 1.47 served: the body, and the
\* root-relative Link header.
LegacyUnchanged ==
    /\ \A r \in received : r[2] = "legacy" => r[3] = Legacy147(val[r[1]])
    /\ \A l \in links : l[1] = "legacy" => l[2] = "path"

\* The standard format is the OneRoster 1.1 binding: GUIDRefs of the field's
\* type whose href reads the referenced entity, and string booleans.
GuidRefOk(w, field) ==
    /\ w.form = "guidRef" /\ w.type = TypeOf(field)
    /\ w.href = <<Collections[w.type], w.sourcedId>>
StandardIsOneRoster ==
    \A r \in received : r[2] = "standard" =>
        /\ GuidRefOk(r[3].one, OneField)
        /\ \A k \in DOMAIN r[3].list : GuidRefOk(r[3].list[k], ListField)
        /\ r[3].flag.form = "string"

\* Every URL a standard response carries starts from one base: its Link URLs
\* from the hrefs' base.
StandardLinksMatchHrefs == \A l \in links : l[1] = "standard" => l[2] = HrefBase

PagingEnds == <>(phase = "done")
=============================================================================
