------------------------------ MODULE RosterMapping ------------------------------
(***************************************************************************)
(* How a roster read from an SIS becomes Chalk's OneRoster model: wire     *)
(* decoding, then the provider's normalizer.                               *)
(*                                                                         *)
(* Models: crates/model/src/models/*.rs (the OneRoster entities and the    *)
(* `wire` readers in common.rs that accept both a bare sourcedId and a     *)
(* OneRoster 1.1 GUIDRef for every reference, and both JSON booleans and   *)
(* "true"/"false" strings), crates/services/src/connectors/*/mapper.rs (the *)
(* PowerSchool, Infinite Campus and Skyward RosterNormalizers). The        *)
(* `wire` writer Chalk's own OneRoster API serves with is a sender here:   *)
(* its shapes (WritesRefForms, WritesBoolForms) are among those an SIS     *)
(* sends, so another Chalk reading this one decodes in either format. The  *)
(* writer's per-field tables are modelled in OneRosterApiQuery.           *)
(*                                                                         *)
(* Abstractions: a roster is a set of raw user sourcedIds, each with a     *)
(* status and a kind (a student, a nameless user, or a teacher whose       *)
(* `identifier` is absent, an empty string, or set); "dependents" stand    *)
(* for every record that references a user (enrollment.user,               *)
(* demographics.sourcedId, agents), one per user at most. References and   *)
(* booleans arrive in one wire shape per payload.                          *)
(* Id rules are given as sample tables (IdSamples) that the Rust test      *)
(* checks against the real trim / sanitize functions.                      *)
(*                                                                         *)
(* Properties: distinct sourcedIds are never merged into one record; every *)
(* surviving reference resolves (so no persist can fail on a foreign key); *)
(* statuses survive mapping; only Skyward drops users, only nameless ones; *)
(* a Skyward teacher always ends with an identifier; a standard OneRoster  *)
(* 1.1 payload always decodes; the id rules are idempotent.               *)
(*                                                                         *)
(* History: three counterexamples matched the code before this spec. Wire  *)
(* decoding accepted only bare ids, so StandardPayloadDecodes failed on    *)
(* the first GUIDRef; Skyward dropped a nameless user but kept its         *)
(* enrollment (RefIntegrity); Infinite Campus sanitized "u:2" and "u?2" to *)
(* one id and silently merged them (NoMerge). The teacher fallback also    *)
(* skipped an identifier sent as "" (TeacherHasIdentifier). Later, the     *)
(* OneRoster 1.1 role `relative` was missing from RoleType, so a roster    *)
(* naming one failed to decode (StandardPayloadDecodes, via SentRoles).    *)
(***************************************************************************)
\* @covers crates/model/src/models/common.rs
\* @covers crates/model/src/models/org.rs
\* @covers crates/model/src/models/academic_session.rs
\* @covers crates/model/src/models/user.rs
\* @covers crates/model/src/models/course.rs
\* @covers crates/model/src/models/class.rs
\* @covers crates/model/src/models/enrollment.rs
\* @covers crates/model/src/models/demographics.rs
\* @covers crates/services/src/connectors/powerschool/mapper.rs
\* @covers crates/services/src/connectors/powerschool/models.rs
\* @covers crates/services/src/connectors/infinite_campus/mapper.rs
\* @covers crates/services/src/connectors/skyward/mapper.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
Providers == {"powerschool", "infinite_campus", "skyward"}
Statuses == {"active", "tobedeleted"}
\* Providers whose normalizer drops users with neither given nor family name.
DropsNamelessUsers == {"skyward"}
\* A dropped user, and what references it, is withheld rather than gone: the
\* absence sweep counts it as listed (SnapshotScope::withhold), so nobody is
\* marked tobedeleted for failing to map (RosterAbsenceSweep).
WithheldCountAsListed == TRUE
\* Providers whose id rule is the identifier sanitizer rather than trim.
SanitizesIds == {"infinite_campus"}
\* Providers that give a teacher without an identifier its sourcedId.
TeacherIdentifierFallback == {"skyward"}
\* Reference / boolean shapes the model readers accept.
DecodesRefForms == {"id", "guidRef"}
DecodesBoolForms == {"bool", "string"}
\* User roles the model reader decodes (RoleType).
DecodesRoles == {"administrator", "aide", "guardian", "parent", "proctor",
                 "relative", "student", "teacher"}
\* Shapes a real SIS sends: OneRoster 1.1 JSON, and Chalk's own export.
SentRefForms == {"id", "guidRef"}
SentBoolForms == {"bool", "string"}
\* What Chalk's own OneRoster API writes (wire::write), per format: the
\* OneRoster 1.1 binding, or the 1.47 shape kept for `legacy_format`.
WritesRefForms == [standard |-> "guidRef", legacy |-> "id"]
WritesBoolForms == [standard |-> "string", legacy |-> "bool"]
\* Every user role OneRoster 1.1 defines; a roster may name any of them.
SentRoles == {"administrator", "aide", "guardian", "parent", "proctor",
              "relative", "student", "teacher"}
\* The two id rules on sample raw ids: <<raw, normalized>>.
TrimSamples == {<<"u1", "u1">>, <<" u1 ", "u1">>, <<"u:2", "u:2">>,
                <<"u?2", "u?2">>, <<"u_2", "u_2">>}
SanitizeSamples == {<<"u1", "u1">>, <<" u1 ", "u1">>, <<"u:2", "u_2">>,
                    <<"u?2", "u_2">>, <<"u_2", "u_2">>}

CONSTANTS RawUsers   \* the raw sourcedIds a roster may contain

Idents == {"absent", "empty", "set"}
\* A user's kind: role, whether it has a name, and its identifier.
Kinds == {"student", "nameless", "teacherAbsent", "teacherEmpty", "teacherSet"}
KindIdent == [student |-> "set", nameless |-> "absent", teacherAbsent |-> "absent",
              teacherEmpty |-> "empty", teacherSet |-> "set"]
IsTeacher(k) == k \in {"teacherAbsent", "teacherEmpty", "teacherSet"}
Outcomes == {"pending", "ok", "refused", "decodeError"}

AsFn(samples) == [r \in {p[1] : p \in samples} |->
                    CHOOSE n \in {p[2] : p \in samples} : <<r, n>> \in samples]
TrimRule == AsFn(TrimSamples)
SanitizeRule == AsFn(SanitizeSamples)
SampleIds == DOMAIN TrimRule

ASSUME RawUsers \subseteq SampleIds /\ DOMAIN SanitizeRule = SampleIds

\* Chalk's output, in either format, is one of the payloads Init sends, so
\* StandardPayloadDecodes covers a Chalk syncing from another Chalk.
ASSUME \A f \in DOMAIN WritesRefForms :
           /\ WritesRefForms[f] \in SentRefForms
           /\ WritesBoolForms[f] \in SentBoolForms

NormId(p, r) == IF p \in SanitizesIds THEN SanitizeRule[r] ELSE TrimRule[r]
Trimmed(r) == TrimRule[r]

VARIABLES
    provider,
    users,      \* raw sourcedIds in the source roster
    status,     \* [users -> Statuses]
    kind,       \* [users -> Kinds]
    deps,       \* users that some dependent record references
    refForm,    \* the shape references arrived in
    boolForm,   \* the shape enabledUser arrived in
    outcome,
    outUsers,   \* normalized ids of the users the mapper kept
    outStatus,  \* [outUsers -> Statuses]
    outIdent,   \* [outUsers -> Idents]
    outDeps,    \* normalized ids the surviving dependents reference
    outWithheld,     \* normalized ids of the users the mapper withheld
    outWithheldDeps  \* ... and of the users the withheld dependents reference

vars == <<provider, users, status, kind, deps, refForm, boolForm,
          outcome, outUsers, outStatus, outIdent, outDeps, outWithheld, outWithheldDeps>>

TypeOK ==
    /\ provider \in Providers
    /\ users \subseteq RawUsers
    /\ status \in [users -> Statuses] /\ kind \in [users -> Kinds]
    /\ deps \subseteq users /\ refForm \in SentRefForms
    /\ boolForm \in SentBoolForms
    /\ outcome \in Outcomes
    /\ outUsers \subseteq {NormId(provider, r) : r \in RawUsers}
    /\ outDeps \subseteq {NormId(provider, r) : r \in RawUsers}

\* Any roster an SIS can send. Sources are referentially intact: every
\* dependent references a user that is in the roster.
Init ==
    /\ provider \in Providers
    /\ users \in SUBSET RawUsers
    /\ status \in [users -> Statuses]
    /\ kind \in [users -> Kinds]
    /\ deps \in SUBSET users
    /\ refForm \in SentRefForms
    /\ boolForm \in SentBoolForms
    /\ outcome = "pending"
    /\ outUsers = {} /\ outStatus = <<>> /\ outIdent = <<>> /\ outDeps = {}
    /\ outWithheld = {} /\ outWithheldDeps = {}

Dropped(p) == {r \in users : p \in DropsNamelessUsers /\ kind[r] = "nameless"}
Kept(p) == users \ Dropped(p)

\* Infinite Campus refuses a roster where two distinct (trimmed) sourcedIds
\* normalize to the same id (check_id_collisions).
Collides(p) ==
    /\ p \in SanitizesIds
    /\ \E a, b \in users : Trimmed(a) # Trimmed(b) /\ NormId(p, a) = NormId(p, b)

MappedIdent(p, r) ==
    IF /\ p \in TeacherIdentifierFallback
       /\ IsTeacher(kind[r])
       /\ KindIdent[kind[r]] \in {"absent", "empty"}
    THEN "set"
    ELSE KindIdent[kind[r]]

Decodes ==
    /\ (deps # {} => refForm \in DecodesRefForms)
    /\ boolForm \in DecodesBoolForms
    /\ SentRoles \subseteq DecodesRoles   \* one unknown role fails the payload

Map ==
    /\ outcome = "pending"
    /\ IF ~Decodes THEN /\ outcome' = "decodeError"
                        /\ UNCHANGED <<outUsers, outStatus, outIdent, outDeps, outWithheld,
                                       outWithheldDeps>>
       ELSE IF Collides(provider) THEN
            /\ outcome' = "refused"
            /\ UNCHANGED <<outUsers, outStatus, outIdent, outDeps, outWithheld,
                           outWithheldDeps>>
       ELSE
            /\ outcome' = "ok"
            /\ outUsers' = {NormId(provider, r) : r \in Kept(provider)}
            /\ outStatus' = [n \in outUsers' |->
                   status[CHOOSE r \in Kept(provider) : NormId(provider, r) = n]]
            /\ outIdent' = [n \in outUsers' |->
                   MappedIdent(provider,
                               CHOOSE r \in Kept(provider) : NormId(provider, r) = n)]
            \* without_users: dependents of dropped users go with them,
            \* withheld along with the users.
            /\ outDeps' = {NormId(provider, d) : d \in deps \ Dropped(provider)}
            /\ outWithheld' = {NormId(provider, r) : r \in Dropped(provider)}
            /\ outWithheldDeps' = {NormId(provider, d) : d \in deps \cap Dropped(provider)}
    /\ UNCHANGED <<provider, users, status, kind, deps, refForm, boolForm>>

Done == outcome # "pending" /\ UNCHANGED vars

Next == Map \/ Done

Spec == Init /\ [][Next]_vars /\ WF_vars(Map)

\* ---- Properties -----------------------------------------------------------

\* A standard payload (or Chalk's own) always decodes.
StandardPayloadDecodes == outcome # "decodeError"

\* Two different records never become one.
NoMerge ==
    outcome = "ok" =>
        \A a, b \in Kept(provider) :
            Trimmed(a) # Trimmed(b) => NormId(provider, a) # NormId(provider, b)

\* Every surviving reference resolves to a surviving user.
RefIntegrity == outcome = "ok" => outDeps \subseteq outUsers

\* A record's status is the one the SIS sent.
StatusPreserved ==
    outcome = "ok" =>
        \A r \in Kept(provider) : outStatus[NormId(provider, r)] = status[r]

\* Only the providers in DropsNamelessUsers drop anyone, and only the nameless.
NoSilentLoss ==
    outcome = "ok" =>
        \A r \in users : NormId(provider, r) \notin outUsers =>
            provider \in DropsNamelessUsers /\ kind[r] = "nameless"

TeacherHasIdentifier ==
    outcome = "ok" /\ provider \in TeacherIdentifierFallback =>
        \A r \in Kept(provider) :
            IsTeacher(kind[r]) => outIdent[NormId(provider, r)] = "set"

\* Every user and dependent the source sent is listed for the absence sweep,
\* kept or withheld: dropping a record never makes it look departed.
ListedUsers == outUsers \cup (IF WithheldCountAsListed THEN outWithheld ELSE {})
ListedDeps == outDeps \cup (IF WithheldCountAsListed THEN outWithheldDeps ELSE {})
NothingSentLooksAbsent ==
    outcome = "ok" =>
        /\ {NormId(provider, r) : r \in users} \subseteq ListedUsers
        /\ {NormId(provider, d) : d \in deps} \subseteq ListedDeps

\* Normalizing twice changes nothing (a re-sync of normalized data is stable).
IdRulesIdempotent ==
    \A p \in Providers, r \in SampleIds : NormId(p, NormId(p, r)) = NormId(p, r)

MappingTerminates == <>(outcome # "pending")
=============================================================================
