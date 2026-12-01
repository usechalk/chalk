------------------------- MODULE CleverClassLinkCompat -------------------------
(***************************************************************************)
(* What a partner app can read through the Clever- and ClassLink-shaped    *)
(* data APIs once it holds a user's bearer token, and how Chalk mints the  *)
(* stable Clever ids those APIs expose.                                    *)
(*                                                                         *)
(* Models: crates/idp/src/clever_compat.rs (/v3.x/me, /users/{id} and its  *)
(* sections/schools/myteachers/mystudents, get_or_create_clever_id) and    *)
(* crates/idp/src/classlink_compat.rs (/v2/my/info: the token's own user   *)
(* only). Token issuance and protocol isolation are OidcAuthorizationCode. *)
(*                                                                         *)
(* Concurrency: two API requests race to mint the same user's Clever id    *)
(* (a /me and a /mystudents listing the same student, say).                *)
(*                                                                         *)
(* Abstractions: three users with a fixed roster (a teacher, a student in  *)
(* the teacher's class, and a stranger in neither); ids are model values.  *)
(***************************************************************************)
\* @covers crates/idp/src/clever_compat.rs
\* @covers crates/idp/src/classlink_compat.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
\* For each per-user Clever resource, the viewer -> target relations a token
\* may read it under. "related" = one teaches an active class the other is
\* an active student in.
CleverReadable == [user |-> {"self", "related"}, sections |-> {"self"},
                   schools |-> {"self"}, myteachers |-> {"self"},
                   mystudents |-> {"self"}]
\* ClassLink's /v2/my/info: the token's own user and nobody else.
ClassLinkReadable == {"self"}
\* external_ids key the Clever id is stored under.
CleverIdKey == "clever_id"
\* Clever ids are 12 random-looking bytes, hex encoded.
CleverIdHexLength == 24
\* The Clever user type (and roles key) each OneRoster role is exposed as.
\* Total over every role: `relative` was added to RoleType later and maps
\* like guardian and parent. A wiring fact, checked by the Rust test.
CleverUserTypes == [administrator |-> "district_admin", aide |-> "staff",
                    guardian |-> "staff", parent |-> "staff", proctor |-> "staff",
                    relative |-> "staff", student |-> "student", teacher |-> "teacher"]

CONSTANTS
    Teacher, Student, Stranger,
    Requests,       \* concurrent API requests that may mint a Clever id
    NONE

Users == {Teacher, Student, Stranger}
\* derive_clever_id: a pure function of the user's sourcedId (a SHA-256
\* prefix), so every request that mints one for the same user mints the same
\* id, and distinct users get distinct ids.
DerivedId == [u \in Users |-> IF u = Teacher THEN "id_teacher"
                              ELSE IF u = Student THEN "id_student" ELSE "id_stranger"]
Ids == {DerivedId[u] : u \in Users}
Resources == DOMAIN CleverReadable
\* The roster: Teacher teaches the one class Student is enrolled in.
Teaches(t, s) == t = Teacher /\ s = Student
Relation(v, w) ==
    IF v = w THEN "self"
    ELSE IF Teaches(v, w) \/ Teaches(w, v) THEN "related"
    ELSE "unrelated"
\* What the two listing endpoints return for a viewer.
Listed(v, res) ==
    IF res = "myteachers" THEN {t \in Users : Teaches(t, v)}
    ELSE IF res = "mystudents" THEN {s \in Users : Teaches(v, s)}
    ELSE {}

VARIABLES
    ext,        \* [Users -> clever id | NONE]: users.external_ids.clever_id
    pc,         \* [Requests -> "idle" | "read" | "done"]
    who,        \* [Requests -> the user whose id the request is minting]
    handed,     \* [Users -> SUBSET ids]: every id an API response carried
    read,       \* last granted per-user read [viewer, res, target], or NONE
    listed      \* last listing [viewer, res, users], or NONE

vars == <<ext, pc, who, handed, read, listed>>

TypeOK ==
    /\ ext \in [Users -> Ids \cup {NONE}]
    /\ pc \in [Requests -> {"idle", "read", "done"}]
    /\ who \in [Requests -> Users \cup {NONE}]
    /\ handed \in [Users -> SUBSET Ids]
    /\ read \in [viewer: Users, res: Resources, target: Users] \cup {NONE}
    /\ listed \in [viewer: Users, res: Resources, users: SUBSET Users] \cup {NONE}

Init ==
    /\ ext = [u \in Users |-> NONE]
    /\ pc = [q \in Requests |-> "idle"]
    /\ who = [q \in Requests |-> NONE]
    /\ handed = [u \in Users |-> {}]
    /\ read = NONE
    /\ listed = NONE

(* get_or_create_clever_id, step 1: read external_ids.                     *)
ReadId(q, u) ==
    /\ pc[q] = "idle"
    /\ who' = [who EXCEPT ![q] = u]
    /\ IF ext[u] # NONE
       THEN /\ handed' = [handed EXCEPT ![u] = @ \cup {ext[u]}]
            /\ pc' = [pc EXCEPT ![q] = "done"]
       ELSE /\ pc' = [pc EXCEPT ![q] = "read"]
            /\ UNCHANGED handed
    /\ UNCHANGED <<ext, read, listed>>

(* Step 2: none was stored, so mint one, write it, and answer with it. A   *)
(* racing request may write first; it wrote the same derived id.           *)
MintId(q) ==
    /\ pc[q] = "read"
    /\ LET id == DerivedId[who[q]]
       IN /\ ext' = [ext EXCEPT ![who[q]] = id]
          /\ handed' = [handed EXCEPT ![who[q]] = @ \cup {id}]
    /\ pc' = [pc EXCEPT ![q] = "done"]
    /\ UNCHANGED <<who, read, listed>>

(* GET /v3.x/users/{id}[/<resource>] with viewer v's token, the id naming  *)
(* target w. Answered only if the relation is one the resource allows;     *)
(* otherwise 404, exactly as for an id that names nobody.                  *)
ReadUser(v, res, w) ==
    /\ ext[w] # NONE
    /\ Relation(v, w) \in CleverReadable[res]
    /\ read' = [viewer |-> v, res |-> res, target |-> w]
    /\ UNCHANGED <<ext, pc, who, handed, listed>>

(* GET /v3.x/users/{v}/myteachers | mystudents with v's own token.         *)
List(v, res) ==
    /\ "self" \in CleverReadable[res]
    /\ res \in {"myteachers", "mystudents"}
    /\ listed' = [viewer |-> v, res |-> res, users |-> Listed(v, res)]
    /\ UNCHANGED <<ext, pc, who, handed, read>>

(* GET /v2/my/info: ClassLink's one per-user resource, always about the    *)
(* token's own user (the handler has no way to name another).              *)
MyInfo(v) ==
    /\ Relation(v, v) \in ClassLinkReadable
    /\ read' = [viewer |-> v, res |-> "user", target |-> v]
    /\ UNCHANGED <<ext, pc, who, handed, listed>>

Next ==
    \/ \E v \in Users : MyInfo(v)
    \/ \E q \in Requests, u \in Users : ReadId(q, u)
    \/ \E q \in Requests : MintId(q)
    \/ \E v, w \in Users, res \in Resources : ReadUser(v, res, w)
    \/ \E v \in Users, res \in Resources : List(v, res)

Spec == Init /\ [][Next]_vars /\ \A q \in Requests : WF_vars(MintId(q))

\* ---- Properties -----------------------------------------------------------
\* Every Clever id an app was ever given still names that user: a partner
\* that stored it can look the user up again.
CleverIdsStable == \A u \in Users : \A id \in handed[u] : id = ext[u]
\* Distinct users never share a Clever id.
CleverIdsUnique == \A u, w \in Users : u # w /\ ext[u] # NONE => ext[u] # ext[w]
\* A token reads only its own user's data, except that a teacher and their
\* students may look each other up (and nothing more) by id.
NoCrossUserRead ==
    read # NONE =>
        \/ read.target = read.viewer
        \/ read.res = "user" /\ Relation(read.viewer, read.target) = "related"
\* Every user a listing returns can be fetched by id with the same token,
\* so the links in a Clever response never dangle.
ListingsResolve ==
    listed # NONE =>
        \A w \in listed.users : Relation(listed.viewer, w) \in CleverReadable["user"]
\* A request that found no id stored goes on to mint one.
MintingFinishes == \A q \in Requests : (pc[q] = "read") ~> (pc[q] = "done")
=============================================================================
