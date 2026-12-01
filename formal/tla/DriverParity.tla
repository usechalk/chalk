------------------------------ MODULE DriverParity ------------------------------
(***************************************************************************)
(* SQLite and Postgres implement the same repository: the same operation   *)
(* sequence must leave the same observable state on both.                  *)
(*                                                                         *)
(* Models: crates/core/src/db/sqlite.rs and crates/core/src/db/postgres.rs *)
(* where their SQL dialects differ in meaning, not just spelling:          *)
(*  1. Upserts. Postgres `INSERT ... ON CONFLICT (pk) DO UPDATE` updates   *)
(*     the row in place. SQLite `INSERT OR REPLACE` DELETES the old row    *)
(*     and inserts a new one, and with foreign keys on (sqlx turns them on *)
(*     for every connection) that delete fires each dependent's ON DELETE  *)
(*     action: CASCADE drops the dependent, SET NULL detaches it, RESTRICT *)
(*     fails the statement.                                                *)
(*  2. Time comparisons. Postgres compares TIMESTAMPTZ instants. SQLite    *)
(*     compares TEXT, and the two formats in play do not sort against each *)
(*     other within a day: RFC 3339 "2026-12-01T10:00:00+00:00" (what      *)
(*     datetime_to_str writes) and SQLite's own "2026-12-01 10:30:00" (what *)
(*     datetime('now') returns). ' ' sorts below 'T'.                      *)
(*                                                                         *)
(* Abstractions: one parent row (an org, an asset, an academic session)    *)
(* with one dependent per ON DELETE action; times are <<day, minute>>.     *)
(* Both drivers execute every operation in lockstep.                        *)
(*                                                                         *)
(* Properties: after every operation the two drivers hold the same parent, *)
(* the same dependents and the same success/failure; every expiry or       *)
(* retry comparison SQLite makes agrees with the instant comparison.       *)
(***************************************************************************)
\* @covers crates/core/src/db/sqlite.rs
\* @covers crates/core/src/db/postgres.rs
EXTENDS Naturals

\* ---- Conformance definitions: literal, and read by the Rust tests --------
\* How each driver's upserts treat an existing row.
UpsertStrategy == [sqlite |-> "update_in_place", postgres |-> "update_in_place"]
\* Every ON DELETE action the migrations declare (identically in both dialects).
OnDeleteActions == {"cascade", "set_null", "restrict", "no_action"}
\* The text format SQLite stores each table's compared timestamps in.
SqliteTimeText == [
    admin_sessions           |-> "sql",
    admin_audit_log          |-> "sql",
    webhook_deliveries       |-> "sql",
    idp_sessions             |-> "rfc3339",
    oidc_authorization_codes |-> "rfc3339",
    portal_sessions          |-> "rfc3339",
    access_tokens            |-> "rfc3339",
    password_reset_tokens    |-> "rfc3339",
    magic_login_tokens       |-> "rfc3339",
    jobs                     |-> "rfc3339",
    tickets                  |-> "rfc3339"
]
\* Tables whose timestamps SQLite compares against datetime('now'), which is
\* always the "sql" format. Every other comparison binds a value formatted
\* the way that table is written.
ComparedAgainstNow == {"admin_sessions", "webhook_deliveries"}

Drivers == {"sqlite", "postgres"}
Tables  == DOMAIN SqliteTimeText

CONSTANTS Days, Minutes, MaxVersion

Times == Days \X Minutes
Dep   == {"none", "linked", "nulled"}

VARIABLES
    parent,   \* [Drivers -> {"absent", "present"}]
    version,  \* [Drivers -> 0..MaxVersion] the parent's payload
    dep,      \* [Drivers -> [OnDeleteActions -> Dep]]
    failed,   \* [Drivers -> BOOLEAN] did the last operation fail
    verdict   \* [Drivers -> BOOLEAN] the last expiry comparison's answer

vars == <<parent, version, dep, failed, verdict>>

TypeOK ==
    /\ parent \in [Drivers -> {"absent", "present"}]
    /\ version \in [Drivers -> 0..MaxVersion]
    /\ dep \in [Drivers -> [OnDeleteActions -> Dep]]
    /\ failed \in [Drivers -> BOOLEAN]
    /\ verdict \in [Drivers -> BOOLEAN]

Init ==
    /\ parent = [d \in Drivers |-> "absent"]
    /\ version = [d \in Drivers |-> 0]
    /\ dep = [d \in Drivers |-> [k \in OnDeleteActions |-> "none"]]
    /\ failed = [d \in Drivers |-> FALSE]
    /\ verdict = [d \in Drivers |-> FALSE]

\* ---- Deleting the parent row, as the engine does it ------------------------

Restricted(d) == dep[d]["restrict"] = "linked"

\* The dependents after the parent row is deleted. NO ACTION is checked at
\* the end of the statement: a plain DELETE with one linked fails (see
\* DeleteOn), while a REPLACE has re-inserted the key by then, so it holds.
AfterDelete(d) ==
    [k \in OnDeleteActions |->
        CASE dep[d][k] # "linked"        -> dep[d][k]
          [] k = "cascade"               -> "none"
          [] k = "set_null"              -> "nulled"
          [] OTHER                       -> "linked"]

\* ---- Operations, applied to both drivers in lockstep ------------------------

\* What one driver's row looks like after an operation: parent, payload,
\* dependents, and whether the statement failed (and so changed nothing).
Row(d) == [p |-> parent[d], v |-> version[d], dep |-> dep[d], failed |-> FALSE]
Failed(d) == [Row(d) EXCEPT !.failed = TRUE]

UpsertOn(d, v) ==
    IF parent[d] = "absent" \/ UpsertStrategy[d] = "update_in_place"
    THEN [Row(d) EXCEPT !.p = "present", !.v = v]
    ELSE IF Restricted(d)
         THEN Failed(d)
         ELSE [Row(d) EXCEPT !.p = "present", !.v = v, !.dep = AfterDelete(d)]

DeleteOn(d) ==
    IF \E k \in {"restrict", "no_action"} : dep[d][k] = "linked"
    THEN Failed(d)
    ELSE [Row(d) EXCEPT !.p = "absent", !.dep = AfterDelete(d)]

Apply(rows) ==
    /\ parent'  = [d \in Drivers |-> rows[d].p]
    /\ version' = [d \in Drivers |-> rows[d].v]
    /\ dep'     = [d \in Drivers |-> rows[d].dep]
    /\ failed'  = [d \in Drivers |-> rows[d].failed]
    /\ UNCHANGED verdict

Upsert(v) == Apply([d \in Drivers |-> UpsertOn(d, v)])

LinkDependent(k) ==
    /\ \A d \in Drivers : parent[d] = "present" /\ dep[d][k] = "none"
    /\ Apply([d \in Drivers |-> [Row(d) EXCEPT !.dep = [dep[d] EXCEPT ![k] = "linked"]]])

\* An explicit DELETE (delete_org, delete_user, ...): the same on both.
DeleteParent ==
    /\ \A d \in Drivers : parent[d] = "present"
    /\ Apply([d \in Drivers |-> DeleteOn(d)])

\* ---- Time comparisons ------------------------------------------------------

\* The sort key of a timestamp rendered as text: the date, then the
\* separator (' ' = 0 < 'T' = 1), then the time of day.
Render(fmt, t) == <<t[1], IF fmt = "rfc3339" THEN 1 ELSE 0, t[2]>>
LexLess(a, b) ==
    \/ a[1] < b[1]
    \/ a[1] = b[1] /\ a[2] < b[2]
    \/ a[1] = b[1] /\ a[2] = b[2] /\ a[3] < b[3]
Before(t1, t2) == t1[1] < t2[1] \/ (t1[1] = t2[1] /\ t1[2] < t2[2])

NowFormat(tbl) == IF tbl \in ComparedAgainstNow THEN "sql" ELSE SqliteTimeText[tbl]

\* `WHERE stamp < now` (expired, due): Postgres compares instants; SQLite
\* compares the stored text with the bound's text.
Compare(tbl, stamp, now) ==
    /\ verdict' = [sqlite |-> LexLess(Render(SqliteTimeText[tbl], stamp),
                                      Render(NowFormat(tbl), now)),
                   postgres |-> Before(stamp, now)]
    /\ UNCHANGED <<parent, version, dep, failed>>

Next ==
    \/ \E v \in 1..MaxVersion : Upsert(v)
    \/ \E k \in OnDeleteActions : LinkDependent(k)
    \/ DeleteParent
    \/ \E tbl \in Tables, s \in Times, n \in Times : Compare(tbl, s, n)

Spec == Init /\ [][Next]_vars

\* ---- Properties ------------------------------------------------------------

\* The same operations leave the same rows, and fail or succeed together.
DriversAgree ==
    /\ parent["sqlite"] = parent["postgres"]
    /\ version["sqlite"] = version["postgres"]
    /\ dep["sqlite"] = dep["postgres"]
    /\ failed["sqlite"] = failed["postgres"]

\* An upsert never detaches or deletes what hangs off the row it updates.
UpsertKeepsDependents ==
    [][\A v \in 1..MaxVersion :
         Upsert(v) => \A d \in Drivers : ~failed'[d] => dep'[d] = dep[d]]_vars

\* Every expiry/retry comparison means the same thing on both drivers.
ComparisonsAgree == verdict["sqlite"] = verdict["postgres"]
=============================================================================
