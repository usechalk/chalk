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

Restricted(d) == \E k \in {"restrict"} : dep[d][k] = "linked"

\* The dependents after the parent row is deleted (and, for a REPLACE,
\* re-inserted in the same statement, so NO ACTION is satisfied again).
AfterDelete(d, reinserted) ==
    [k \in OnDeleteActions |->
        CASE dep[d][k] # "linked"        -> dep[d][k]
          [] k = "cascade"               -> "none"
          [] k = "set_null"              -> "nulled"
          [] OTHER                       -> "linked"]

\* ---- Operations, applied to both drivers in lockstep ------------------------

Upsert(v) ==
    /\ \A d \in Drivers :
        IF parent[d] = "absent" \/ UpsertStrategy[d] = "update_in_place"
        THEN /\ parent'[d] = "present" /\ version'[d] = v
             /\ dep'[d] = dep[d] /\ failed'[d] = FALSE
        ELSE IF Restricted(d)
             THEN /\ parent'[d] = parent[d] /\ version'[d] = version[d]
                  /\ dep'[d] = dep[d] /\ failed'[d] = TRUE
             ELSE /\ parent'[d] = "present" /\ version'[d] = v
                  /\ dep'[d] = AfterDelete(d, TRUE) /\ failed'[d] = FALSE
    /\ DOMAIN parent' = Drivers /\ DOMAIN version' = Drivers
    /\ DOMAIN dep' = Drivers /\ DOMAIN failed' = Drivers
    /\ UNCHANGED verdict

LinkDependent(k) ==
    /\ \A d \in Drivers : parent[d] = "present" /\ dep[d][k] = "none"
    /\ dep' = [d \in Drivers |-> [dep[d] EXCEPT ![k] = "linked"]]
    /\ failed' = [d \in Drivers |-> FALSE]
    /\ UNCHANGED <<parent, version, verdict>>

\* An explicit DELETE (delete_org, delete_user, ...): the same on both.
DeleteParent ==
    /\ \A d \in Drivers : parent[d] = "present"
    /\ \A d \in Drivers :
        IF \E k \in {"restrict", "no_action"} : dep[d][k] = "linked"
        THEN /\ parent'[d] = parent[d] /\ dep'[d] = dep[d] /\ failed'[d] = TRUE
        ELSE /\ parent'[d] = "absent" /\ dep'[d] = AfterDelete(d, FALSE)
             /\ failed'[d] = FALSE
    /\ DOMAIN parent' = Drivers /\ DOMAIN dep' = Drivers /\ DOMAIN failed' = Drivers
    /\ UNCHANGED <<version, verdict>>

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
