------------------------------ MODULE MigrationRunner ------------------------------
(***************************************************************************)
(* Schema migrations, both drivers.                                        *)
(*                                                                         *)
(* Models: crates/core/src/db/mod.rs.                                      *)
(*  - DatabasePool::run_migrations_postgres: per tenant schema, a session  *)
(*    advisory lock keyed by the schema name; CREATE SCHEMA and the meta   *)
(*    table tolerate the catalog race (SQLSTATE CatalogRaceSqlstate); then *)
(*    one transaction per registered migration that claims its version in *)
(*    MetaTable and applies the file. Two processes (two first requests to *)
(*    a hosted tenant, or `migrate-all` racing `serve`) can run it for the *)
(*    same schema at once, any statement can fail, and a process can die.  *)
(*  - DatabasePool::run_migrations (SQLite): no version table; every boot  *)
(*    re-executes every registered file, and an error whose text is in     *)
(*    SwallowedSqliteErrors means "already applied" and is skipped.        *)
(*                                                                         *)
(* Abstractions: migrations are 1..N, applied in order; a schema's DDL     *)
(* state is the set of migrations applied to it. A runner is handed a      *)
(* pool (whose connections default to the pool's schema) and a target      *)
(* schema, which the API lets differ. A failure or a crash is any error    *)
(* between two statements.                                                 *)
(*                                                                         *)
(* Properties: a version is recorded exactly when its DDL is applied;      *)
(* migrations land in order and only in the target schema; one runner per  *)
(* schema at a time; no pooled connection is left pointing at another      *)
(* tenant's schema; the lock is never left held by a runner that has       *)
(* stopped; SQLite re-runs are clean; and under bounded failures with     *)
(* retries every schema converges to fully migrated.                       *)
(***************************************************************************)
\* @covers crates/core/src/db/mod.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
\* Error text the SQLite runner treats as "this statement already ran".
SwallowedSqliteErrors == {"duplicate column", "already exists"}
\* What re-executing an applied migration raises: ALTER TABLE ADD COLUMN
\* says "duplicate column name", CREATE ... without IF NOT EXISTS says
\* "already exists". CREATE ... IF NOT EXISTS raises nothing.
RerunErrors           == {"duplicate column", "already exists"}
\* unique_violation: losing the IF NOT EXISTS race on pg_namespace/pg_class.
CatalogRaceSqlstate   == "23505"
MetaTable             == "_meta_schema_migrations"
\* TRUE: the version claim and the migration's DDL commit in ONE
\* transaction (so a failure in between rolls back both).
ClaimAndApplyAtomic   == TRUE
\* TRUE: the advisory lock is released on every exit path, errors included.
UnlockOnEveryExit     == TRUE
\* "local": search_path is set with SET LOCAL inside each migration
\* transaction on the runner's own connection, so it reverts at commit and
\* the DDL runs where the claim does. "session" would leave the pooled
\* connection pointing at the target after it is returned.
SearchPathScope       == "local"

CONSTANTS Runners, Schemas, N, MaxFailures, NoRunner, Leaked

ASSUME N \in Nat \ {0} /\ MaxFailures \in Nat
ASSUME NoRunner \notin Runners /\ Leaked \notin Runners

Migrations == 1..N
Prefix(k)  == 1..k

VARIABLES
    applied,    \* [Schemas -> SUBSET Migrations]  DDL present in each schema
    recorded,   \* [Schemas -> SUBSET Migrations]  rows in MetaTable
    lock,       \* [Schemas -> Runners \cup {NoRunner, Leaked}]
    pc,         \* [Runners -> {"idle", "waiting", "migrating", "claimed", "done"}]
    target,     \* [Runners -> Schemas]
    pool,       \* [Runners -> Schemas]  the schema the runner's pool defaults to
    cur,        \* [Runners -> 1..N+1]   next migration the runner will try
    stray,      \* [Schemas -> SUBSET Schemas] foreign search_paths left in a pool
    failures,   \* errors and crashes so far (bounded)
    lite,       \* SQLite: SUBSET Migrations applied to the single database file
    litePc,     \* "down" | "booting" | "up" | "broken"
    liteCur     \* next file the booting SQLite runner will execute

pgVars   == <<applied, recorded, lock, pc, target, pool, cur, stray>>
liteVars == <<lite, litePc, liteCur>>
vars     == <<pgVars, failures, liteVars>>

TypeOK ==
    /\ applied  \in [Schemas -> SUBSET Migrations]
    /\ recorded \in [Schemas -> SUBSET Migrations]
    /\ lock     \in [Schemas -> Runners \cup {NoRunner, Leaked}]
    /\ pc       \in [Runners -> {"idle", "waiting", "migrating", "claimed", "done"}]
    /\ target   \in [Runners -> Schemas]
    /\ pool     \in [Runners -> Schemas]
    /\ cur      \in [Runners -> 1..(N + 1)]
    /\ stray    \in [Schemas -> SUBSET Schemas]
    /\ failures \in 0..MaxFailures
    /\ lite     \in SUBSET Migrations
    /\ litePc   \in {"down", "booting", "up", "broken"}
    /\ liteCur  \in 1..(N + 1)

Init ==
    /\ applied  = [s \in Schemas |-> {}]
    /\ recorded = [s \in Schemas |-> {}]
    /\ lock     = [s \in Schemas |-> NoRunner]
    /\ pc       = [r \in Runners |-> "idle"]
    /\ target   \in [Runners -> Schemas]
    /\ pool     \in [Runners -> Schemas]
    /\ cur      = [r \in Runners |-> 1]
    /\ stray    = [s \in Schemas |-> {}]
    /\ failures = 0
    /\ lite     = {}
    /\ litePc   = "down"
    /\ liteCur  = 1

\* Where this runner's migration statements execute. With SET LOCAL on the
\* runner's own connection they run in the target; with a session-level SET
\* on one pooled connection, the next statement can run on any other pooled
\* connection, which still points at the pool's own schema.
Lands(r) == IF SearchPathScope = "local" THEN target[r] ELSE pool[r]

FullyMigrated(s) == applied[s] = Migrations

\* ---- Postgres runner ------------------------------------------------------

\* A process calls run_migrations_postgres. Only while there is work left,
\* which is what a restarted process re-checks on boot.
Start(r) ==
    /\ pc[r] \in {"idle", "done"}
    /\ ~FullyMigrated(target[r])
    /\ pc' = [pc EXCEPT ![r] = "waiting"]
    /\ UNCHANGED <<applied, recorded, lock, target, pool, cur, stray, failures, liteVars>>

\* pg_advisory_lock blocks until the schema's key is free, then CREATE SCHEMA
\* and the meta table (idempotent DDL) run under it.
Lock(r) ==
    /\ pc[r] = "waiting"
    /\ lock[target[r]] = NoRunner
    /\ lock' = [lock EXCEPT ![target[r]] = r]
    /\ pc'   = [pc EXCEPT ![r] = "migrating"]
    /\ cur'  = [cur EXCEPT ![r] = 1]
    /\ stray' = IF SearchPathScope = "session" /\ target[r] # pool[r]
                THEN [stray EXCEPT ![pool[r]] = @ \cup {target[r]}]
                ELSE stray
    /\ UNCHANGED <<applied, recorded, target, pool, failures, liteVars>>

\* One migration. Atomic: claim and apply commit together, or the version is
\* already recorded and the runner skips it. Non-atomic: the claim commits
\* first and the file is applied by a later statement (ApplyClaimed).
Migrate(r) ==
    LET s == Lands(r) IN
    /\ pc[r] = "migrating"
    /\ cur[r] <= N
    /\ IF cur[r] \in recorded[s]
       THEN /\ UNCHANGED <<applied, recorded, pc>>
       ELSE IF ClaimAndApplyAtomic
            THEN /\ recorded' = [recorded EXCEPT ![s] = @ \cup {cur[r]}]
                 /\ applied'  = [applied EXCEPT ![s] = @ \cup {cur[r]}]
                 /\ UNCHANGED pc
            ELSE /\ recorded' = [recorded EXCEPT ![s] = @ \cup {cur[r]}]
                 /\ pc' = [pc EXCEPT ![r] = "claimed"]
                 /\ UNCHANGED applied
    /\ cur' = [cur EXCEPT ![r] = IF ClaimAndApplyAtomic \/ cur[r] \in recorded[s]
                                 THEN @ + 1 ELSE @]
    /\ UNCHANGED <<lock, target, pool, stray, failures, liteVars>>

ApplyClaimed(r) ==
    /\ pc[r] = "claimed"
    /\ applied' = [applied EXCEPT ![Lands(r)] = @ \cup {cur[r]}]
    /\ pc'  = [pc EXCEPT ![r] = "migrating"]
    /\ cur' = [cur EXCEPT ![r] = @ + 1]
    /\ UNCHANGED <<recorded, lock, target, pool, stray, failures, liteVars>>

Finish(r) ==
    /\ pc[r] = "migrating"
    /\ cur[r] = N + 1
    /\ lock' = [lock EXCEPT ![target[r]] = NoRunner]
    /\ pc'   = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<applied, recorded, target, pool, cur, stray, failures, liteVars>>

\* A statement errors (connection reset, statement timeout, a bad file). The
\* open transaction rolls back; whatever already committed stays. The error
\* propagates to the caller; the lock is released on the way out, or, if
\* the runner returns early without unlocking, stays held by a session that
\* is back in the pool and that no runner owns.
Fail(r) ==
    /\ pc[r] \in {"migrating", "claimed"}
    /\ failures < MaxFailures
    /\ failures' = failures + 1
    /\ lock' = [lock EXCEPT ![target[r]] = IF UnlockOnEveryExit THEN NoRunner ELSE Leaked]
    /\ pc'   = [pc EXCEPT ![r] = "idle"]
    /\ UNCHANGED <<applied, recorded, target, pool, cur, stray, liteVars>>

\* The process dies. Its session ends, so Postgres drops the advisory lock;
\* an open transaction rolls back.
Crash(r) ==
    /\ pc[r] \in {"waiting", "migrating", "claimed"}
    /\ failures < MaxFailures
    /\ failures' = failures + 1
    /\ lock' = IF lock[target[r]] = r THEN [lock EXCEPT ![target[r]] = NoRunner] ELSE lock
    /\ pc'   = [pc EXCEPT ![r] = "idle"]
    /\ UNCHANGED <<applied, recorded, target, pool, cur, stray, liteVars>>

\* ---- SQLite runner ---------------------------------------------------------

LiteBoot ==
    /\ litePc \in {"down", "up"}
    /\ litePc' = "booting"
    /\ liteCur' = 1
    /\ UNCHANGED <<pgVars, failures, lite>>

\* Execute file liteCur. If it already ran, its statements raise RerunErrors,
\* which must all be swallowed or the boot fails.
LiteRun ==
    /\ litePc = "booting"
    /\ liteCur <= N
    /\ IF liteCur \in lite /\ ~(RerunErrors \subseteq SwallowedSqliteErrors)
       THEN /\ litePc' = "broken"
            /\ UNCHANGED <<lite, liteCur>>
       ELSE /\ lite' = lite \cup {liteCur}
            /\ liteCur' = liteCur + 1
            /\ UNCHANGED litePc
    /\ UNCHANGED <<pgVars, failures>>

LiteUp ==
    /\ litePc = "booting"
    /\ liteCur = N + 1
    /\ litePc' = "up"
    /\ UNCHANGED <<pgVars, failures, lite, liteCur>>

\* Killed mid-boot: whatever statements ran are kept (no transaction).
LiteCrash ==
    /\ litePc = "booting"
    /\ failures < MaxFailures
    /\ failures' = failures + 1
    /\ litePc' = "down"
    /\ UNCHANGED <<pgVars, lite, liteCur>>

\* Every runner idle-or-done with nothing left to do: the system has settled.
Settled ==
    /\ \A r \in Runners : pc[r] \in {"idle", "done"} /\ FullyMigrated(target[r])
    /\ litePc \in {"up", "broken"}
    /\ UNCHANGED vars

Next ==
    \/ \E r \in Runners :
        Start(r) \/ Lock(r) \/ Migrate(r) \/ ApplyClaimed(r) \/ Finish(r)
        \/ Fail(r) \/ Crash(r)
    \/ LiteBoot \/ LiteRun \/ LiteUp \/ LiteCrash
    \/ Settled

Fairness ==
    /\ \A r \in Runners :
        /\ WF_vars(Start(r)) /\ WF_vars(Lock(r)) /\ WF_vars(Migrate(r))
        /\ WF_vars(ApplyClaimed(r)) /\ WF_vars(Finish(r))
    /\ WF_vars(LiteRun) /\ WF_vars(LiteUp)
    /\ WF_vars(litePc = "down" /\ LiteBoot)

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---- Properties ------------------------------------------------------------

\* A version is in the meta table exactly when its DDL is in the schema,
\* except for the one migration a non-atomic runner is between steps on.
RecordedIffApplied ==
    \A s \in Schemas :
        \/ recorded[s] = applied[s]
        \/ \E r \in Runners :
            /\ pc[r] = "claimed" /\ Lands(r) = s
            /\ recorded[s] = applied[s] \cup {cur[r]}

\* Migrations land in registration order: the applied set is a prefix.
AppliedInOrder ==
    /\ \A s \in Schemas : \E k \in 0..N : applied[s] = Prefix(k)
    /\ \E k \in 0..N : lite = Prefix(k)

\* At most one runner is inside a schema's migration loop.
OneRunnerPerSchema ==
    \A r1, r2 \in Runners :
        (r1 # r2 /\ pc[r1] \in {"migrating", "claimed"} /\ pc[r2] \in {"migrating", "claimed"})
            => target[r1] # target[r2]

\* A runner only ever changes its target schema.
OnlyTargetChanges ==
    \A s \in Schemas :
        applied[s] # {} => \E r \in Runners : target[r] = s

\* No pooled connection is left with another tenant's search_path.
NoStraySearchPath == \A s \in Schemas : stray[s] = {}

\* A lock is held only by a runner that is inside its critical section.
LockHeldOnlyWhileMigrating ==
    \A s \in Schemas :
        /\ lock[s] # Leaked
        /\ lock[s] \in Runners => pc[lock[s]] \in {"migrating", "claimed"}

\* SQLite re-runs never break a boot.
SqliteRerunsClean == litePc # "broken"

\* Under bounded failures and retries, every schema a runner targets ends
\* fully migrated (and stays so: DDL is never undone).
PostgresConverges == <>[](\A r \in Runners : FullyMigrated(target[r]))

\* Every SQLite boot reaches "up". Reboots are the environment's choice and
\* may repeat forever, so this is leads-to rather than eventually-always.
SqliteBootCompletes == (litePc = "booting") ~> (litePc = "up")

\* Bound for TLC: N and MaxFailures already bound every counter.
=============================================================================
