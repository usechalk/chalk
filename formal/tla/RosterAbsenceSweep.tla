--------------------------- MODULE RosterAbsenceSweep ---------------------------
(***************************************************************************)
(* Marking records that left the roster: after a sync persists a           *)
(* snapshot, every record of a collection the snapshot holds COMPLETELY    *)
(* that is still active, from the same source, and not in the snapshot is  *)
(* marked tobedeleted -- unless that would mark more than the configured   *)
(* fraction of the collection's active records, which an SIS outage        *)
(* returning an empty or near-empty roster would.                          *)
(*                                                                         *)
(* Models: crates/services/src/sync.rs (sweep_absences and the engine's   *)
(* order: upsert, claim, sweep, then the counts and the warning),         *)
(* crates/model/src/models/sync.rs (deletion_refused, AbsenceSweep),      *)
(* crates/services/src/connectors/mod.rs (SnapshotScope: which collections a *)
(* payload holds completely, and the records a normalizer withheld, which *)
(* count as listed), and the repository's claim_roster_records (one        *)
(* transaction) and mark_absent_records (one locked-read transaction:     *)
(* read the active rows of the source, apply the guard, mark) in          *)
(* crates/db/src/db/sqlite.rs and postgres.rs; and the callers: `chalk    *)
(* sync` and `chalk import` (and their --dry-run previews), and the       *)
(* console's "Sync now" (run_admin_console_sync).                         *)
(*                                                                         *)
(* Concurrency: two runs at once (`chalk sync` from cron and the console, *)
(* or an SIS sync and a CSV import), each of either source, on one         *)
(* collection. A run's upserts are one statement per record, so another   *)
(* run's sweep can land between them. Any step can fail; a failed run     *)
(* keeps what it already wrote, exactly as the engine does.               *)
(*                                                                         *)
(* Abstractions: one collection stands for all seven (each sweeps alone,  *)
(* in its own transaction, the same way); every listed record is active   *)
(* in the snapshot; `planned` is what `--dry-run` reports for the         *)
(* snapshot, planned on the rows as they were when it was fetched.        *)
(*                                                                         *)
(* Properties: only a complete snapshot marks anything; a sweep marks     *)
(* only records that were active, of its source or of none, and absent;   *)
(* no sweep marks more than the guard allows, a refused sweep changes     *)
(* nothing and the completed run carries the warning; a record a          *)
(* completed run listed is tobedeleted only because another run marked it *)
(* since (reappearance restores); the dry run's plan is exactly what the  *)
(* run does unless another run wrote in between; every run ends.          *)
(***************************************************************************)
\* @covers crates/services/src/sync.rs
\* @covers crates/model/src/models/sync.rs
\* @covers crates/services/src/connectors/mod.rs
\* @covers crates/services/src/oneroster_csv/reader.rs
\* @covers crates/model/src/repository.rs
\* @covers crates/db/src/db/sqlite.rs
\* @covers crates/db/src/db/postgres.rs
\* @covers crates/cli/src/commands/sync.rs
\* @covers crates/cli/src/commands/import.rs
\* @covers crates/console/src/lib.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
\* connectors::SnapshotScope, and the scopes whose absences are marked.
SnapshotScopes == {"bulk", "partial"}
MarksAbsences == {"bulk"}
\* The status a swept record must have, and the one it is marked with.
SweptStatus == "active"
MarkedStatus == "tobedeleted"
\* A row no source has claimed (written before sources were recorded) is
\* swept by any source's complete snapshot.
SweepsUnclaimed == TRUE
\* [sis] max_deletion_fraction's default, in percent (config.rs).
DefaultMaxDeletionPercent == 20
\* models::sync::deletion_refused on samples:
\* <<absent, keptActive, percent, refused>>. Exactly at the limit is allowed.
GuardSamples == {<<0, 0, 20, FALSE>>, <<0, 10, 20, FALSE>>, <<2, 8, 20, FALSE>>,
                 <<3, 7, 20, TRUE>>, <<10, 0, 20, TRUE>>, <<1, 0, 20, TRUE>>,
                 <<10, 0, 100, FALSE>>, <<1, 99, 0, TRUE>>, <<1, 1, 50, FALSE>>,
                 <<2, 1, 50, TRUE>>, <<0, 0, 0, FALSE>>}

CONSTANTS
    Triggers,           \* concurrent runs
    Sources,            \* the feeds that write the collection
    Records,            \* its rows
    MaxDeletionPercent, \* the configured guard
    MaxFailures

\* The guard: refuse when more than pct% of the active records would go.
\* "Active" counts the records the snapshot keeps active plus the ones it
\* would mark, so it is the same before and after the upserts.
Refuses(absent, kept, pct) == absent * 100 > pct * (absent + kept)
ASSUME \A g \in GuardSamples : Refuses(g[1], g[2], g[3]) = g[4]
ASSUME {DefaultMaxDeletionPercent, MaxDeletionPercent} \subseteq 0..100

NoOwner == "none"
NoScope == "none"
Claimable == IF SweepsUnclaimed THEN {NoOwner} ELSE {}

VARIABLES
    row,       \* [Records -> status]
    owner,     \* roster_record_sources: who last claimed each record
    src,       \* each run's source
    pc,
    listed,    \* the records its snapshot lists
    pending,   \* listed records not upserted yet
    scope,     \* how much of the collection the snapshot holds
    planned,   \* the dry run's report: the records it would mark ...
    plannedNo, \* ... and whether the guard would trip
    dirty,     \* another run wrote rows since this one fetched
    marked,    \* what this run's sweep marked
    refused,   \* this run's guard tripped
    warned,    \* the run row carries the guard's warning
    outcome,   \* "running" | "completed" | "failed"
    failures

vars == <<row, owner, src, pc, listed, pending, scope, planned, plannedNo, dirty,
          marked, refused, warned, outcome, failures>>

PCs == {"fetch", "upsert", "claim", "sweep", "report", "done"}

TypeOK ==
    /\ row \in [Records -> {SweptStatus, MarkedStatus}]
    /\ owner \in [Records -> Sources \cup {NoOwner}]
    /\ src \in [Triggers -> Sources]
    /\ pc \in [Triggers -> PCs]
    /\ listed \in [Triggers -> SUBSET Records]
    /\ pending \in [Triggers -> SUBSET Records]
    /\ scope \in [Triggers -> SnapshotScopes \cup {NoScope}]
    /\ planned \in [Triggers -> SUBSET Records]
    /\ plannedNo \in [Triggers -> BOOLEAN]
    /\ dirty \in [Triggers -> BOOLEAN]
    /\ marked \in [Triggers -> SUBSET Records]
    /\ refused \in [Triggers -> BOOLEAN]
    /\ warned \in [Triggers -> BOOLEAN]
    /\ outcome \in [Triggers -> {"running", "completed", "failed"}]
    /\ failures \in 0..MaxFailures

\* The records trigger t's sweep would mark of rows r owned per o.
Absent(t, l, r, o) ==
    {x \in Records : r[x] = SweptStatus /\ o[x] \in Claimable \cup {src[t]} /\ x \notin l}
TripsGuard(abs, l) == Refuses(Cardinality(abs), Cardinality(l), MaxDeletionPercent)

\* Rows as an upgrade leaves them: some marked already, none claimed yet.
Init ==
    /\ row \in [Records -> {SweptStatus, MarkedStatus}]
    /\ owner = [x \in Records |-> NoOwner]
    /\ src \in [Triggers -> Sources]
    /\ pc = [t \in Triggers |-> "fetch"]
    /\ listed = [t \in Triggers |-> {}]
    /\ pending = [t \in Triggers |-> {}]
    /\ scope = [t \in Triggers |-> NoScope]
    /\ planned = [t \in Triggers |-> {}]
    /\ plannedNo = [t \in Triggers |-> FALSE]
    /\ dirty = [t \in Triggers |-> FALSE]
    /\ marked = [t \in Triggers |-> {}]
    /\ refused = [t \in Triggers |-> FALSE]
    /\ warned = [t \in Triggers |-> FALSE]
    /\ outcome = [t \in Triggers |-> "running"]
    /\ failures = 0

Go(t, next) == pc' = [pc EXCEPT ![t] = next]
\* Every other run may now see different rows.
Touch(t) == dirty' = [u \in Triggers |-> IF u = t THEN dirty[u] ELSE TRUE]

\* Any step fails: the run is failed and keeps what it wrote. A failed fetch
\* is an error, never a partial snapshot (SisConnectorFetch OkMeansComplete).
Fail(t) ==
    /\ pc[t] \in {"fetch", "upsert", "claim", "sweep", "report"}
    /\ failures < MaxFailures
    /\ failures' = failures + 1
    /\ outcome' = [outcome EXCEPT ![t] = "failed"]
    /\ Go(t, "done")
    /\ UNCHANGED <<row, owner, src, listed, pending, scope, planned, plannedNo, dirty,
                   marked, refused, warned>>

\* The snapshot arrives. The dry run stops here and reports `planned`.
Fetch(t) ==
    /\ pc[t] = "fetch"
    /\ \E l \in SUBSET Records, sc \in SnapshotScopes :
        LET abs == IF sc \in MarksAbsences THEN Absent(t, l, row, owner) ELSE {}
        IN /\ listed' = [listed EXCEPT ![t] = l]
           /\ pending' = [pending EXCEPT ![t] = l]
           /\ scope' = [scope EXCEPT ![t] = sc]
           /\ planned' = [planned EXCEPT ![t] = abs]
           /\ plannedNo' = [plannedNo EXCEPT ![t] = TripsGuard(abs, l)]
    /\ dirty' = [dirty EXCEPT ![t] = FALSE]
    /\ Go(t, "upsert")
    /\ UNCHANGED <<row, owner, src, marked, refused, warned, outcome, failures>>

\* One upsert statement: the record takes the snapshot's status (active),
\* so a record marked earlier is active again.
Upsert(t) ==
    /\ pc[t] = "upsert"
    /\ IF pending[t] = {}
         THEN /\ Go(t, "claim")
              /\ UNCHANGED <<row, pending, dirty>>
         ELSE \E x \in pending[t] :
                /\ row' = [row EXCEPT ![x] = SweptStatus]
                /\ pending' = [pending EXCEPT ![t] = @ \ {x}]
                /\ Touch(t)
                /\ UNCHANGED pc
    /\ UNCHANGED <<owner, src, listed, scope, planned, plannedNo, marked, refused, warned,
                   outcome, failures>>

\* claim_roster_records: the listed records are this source's now,
\* whatever the snapshot's scope. One transaction.
Claim(t) ==
    /\ pc[t] = "claim"
    /\ IF listed[t] # {}
         THEN /\ owner' = [x \in Records |-> IF x \in listed[t] THEN src[t] ELSE owner[x]]
              /\ Touch(t)
         ELSE UNCHANGED <<owner, dirty>>
    /\ Go(t, "sweep")
    /\ UNCHANGED <<row, src, listed, pending, scope, planned, plannedNo, marked, refused,
                   warned, outcome, failures>>

\* mark_absent_records: read the source's active rows (locked), apply the
\* guard, mark the absent ones or -- refused -- nothing. A partial snapshot
\* never calls it.
Sweep(t) ==
    /\ pc[t] = "sweep"
    /\ IF scope[t] \in MarksAbsences
         THEN LET abs == Absent(t, listed[t], row, owner)
                  no == TripsGuard(abs, listed[t])
              IN /\ refused' = [refused EXCEPT ![t] = no]
                 /\ IF no \/ abs = {}
                      THEN UNCHANGED <<row, marked, dirty>>
                      ELSE /\ row' = [x \in Records |-> IF x \in abs THEN MarkedStatus ELSE row[x]]
                           /\ marked' = [marked EXCEPT ![t] = abs]
                           /\ Touch(t)
         ELSE UNCHANGED <<row, marked, refused, dirty>>
    /\ Go(t, "report")
    /\ UNCHANGED <<owner, src, listed, pending, scope, planned, plannedNo, warned, outcome,
                   failures>>

\* The counts and, when the guard tripped, its warning go on the run row,
\* then the run completes.
Report(t) ==
    /\ pc[t] = "report"
    /\ warned' = [warned EXCEPT ![t] = refused[t]]
    /\ outcome' = [outcome EXCEPT ![t] = "completed"]
    /\ Go(t, "done")
    /\ UNCHANGED <<row, owner, src, listed, pending, scope, planned, plannedNo, dirty,
                   marked, refused, failures>>

Step(t) == Fetch(t) \/ Upsert(t) \/ Claim(t) \/ Sweep(t) \/ Report(t)

Finished == \A t \in Triggers : pc[t] = "done"
Done == Finished /\ UNCHANGED vars

Next == Done \/ \E t \in Triggers : Step(t) \/ Fail(t)

Spec == Init /\ [][Next]_vars /\ \A t \in Triggers : WF_vars(Step(t))

\* ---- Safety ----------------------------------------------------------------

\* Only a snapshot that holds the collection completely marks anything.
OnlyCompleteSnapshotsDelete ==
    \A t \in Triggers : marked[t] # {} => scope[t] \in MarksAbsences

\* Every record a sweep marks was active, of its source or unclaimed, and
\* absent from its snapshot, when it marked it.
MarksOnlyAbsentRecordsOfItsSource ==
    [][\A t \in Triggers : \A x \in marked'[t] \ marked[t] :
         /\ row[x] = SweptStatus
         /\ owner[x] \in {NoOwner, src[t]}
         /\ x \notin listed[t]]_vars

\* No sweep marks more than the guard allows, and a refused one marks nothing.
GuardPreventsMassDeletion ==
    \A t \in Triggers :
        /\ ~Refuses(Cardinality(marked[t]), Cardinality(listed[t]), MaxDeletionPercent)
        /\ refused[t] => marked[t] = {}

\* A refused sweep leaves every row as it was.
RefusalChangesNothing ==
    [][\A t \in Triggers : (pc[t] = "sweep" /\ refused'[t]) => UNCHANGED <<row, owner>>]_vars

\* A run that completed after its guard tripped says so.
RefusalIsReported ==
    \A t \in Triggers : (outcome[t] = "completed" /\ refused[t]) => warned[t]

\* A record a completed run listed is tobedeleted only because ANOTHER run
\* marked it: listing a record restores it, and no run marks what its own
\* snapshot lists.
ReappearanceRestores ==
    \A t \in Triggers : \A x \in listed[t] :
        (outcome[t] = "completed" /\ row[x] = MarkedStatus)
            => \E u \in Triggers \ {t} : x \in marked[u]

\* The dry run reports exactly what the run then does, unless another run
\* wrote rows in between: the run's own upserts and claims never change
\* the plan.
DryRunMatchesRun ==
    \A t \in Triggers :
        (/\ (pc[t] = "report" \/ outcome[t] = "completed")
         /\ ~dirty[t] /\ scope[t] \in MarksAbsences)
            => /\ refused[t] = plannedNo[t]
               /\ marked[t] = IF plannedNo[t] THEN {} ELSE planned[t]

\* ---- Liveness --------------------------------------------------------------

EveryRunEnds == \A t \in Triggers : <>(pc[t] = "done")
=============================================================================
