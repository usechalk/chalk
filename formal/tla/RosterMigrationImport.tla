------------------------------ MODULE RosterMigrationImport ------------------------------
(***************************************************************************)
(* Moving a district off Clever or ClassLink: `chalk migrate` (and the     *)
(* plain `chalk import`) parses an export directory into a MigrationPlan,  *)
(* prints it, and -- unless it is a dry run -- persists the roster.        *)
(*                                                                         *)
(* Models: crates/services/src/migration/mod.rs (MigrationPlan, the cutover *)
(* checklist), crates/services/src/migration/clever.rs and classlink.rs (the *)
(* export parsers: directory, OneRoster CSV roster, optional apps.json),   *)
(* crates/cli/src/commands/migrate.rs and import.rs (dry run vs persist,   *)
(* and what the command reports for the persist's sync run).               *)
(*                                                                         *)
(* Abstractions: the roster is a set of Entities upserted one at a time;   *)
(* a persist can fail part-way (a foreign-key or I/O error), leaving what  *)
(* it already wrote. Two runs may overlap (an operator re-runs the         *)
(* command, or runs it from two shells); both carry the same plan, so      *)
(* their upserts write the same values.                                    *)
(*                                                                         *)
(* Properties: the command reports success only for a dry run of a        *)
(* readable export or a persist whose sync run completed; a completed run  *)
(* has written the whole roster; a dry run and an unreadable export write  *)
(* nothing; only the export step of the cutover checklist starts checked;  *)
(* every run finishes.                                                     *)
(*                                                                         *)
(* History: with the pre-fix CLI (RunSucceedsOn also holding "failed": the *)
(* engine records a failed persist as a failed run and returns it as Ok)   *)
(* TLC finds ExitReflectsOutcome violated: a persist fails half way and    *)
(* the command prints "Migration import completed" and exits 0.            *)
(***************************************************************************)
\* @covers crates/services/src/migration/mod.rs
\* @covers crates/services/src/migration/clever.rs
\* @covers crates/services/src/migration/classlink.rs
\* @covers crates/cli/src/commands/migrate.rs
\* @covers crates/cli/src/commands/import.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
Sources == {"clever", "classlink"}
\* Sync-run statuses the command reports as success.
RunSucceedsOn == {"completed"}
\* The cutover checklist: how many steps, and which start checked.
NumCutoverSteps == 9
PreCompletedSteps == {1}
\* apps.json states and whether each lets the parse continue.
AppsJsonOk == [missing |-> TRUE, valid |-> TRUE, invalid |-> FALSE]

CONSTANTS Runs, Entities, MaxFaults

VARIABLES
    source, dirExists, rosterReadable, appsJson,   \* the export, fixed
    db,                                             \* entities persisted
    mode, phase, written, status, exit, steps,     \* per run
    faults

vars == <<source, dirExists, rosterReadable, appsJson, db,
          mode, phase, written, status, exit, steps, faults>>

ParseOk == dirExists /\ rosterReadable /\ AppsJsonOk[appsJson]

TypeOK ==
    /\ source \in Sources /\ dirExists \in BOOLEAN /\ rosterReadable \in BOOLEAN
    /\ appsJson \in DOMAIN AppsJsonOk
    /\ db \subseteq Entities
    /\ mode \in [Runs -> {"dry", "persist"}]
    /\ phase \in [Runs -> {"parse", "persisting", "done"}]
    /\ written \in [Runs -> SUBSET Entities]
    /\ status \in [Runs -> {"none", "completed", "failed"}]
    /\ exit \in [Runs -> {"none", "success", "failure"}]
    /\ steps \in [Runs -> SUBSET (1..NumCutoverSteps)]
    /\ faults \in 0..MaxFaults

Init ==
    /\ source \in Sources /\ dirExists \in BOOLEAN /\ rosterReadable \in BOOLEAN
    /\ appsJson \in DOMAIN AppsJsonOk
    /\ db = {}
    /\ mode \in [Runs -> {"dry", "persist"}]
    /\ phase = [r \in Runs |-> "parse"]
    /\ written = [r \in Runs |-> {}]
    /\ status = [r \in Runs |-> "none"]
    /\ exit = [r \in Runs |-> "none"]
    /\ steps = [r \in Runs |-> {}]
    /\ faults = 0

Export == <<source, dirExists, rosterReadable, appsJson>>

\* parse_clever_export / parse_classlink_export, then the dry-run branch.
Parse(r) ==
    /\ phase[r] = "parse"
    /\ IF ~ParseOk
         THEN /\ phase' = [phase EXCEPT ![r] = "done"]
              /\ exit' = [exit EXCEPT ![r] = "failure"]
              /\ UNCHANGED steps
         ELSE /\ steps' = [steps EXCEPT ![r] = PreCompletedSteps]
              /\ IF mode[r] = "dry"
                   THEN /\ phase' = [phase EXCEPT ![r] = "done"]
                        /\ exit' = [exit EXCEPT ![r] = "success"]
                   ELSE /\ phase' = [phase EXCEPT ![r] = "persisting"]
                        /\ UNCHANGED exit
    /\ UNCHANGED <<db, written, status, faults, mode>> /\ UNCHANGED Export

\* SyncEngine upserts one entity.
Upsert(r) ==
    /\ phase[r] = "persisting"
    /\ \E e \in Entities \ written[r] :
        /\ written' = [written EXCEPT ![r] = written[r] \cup {e}]
        /\ db' = db \cup {e}
    /\ UNCHANGED <<mode, phase, status, exit, steps, faults>> /\ UNCHANGED Export

\* The run ends: the engine records completed or failed, and the command
\* turns that status into its exit (persist_completed / require_completed).
Settle(r, st) ==
    /\ status' = [status EXCEPT ![r] = st]
    /\ phase' = [phase EXCEPT ![r] = "done"]
    /\ exit' = [exit EXCEPT ![r] = IF st \in RunSucceedsOn THEN "success" ELSE "failure"]

PersistFails(r) ==
    /\ phase[r] = "persisting" /\ faults < MaxFaults
    /\ faults' = faults + 1
    /\ Settle(r, "failed")
    /\ UNCHANGED <<db, mode, written, steps>> /\ UNCHANGED Export

PersistCompletes(r) ==
    /\ phase[r] = "persisting" /\ written[r] = Entities
    /\ Settle(r, "completed")
    /\ UNCHANGED <<db, mode, written, steps, faults>> /\ UNCHANGED Export

Step(r) == Parse(r) \/ Upsert(r) \/ PersistFails(r) \/ PersistCompletes(r)

Done == (\A r \in Runs : phase[r] = "done") /\ UNCHANGED vars

Next == Done \/ \E r \in Runs : Step(r)

Spec == Init /\ [][Next]_vars /\ \A r \in Runs : WF_vars(Step(r))

\* ---- Properties -----------------------------------------------------------

ExitReflectsOutcome ==
    \A r \in Runs : exit[r] = "success" =>
        \/ mode[r] = "dry" /\ ParseOk
        \/ status[r] = "completed"

CompletedMeansPersisted == \A r \in Runs : status[r] = "completed" => Entities \subseteq db

DryRunNeverWrites == \A r \in Runs : mode[r] = "dry" => written[r] = {}

UnreadableExportWritesNothing == ~ParseOk => db = {}

\* Only the export step starts checked; persisting is never pre-claimed.
ChecklistHonest == \A r \in Runs : steps[r] \subseteq PreCompletedSteps

EveryRunFinishes == \A r \in Runs : <>(phase[r] = "done")
=============================================================================
