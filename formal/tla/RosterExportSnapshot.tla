------------------------------ MODULE RosterExportSnapshot ------------------------------
(***************************************************************************)
(* `chalk export`, reading the roster while a sync writes it.              *)
(*                                                                         *)
(* Models: crates/cli/src/commands/export.rs (read_roster: one list query  *)
(* per collection, in EXPORT_READ_ORDER, with no enclosing snapshot) racing *)
(* a sync (crates/services/src/sync.rs persists parents before children, and *)
(* roster rows are upserted, never deleted).                               *)
(*                                                                         *)
(* Abstractions: each sync batch adds one row to every collection, and the *)
(* batch's child rows reference its own parent rows along the foreign keys *)
(* in References. A collection's state is the number of batches it holds; *)
(* the export's copy of a collection is that number at the moment it read  *)
(* it. A batch inserts collection by collection in SyncWriteOrder, each    *)
(* insert its own step, so the export can interleave anywhere.            *)
(*                                                                         *)
(* Property: the exported bundle is referentially closed -- every exported *)
(* row's referenced rows are exported too -- so it re-imports without a     *)
(* foreign-key failure. Liveness: the export finishes.                     *)
(*                                                                         *)
(* History: with the old parents-first read order TLC finds ExportClosed   *)
(* violated: export reads users, a sync batch inserts a user and its       *)
(* enrollment, export reads enrollments -- one enrollment, no user.        *)
(***************************************************************************)
\* @covers crates/cli/src/commands/export.rs
EXTENDS Naturals, Sequences, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
ExportReadOrder == <<"enrollments", "demographics", "classes", "courses", "users",
                     "academicSessions", "orgs">>

\* Facts about the schema and the sync the property depends on (not code
\* constants): the foreign keys between collections, as <<child, parent>>,
\* and the order SyncEngine::persist_payload writes collections in.
References == {<<"users", "orgs">>, <<"courses", "orgs">>,
               <<"classes", "courses">>, <<"classes", "orgs">>,
               <<"classes", "academicSessions">>,
               <<"enrollments", "users">>, <<"enrollments", "classes">>,
               <<"enrollments", "orgs">>, <<"demographics", "users">>}
SyncWriteOrder == <<"orgs", "academicSessions", "users", "courses", "classes",
                    "enrollments", "demographics">>

CONSTANTS MaxBatches

Collections == {ExportReadOrder[i] : i \in 1..Len(ExportReadOrder)}
ASSUME Collections = {SyncWriteOrder[i] : i \in 1..Len(SyncWriteOrder)}

VARIABLES
    rows,       \* [Collections -> 0..MaxBatches]: batches each collection holds
    batch,      \* the batch the sync is writing (MaxBatches + 1 when finished)
    step,       \* next index into SyncWriteOrder for that batch
    readPos,    \* next index into ExportReadOrder
    exported    \* [Collections -> 0..MaxBatches]: what the export read

vars == <<rows, batch, step, readPos, exported>>

TypeOK ==
    /\ rows \in [Collections -> 0..MaxBatches]
    /\ batch \in 1..(MaxBatches + 1)
    /\ step \in 1..Len(SyncWriteOrder)
    /\ readPos \in 1..(Len(ExportReadOrder) + 1)
    /\ exported \in [Collections -> 0..MaxBatches]

Init ==
    /\ rows = [c \in Collections |-> 0]
    /\ batch = 1 /\ step = 1
    /\ readPos = 1
    /\ exported = [c \in Collections |-> 0]

\* The sync inserts batch `batch` into the next collection.
SyncInsert ==
    /\ batch <= MaxBatches
    /\ rows' = [rows EXCEPT ![SyncWriteOrder[step]] = batch]
    /\ IF step = Len(SyncWriteOrder)
         THEN batch' = batch + 1 /\ step' = 1
         ELSE step' = step + 1 /\ UNCHANGED batch
    /\ UNCHANGED <<readPos, exported>>

\* The export lists the next collection.
ExportRead ==
    /\ readPos <= Len(ExportReadOrder)
    /\ exported' = [exported EXCEPT ![ExportReadOrder[readPos]] = rows[ExportReadOrder[readPos]]]
    /\ readPos' = readPos + 1
    /\ UNCHANGED <<rows, batch, step>>

ExportDone == readPos > Len(ExportReadOrder)

Done == ExportDone /\ batch > MaxBatches /\ UNCHANGED vars

Next == SyncInsert \/ ExportRead \/ Done

Spec == Init /\ [][Next]_vars /\ WF_vars(ExportRead)

\* ---- Properties -----------------------------------------------------------

\* Batches are numbered, so "holds batches 1..n" is the row set.
ExportClosed ==
    ExportDone => \A ref \in References : exported[ref[1]] <= exported[ref[2]]

\* The sync really is parents-first (a check on the modelled environment).
SyncKeepsReferencesIntact ==
    \A ref \in References : rows[ref[1]] <= rows[ref[2]]

ExportFinishes == <>ExportDone
=============================================================================
