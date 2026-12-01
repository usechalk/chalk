------------------------------ MODULE AssetCsvImport ------------------------------
(***************************************************************************)
(* The device CSV contract and the upload that turns a file into a        *)
(* previewed change set: export, edit in a spreadsheet, import back.       *)
(*                                                                         *)
(* Models: crates/services/src/asset_csv.rs (one column list for export and *)
(* import; Google-owned reference columns written but never read; every   *)
(* exported cell made spreadsheet-safe by escape_cell and read back by    *)
(* unescape_cell; rows of empty cells skipped like blank lines; per-row   *)
(* errors named by spreadsheet row) and crates/console/src/asset_import.rs *)
(* (parse, then the site boundary by line, then the planner, then the     *)
(* boundary again against what the planner matched, then the preview).    *)
(* The planner itself (csv_import.rs) is AssetCsvImportPlan's; here it is *)
(* the step that looks every row's device up a second time.               *)
(*                                                                         *)
(* Nothing in an upload writes the inventory: it ends on a preview that a  *)
(* reviewer commits. An empty cell means "unchanged", never "clear".      *)
(*                                                                         *)
(* Concurrency: a device is reassigned to another school while an upload  *)
(* is between its steps, and a reviewer commits a published plan.         *)
(*                                                                         *)
(* Abstractions: three devices matched by serial (s9's is not enrolled    *)
(* until a create commits); one editable free-text column (notes) and one *)
(* reference column (org_unit_path); files of two data rows drawn from    *)
(* the rows that matter. A building technician (school A, no pool grant)  *)
(* and the district upload.                                                *)
(*                                                                         *)
(* History, each a counterexample against the code as it was:            *)
(*  - a note reading =HYPERLINK(...) was exported raw, a formula for      *)
(*    whoever opened the file; escaping it naively would have broken the  *)
(*    round trip (ExportReimportIsANoop, EscapeIsInvertible);             *)
(*  - the boundary was checked by line before planning, and the planner   *)
(*    looked every device up again: a device moved to another school in   *)
(*    between was planned for a technician outside their boundary         *)
(*    (PublishedPlansStayInBoundary). The plan is now re-checked and       *)
(*    discarded if it strays;                                              *)
(*  - a row of empty cells (what a spreadsheet saves for a cleared row)   *)
(*    was rejected as "cannot be matched" (EveryLineAccounted).           *)
(***************************************************************************)
\* @covers crates/services/src/asset_csv.rs
\* @covers crates/console/src/asset_import.rs
EXTENDS Naturals, FiniteSets, Sequences

\* ---- Conformance definitions: literal, and read by the Rust tests --------
ImportableColumns == {"asset_tag", "serial_number", "asset_type", "make", "model",
                      "status", "location", "funding_source", "vendor", "po_number",
                      "purchase_date", "warranty_expires", "notes"}
ReferenceColumns  == {"org_unit_path", "google_user", "aue_date", "google_device_id"}
\* asset_csv::FORMULA_TRIGGERS: a cell starting with one is a formula.
FormulaTriggers   == {"=", "+", "-", "@", "\t", "\r"}
\* escape_cell over the values that matter: <<stored, written>>.
EscapeTable == {<<"v1", "v1">>, <<"=x", "'=x">>, <<"'=x", "''=x">>, <<"-", "'-">>,
                <<"it's", "it's">>, <<"'a", "'a">>, <<"", "">>}

CONSTANTS MaxMoves, MaxCommits

Devices == {"d1", "d2", "d9"}
Serial  == [d1 |-> "s1", d2 |-> "s2", d9 |-> "s9"]
Schools == {"A", "B", "none"}
Scope   == [site |-> {"A"}, district |-> {"A", "B", "none"}]
Uploaders == DOMAIN Scope
Notes   == {"v1", "=x", "'=x"}

Escape(v)   == (CHOOSE p \in EscapeTable : p[1] = v)[2]
Unescape(c) == IF \E p \in EscapeTable : p[2] = c
                 THEN (CHOOSE p \in EscapeTable : p[2] = c)[1] ELSE c

\* A data row: the serial it names ("" none), its notes cell as written,
\* its org_unit_path cell, and whether another cell is unreadable (a bad date).
Row(k, n, ou, bad) == [key |-> k, note |-> n, ou |-> ou, bad |-> bad]
\* The rows that matter in an operator's file.
FileRows == {Row("s1", "'=x", "", FALSE),   \* an escaped formula, as exported
             Row("s1", "=x", "/x", FALSE),  \* typed raw; a reference column
             Row("s2", "v1", "", FALSE),    \* d2's row
             Row("s9", "v1", "", FALSE),    \* matches nothing: a create
             Row("", "v1", "", FALSE),      \* no identifier
             Row("s1", "v1", "", TRUE),     \* an unreadable date
             Row("", "", "", FALSE)}        \* a cleared spreadsheet row
Files == {<<a, b>> : a \in FileRows, b \in FileRows}

VARIABLES
    school,     \* device -> school
    note,       \* device -> notes
    enrolled,   \* device -> exists (d9 only after a create commits)
    moves,
    up,         \* the upload in flight
    lastCommit, \* the last committed plan: its file and the lines it planned
    commits

vars == <<school, note, enrolled, moves, up, lastCommit, commits>>

Lines == 2..3   \* spreadsheet rows of the two data rows (header is row 1)
Items == [line: Lines, op: {"create", "update"}, target: Devices, note: Notes \cup {"v1"}]
Idle  == [pc |-> "idle", who |-> "district", file |-> <<Row("", "", "", FALSE), Row("", "", "", FALSE)>>,
          accepted |-> {}, rejected |-> {}, blank |-> {}, items |-> {}, unchanged |-> {},
          seen |-> [d \in Devices |-> "none"]]

TypeOK ==
    /\ school \in [Devices -> Schools] /\ note \in [Devices -> Notes]
    /\ enrolled \in [Devices -> BOOLEAN] /\ moves \in 0..MaxMoves
    /\ up.pc \in {"idle", "checked", "planned", "published"}
    /\ up.who \in Uploaders /\ up.file \in Files
    /\ up.accepted \subseteq Lines /\ up.rejected \subseteq Lines /\ up.blank \subseteq Lines
    /\ up.items \subseteq Items /\ up.unchanged \subseteq Lines
    /\ up.seen \in [Devices -> Schools]
    /\ lastCommit \in [file: Files \cup {<<>>}, lines: SUBSET Lines]
    /\ commits \in 0..MaxCommits

Init ==
    /\ school = [d1 |-> "A", d2 |-> "B", d9 |-> "none"]
    /\ note = [d \in Devices |-> "v1"]
    /\ enrolled = [d1 |-> TRUE, d2 |-> TRUE, d9 |-> FALSE]
    /\ moves = 0
    /\ up = Idle
    /\ lastCommit = [file |-> <<>>, lines |-> {}]
    /\ commits = 0

RowAt(f, l) == f[l - 1]
Match(k) == {d \in Devices : enrolled[d] /\ Serial[d] = k /\ k # ""}
\* target_in_boundary: an existing device by its school, a create (which a
\* CSV places at no school) by the pool grant.
InBoundary(who, d) == IF d = "new" THEN "none" \in Scope[who] ELSE school[d] \in Scope[who]

\* parse: a row of empty cells is skipped; no identifier or an unreadable
\* cell is an error named by its line. org_unit_path is never read.
IsBlank(r) == r.key = "" /\ r.note = "" /\ r.ou = "" /\ ~r.bad
Readable(r) == ~IsBlank(r) /\ ~r.bad /\ r.key # ""

\* POST /devices/import: parse, then the boundary by line (out_of_scope_reason).
Upload(who, f) ==
    LET blank    == {l \in Lines : IsBlank(RowAt(f, l))}
        unread   == {l \in Lines : ~IsBlank(RowAt(f, l)) /\ ~Readable(RowAt(f, l))}
        readable == {l \in Lines : Readable(RowAt(f, l))}
        Target(l) == IF Match(RowAt(f, l).key) = {} THEN "new"
                     ELSE CHOOSE d \in Match(RowAt(f, l).key) : TRUE
        outside  == {l \in readable : ~InBoundary(who, Target(l))}
    IN /\ up.pc = "idle"
       /\ up' = [Idle EXCEPT !.pc = "checked", !.who = who, !.file = f,
                 !.accepted = readable \ outside, !.rejected = unread \cup outside,
                 !.blank = blank]
       /\ UNCHANGED <<school, note, enrolled, moves, lastCommit, commits>>

\* plan_csv_import: looks each accepted row's device up again, in file order;
\* a serial seen on an earlier row is rejected; no match is a create; a
\* changed (unescaped) note is an update; the same note is unchanged.
Plan ==
    LET f == up.file
        Val(l) == Unescape(RowAt(f, l).note)
        Dup(l) == l = 3 /\ 2 \in up.accepted /\ RowAt(f, 2).key = RowAt(f, 3).key
        ok == {l \in up.accepted : ~Dup(l)}
        creates == {l \in ok : Match(RowAt(f, l).key) = {}}
        Dev(l) == CHOOSE d \in Match(RowAt(f, l).key) : TRUE
        updates == {l \in ok \ creates : Val(l) # "" /\ Val(l) # note[Dev(l)]}
    IN /\ up.pc = "checked"
       /\ up' = [up EXCEPT !.pc = "planned",
                 !.rejected = @ \cup (up.accepted \ ok),
                 !.items = {[line |-> l, op |-> "create", target |-> "d9",
                             note |-> IF Val(l) = "" THEN "v1" ELSE Val(l)] : l \in creates}
                           \cup {[line |-> l, op |-> "update", target |-> Dev(l), note |-> Val(l)]
                                 : l \in updates},
                 !.unchanged = ok \ (creates \cup updates)]
       /\ UNCHANGED <<school, note, enrolled, moves, lastCommit, commits>>

\* plan_leaves_boundary: a scoped upload's plan is checked again against the
\* devices as they are now, and discarded when anything strays.
Recheck ==
    LET strays == \E i \in up.items :
                    ~InBoundary(up.who, IF i.op = "create" THEN "new" ELSE i.target)
    IN /\ up.pc = "planned"
       /\ IF up.who # "district" /\ strays
            THEN up' = Idle                        \* discarded: "changed"
            ELSE up' = [up EXCEPT !.pc = "published", !.seen = school]
       /\ UNCHANGED <<school, note, enrolled, moves, lastCommit, commits>>

\* A reviewer commits the published plan (change_commit, out of scope here).
Commit ==
    /\ up.pc = "published" /\ commits < MaxCommits
    /\ note' = [d \in Devices |->
                  IF \E i \in up.items : i.target = d THEN (CHOOSE i \in up.items : i.target = d).note
                  ELSE note[d]]
    /\ enrolled' = [d \in Devices |-> enrolled[d] \/ \E i \in up.items : i.target = d /\ i.op = "create"]
    /\ lastCommit' = [file |-> up.file, lines |-> {i.line : i \in up.items} \cup up.unchanged]
    /\ up' = Idle
    /\ commits' = commits + 1
    /\ UNCHANGED <<school, moves>>

Discard ==
    /\ up.pc = "published"
    /\ up' = Idle
    /\ UNCHANGED <<school, note, enrolled, moves, lastCommit, commits>>

Move(d, s) ==
    /\ moves < MaxMoves /\ enrolled[d] /\ school[d] # s
    /\ school' = [school EXCEPT ![d] = s]
    /\ moves' = moves + 1
    /\ UNCHANGED <<note, enrolled, up, lastCommit, commits>>

Next ==
    \/ \E who \in Uploaders, f \in Files : Upload(who, f)
    \/ Plan \/ Recheck \/ Commit \/ Discard
    \/ \E d \in Devices, s \in Schools : Move(d, s)

Spec == Init /\ [][Next]_vars

\* ---- Properties ------------------------------------------------------------

\* escape_cell is a bijection onto what it writes, never writes a cell that
\* starts like a formula, and unescape_cell undoes it.
EscapeIsInvertible ==
    /\ \A p, q \in EscapeTable : p[2] = q[2] => p = q
    /\ \A p \in EscapeTable : Unescape(p[2]) = p[1]

\* Every data row of a planned file is accounted for exactly once: planned
\* (create, update or unchanged), rejected by line, or skipped as blank.
EveryLineAccounted ==
    up.pc \in {"planned", "published"} =>
        LET planned == {i.line : i \in up.items} \cup up.unchanged IN
        /\ planned \cup up.rejected \cup up.blank = Lines
        /\ planned \cap up.rejected = {} /\ planned \cap up.blank = {}
        /\ up.rejected \cap up.blank = {}

\* No device is the target of two rows.
OneRowPerDevice ==
    \A i, j \in up.items : i.target = j.target => i = j

\* A published plan of a scoped upload touches only devices inside the
\* uploader's boundary as the re-check saw them, and creates only with the
\* pool grant.
PublishedPlansStayInBoundary ==
    up.pc = "published" =>
        \A i \in up.items :
            IF i.op = "create" THEN "none" \in Scope[up.who]
            ELSE up.seen[i.target] \in Scope[up.who]

\* Reference columns are written for reading, never imported: no item
\* carries them, whatever the file's org_unit_path says.
ReferenceColumnsNeverImported ==
    /\ "org_unit_path" \notin ImportableColumns
    /\ \A i \in up.items : i.note \in Notes \cup {"v1"}

\* The round trip: re-importing an unedited export of the inventory, as it
\* is now, changes nothing.
ExportRow(d) == Row(Serial[d], Escape(note[d]), "", FALSE)
ExportReimportIsANoop ==
    \A d \in Devices : enrolled[d] => Unescape(ExportRow(d).note) = note[d]

\* Importing the file just committed, again, changes nothing: every row it
\* planned now matches a device that already holds what the row says.
ReimportIsIdempotent ==
    \A l \in lastCommit.lines :
        LET r == RowAt(lastCommit.file, l) IN
        /\ Match(r.key) # {}
        /\ Unescape(r.note) # "" => \E d \in Match(r.key) : note[d] = Unescape(r.note)
=============================================================================
