------------------------------ MODULE OneRosterCsvBundle ------------------------------
(***************************************************************************)
(* A OneRoster 1.1 CSV bundle: a directory of entity files plus an         *)
(* optional manifest.csv, written by Chalk's exporter or by a vendor       *)
(* (an SIS, Clever, ClassLink), and read back by Chalk's reader.           *)
(*                                                                         *)
(* Models: crates/services/src/oneroster_csv/writer.rs and manifest.rs (which *)
(* files are written, and the manifest entry each gets),                   *)
(* crates/services/src/oneroster_csv/reader.rs (which files are read and in *)
(* which mode), crates/services/src/oneroster_csv/rows.rs (header forms, and *)
(* when a row may leave status / dateLastModified blank), and the paths    *)
(* that read bundles: the oneroster_csv connector and `chalk import`.      *)
(*                                                                         *)
(* Abstractions: a file's content is "none", "stale" (left over from an    *)
(* earlier write) or "fresh" (from the write being read back); each file   *)
(* carries the header form it was written with and whether its rows leave  *)
(* status / dateLastModified blank. Exactly one write happens before the   *)
(* read, onto a directory that may already hold stale files and a stale    *)
(* manifest.                                                               *)
(*                                                                         *)
(* Properties: a bundle written by Chalk reads back as exactly what was    *)
(* written, whatever was in the directory before (no stale file is ever    *)
(* read); every standard vendor bundle -- bulk with blank metadata, or     *)
(* delta -- imports; a delta file missing its metadata, or a manifest mode *)
(* that is not a mode, fails the import instead of being half-read.        *)
(* A file vouches for its collection as complete -- so that records it     *)
(* does not list are marked tobedeleted (RosterAbsenceSweep) -- only when *)
(* the manifest declares it bulk: never a delta, never a bundle without a *)
(* manifest, never a stale file; Chalk's own export vouches for exactly   *)
(* the files it wrote.                                                     *)
(*                                                                         *)
(* History: before the fix TLC found NoStaleRead violated -- export an     *)
(* empty payload over an earlier export: the manifest listed no files, the *)
(* reader read "no files listed" as "no manifest", and imported every      *)
(* stale CSV in the directory. StandardBundlesImport failed on any vendor  *)
(* header (orgSourcedIds) and on a blank bulk status; a typo'd mode was    *)
(* read as absent and silently skipped the file.                           *)
(***************************************************************************)
\* @covers crates/services/src/oneroster_csv/manifest.rs
\* @covers crates/services/src/oneroster_csv/reader.rs
\* @covers crates/services/src/oneroster_csv/rows.rs
\* @covers crates/services/src/oneroster_csv/writer.rs
\* @covers crates/services/src/connectors/oneroster_csv/mod.rs
\* @covers crates/cli/src/commands/import.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
BundleFiles == {"orgs.csv", "academicSessions.csv", "users.csv", "courses.csv",
                "classes.csv", "enrollments.csv", "demographics.csv"}
\* Manifest processing modes, and the ones whose files are read.
Modes == {"bulk", "delta", "absent"}
ReadModes == {"bulk", "delta"}
\* Modes whose rows must populate status and dateLastModified.
MetaRequiredModes == {"delta"}
\* A bundle with no manifest is read as if every present file were:
NoManifestMode == "bulk"
\* Header spellings the reader accepts, and the one the writer uses.
HeaderForms == {"oneroster", "chalk"}
WrittenHeaderForm == "oneroster"
\* The mode Chalk's writer gives a file it writes / one it does not.
WrittenMode == "bulk"
UnwrittenMode == "absent"
\* Modes whose file holds its collection completely (reader::file_scope),
\* and whether a bundle with no manifest does.
CompleteModes == {"bulk"}
NoManifestComplete == FALSE

CONSTANTS Files      \* the subset of BundleFiles the model tracks

ASSUME Files \subseteq BundleFiles

Writers == {"none", "chalk", "vendorBulk", "vendorDelta", "vendorDeltaNoMeta", "vendorTypo"}

VARIABLES
    content,    \* [Files -> {"none", "stale", "fresh"}]
    form,       \* [Files -> HeaderForms]
    blankMeta,  \* [Files -> BOOLEAN]: rows leave status/dateLastModified blank
    hasManifest, \* whether manifest.csv exists
    manifest,   \* [Files -> Modes \cup {"bogus"}]: its entries, when it exists
    writer,     \* who wrote the bundle being read
    written,    \* the files that write produced
    result,     \* "pending", "ok" or "error"
    readSet,    \* files the read returned records from
    complete    \* files the read vouches for as their whole collection

vars == <<content, form, blankMeta, hasManifest, manifest, writer, written, result, readSet,
          complete>>

ManifestValues == [Files -> Modes \cup {"bogus"}]

TypeOK ==
    /\ content \in [Files -> {"none", "stale", "fresh"}]
    /\ form \in [Files -> HeaderForms]
    /\ blankMeta \in [Files -> BOOLEAN]
    /\ hasManifest \in BOOLEAN /\ manifest \in ManifestValues
    /\ writer \in Writers
    /\ written \subseteq Files
    /\ result \in {"pending", "ok", "error"}
    /\ readSet \subseteq Files
    /\ complete \subseteq Files

\* Any directory: stale files from earlier writes, any old manifest.
Init ==
    /\ content \in [Files -> {"none", "stale"}]
    /\ form \in [Files -> HeaderForms]
    /\ blankMeta \in [Files -> BOOLEAN]
    /\ hasManifest \in BOOLEAN /\ manifest \in [Files -> Modes]
    /\ writer = "none" /\ written = {}
    /\ result = "pending" /\ readSet = {} /\ complete = {}

\* write_oneroster_csv: a file per non-empty collection, then the manifest.
ChalkWrite ==
    /\ writer = "none"
    /\ \E p \in SUBSET Files :
        /\ written' = p
        /\ content' = [f \in Files |-> IF f \in p THEN "fresh" ELSE content[f]]
        /\ form' = [f \in Files |-> IF f \in p THEN WrittenHeaderForm ELSE form[f]]
        /\ blankMeta' = [f \in Files |-> IF f \in p THEN FALSE ELSE blankMeta[f]]
        /\ manifest' = [f \in Files |-> IF f \in p THEN WrittenMode ELSE UnwrittenMode]
    /\ hasManifest' = TRUE
    /\ writer' = "chalk"
    /\ UNCHANGED <<result, readSet, complete>>

\* A vendor's standard bundle into an empty drop directory, with standard
\* headers and a manifest naming every file it carries.
VendorWrite(kind, mode, blank) ==
    /\ writer = "none"
    /\ \E p \in SUBSET Files :
        /\ written' = p
        /\ content' = [f \in Files |-> IF f \in p THEN "fresh" ELSE "none"]
        /\ form' = [f \in Files |-> "oneroster"]
        /\ blankMeta' = [f \in Files |-> f \in p /\ blank]
        /\ manifest' = [f \in Files |-> IF f \in p THEN mode ELSE "absent"]
    /\ hasManifest' = TRUE
    /\ writer' = kind
    /\ UNCHANGED <<result, readSet, complete>>

\* The mode a file is read in, or "skip".
FileMode(f) ==
    IF ~hasManifest
      THEN IF content[f] # "none" THEN NoManifestMode ELSE "skip"
      ELSE IF manifest[f] \in ReadModes THEN manifest[f] ELSE "skip"

RowsConvert(f) == ~(FileMode(f) \in MetaRequiredModes /\ blankMeta[f])

\* Whether a read file holds its whole collection.
Complete(f) == IF hasManifest THEN manifest[f] \in CompleteModes ELSE NoManifestComplete

\* read_oneroster_csv.
Read ==
    /\ writer # "none" /\ result = "pending"
    /\ LET toRead == {f \in Files : FileMode(f) # "skip"}
           badMode == hasManifest /\ \E f \in Files : manifest[f] = "bogus"
           ok == /\ ~badMode
                 /\ \A f \in toRead : content[f] # "none"   \* listed but missing
                 /\ \A f \in toRead : form[f] \in HeaderForms /\ RowsConvert(f)
       IN IF ok THEN /\ result' = "ok" /\ readSet' = toRead
                     /\ complete' = {f \in toRead : Complete(f)}
                ELSE result' = "error" /\ readSet' = {} /\ complete' = {}
    /\ UNCHANGED <<content, form, blankMeta, hasManifest, manifest, writer, written>>

Done == result # "pending" /\ UNCHANGED vars

Next ==
    \/ ChalkWrite
    \/ VendorWrite("vendorBulk", "bulk", TRUE)
    \/ VendorWrite("vendorDelta", "delta", FALSE)
    \/ VendorWrite("vendorDeltaNoMeta", "delta", TRUE)
    \/ /\ VendorWrite("vendorTypo", "bulk", FALSE)
       /\ written' # {}
       /\ manifest' \in [Files -> Modes \cup {"bogus"}]
       /\ \E f \in Files : manifest'[f] = "bogus"
    \/ Read
    \/ Done

Spec == Init /\ [][Next]_vars /\ WF_vars(Read) /\ WF_vars(ChalkWrite)

\* ---- Properties -----------------------------------------------------------

\* What Chalk wrote is what Chalk reads, whatever the directory held.
RoundTrip == writer = "chalk" /\ result # "pending" => result = "ok" /\ readSet = written

\* No file left over from an earlier write is ever imported.
NoStaleRead == result = "ok" => \A f \in readSet : content[f] = "fresh"

\* Standard vendor bundles import whole.
StandardBundlesImport ==
    writer \in {"vendorBulk", "vendorDelta"} /\ result # "pending" =>
        result = "ok" /\ readSet = written

\* Broken bundles fail loudly rather than importing part of themselves.
BrokenBundlesRefused ==
    writer = "vendorTypo" \/ (writer = "vendorDeltaNoMeta" /\ written # {}) =>
        result # "ok"

\* Only a file its manifest declares bulk, freshly written, vouches for its
\* whole collection: a delta, a stale file, or a bundle with no manifest
\* never marks a record absent.
OnlyDeclaredBulkIsComplete ==
    \A f \in complete :
        /\ hasManifest /\ manifest[f] = "bulk"
        /\ f \in readSet /\ content[f] = "fresh"

\* Chalk's export re-imports complete for exactly the files it wrote; an
\* empty collection is written `absent`, so it never wipes the other side.
ChalkExportVouchesForWhatItWrote ==
    writer = "chalk" /\ result = "ok" => complete = written

DeltaNeverComplete == writer = "vendorDelta" => complete = {}

ReadHappens == <>(result # "pending")
=============================================================================
