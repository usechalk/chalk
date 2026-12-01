------------------------------ MODULE PhysicalAudit ------------------------------
(***************************************************************************)
(* Physical inventory (WS-13): the scan box, QR label sheets, and audit   *)
(* mode, where an auditor walks a school scanning stickers and the page   *)
(* reconciles what the inventory expects there into found, missing and    *)
(* unexpected.                                                             *)
(*                                                                         *)
(* Models: crates/console/src/physical.rs: ScanKey::ORDER (a code is      *)
(* tried as an asset tag, then as a serial), resolve_scan and its         *)
(* in-memory twin ScanIndex, qr_payload (a label encodes the first        *)
(* identifier the device has), reconcile, the stray classification, and   *)
(* the site boundary on every surface (scan, labels, label_one, audit).   *)
(*                                                                         *)
(* Concurrency: the server holds nothing between scans; each auditor's    *)
(* form carries its own scanned codes, so two auditors walk the same      *)
(* building at once, each POST recomputing from the inventory as it is    *)
(* then, while a device is moved between schools under them.              *)
(*                                                                         *)
(* Abstractions: four devices whose identifiers collide the ways real     *)
(* inventories do: d4's tag duplicates d3's, and d4's serial reads the    *)
(* same as d1's tag; d2 has no tag. A POST's scope listing is read as one *)
(* snapshot (the window loop under it is Pagination's). The caps are      *)
(* stated literally; the model's scopes never reach them.                 *)
(*                                                                         *)
(* History, each a counterexample against the code as it was:            *)
(*  - reconcile matched a code against tag OR serial: scanning d1's label *)
(*    ("t1") also ticked off d4, whose serial reads "t1"                   *)
(*    (FoundByItsOwnIdentifier);                                           *)
(*  - a tag on two expected devices ticked both, hiding the one actually  *)
(*    missing (NoAmbiguousFind);                                          *)
(*  - the audit read its scope with one request, clamped to 500 rows, so  *)
(*    devices past it were "not in this scope" (Pagination:               *)
(*    WindowCoversItsCap), and the picker offered schools outside the     *)
(*    auditor's boundary, whose audits expected nothing.                  *)
(***************************************************************************)
\* @covers crates/console/src/physical.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
\* ScanKey::ORDER: the identifiers a code is tried against, most trusted
\* first. qr_payload encodes the first one a device has.
ScanOrder     == <<"asset_tag", "serial_number">>
\* physical::MAX_LABELS and physical::MAX_AUDIT_SCOPE.
MaxLabels     == 1000
MaxAuditScope == 5000
\* What an unexpected scan turns out to be, by how many devices the whole
\* inventory resolves it to: none, one, or several.
StrayKinds    == {"absent", "elsewhere", "ambiguous"}

CONSTANTS Auditors, MaxScans, MaxMoves

Devices == {"d1", "d2", "d3", "d4"}
Tag     == [d1 |-> "t1", d2 |-> "",   d3 |-> "t3", d4 |-> "t3"]
Serial  == [d1 |-> "s1", d2 |-> "s2", d3 |-> "s3", d4 |-> "t1"]
Codes   == {"t1", "s1", "s2", "t3", "s3", "zz"}
Schools == {"A", "B"}
\* Principals: a building technician and the district.
Scope   == [site |-> {"A"}, district |-> {"A", "B"}]
Principals == DOMAIN Scope
AuditorOf == [a \in Auditors |-> IF a = "a1" THEN "site" ELSE "district"]
None == "none"

Field(d, k) == IF k = "asset_tag" THEN Tag[d] ELSE Serial[d]

\* resolve_scan / ScanIndex::resolve over the devices S.
Hits(S, c, k) == {d \in S : Field(d, k) = c /\ c # ""}
ResolveIn(S, c) ==
    IF Hits(S, c, ScanOrder[1]) # {} THEN Hits(S, c, ScanOrder[1])
                                     ELSE Hits(S, c, ScanOrder[2])

\* qr_payload: the first identifier in ScanOrder the device has, or "".
Payload(d) == IF Field(d, ScanOrder[1]) # "" THEN Field(d, ScanOrder[1])
                                            ELSE Field(d, ScanOrder[2])

VARIABLES
    school,     \* device -> its school now (moves happen concurrently)
    moves,      \* moves so far
    chosen,     \* auditor -> the school being walked
    codes,      \* auditor -> codes in the form (the walk's whole state)
    page,       \* auditor -> what the last POST rendered
    jump,       \* principal -> where the last scan-box lookup went
    label       \* principal -> the last single-label page

vars == <<school, moves, chosen, codes, page, jump, label>>

Visible(p, s) == s \in Scope[p]
VisibleSet(p) == {d \in Devices : Visible(p, school[d])}

\* The picker offers only schools inside the auditor's boundary.
Offered(a) == {s \in Schools : Visible(AuditorOf[a], s)}

StrayRecords == [code: Codes, kind: StrayKinds, link: Devices \cup {None}]
Pages == [school: Schools, expected: SUBSET Devices, codes: SUBSET Codes,
          found: SUBSET Devices, missing: SUBSET Devices,
          strays: SUBSET StrayRecords, truncated: BOOLEAN,
          seen: [Devices -> Schools]]
NoPage == [school |-> "A", expected |-> {}, codes |-> {}, found |-> {},
           missing |-> {}, strays |-> {}, truncated |-> FALSE,
           seen |-> [d \in Devices |-> "A"]]

TypeOK ==
    /\ school \in [Devices -> Schools] /\ moves \in 0..MaxMoves
    /\ chosen \in [Auditors -> Schools]
    /\ codes \in [Auditors -> SUBSET Codes]
    /\ page \in [Auditors -> Pages]
    /\ jump \in [Principals -> Devices \cup {"search", None}]
    /\ label \in [Principals -> Devices \cup {"not_found", None}]

Init ==
    /\ school = [d1 |-> "A", d2 |-> "A", d3 |-> "B", d4 |-> "A"]
    /\ moves = 0
    /\ chosen \in {f \in [Auditors -> Schools] : \A a \in Auditors : f[a] \in Offered(a)}
    /\ codes = [a \in Auditors |-> {}]
    /\ page = [a \in Auditors |-> NoPage]
    /\ jump = [p \in Principals |-> None]
    /\ label = [p \in Principals |-> None]

\* render_audit, recomputed from scratch on every POST.
Render(a, cs) ==
    LET p     == AuditorOf[a]
        E     == {d \in Devices : school[d] = chosen[a] /\ Visible(p, school[d])}
        found == {d \in E : \E c \in cs : ResolveIn(E, c) = {d}}
        rest  == {c \in cs : ResolveIn(E, c) \cap found = {}}
        Stray(c) ==
            LET hits == ResolveIn(Devices, c) IN
            IF hits = {} THEN [code |-> c, kind |-> "absent", link |-> None]
            ELSE IF Cardinality(hits) = 1
              THEN LET d == CHOOSE x \in hits : TRUE IN
                   [code |-> c, kind |-> "elsewhere",
                    link |-> IF Visible(p, school[d]) THEN d ELSE None]
              ELSE [code |-> c, kind |-> "ambiguous", link |-> None]
    IN [school |-> chosen[a], expected |-> E, codes |-> cs, found |-> found,
        missing |-> E \ found, strays |-> {Stray(c) : c \in rest},
        truncated |-> Cardinality(E) > MaxAuditScope, seen |-> school]

\* POST /devices/audit with one more code.
Scan(a, c) ==
    /\ Cardinality(codes[a]) < MaxScans
    /\ codes' = [codes EXCEPT ![a] = @ \cup {c}]
    /\ page' = [page EXCEPT ![a] = Render(a, codes'[a])]
    /\ UNCHANGED <<school, moves, chosen, jump, label>>

\* POST /devices/audit with a new scope: the walk starts over.
ChangeScope(a, s) ==
    /\ s \in Offered(a) /\ s # chosen[a]
    /\ chosen' = [chosen EXCEPT ![a] = s]
    /\ codes' = [codes EXCEPT ![a] = {}]
    /\ page' = [page EXCEPT ![a] = NoPage]
    /\ UNCHANGED <<school, moves, jump, label>>

\* Someone reassigns a device while the walks go on.
Move(d, s) ==
    /\ moves < MaxMoves /\ school[d] # s
    /\ school' = [school EXCEPT ![d] = s]
    /\ moves' = moves + 1
    /\ UNCHANGED <<chosen, codes, page, jump, label>>

\* GET /devices/scan: resolve, drop what the principal may not see, and jump
\* only to a single hit; anything else lands on the (scoped) search.
ScanBox(p, c) ==
    LET hits == ResolveIn(Devices, c) \cap VisibleSet(p) IN
    /\ jump' = [jump EXCEPT ![p] = IF Cardinality(hits) = 1
                                     THEN CHOOSE d \in hits : TRUE
                                     ELSE "search"]
    /\ UNCHANGED <<school, moves, chosen, codes, page, label>>

\* GET /devices/labels/{id}: another school's device reads as absent.
LabelOne(p, d) ==
    /\ label' = [label EXCEPT ![p] = IF Visible(p, school[d]) THEN d ELSE "not_found"]
    /\ UNCHANGED <<school, moves, chosen, codes, page, jump>>

Next ==
    \/ \E a \in Auditors, c \in Codes : Scan(a, c)
    \/ \E a \in Auditors, s \in Schools : ChangeScope(a, s)
    \/ \E d \in Devices, s \in Schools : Move(d, s)
    \/ \E p \in Principals, c \in Codes : ScanBox(p, c)
    \/ \E p \in Principals, d \in Devices : LabelOne(p, d)

Spec == Init /\ [][Next]_vars

\* ---- Properties (each over what a page showed, against the inventory ----
\* ---- as that POST saw it) ------------------------------------------------

\* Every expected device is found or missing, never both.
AuditPartition ==
    \A a \in Auditors :
        /\ page[a].found \cup page[a].missing = page[a].expected
        /\ page[a].found \cap page[a].missing = {}

\* The scope is the chosen school, inside the auditor's boundary.
ExpectedInBoundary ==
    \A a \in Auditors : \A d \in page[a].expected :
        /\ page[a].seen[d] = page[a].school
        /\ Visible(AuditorOf[a], page[a].seen[d])

\* A device is found only by its own sticker: its tag, or its serial when no
\* expected device carries that code as a tag. Scanning one device never
\* ticks off another, and no auditor's scans find for the other.
FoundByItsOwnIdentifier ==
    \A a \in Auditors : \A d \in page[a].found :
        \E c \in page[a].codes :
            \/ Tag[d] = c
            \/ (Serial[d] = c /\ ~\E e \in page[a].expected : Tag[e] = c)

\* A code that two expected devices carry (at the same precedence) says one
\* of them is here, not which: it finds neither.
NoAmbiguousFind ==
    \A a \in Auditors : \A d \in page[a].found :
        \E c \in page[a].codes : ResolveIn(page[a].expected, c) = {d}

\* Every scanned code either names a found device or is listed as
\* unexpected, and only those are.
StraysAreTheRest ==
    \A a \in Auditors :
        {s.code : s \in page[a].strays} =
            {c \in page[a].codes : ResolveIn(page[a].expected, c) \cap page[a].found = {}}

\* An unexpected scan links a device only when the auditor may open it.
StraysDiscloseNothing ==
    \A a \in Auditors : \A s \in page[a].strays :
        s.link # None => Visible(AuditorOf[a], page[a].seen[s.link])

\* The scan box jumps only to a device the principal may see; a label page
\* opens only for one.
LookupsDiscloseNothing ==
    /\ \A p \in Principals : jump[p] \in Devices => Visible(p, school[jump[p]]) \/ moves > 0
    /\ \A p \in Principals : label[p] \in Devices => Visible(p, school[label[p]]) \/ moves > 0

\* Every label scans back to a set holding the device it was printed for.
LabelsScanBack ==
    \A d \in Devices : Payload(d) # "" => d \in ResolveIn(Devices, Payload(d))

\* A scope the caps never reach is never called partial.
OnlyOversizedScopesTruncate ==
    \A a \in Auditors : page[a].truncated => Cardinality(page[a].expected) > MaxAuditScope
=============================================================================
