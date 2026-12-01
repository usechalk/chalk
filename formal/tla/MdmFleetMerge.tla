------------------------------ MODULE MdmFleetMerge ------------------------------
(***************************************************************************)
(* Merging MDM fleets into the one asset table: identity resolution, who  *)
(* owns `external_id`, and `chalk mdm sync --source all`.                 *)
(*                                                                         *)
(* Models: MdmSyncEngine::run_sync / create_asset / update_existing and    *)
(* may_adopt_external_id (crates/devices/src/mdm.rs), and the CLI that     *)
(* runs one engine per requested console (crates/cli/src/commands/mdm.rs:  *)
(* requested_sources, connector_for, sync_requested), which the mdm_sync  *)
(* job (MdmSyncHandler in crates/cli/src/jobs.rs) runs too. The assignment *)
(* half of the merge is DeviceMatchingLadder's; this spec is about rows    *)
(* and ids.                                                                *)
(*                                                                         *)
(* A run fetches its console's whole fleet (all-or-nothing, see            *)
(* MdmInventoryPaging), loads the existing fleet into an index, and walks  *)
(* the devices: resolve by (this console, external_id), then serial, else *)
(* create. A merge adopts the console's external_id only into emptiness   *)
(* or onto the console's own row. Serials are unique in the table, so a   *)
(* create over a serial the index missed fails the run.                    *)
(*                                                                         *)
(* TLC found, against the code as it was: the index loaded one clamped    *)
(* page (`list_assets` caps every request at 500 rows), so once the table  *)
(* outgrew it every device past the cap was "new", and its create hit the *)
(* serial constraint and failed the whole sync (NoRunFailsOnItsOwnFleet;   *)
(* Window = 1 stands for the 500-row cap); a Jamf device merging by serial *)
(* into an Intune row overwrote Intune's id, so the two consoles rewrote  *)
(* each other's ids on every run (ExternalIdsStayWithTheirConsole); and   *)
(* `--source all` stopped at the first console that failed, so a Jamf      *)
(* outage also skipped Intune (EveryRequestedConsoleRuns). The mdm_sync    *)
(* job kept its own copy of that loop, with the same bug, until it was     *)
(* made to share the command's.                                            *)
(***************************************************************************)
\* @covers crates/devices/src/mdm.rs
\* @covers crates/cli/src/commands/mdm.rs
\* @covers crates/cli/src/jobs.rs
EXTENDS Naturals, FiniteSets, Sequences

\* ---- Conformance definitions: literal, and read by the Rust tests --------
Sources         == {"intune", "jamf"}
\* MdmSource::asset_source: the assets.source a console's rows carry.
AssetSourceOf   == [intune |-> "intune", jamf |-> "jamf"]
\* The order identities are tried in, as recorded in an Imported event's
\* `mergeRule` (MdmAssetIndex::resolve).
ResolutionOrder == <<"external_id", "serial_number", "asset_tag">>
\* The order `--source all` runs the configured consoles in.
AllOrder        == <<"intune", "jamf">>

CONSTANTS MaxRows,      \* row slots in the table
          Window,       \* rows one listing returns (the 500-row cap)
          MaxPasses,    \* times the CLI is run
          MaxFailures   \* console fetches that may fail

None == "none"
Serials == {"s1", "s2"}
\* What each console reports: the same machine (serial s2) is in Intune and
\* in Jamf, as an iPad enrolled in both, or a stale record in one, can be.
Fleet == [intune |-> {[ext |-> "i1", serial |-> "s1"], [ext |-> "i2", serial |-> "s2"]},
          jamf   |-> {[ext |-> "j2", serial |-> "s2"]}]
ExtIdsOf(src) == {d.ext : d \in Fleet[src]}

Slots == 1..MaxRows
RowRec == [source: Sources \cup {"csv"}, ext: {None} \cup ExtIdsOf("intune") \cup ExtIdsOf("jamf"),
           serial: Serials]
Absent == [source |-> None, ext |-> None, serial |-> None]

VARIABLES rows,        \* slot -> row or Absent (slot order = listing order)
          cmd,         \* [phase, queue: Seq(Sources), outcome, passes]
          run,         \* [phase, console, index: SUBSET Slots, todo]
          failures,
          dupFailure   \* a run failed on a serial its own index should have found

vars == <<rows, cmd, run, failures, dupFailure>>

Present == {i \in Slots: rows[i] # Absent}

TypeOK ==
    /\ rows \in [Slots -> RowRec \cup {Absent}]
    /\ cmd.phase \in {"running", "returned"}
    /\ cmd.outcome \in [Sources -> {"pending", "ok", "failed"}]
    /\ cmd.passes \in 0..MaxPasses
    /\ run.phase \in {"idle", "walking"}
    /\ run.index \subseteq Slots
    /\ failures \in 0..MaxFailures
    /\ dupFailure \in BOOLEAN

\* A district that imported one machine from a spreadsheet before connecting
\* its consoles.
Init ==
    /\ rows = [i \in Slots |-> IF i = 1 THEN [source |-> "csv", ext |-> None, serial |-> "s1"]
                              ELSE Absent]
    /\ cmd = [phase |-> "running", queue |-> AllOrder,
              outcome |-> [s \in Sources |-> "pending"], passes |-> 1]
    /\ run = [phase |-> "idle", console |-> None, index |-> {}, todo |-> {}]
    /\ failures = MaxFailures
    /\ dupFailure = FALSE

\* One listing: Window rows from offset k * Window, in slot order.
Listing(k) == {i \in Present: i > k * Window /\ i <= (k + 1) * Window}
\* load_fleet: listings until one comes back short, i.e. every row.
IndexOf == UNION {Listing(k) : k \in 0..MaxRows}

\* ---- The CLI ------------------------------------------------------------

\* Take the next console off the queue and fetch its fleet.
StartConsole ==
    /\ cmd.phase = "running"
    /\ run.phase = "idle"
    /\ cmd.queue # <<>>
    /\ LET c == Head(cmd.queue) IN
       \/ /\ run' = [phase |-> "walking", console |-> c, index |-> IndexOf, todo |-> Fleet[c]]
          /\ cmd' = [cmd EXCEPT !.queue = Tail(@)]
          /\ UNCHANGED failures
       \/ /\ failures > 0 /\ failures' = failures - 1
          \* The failure is reported and the next console still runs.
          /\ cmd' = [cmd EXCEPT !.queue = Tail(@), !.outcome[c] = "failed"]
          /\ UNCHANGED run
    /\ UNCHANGED <<rows, dupFailure>>

\* Every requested console has run: report, and fail iff any did.
Return ==
    /\ cmd.phase = "running" /\ run.phase = "idle" /\ cmd.queue = <<>>
    /\ cmd' = [cmd EXCEPT !.phase = "returned"]
    /\ UNCHANGED <<rows, run, failures, dupFailure>>

\* The operator (or cron) runs the command again.
Rerun ==
    /\ cmd.phase = "returned" /\ cmd.passes < MaxPasses
    /\ cmd' = [phase |-> "running", queue |-> AllOrder,
               outcome |-> [s \in Sources |-> "pending"], passes |-> cmd.passes + 1]
    /\ UNCHANGED <<rows, run, failures, dupFailure>>

\* ---- The engine ---------------------------------------------------------

ByExternal(c, d) == {i \in run.index: rows[i].source = AssetSourceOf[c] /\ rows[i].ext = d.ext}
BySerial(d)      == {i \in run.index: rows[i].serial = d.serial}

MayAdoptExternalId(c, row) == row.ext = None \/ row.source = AssetSourceOf[c]

MergeDevice ==
    /\ run.phase = "walking"
    /\ \E d \in run.todo:
         LET c == run.console
             found == IF ByExternal(c, d) # {} THEN ByExternal(c, d) ELSE BySerial(d)
         IN
         \/ /\ found # {}
            /\ \E i \in found:
                 rows' = [rows EXCEPT ![i].ext = IF MayAdoptExternalId(c, rows[i]) THEN d.ext ELSE @]
            /\ run' = [run EXCEPT !.todo = @ \ {d},
                                  !.phase = IF run.todo \ {d} = {} THEN "idle" ELSE "walking"]
            /\ cmd' = IF run.todo \ {d} = {} THEN [cmd EXCEPT !.outcome[c] = "ok"] ELSE cmd
            /\ UNCHANGED dupFailure
         \/ /\ found = {}
            /\ IF \E i \in Present: rows[i].serial = d.serial
               THEN \* The serial constraint refuses the insert: the run fails.
                    /\ dupFailure' = TRUE
                    /\ run' = [run EXCEPT !.phase = "idle", !.todo = {}]
                    /\ cmd' = [cmd EXCEPT !.outcome[c] = "failed"]
                    /\ UNCHANGED rows
               ELSE LET slot == CHOOSE i \in Slots \ Present: \A j \in Slots \ Present: i <= j
                    IN /\ Slots \ Present # {}
                       /\ rows' = [rows EXCEPT ![slot] = [source |-> AssetSourceOf[c],
                                                          ext |-> d.ext, serial |-> d.serial]]
                       /\ run' = [run EXCEPT !.todo = @ \ {d}, !.index = @ \cup {slot},
                                             !.phase = IF run.todo \ {d} = {} THEN "idle" ELSE "walking"]
                       /\ cmd' = IF run.todo \ {d} = {} THEN [cmd EXCEPT !.outcome[c] = "ok"] ELSE cmd
                       /\ UNCHANGED dupFailure
    /\ UNCHANGED failures

\* The last run has returned: the intended end of the behaviour.
Finished == cmd.phase = "returned" /\ cmd.passes = MaxPasses /\ UNCHANGED vars

Next == StartConsole \/ Return \/ Rerun \/ MergeDevice \/ Finished

Spec == Init /\ [][Next]_vars /\ WF_vars(StartConsole \/ Return \/ MergeDevice)

\* ---- Properties ---------------------------------------------------------

SerialsAreUnique ==
    \A i, j \in Present: i # j => rows[i].serial # rows[j].serial

\* A run never fails because its own index missed a row it was told about.
NoRunFailsOnItsOwnFleet == ~dupFailure

\* A console's row carries that console's id, never another console's.
ExternalIdsStayWithTheirConsole ==
    \A i \in Present: rows[i].source \in Sources /\ rows[i].ext # None
                        => rows[i].ext \in ExtIdsOf(rows[i].source)

\* The command answers for every console it was asked to run, and fails
\* exactly when one of them did.
EveryRequestedConsoleRuns ==
    cmd.phase = "returned" => \A c \in Sources: cmd.outcome[c] \in {"ok", "failed"}

\* A command always returns.
CommandReturns == <>(cmd.phase = "returned")
=============================================================================
