------------------------------ MODULE SelfUpdate ------------------------------
(***************************************************************************)
(* `chalk update`: decide whether the latest release is newer, download    *)
(* it beside the running binary, and swap it in, with crashes and power    *)
(* loss at any step and two updaters run at once.                          *)
(*                                                                         *)
(* Models: crates/cli/src/commands/update.rs (should_update /              *)
(* compare_versions, download_and_replace with its size check,             *)
(* install_binary on Unix, and the exit status `run` returns).             *)
(* Abstractions: a binary is its version plus whether its bytes are        *)
(* complete and on disk; the release feed names one latest version, which  *)
(* may be older than this build. A power loss drops bytes not yet synced.  *)
(* A download can end short without an error (a proxy, a captive portal,  *)
(* a CDN hiccup): the bytes are then not the release's binary.             *)
(*                                                                         *)
(* Properties: the executable path always holds a complete binary; the     *)
(* installed version never goes below the starting one; an updater exits  *)
(* 0 only when the binary is at least the latest release (a failed check   *)
(* used to exit 0); every updater finishes.                                *)
(***************************************************************************)
\* @covers crates/cli/src/commands/update.rs
EXTENDS Naturals

\* ---- Conformance definitions: literal, and read by the Rust test --------
Versions == {"1.9.0", "1.10.0-rc1", "1.10.0", "2.0.0"}
\* <<a, b>> \in Older iff a orders strictly before b.
Older == { <<"1.9.0", "1.10.0-rc1">>, <<"1.9.0", "1.10.0">>, <<"1.9.0", "2.0.0">>,
           <<"1.10.0-rc1", "1.10.0">>, <<"1.10.0-rc1", "2.0.0">>,
           <<"1.10.0", "2.0.0">> }
\* TRUE: the downloaded byte count must equal the size the release lists,
\* or nothing is installed (a short body used to be installed as-is).
VerifySize == TRUE

CONSTANTS Updaters, MaxFaults

Binary == [version : Versions, complete : BOOLEAN, synced : BOOLEAN]

VARIABLES
    exe,      \* what the executable path holds
    start,    \* the version installed when the updaters began
    latest,   \* the release feed's latest version
    phase,    \* updater -> where it is
    tmp,      \* updater -> its temporary download
    faults,
    exit      \* updater -> "none" | "ok" | "error": the process exit status

vars == <<exe, start, latest, phase, tmp, faults, exit>>

Phases == {"idle", "downloading", "written", "synced", "done"}

TypeOK ==
    /\ exe \in Binary
    /\ start \in Versions /\ latest \in Versions
    /\ phase \in [Updaters -> Phases]
    /\ tmp \in [Updaters -> Binary]
    /\ faults \in 0..MaxFaults
    /\ exit \in [Updaters -> {"none", "ok", "error"}]

Init ==
    /\ start \in Versions
    /\ latest \in Versions
    /\ exe = [version |-> start, complete |-> TRUE, synced |-> TRUE]
    /\ phase = [u \in Updaters |-> "idle"]
    /\ tmp = [u \in Updaters |-> exe]
    /\ faults = 0
    /\ exit = [u \in Updaters |-> "none"]

\* should_update: strictly newer than what is installed now, or nothing.
Check(u) ==
    /\ phase[u] = "idle"
    /\ phase' = [phase EXCEPT ![u] = IF <<exe.version, latest>> \in Older
                                      THEN "downloading" ELSE "done"]
    /\ exit' = IF <<exe.version, latest>> \in Older THEN exit ELSE [exit EXCEPT ![u] = "ok"]
    /\ UNCHANGED <<exe, start, latest, tmp, faults>>

\* The release feed cannot be reached: an error, so the exit status says so.
CheckFails(u) ==
    /\ phase[u] = "idle"
    /\ faults < MaxFaults
    /\ phase' = [phase EXCEPT ![u] = "done"]
    /\ exit' = [exit EXCEPT ![u] = "error"]
    /\ faults' = faults + 1
    /\ UNCHANGED <<exe, start, latest, tmp>>

\* Streaming the asset into a fresh NamedTempFile beside the binary.
Download(u) ==
    /\ phase[u] = "downloading"
    /\ tmp' = [tmp EXCEPT ![u] = [version |-> latest, complete |-> TRUE, synced |-> FALSE]]
    /\ phase' = [phase EXCEPT ![u] = "written"]
    /\ UNCHANGED <<exe, start, latest, faults, exit>>

\* The stream ends early with no error: fewer bytes than the release lists.
DownloadShort(u) ==
    /\ phase[u] = "downloading"
    /\ faults < MaxFaults
    /\ tmp' = [tmp EXCEPT ![u] = [version |-> latest, complete |-> FALSE, synced |-> FALSE]]
    /\ phase' = [phase EXCEPT ![u] = "written"]
    /\ faults' = faults + 1
    /\ UNCHANGED <<exe, start, latest, exit>>

\* The stream breaks, or stalls past the client's read timeout: error out,
\* the temp file is dropped, nothing changes.
DownloadFails(u) ==
    /\ phase[u] = "downloading"
    /\ faults < MaxFaults
    /\ phase' = [phase EXCEPT ![u] = "done"]
    /\ exit' = [exit EXCEPT ![u] = "error"]
    /\ faults' = faults + 1
    /\ UNCHANGED <<exe, start, latest, tmp>>

\* The size check, then install_binary step 1: sync_all on the temp file.
Sync(u) ==
    /\ phase[u] = "written"
    /\ IF VerifySize /\ ~tmp[u].complete
       THEN /\ phase' = [phase EXCEPT ![u] = "done"]
            /\ exit' = [exit EXCEPT ![u] = "error"]
            /\ UNCHANGED tmp
       ELSE /\ tmp' = [tmp EXCEPT ![u].synced = TRUE]
            /\ phase' = [phase EXCEPT ![u] = "synced"]
            /\ UNCHANGED exit
    /\ UNCHANGED <<exe, start, latest, faults>>

\* install_binary, step 2: one atomic rename over the executable.
Install(u) ==
    /\ phase[u] = "synced"
    /\ exe' = tmp[u]
    /\ phase' = [phase EXCEPT ![u] = "done"]
    /\ exit' = [exit EXCEPT ![u] = "ok"]
    /\ UNCHANGED <<start, latest, tmp, faults>>

\* The process dies at any step; the path keeps whatever it held.
Crash(u) ==
    /\ phase[u] \in {"downloading", "written", "synced"}
    /\ faults < MaxFaults
    /\ phase' = [phase EXCEPT ![u] = "done"]
    /\ faults' = faults + 1
    /\ UNCHANGED <<exe, start, latest, tmp, exit>>

\* Power loss: bytes not yet on disk are gone, in the path or in temp files.
PowerLoss ==
    /\ faults < MaxFaults
    /\ exe' = IF exe.synced THEN exe ELSE [exe EXCEPT !.complete = FALSE]
    /\ tmp' = [u \in Updaters |-> IF tmp[u].synced THEN tmp[u]
                                  ELSE [tmp[u] EXCEPT !.complete = FALSE]]
    /\ phase' = [u \in Updaters |-> IF phase[u] = "idle" THEN "idle" ELSE "done"]
    /\ faults' = faults + 1
    /\ UNCHANGED <<start, latest, exit>>

Next ==
    \/ \E u \in Updaters : Check(u) \/ CheckFails(u) \/ Download(u) \/ DownloadShort(u)
                           \/ DownloadFails(u) \/ Sync(u) \/ Install(u) \/ Crash(u)
    \/ PowerLoss

Spec == Init /\ [][Next]_vars /\ \A u \in Updaters :
            WF_vars(Check(u)) /\ WF_vars(Download(u)) /\ WF_vars(Sync(u)) /\ WF_vars(Install(u))

\* The path always holds a whole binary: never missing, never truncated.
AlwaysABinary == exe.complete
\* Never below where it started (it used to install any different version).
NeverDowngrade == <<exe.version, start>> \notin Older
\* Only a version the feed offered, or the original, is ever installed.
OnlyOfferedVersions == exe.version \in {start, latest}
\* Exit 0 means the binary is at least the latest release.
ZeroExitMeansCurrent == \A u \in Updaters : exit[u] = "ok" => <<exe.version, latest>> \notin Older

EveryUpdaterFinishes == \A u \in Updaters : <>(phase[u] = "done")
=============================================================================
