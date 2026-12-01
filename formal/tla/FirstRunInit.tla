------------------------------ MODULE FirstRunInit ------------------------------
(***************************************************************************)
(* `chalk init`, and the CLI commands that read the install it makes.      *)
(*                                                                         *)
(* Models: crates/cli/src/commands/init.rs (the master key, the SAML       *)
(* keypair, chalk.toml with a generated admin password, the SQLite file:   *)
(* each created only if absent, via a synced temp file linked into place   *)
(* with a no-clobber rename); crates/cli/src/commands/status.rs (the       *)
(* latest sync run, looked up under the label the connector records);      *)
(* crates/cli/src/commands/common.rs (every CLI subcommand but `serve`     *)
(* refuses a driver other than SQLite).                                    *)
(*                                                                         *)
(* Concurrency: two `chalk init` runs on one data directory -- a re-run    *)
(* after a crash or by an operator, or two containers starting on one      *)
(* fresh volume. Either can crash between any two writes and is re-run.    *)
(* Once chalk.toml exists `chalk serve` may start and seal secrets into    *)
(* the database with whatever master key is on disk. A sync records runs;  *)
(* the operator can switch SIS off; `chalk status` reads.                  *)
(*                                                                         *)
(* Abstractions: a file is absent, torn (a crash part-way through writing  *)
(* it in place), or whole and written by a given run. A SAML key and cert  *)
(* match iff the same run wrote both. The admin password a run prints is   *)
(* valid iff that run's chalk.toml (which holds its hash) is on disk.      *)
(*                                                                         *)
(* Properties: a master key that sealed anything is never replaced; no     *)
(* secret or config, once written, is ever written over; the SAML cert on  *)
(* disk belongs to the SAML key on disk; a printed admin password always   *)
(* works; no file is ever torn; re-runs converge to a complete install (or *)
(* to a loud refusal when a crash stranded a SAML key without its cert:    *)
(* init cannot rebuild the cert, and will not replace a private key); and  *)
(* status finds every run a sync recorded.                                 *)
(***************************************************************************)
\* @covers crates/cli/src/commands/init.rs
\* @covers crates/cli/src/commands/status.rs
\* @covers crates/cli/src/commands/common.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
\* Every file init creates, with its Unix mode (decimal: 384 = 0o600,
\* 420 = 0o644). The cert is public; everything else holds a secret, a
\* password hash or the roster.
FileModes == [config |-> 384, master_key |-> 384, saml_key |-> 384, saml_cert |-> 420,
              database |-> 384]
\* TRUE: init never writes over a file that exists (it used to overwrite all
\* of them, and a new master key makes every sealed secret unreadable).
CreateOnly == TRUE
\* TRUE: bytes go to a synced temp file that is linked into place, so a crash
\* leaves the path absent or whole, never torn (std::fs::write truncates in
\* place).
AtomicCreate == TRUE
\* Characters in the generated admin password (it used to be "chalk-admin"
\* on every install).
AdminPasswordLength == 20
\* Drivers the CLI subcommands other than `serve` accept.
CliDrivers == {"sqlite"}
\* The label a connector records sync runs under, per provider.
SyncRunLabel == [powerschool |-> "powerschool", infinite_campus |-> "infinite_campus",
                 skyward |-> "skyward", oneroster_csv |-> "oneroster_csv"]
\* What status looks up when no provider is configured (pre-1.4 rows).
UnsetProviderLabel == "powerschool"
\* TRUE: status picks the label from the provider alone. It used to fall back
\* to UnsetProviderLabel whenever SIS was switched off, hiding real runs.
StatusLabelIgnoresSisSwitch == TRUE

CONSTANTS Runs,            \* init invocations on one data directory
          MaxCrashes,
          ModelProviders   \* providers tried, from DOMAIN SyncRunLabel \cup {"unset"}

ASSUME ModelProviders \subseteq (DOMAIN SyncRunLabel \cup {"unset"})

Files    == DOMAIN FileModes
Secrets  == {"master_key", "saml_key", "config"}
Drivers  == {"sqlite", "postgres"}
\* The file each write step creates.
StepFile == [key |-> "master_key", saml |-> "saml_key", cert |-> "saml_cert",
             config |-> "config", db |-> "database"]
WriteSteps == DOMAIN StepFile
Pcs == WriteSteps \cup {"idle", "done", "crashed", "refused"}

VARIABLES
    file,        \* Files -> "absent" | "torn" | the run that wrote it
    pc,          \* Runs -> step
    printed,     \* Runs -> did this run print an admin password
    sealedWith,  \* the master key serve sealed secrets with, or "none"
    crashes,
    provider,    \* the configured SIS provider (fixed per behaviour)
    sisOn,       \* [sis] enabled
    recorded,    \* a sync run is recorded under SyncRunLabel[provider]
    shown        \* what the last `chalk status` reported

initVars   == <<file, pc, printed, crashes>>
statusVars == <<provider, sisOn, recorded, shown>>
vars       == <<initVars, sealedWith, statusVars>>

Whole(f) == file[f] \in Runs

TypeOK ==
    /\ file \in [Files -> {"absent", "torn"} \cup Runs]
    /\ pc \in [Runs -> Pcs]
    /\ printed \in [Runs -> BOOLEAN]
    /\ sealedWith \in {"none"} \cup Runs
    /\ crashes \in 0..MaxCrashes
    /\ provider \in ModelProviders
    /\ sisOn \in BOOLEAN
    /\ recorded \in BOOLEAN
    /\ shown \in {"none", "refused", "found", "not_found"}

Init ==
    /\ file = [f \in Files |-> "absent"]
    /\ pc = [r \in Runs |-> "idle"]
    /\ printed = [r \in Runs |-> FALSE]
    /\ sealedWith = "none"
    /\ crashes = 0
    /\ provider \in ModelProviders
    /\ sisOn = TRUE
    /\ recorded = FALSE
    /\ shown = "none"

\* Create `f` for run r: kept if anything is there (CreateOnly), else r's.
Create(f, r) == IF CreateOnly /\ file[f] # "absent" THEN file[f] ELSE r

Start(r) ==
    /\ pc[r] = "idle"
    /\ pc' = [pc EXCEPT ![r] = "key"]
    /\ UNCHANGED <<file, printed, crashes, sealedWith, statusVars>>

\* The master key. An existing one that is not exactly 32 bytes (torn by an
\* older init) is refused rather than kept or replaced: serve could not use
\* it, and it may be the only copy of the real key's bytes.
WriteKey(r) ==
    /\ pc[r] = "key"
    /\ IF file["master_key"] = "torn"
       THEN /\ pc' = [pc EXCEPT ![r] = "refused"]
            /\ UNCHANGED file
       ELSE /\ file' = [file EXCEPT !["master_key"] = Create("master_key", r)]
            /\ pc' = [pc EXCEPT ![r] = "saml"]
    /\ UNCHANGED <<printed, crashes, sealedWith, statusVars>>

\* The SAML keypair. A fresh pair is generated only when there is no key;
\* the key is the commit point, and only the run whose key landed writes the
\* cert (replacing a cert whose key is gone). A key with no cert cannot be
\* repaired without its cert, so init refuses and names the file.
Saml(r) ==
    /\ pc[r] = "saml"
    /\ IF file["saml_key"] = "absent" \/ ~CreateOnly   \* the old init: always
       THEN /\ file' = [file EXCEPT !["saml_key"] = r]
            /\ pc' = [pc EXCEPT ![r] = "cert"]
       ELSE IF Whole("saml_key") /\ Whole("saml_cert")
       THEN /\ pc' = [pc EXCEPT ![r] = "config"]
            /\ UNCHANGED file
       ELSE /\ pc' = [pc EXCEPT ![r] = "refused"]
            /\ UNCHANGED file
    /\ UNCHANGED <<printed, crashes, sealedWith, statusVars>>

\* Only reached by the run that just wrote the key: the cert is its own.
WriteCert(r) ==
    /\ pc[r] = "cert"
    /\ file' = [file EXCEPT !["saml_cert"] = r]
    /\ pc' = [pc EXCEPT ![r] = "config"]
    /\ UNCHANGED <<printed, crashes, sealedWith, statusVars>>

\* chalk.toml with a fresh password's hash. The password is printed only by
\* the run whose file landed: a run that lost the race printed nothing.
WriteConfig(r) ==
    /\ pc[r] = "config"
    /\ LET wrote == ~CreateOnly \/ file["config"] = "absent" IN
       /\ file' = [file EXCEPT !["config"] = Create("config", r)]
       /\ printed' = [printed EXCEPT ![r] = @ \/ wrote]
    /\ pc' = [pc EXCEPT ![r] = "db"]
    /\ UNCHANGED <<crashes, sealedWith, statusVars>>

\* Opening the SQLite file creates it and runs the (idempotent) migrations.
WriteDb(r) ==
    /\ pc[r] = "db"
    /\ file' = [file EXCEPT !["database"] = IF @ = "absent" THEN r ELSE @]
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<printed, crashes, sealedWith, statusVars>>

\* The process dies mid-step. Writing in place tears the file it was on;
\* the temp-file-and-link write leaves only a stray temp file behind.
Crash(r) ==
    /\ pc[r] \in WriteSteps
    /\ crashes < MaxCrashes
    /\ crashes' = crashes + 1
    /\ pc' = [pc EXCEPT ![r] = "crashed"]
    /\ file' = IF AtomicCreate \/ pc[r] = "db"   \* SQLite journals its own writes
               THEN file
               ELSE [file EXCEPT ![StepFile[pc[r]]] = "torn"]
    /\ UNCHANGED <<printed, sealedWith, statusVars>>

\* Someone runs init again: after a crash or a refusal (the entrypoint does
\* this on every start without a chalk.toml), or on a finished install.
ReRun(r) ==
    /\ pc[r] \in {"crashed", "refused", "done"}
    /\ pc' = [pc EXCEPT ![r] = "idle"]
    /\ printed' = [printed EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<file, crashes, sealedWith, statusVars>>

\* `chalk serve` starts once chalk.toml exists and seals a credential with
\* the key on disk.
Seal ==
    /\ Whole("config") /\ Whole("master_key")
    /\ sealedWith = "none"
    /\ sealedWith' = file["master_key"]
    /\ UNCHANGED <<initVars, statusVars>>

\* ---- The install's readers ------------------------------------------------

StatusLabel ==
    IF provider = "unset" \/ (~StatusLabelIgnoresSisSwitch /\ ~sisOn)
    THEN UnsetProviderLabel
    ELSE SyncRunLabel[provider]

\* A sync records a run under the connector's label (none without a provider).
Sync ==
    /\ Whole("config") /\ sisOn /\ provider # "unset"
    /\ recorded' = TRUE
    /\ shown' = "none"
    /\ UNCHANGED <<initVars, sealedWith, provider, sisOn>>

ToggleSis ==
    /\ Whole("config")
    /\ sisOn' = ~sisOn
    /\ UNCHANGED <<initVars, sealedWith, provider, recorded, shown>>

\* `chalk status` against a config naming driver d.
Status(d) ==
    /\ Whole("config")
    /\ shown' = IF d \notin CliDrivers THEN "refused"
                ELSE IF recorded /\ provider # "unset" /\ StatusLabel = SyncRunLabel[provider]
                     THEN "found" ELSE "not_found"
    /\ UNCHANGED <<initVars, sealedWith, provider, sisOn, recorded>>

Next ==
    \/ \E r \in Runs : Start(r) \/ WriteKey(r) \/ Saml(r) \/ WriteCert(r)
                       \/ WriteConfig(r) \/ WriteDb(r) \/ Crash(r) \/ ReRun(r)
    \/ Seal \/ Sync \/ ToggleSis
    \/ \E d \in Drivers : Status(d)

Fairness ==
    \A r \in Runs :
        /\ WF_vars(Start(r)) /\ WF_vars(WriteKey(r)) /\ WF_vars(Saml(r))
        /\ WF_vars(WriteCert(r)) /\ WF_vars(WriteConfig(r)) /\ WF_vars(WriteDb(r))
        /\ WF_vars(pc[r] = "crashed" /\ ReRun(r))

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---- Properties ------------------------------------------------------------

\* Every credential serve sealed stays readable: its key is the one on disk.
KeyNeverReplaced == sealedWith # "none" => file["master_key"] = sealedWith

\* The cert on disk is the key's own, except while the run that just
\* committed a new key is about to write its cert.
CertMatchesKey ==
    (\A r \in Runs : pc[r] # "cert") =>
        (Whole("saml_cert") => file["saml_cert"] = file["saml_key"])

\* A password init printed signs in: the config holding its hash is on disk.
PrintedPasswordWorks == \A r \in Runs : printed[r] => file["config"] = r

NoTornFiles == \A f \in Files : file[f] # "torn"

\* A secret or config, once whole, is never written over.
SecretsWrittenOnce ==
    [][\A f \in Secrets : Whole(f) => file'[f] = file[f]]_vars

\* Status reports "no sync runs" only when there are none.
StatusSeesRecordedRuns == shown = "not_found" => ~recorded

Complete ==
    /\ \A f \in Files : Whole(f)
    /\ file["saml_cert"] = file["saml_key"]
\* A crash between the SAML key and its cert: refused loudly, nothing replaced.
StrandedSamlKey ==
    /\ Whole("saml_key") /\ file["saml_cert"] = "absent"
    /\ \A r \in Runs : pc[r] # "cert"

\* Re-running init converges: to a complete install, or to the refusal.
ReRunsConverge == <>[](Complete \/ StrandedSamlKey)
=============================================================================
