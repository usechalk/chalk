------------------------------ MODULE ChalkConfig ------------------------------
(***************************************************************************)
(* chalk.toml: what load + validate accept, and what processes started on  *)
(* an accepted file may rely on, while an operator edits the file and two  *)
(* processes (`chalk serve`, `chalk sync`) start on it and reconcile the   *)
(* TOML webhook endpoints.                                                 *)
(*                                                                         *)
(* Models: crates/model/src/config.rs — ChalkConfig::load (serde, with      *)
(* deny_unknown_fields on [[webhooks]] and [webhooks.scoping]),            *)
(* ChalkConfig::validate (SIS provider requirements, webhook blocks:       *)
(* name, URL scheme, secret, entity types, one scoping layout, unique      *)
(* ids), WebhookConfig::scoping / endpoint_id, and SisProvider's           *)
(* requires_* rules.                                                       *)
(* Abstractions: a webhook block is its name and the one flaw it has, if   *)
(* any; SIS settings are the set of keys present.                          *)
(*                                                                         *)
(* Properties (ASSUME over every file in the domain): an accepted file     *)
(* gives each SIS connector what it needs, honours every key written,      *)
(* never widens a filter, and maps blocks to distinct endpoints. Over the  *)
(* protocol (INVARIANT): no process runs on a rejected file, and the TOML  *)
(* endpoints are exactly the blocks of the config loaded last.             *)
(***************************************************************************)
\* @covers crates/model/src/config.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
WebhookKeys == {"name", "url", "secret", "security", "security_mode", "mode", "enabled",
                "entity_types", "roles", "excluded_fields", "org_sourced_ids", "scoping"}
ScopingKeys == {"entity_types", "org_sourced_ids", "roles", "excluded_fields"}
EntityTypeWords == {"org", "academic_session", "user", "course", "class", "enrollment",
                    "demographics"}
Providers     == {"powerschool", "infinite_campus", "skyward", "oneroster_csv"}
NeedsBaseUrl  == {"powerschool", "infinite_campus", "skyward"}
NeedsTokenUrl == {"infinite_campus", "skyward"}
NeedsCsvDir   == {"oneroster_csv"}
UrlSchemes    == {"http://", "https://"}
\* webhook_slug of each sample name ("" is no usable id).
SlugOf == {<<"Vendor", "vendor">>, <<"vendor!", "vendor">>, <<"!!!", "">>, <<"LMS", "lms">>}
\* [oneroster_api] (deny_unknown_fields): the keys it reads. The wire format
\* itself is modelled in OneRosterApiQuery.
OneRosterApiKeys == {"legacy_format"}

CONSTANTS Procs

Names == {n[1] : n \in SlugOf}
Slug(name) == CHOOSE s \in {p[2] : p \in {q \in SlugOf : q[1] = name}} : TRUE

Flaws == {"none", "unknown_key", "unknown_type", "bad_scheme", "no_secret", "both_layouts"}
\* The concrete block a name and a flaw stand for.
Block(name, flaw) ==
    [name |-> name,
     keys |-> IF flaw = "unknown_key" THEN {"name", "url", "secret", "security_mod"}
              ELSE {"name", "url", "secret", "security_mode", "scoping"},
     types |-> IF flaw = "unknown_type" THEN {"users"} ELSE {"user"},
     scheme |-> IF flaw = "bad_scheme" THEN "ftp://" ELSE "https://",
     secret |-> flaw # "no_secret",
     inline |-> flaw = "both_layouts",
     nested |-> TRUE]
Absent == [name |-> "", keys |-> {}, types |-> {}, scheme |-> "", secret |-> FALSE,
           inline |-> FALSE, nested |-> FALSE]
Blocks == {Block(n, f) : n \in Names, f \in Flaws}

Slots == {"s1", "s2"}
SisKeys == {"base_url", "token_url", "csv_dir"}
SisDomain == [provider : Providers \cup {"none"}, present : SUBSET SisKeys]
Files == [sis : SisDomain, hooks : [Slots -> Blocks \cup {Absent}]]

Present(f) == {s \in Slots : f.hooks[s] # Absent}
Ids(f) == {Slug(f.hooks[s].name) : s \in Present(f)}

\* ---- load + validate ------------------------------------------------------
Parses(f) == \A s \in Present(f) : f.hooks[s].keys \subseteq WebhookKeys
BlockOk(b) ==
    /\ Slug(b.name) # ""
    /\ b.scheme \in UrlSchemes
    /\ b.secret
    /\ b.types \subseteq EntityTypeWords
    /\ ~(b.inline /\ b.nested)
SisOk(sis) ==
    \/ sis.provider = "none"
    \/ /\ sis.provider \in NeedsBaseUrl => "base_url" \in sis.present
       /\ sis.provider \in NeedsTokenUrl => "token_url" \in sis.present
       /\ sis.provider \in NeedsCsvDir => "csv_dir" \in sis.present
Accepted(f) ==
    /\ Parses(f)
    /\ SisOk(f.sis)
    /\ \A s \in Present(f) : BlockOk(f.hooks[s])
    /\ Cardinality(Ids(f)) = Cardinality(Present(f))

\* ---- What a process started on the file relies on (ground truth) --------
ConnectorReady(sis) ==
    CASE sis.provider = "none"            -> TRUE
      [] sis.provider = "powerschool"     -> "base_url" \in sis.present
      [] sis.provider = "infinite_campus" -> {"base_url", "token_url"} \subseteq sis.present
      [] sis.provider = "skyward"         -> {"base_url", "token_url"} \subseteq sis.present
      [] sis.provider = "oneroster_csv"   -> "csv_dir" \in sis.present
\* The loader reads exactly these keys; anything else would be ignored.
KeysHonoured(b) == b.keys \subseteq WebhookKeys
\* Every written entity type survives parsing (none dropped to "all").
NotWidened(b) == b.types \subseteq EntityTypeWords

ASSUME \A f \in Files : Accepted(f) =>
           /\ ConnectorReady(f.sis)
           /\ \A s \in Present(f) : KeysHonoured(f.hooks[s]) /\ NotWidened(f.hooks[s])
           /\ Cardinality(Ids(f)) = Cardinality(Present(f))
\* And nothing safe is refused: every flawless file with distinct names loads.
ASSUME \A f \in Files :
           (/\ ConnectorReady(f.sis)
            /\ \A s \in Present(f) : f.hooks[s] \in {Block(n, "none") : n \in Names \ {"!!!"}}
            /\ Cardinality(Ids(f)) = Cardinality(Present(f)))
           => Accepted(f)
\* [oneroster_api] loads exactly when every key in it is one the loader
\* reads: a typo is refused rather than silently selecting the default
\* (standard) wire format for every integrator.
OneRosterApiAccepted(keys) == keys \subseteq OneRosterApiKeys
ASSUME \A keys \in SUBSET (OneRosterApiKeys \cup {"legacy_fromat"}) :
           OneRosterApiAccepted(keys) <=> "legacy_fromat" \notin keys

\* [sis] max_deletion_fraction, in percent: validate accepts exactly this
\* range (1.0 = 100 = no limit), so the mass-deletion guard a sync runs with
\* (RosterAbsenceSweep) is always a fraction; the Rust test feeds validate
\* every sample.
MaxDeletionPercentRange == 0..100
MaxDeletionPercentSamples == {0, 20, 100, 101, 150}
SisFractionAccepted(p) == p \in MaxDeletionPercentRange
GuardIsAFraction(p) == 0 <= p /\ p <= 100
ASSUME \A p \in MaxDeletionPercentSamples : SisFractionAccepted(p) <=> GuardIsAFraction(p)

\* ---- The protocol: edit, start, reconcile -----------------------------------
\* The operator moves between a few representative files.
EditDomain ==
    {[sis |-> [provider |-> "infinite_campus", present |-> {"base_url", "token_url"}],
      hooks |-> [s \in Slots |-> IF s = "s1" THEN h1 ELSE h2]] :
        h1 \in {Absent, Block("Vendor", "none"), Block("Vendor", "unknown_type")},
        h2 \in {Absent, Block("LMS", "none"), Block("vendor!", "none")}}
    \cup {[sis |-> [provider |-> "infinite_campus", present |-> {"base_url"}],
           hooks |-> [s \in Slots |-> Absent]]}

VARIABLES file, running, snap, deployed, last

vars == <<file, running, snap, deployed, last>>

TypeOK ==
    /\ file \in EditDomain
    /\ running \subseteq Procs
    /\ snap \in [Procs -> EditDomain]
    /\ deployed \subseteq {p[2] : p \in SlugOf}
    /\ last \in Procs \cup {"none"}

Init ==
    /\ file \in EditDomain
    /\ running = {}
    /\ snap = [p \in Procs |-> file]
    /\ deployed = {}
    /\ last = "none"

Edit(f) ==
    /\ file' = f
    /\ UNCHANGED <<running, snap, deployed, last>>

\* A process reads and validates the file when it starts, and refuses to
\* start on a rejected one. Starting runs load_all_endpoints.
Start(p) ==
    /\ p \notin running
    /\ Accepted(file)
    /\ running' = running \cup {p}
    /\ snap' = [snap EXCEPT ![p] = file]
    /\ deployed' = Ids(file)
    /\ last' = p
    /\ UNCHANGED file

\* A running process syncs again (the console's sync button, a CLI loop)
\* with the config it started with: chalk.toml edits reach a process when
\* it restarts, so a stale `serve` reconciles to its own snapshot.
Reload(p) ==
    /\ p \in running
    /\ deployed' = Ids(snap[p])
    /\ last' = p
    /\ UNCHANGED <<file, running, snap>>

Stop(p) ==
    /\ p \in running
    /\ running' = running \ {p}
    /\ UNCHANGED <<file, snap, deployed, last>>

Next == \/ \E f \in EditDomain : Edit(f)
        \/ \E p \in Procs : Start(p) \/ Reload(p) \/ Stop(p)

Spec == Init /\ [][Next]_vars

\* No process ever runs on a rejected file.
RunningOnAccepted == \A p \in running : Accepted(snap[p])
\* The TOML endpoints are exactly the blocks of the last config loaded: a
\* removed block's endpoint is gone (it used to linger, receiving data).
DeployedMirrorsLastLoad == last # "none" => deployed = Ids(snap[last])
=============================================================================
