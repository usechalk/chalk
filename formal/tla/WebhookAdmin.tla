------------------------------ MODULE WebhookAdmin ------------------------------
(***************************************************************************)
(* Webhook endpoint administration: who may change which endpoint, the     *)
(* one-time secret reveal, two console tabs racing an edit against a       *)
(* delete, and chalk.toml reconciliation.                                  *)
(*                                                                         *)
(* Models: crates/console/src/webhooks.rs (create / edit / delete / test   *)
(* handlers and the templates' Edit and Delete controls, all gated on      *)
(* WebhookSource::is_ui_managed), the guarded update_webhook_endpoint      *)
(* write, and load_all_endpoints in crates/services/src/webhooks/delivery.rs *)
(* (TOML blocks upserted, removed blocks deleted).                         *)
(*                                                                         *)
(* Endpoints: one of each source. A console endpoint is created once with  *)
(* secret version 1; each re-key bumps the version. The TOML endpoint      *)
(* exists exactly while its block is in chalk.toml, as of the last load.   *)
(* The marketplace endpoint is provisioned and re-keyed by the marketplace *)
(* only.                                                                   *)
(*                                                                         *)
(* Properties: the console never changes an endpoint it does not manage;   *)
(* every console secret version is shown to the operator exactly once; a   *)
(* deleted endpoint never comes back from a stale edit; after a load the   *)
(* TOML endpoints mirror chalk.toml (a removed vendor stops receiving).    *)
(***************************************************************************)
\* @covers crates/console/src/webhooks.rs
\* @covers crates/services/src/webhooks/delivery.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
Sources   == {"toml", "database", "marketplace"}
UiManaged == {"database"}
SourceOf  == [db |-> "database", toml |-> "toml", mkt |-> "marketplace"]

CONSTANTS Tabs, MaxVersion

Ids == DOMAIN SourceOf
Versions == 0..MaxVersion

VARIABLES
    exists,      \* id -> the row is present
    version,     \* id -> current secret version (0 = none yet)
    shown,       \* id -> version -> times the operator was shown it
    created,     \* the console endpoint has been created (once)
    deleted,     \* id -> deleted through the console
    tab,         \* tab -> an edit read but not yet written
    configured,  \* the TOML block is in chalk.toml
    synced,      \* no chalk.toml change since the last load
    touched      \* id -> the console changed or removed this row

vars == <<exists, version, shown, created, deleted, tab, configured, synced, touched>>

NoEdit == [id |-> "none", regen |-> FALSE]

TypeOK ==
    /\ exists \in [Ids -> BOOLEAN]
    /\ version \in [Ids -> Versions]
    /\ shown \in [Ids -> [Versions -> 0..2]]
    /\ created \in BOOLEAN
    /\ deleted \in [Ids -> BOOLEAN]
    /\ tab \in [Tabs -> [id : Ids \cup {"none"}, regen : BOOLEAN]]
    /\ configured \in BOOLEAN
    /\ synced \in BOOLEAN
    /\ touched \in [Ids -> BOOLEAN]

Managed(id) == SourceOf[id] \in UiManaged

Init ==
    /\ exists = [i \in Ids |-> i = "mkt"]
    /\ version = [i \in Ids |-> IF i = "mkt" THEN 1 ELSE 0]
    /\ shown = [i \in Ids |-> [v \in Versions |-> 0]]
    /\ created = FALSE
    /\ deleted = [i \in Ids |-> FALSE]
    /\ tab = [t \in Tabs |-> NoEdit]
    /\ configured = FALSE
    /\ synced = TRUE
    /\ touched = [i \in Ids |-> FALSE]

\* POST /webhooks/new: save, then render the secret in the same response.
Create ==
    /\ ~created
    /\ created' = TRUE
    /\ exists' = [exists EXCEPT !["db"] = TRUE]
    /\ version' = [version EXCEPT !["db"] = 1]
    /\ shown' = [shown EXCEPT !["db"][1] = @ + 1]
    /\ UNCHANGED <<deleted, tab, configured, synced, touched>>

\* POST /webhooks/:id/edit, first half: the handler reads the row. A
\* missing row is a 404 and an unmanaged one a 403; neither starts a write.
BeginEdit(t, id, regen) ==
    /\ tab[t].id = "none"
    /\ exists[id] /\ Managed(id)
    /\ tab' = [tab EXCEPT ![t] = [id |-> id, regen |-> regen]]
    /\ UNCHANGED <<exists, version, shown, created, deleted, configured, synced, touched>>

\* Second half: update_webhook_endpoint, guarded on "row present and
\* console-managed". A re-key renders the new secret in the response.
CommitEdit(t) ==
    /\ tab[t].id # "none"
    /\ LET id == tab[t].id IN
       IF exists[id] /\ Managed(id)
       THEN /\ touched' = [touched EXCEPT ![id] = TRUE]
            /\ IF tab[t].regen /\ version[id] < MaxVersion
               THEN /\ version' = [version EXCEPT ![id] = @ + 1]
                    /\ shown' = [shown EXCEPT ![id][version[id] + 1] = @ + 1]
               ELSE UNCHANGED <<version, shown>>
       ELSE UNCHANGED <<version, shown, touched>>
    /\ tab' = [tab EXCEPT ![t] = NoEdit]
    /\ UNCHANGED <<exists, created, deleted, configured, synced>>

\* POST /webhooks/:id/delete.
Delete(id) ==
    /\ exists[id] /\ Managed(id)
    /\ exists' = [exists EXCEPT ![id] = FALSE]
    /\ deleted' = [deleted EXCEPT ![id] = TRUE]
    /\ touched' = [touched EXCEPT ![id] = TRUE]
    /\ UNCHANGED <<version, shown, created, tab, configured, synced>>

\* The operator adds or removes the [[webhooks]] block in chalk.toml.
EditToml ==
    /\ configured' = ~configured
    /\ synced' = FALSE
    /\ UNCHANGED <<exists, version, shown, created, deleted, tab, touched>>

\* load_all_endpoints (every sync, and the console's sync button).
Load ==
    /\ exists' = [exists EXCEPT !["toml"] = configured]
    /\ version' = [version EXCEPT !["toml"] = IF configured THEN 1 ELSE @]
    /\ synced' = TRUE
    /\ UNCHANGED <<shown, created, deleted, tab, configured, touched>>

\* The marketplace re-keys its own endpoint (not through the console).
MarketplaceRekey ==
    /\ exists["mkt"] /\ version["mkt"] < MaxVersion
    /\ version' = [version EXCEPT !["mkt"] = @ + 1]
    /\ UNCHANGED <<exists, shown, created, deleted, tab, configured, synced, touched>>

Next ==
    \/ Create
    \/ \E t \in Tabs, id \in Ids, regen \in BOOLEAN : BeginEdit(t, id, regen)
    \/ \E t \in Tabs : CommitEdit(t)
    \/ \E id \in Ids : Delete(id)
    \/ EditToml
    \/ Load
    \/ MarketplaceRekey

Spec == Init /\ [][Next]_vars /\ WF_vars(Load) /\ \A t \in Tabs : WF_vars(CommitEdit(t))

\* ---- Safety --------------------------------------------------------------
ConsoleChangesOnlyManaged == \A id \in Ids : touched[id] => Managed(id)
SecretShownAtMostOnce == \A id \in Ids, v \in Versions : shown[id][v] <= 1
\* The operator has seen every secret the console generated, including the
\* current one (it used to show none of them).
EveryConsoleSecretShown ==
    \A id \in Ids : (Managed(id) /\ version[id] > 0) =>
        \A v \in 1..version[id] : shown[id][v] = 1
NoResurrection == \A id \in Ids : deleted[id] => ~exists[id]
TomlMirrorsConfig == synced => (exists["toml"] = configured)

\* ---- Liveness ------------------------------------------------------------
\* A chalk.toml change reaches the endpoint table at the next load.
ConfigEventuallyApplied == (~synced) ~> synced
=============================================================================
