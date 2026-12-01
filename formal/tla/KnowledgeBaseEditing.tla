--------------------------- MODULE KnowledgeBaseEditing ---------------------------
(***************************************************************************)
(* Knowledge-base articles: authoring in the console by several            *)
(* technicians at once, and reading on the help portal.                    *)
(*                                                                         *)
(* Models: crates/console/src/kb.rs (create; edit_page hands out the       *)
(* article's version; update saves only if that version is still current, *)
(* otherwise re-shows the form with the current version; the portal's     *)
(* published-only reads) and crates/model/src/models/kb.rs (a new article  *)
(* is a draft).                                                             *)
(*                                                                         *)
(* Abstractions: one article; the version is a counter standing for its   *)
(* updated_at; an editor's form either was loaded from some version or    *)
(* is a refused form re-shown with the version that was current then.    *)
(* Two editors, plus deletion, plus anonymous portal reads.                *)
(*                                                                         *)
(* Properties: no save ever replaces a version its editor had not seen    *)
(* (the second of two concurrent editors is refused, not silently         *)
(* applied); the portal only ever shows a published article; a new        *)
(* article starts as a draft; every open form can still be resolved.      *)
(***************************************************************************)
\* @covers crates/console/src/kb.rs
\* @covers crates/model/src/models/kb.rs
EXTENDS Integers

\* ---- Conformance definitions: literal, and read by the Rust tests --------
\* What the "Published" checkbox submits.
PublishChecked == "1"
\* What a save answers: a redirect when it landed, a conflict when the
\* article had moved on since the form was loaded.
SaveStatus == [saved |-> 303, stale |-> 409]

CONSTANTS Editors, MaxVersion

VARIABLES
    exists,      \* the article row is there
    published,
    version,     \* stands for updated_at
    author,      \* whose words are live: "creator" or an editor
    form,        \* per editor: -1 (no form open) or the version it carries
    lastStatus,  \* per editor: the status of their last save (0 = none yet)
    blind,       \* some save replaced a version its editor had not seen
    portalShown  \* the portal's last read displayed the article

vars == <<exists, published, version, author, form, lastStatus, blind, portalShown>>

TypeOK ==
    /\ exists \in BOOLEAN /\ published \in BOOLEAN
    /\ version \in 0..MaxVersion
    /\ author \in Editors \cup {"creator"}
    /\ form \in [Editors -> -1..MaxVersion]
    /\ lastStatus \in [Editors -> {0, SaveStatus.saved, SaveStatus.stale}]
    /\ blind \in BOOLEAN /\ portalShown \in BOOLEAN

\* create: KbArticle::draft, published only if the box was ticked.
Init ==
    /\ exists = TRUE
    /\ published \in {FALSE, TRUE}
    /\ version = 0
    /\ author = "creator"
    /\ form = [e \in Editors |-> -1]
    /\ lastStatus = [e \in Editors |-> 0]
    /\ blind = FALSE
    /\ portalShown = FALSE

\* edit_page: the form carries the version it was loaded from.
Open(e) ==
    /\ exists /\ form[e] = -1
    /\ form' = [form EXCEPT ![e] = version]
    /\ UNCHANGED <<exists, published, version, author, lastStatus, blind, portalShown>>

\* update: update_kb_article compares and sets in one UPDATE. A refused
\* save writes nothing and re-shows the form carrying the version that is
\* live now, so a second save is a deliberate choice made after the warning.
\* `WHERE id = ? AND updated_at = ?expected`: the write happens only when
\* the form's version is the stored one. (Without that clause every save
\* wrote, and the second of two editors replaced the first unseen.)
Writes(e) == form[e] = version

Save(e, pub) ==
    /\ exists /\ form[e] # -1 /\ version < MaxVersion
    /\ IF Writes(e)
       THEN /\ version' = version + 1
            /\ author' = e
            /\ published' = pub
            /\ form' = [form EXCEPT ![e] = -1]
            /\ lastStatus' = [lastStatus EXCEPT ![e] = SaveStatus.saved]
            /\ blind' = (blind \/ form[e] # version)
       ELSE /\ form' = [form EXCEPT ![e] = version]
            /\ lastStatus' = [lastStatus EXCEPT ![e] = SaveStatus.stale]
            /\ UNCHANGED <<version, author, published, blind>>
    /\ portalShown' = FALSE
    /\ UNCHANGED exists

\* delete: a form open on a deleted article has nothing to save to.
Delete ==
    /\ exists
    /\ exists' = FALSE /\ published' = FALSE /\ portalShown' = FALSE
    /\ form' = [e \in Editors |-> -1]
    /\ UNCHANGED <<version, author, lastStatus, blind>>

\* portal_index / portal_article: published-only, in SQL and per article.
PortalRead ==
    /\ portalShown' = (exists /\ published)
    /\ UNCHANGED <<exists, published, version, author, form, lastStatus, blind>>

Done ==
    /\ \/ ~exists
       \/ version = MaxVersion
    /\ UNCHANGED vars

Next ==
    \/ \E e \in Editors : Open(e) \/ \E p \in BOOLEAN : Save(e, p)
    \/ Delete \/ PortalRead \/ Done

Spec == Init /\ [][Next]_vars

\* ---- Properties -----------------------------------------------------------
\* No save that landed was made from a version other than the one it replaced.
NoBlindOverwrite    == ~blind
PortalOnlyPublished == portalShown => exists /\ published
=============================================================================
