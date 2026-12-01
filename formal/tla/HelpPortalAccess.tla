----------------------------- MODULE HelpPortalAccess -----------------------------
(***************************************************************************)
(* The staff help portal and what a requester may reach through it:       *)
(* magic-link sign-in, their own tickets (listed, opened, and their files *)
(* downloaded), uploads, internal notes, and the knowledge base; plus the *)
(* technician library of canned replies.                                   *)
(*                                                                         *)
(* Models: crates/console/src/help.rs (signin_submit/verify/signed_in,    *)
(* mine/owned_by, reply), crates/console/src/ticket_files.rs (owns, which *)
(* may_see asks for a portal session; read_multipart's per-message limit),*)
(* crates/services/src/attachments.rs (check, sniff's inline set),        *)
(* crates/console/src/kb.rs and crates/model/src/models/kb.rs (draft/     *)
(* published, the portal's published-only reads), crates/console/src/     *)
(* canned.rs and crates/model/src/models/canned_response.rs (a reply      *)
(* template needs a title and a body).                                     *)
(*                                                                         *)
(* Abstractions: two requesters; three tickets — t1 linked to u1's roster *)
(* id, t2 mailed in by u1 and carrying only the address, t3 u2's. Time    *)
(* jumps between the instants that matter (minting, link expiry, session  *)
(* expiry). An upload is a count of files. Only the requester side of     *)
(* may_see is modelled: its admin-session branch lets any console session *)
(* download any file, whatever that account's site scope or permissions,  *)
(* which is a gap reported for auth.rs to close, not a property asserted  *)
(* here.                                                                   *)
(*                                                                         *)
(* Properties: a sign-in link yields at most one session and none once    *)
(* expired; nothing is reached without a live session; the portal lists   *)
(* exactly the tickets the requester may open (by roster id or address),  *)
(* and they reach no others; no message carries more than the attachment  *)
(* limit; the portal shows only published articles; no canned reply is    *)
(* blank; nothing a browser renders inline can carry script.               *)
(***************************************************************************)
\* @covers crates/console/src/help.rs
\* @covers crates/console/src/ticket_files.rs
\* @covers crates/services/src/attachments.rs
\* @covers crates/console/src/kb.rs
\* @covers crates/model/src/models/kb.rs
\* @covers crates/console/src/canned.rs
\* @covers crates/model/src/models/canned_response.rs
EXTENDS Integers, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
LinkTtlMinutes           == 15
SessionHours             == 12
MaxAttachmentsPerMessage == 5
MaxAttachmentBytes       == 6291456
\* Content types sniffed from the bytes, and whether a browser may render
\* them in place. Nothing else is ever served as anything but a download.
InlineTypes       == {"image/png", "image/jpeg", "image/gif", "image/webp"}
DownloadOnlyTypes == {"application/pdf", "application/octet-stream"}
\* The notice codes a refused upload redirects with.
UploadRefusals    == {"file_empty", "file_large", "file_many"}

CONSTANTS Users, Tickets

\* Who each requester is, and whom each ticket names.
Identity == [u1 |-> [sid |-> "u1", email |-> "u1@x"],
             u2 |-> [sid |-> "u2", email |-> "u2@x"]]
Requester == [t1 |-> [sid |-> "u1",   email |-> "none"],
              t2 |-> [sid |-> "none", email |-> "u1@x"],
              t3 |-> [sid |-> "u2",   email |-> "u2@x"]]

\* ticket_files::owns, which asks RequesterMatch::matches of one row.
Owns(u, t) ==
    \/ Requester[t].sid # "none" /\ Requester[t].sid = Identity[u].sid
    \/ Requester[t].email # "none" /\ Requester[t].email = Identity[u].email
\* help::mine, as the listing SQL states it: requester_user_sourced_id = id
\* OR LOWER(TRIM(requester_email)) = address. (It used to be the roster id
\* alone, which hid t2 from the page that lists u1's requests while
\* owned_by still opened it.)
Listed(u, t) ==
    \/ Requester[t].sid = Identity[u].sid
    \/ Identity[u].email # "none" /\ Requester[t].email = Identity[u].email

\* The instants worth distinguishing, in minutes since the first mint.
Instants == {0, LinkTtlMinutes, SessionHours * 60}
Later(i) == {j \in Instants : j > i}
\* No link minted yet: nothing to redeem.
NoLink == [expires |-> 0, used |-> TRUE]

VARIABLES
    now,
    link,        \* per user: [expires, used]; NoLink before any is minted
    session,     \* per user: -1 (none) or its expiry instant
    issued,      \* per user: sessions produced by their current link
    reached,     \* tickets each user's live session listed or opened
    upload,      \* files stored by the latest reply
    kb,          \* the one article: "absent" | "draft" | "published"
    portalShown, \* the portal's last read displayed the article
    canned       \* stored canned replies ("blank" would be one with no title or body)

vars == <<now, link, session, issued, reached, upload, kb, portalShown, canned>>

TypeOK ==
    /\ now \in Instants
    /\ link \in [Users -> [expires : 0..(SessionHours * 60 + LinkTtlMinutes), used : BOOLEAN]]
    /\ session \in [Users -> {-1} \cup {i + SessionHours * 60 : i \in Instants}]
    /\ issued \in [Users -> 0..2]
    /\ reached \in [Users -> SUBSET Tickets]
    /\ upload \in 0..MaxAttachmentsPerMessage + 1
    /\ kb \in {"absent", "draft", "published"}
    /\ portalShown \in BOOLEAN
    /\ canned \subseteq {"ok", "blank"}

Init ==
    /\ now = 0
    /\ link = [u \in Users |-> NoLink]
    /\ session = [u \in Users |-> -1]
    /\ issued = [u \in Users |-> 0]
    /\ reached = [u \in Users |-> {}]
    /\ upload = 0
    /\ kb = "absent"
    /\ portalShown = FALSE
    /\ canned = {}

Live(u) == session[u] > now

Tick ==
    /\ \E j \in Later(now) : now' = j
    /\ UNCHANGED <<link, session, issued, reached, upload, kb, portalShown, canned>>

\* signin_submit: mint a link for a roster address.
RequestLink(u) ==
    /\ link' = [link EXCEPT ![u] = [expires |-> now + LinkTtlMinutes, used |-> FALSE]]
    /\ issued' = [issued EXCEPT ![u] = 0]
    /\ UNCHANGED <<now, session, reached, upload, kb, portalShown, canned>>

\* verify: consume_magic_login_token is one UPDATE ... WHERE consumed_at IS
\* NULL AND expires_at > now RETURNING, so a link clicked twice at once (a
\* mail scanner and the teacher) still yields one session, and a stale one
\* yields none.
Redeem(u) ==
    /\ link[u] # NoLink /\ ~link[u].used /\ link[u].expires > now
    /\ link' = [link EXCEPT ![u].used = TRUE]
    /\ session' = [session EXCEPT ![u] = now + SessionHours * 60]
    /\ issued' = [issued EXCEPT ![u] = issued[u] + 1]
    /\ UNCHANGED <<now, reached, upload, kb, portalShown, canned>>

\* my_tickets lists Listed(u, .); my_ticket opens, and download serves the
\* files of, what Owns(u, .) allows
\* (and its comments come from list_comments(include_internal = FALSE),
\* filtered in SQL, so the portal cannot ask for notes at all). Both need a
\* live session: signed_in refuses one at or past its expiry.
Reach(u, t) ==
    /\ Live(u)
    /\ Listed(u, t) \/ Owns(u, t)
    /\ reached' = [reached EXCEPT ![u] = reached[u] \cup {t}]
    /\ UNCHANGED <<now, link, session, issued, upload, kb, portalShown, canned>>

\* reply with k files: read_multipart refuses the whole request (file_many)
\* as soon as one more than the limit arrives; nothing is stored.
Upload(u, t, k) ==
    /\ Live(u) /\ Owns(u, t)
    /\ upload' = IF k > MaxAttachmentsPerMessage THEN upload ELSE k
    /\ UNCHANGED <<now, link, session, issued, reached, kb, portalShown, canned>>

\* Knowledge base authoring (console) and reading (portal, no sign-in).
\* Any edit means the page has to be read again to say anything.
KbEdit(to) ==
    /\ kb' = to /\ portalShown' = FALSE
    /\ UNCHANGED <<now, link, session, issued, reached, upload, canned>>
\* portal_index lists published-only rows from SQL; portal_article 404s a
\* draft.
PortalRead ==
    /\ portalShown' = (kb = "published")
    /\ UNCHANGED <<now, link, session, issued, reached, upload, kb, canned>>

\* canned::create trims and refuses an empty title or body.
CreateCanned(titleBlank, bodyBlank) ==
    /\ canned' = IF titleBlank \/ bodyBlank THEN canned ELSE canned \cup {"ok"}
    /\ UNCHANGED <<now, link, session, issued, reached, upload, kb, portalShown>>

Next ==
    \/ Tick
    \/ \E u \in Users :
        \/ RequestLink(u) \/ Redeem(u)
        \/ \E t \in Tickets :
            \/ Reach(u, t)
            \/ \E k \in {MaxAttachmentsPerMessage, MaxAttachmentsPerMessage + 1} : Upload(u, t, k)
    \/ KbEdit("draft") \/ (kb # "absent" /\ KbEdit("published")) \/ KbEdit("absent")
    \/ PortalRead
    \/ \E a, b \in BOOLEAN : CreateCanned(a, b)

Spec == Init /\ [][Next]_vars

\* ---- Properties -----------------------------------------------------------
\* The list and the by-id check are the same rule: "my requests" shows
\* exactly the tickets the requester may open, the mailed-in one included.
ListAgreesWithOwnership == \A u \in Users, t \in Tickets : Listed(u, t) <=> Owns(u, t)
\* So a requester reaches only their own tickets.
ReachedIsOwned == \A u \in Users : \A t \in reached[u] : Owns(u, t)
OneSessionPerLink == \A u \in Users : issued[u] <= 1
\* Every session was started while a link was still valid, and lasts
\* SessionHours from then.
SessionsBounded ==
    \A u \in Users : session[u] # -1 => session[u] - SessionHours * 60 < link[u].expires
UploadsBounded == upload <= MaxAttachmentsPerMessage
PortalOnlyPublished == portalShown => kb = "published"
NoBlankCanned == "blank" \notin canned
InlineNeverScriptable == InlineTypes \cap {"image/svg+xml", "text/html"} = {}
=============================================================================
