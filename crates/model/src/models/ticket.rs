//! Helpdesk tickets, their comments and their attachments (migration 020).
//!
//! # The number is not the id
//!
//! [`Ticket::id`] is a UUID and [`Ticket::number`] is what a human says out
//! loud. They are separate because the number has to be small, ordered and
//! quotable over a radio — "ticket four-one-two" — while the id has to be
//! unguessable and stable. Districts refer to tickets by number in email
//! subjects and on work orders, so it is part of the product, not a display
//! detail.
//!
//! # Why a requester can be an email address
//!
//! `requester_user_sourced_id` is the roster link and `requester_email` is the
//! fallback. A ticket that arrives by email from a parent, a substitute, or a
//! staff member whose account has not synced yet is still a ticket. Refusing it
//! for want of a roster row would send mail into a void, and the sender would
//! never know.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::str_enum::str_enum;

str_enum! {
    /// Where a ticket is in its life.
    ///
    /// `waiting` means waiting on the *requester*, which is the distinction
    /// that makes an SLA honest: a technician cannot be held to a clock that
    /// is running while they wait for someone to answer a question.
    pub enum TicketStatus {
        #[default]
        Open => "open",
        InProgress => "in_progress",
        Waiting => "waiting",
        Resolved => "resolved",
        Closed => "closed",
    }
    with_default
}

impl TicketStatus {
    /// True once the ticket no longer needs work.
    pub fn is_settled(&self) -> bool {
        matches!(self, Self::Resolved | Self::Closed)
    }

    /// True while an SLA clock should be running.
    ///
    /// Paused for `waiting`, because the district is waiting on its own user.
    pub fn clock_runs(&self) -> bool {
        matches!(self, Self::Open | Self::InProgress)
    }

    /// Where this status sits in the workflow, most-active first.
    ///
    /// Used for sorting. The stored strings sort alphabetically as
    /// closed, in_progress, open, resolved, waiting — an order that means
    /// nothing to anybody.
    pub fn workflow_rank(&self) -> i32 {
        match self {
            Self::Open => 0,
            Self::InProgress => 1,
            Self::Waiting => 2,
            Self::Resolved => 3,
            Self::Closed => 4,
        }
    }

    /// The `status IN (...)` list matching [`Self::clock_runs`], for the one
    /// predicate both drivers need.
    ///
    /// This rule was written out three times — here, in the SQLite query
    /// builder and in the Postgres one — and all three disagreed with
    /// [`Self::clock_runs`], so a ticket waiting on its requester was shown as
    /// past due. Deriving the fragment from the same `match` is what stops the
    /// fourth copy. The values are enum literals, never user input.
    pub fn clock_running_sql_in() -> String {
        let list = Self::ALL
            .iter()
            .filter(|s| s.clock_runs())
            .map(|s| format!("'{}'", s.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        format!("status IN ({list})")
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Open => "Open",
            Self::InProgress => "In progress",
            Self::Waiting => "Waiting on requester",
            Self::Resolved => "Resolved",
            Self::Closed => "Closed",
        }
    }

    /// What moving *into* this status does to `resolved_at`.
    ///
    /// Resolving stamps it; reopening clears it (a ticket that is open again
    /// was not resolved, and leaving the stamp would make the report lie);
    /// closing keeps whatever is there, so "resolved, then closed" remembers
    /// when it was fixed and "closed straight from open" never claims it was.
    pub fn resolved_at_on_enter(&self) -> StampEffect {
        match self {
            Self::Resolved => StampEffect::Set,
            Self::Closed => StampEffect::Keep,
            Self::Open | Self::InProgress | Self::Waiting => StampEffect::Clear,
        }
    }

    /// What moving *into* this status does to `closed_at`: only a closed
    /// ticket carries one. Moving a closed ticket back to `resolved` used to
    /// keep the stamp, leaving a resolved ticket that also claimed to be
    /// closed.
    pub fn closed_at_on_enter(&self) -> StampEffect {
        match self {
            Self::Closed => StampEffect::Set,
            Self::Open | Self::InProgress | Self::Waiting | Self::Resolved => StampEffect::Clear,
        }
    }

    /// Where a reply from the requester leaves a ticket in this status.
    ///
    /// The portal tells a requester looking at a finished ticket "if it
    /// happens again, reply and it will come back to IT", and `waiting` means
    /// waiting on exactly that reply. So a reply to a waiting, resolved or
    /// closed ticket reopens it; a ticket IT is already on stays put.
    pub fn after_requester_reply(&self) -> TicketStatus {
        match self {
            Self::Waiting | Self::Resolved | Self::Closed => Self::Open,
            Self::Open | Self::InProgress => *self,
        }
    }
}

/// What a status change does to one of the stamp columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StampEffect {
    /// Write the time of the change.
    Set,
    /// Write NULL.
    Clear,
    /// Leave the column as it is.
    Keep,
}

impl StampEffect {
    pub const ALL: &'static [StampEffect] = &[Self::Set, Self::Clear, Self::Keep];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Set => "set",
            Self::Clear => "clear",
            Self::Keep => "keep",
        }
    }

    fn patch(self, now: DateTime<Utc>) -> super::asset::Patch<DateTime<Utc>> {
        match self {
            Self::Set => super::asset::Patch::Set(now),
            Self::Clear => super::asset::Patch::Clear,
            Self::Keep => super::asset::Patch::Unchanged,
        }
    }
}

str_enum! {
    /// How urgent the requester or a technician says this is.
    pub enum TicketPriority {
        Low => "low",
        #[default]
        Normal => "normal",
        High => "high",
        Urgent => "urgent",
    }
    with_default
}

impl TicketPriority {
    /// Severity, ascending, so a plain `ORDER BY ... DESC` puts urgent first.
    ///
    /// The stored strings sort alphabetically as high, low, normal, urgent,
    /// which puts *low* above *normal* and *high* at the bottom — precisely
    /// backwards for the sort a technician reaches for most.
    pub fn severity_rank(&self) -> i32 {
        match self {
            Self::Low => 0,
            Self::Normal => 1,
            Self::High => 2,
            Self::Urgent => 3,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Normal => "Normal",
            Self::High => "High",
            Self::Urgent => "Urgent",
        }
    }
}

str_enum! {
    /// Where a ticket or comment came from.
    ///
    /// Recorded because it changes what a reply should do: a portal ticket
    /// notifies, an email ticket threads, and an agent-raised one may have no
    /// human on the other end at all.
    pub enum TicketSource {
        #[default]
        Portal => "portal",
        Email => "email",
        Api => "api",
        Agent => "agent",
    }
    with_default
}

impl TicketSource {
    /// Whether a comment from this source can be a technician's first
    /// response. Inbound mail is always somebody outside IT writing in — the
    /// requester or whoever they copied — so it never stops the
    /// first-response clock, whoever's address it came from.
    pub fn may_carry_first_response(&self) -> bool {
        match self {
            Self::Portal | Self::Api | Self::Agent => true,
            Self::Email => false,
        }
    }
}

/// Who a ticket's requester is, as the comment rules need to know it.
///
/// `email` is the address on the ticket, or failing that the roster user's
/// own, so a roster ticket raised without an address still recognises mail
/// from its requester.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RequesterIdentity<'a> {
    pub user_sourced_id: Option<&'a str>,
    pub email: Option<&'a str>,
}

/// Whether an author (roster id and/or address) is the requester. Either
/// identifier matching is enough: a portal reply carries both, an email reply
/// carries the address and — only when its domain authenticated — the id.
fn authored_by(
    author_user_sourced_id: Option<&str>,
    author_email: Option<&str>,
    requester: &RequesterIdentity<'_>,
) -> bool {
    let by_roster = matches!(
        (author_user_sourced_id, requester.user_sourced_id),
        (Some(a), Some(r)) if !a.is_empty() && a == r
    );
    let by_email = matches!(
        (author_email.map(str::trim), requester.email.map(str::trim)),
        (Some(a), Some(r)) if !a.is_empty() && a.eq_ignore_ascii_case(r)
    );
    by_roster || by_email
}

/// A row of `tickets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ticket {
    /// UUID.
    pub id: String,
    /// Human-facing, monotonic, allocated from `ticket_counters`.
    pub number: i64,
    pub requester_user_sourced_id: Option<String>,
    /// Retained for email-sourced tickets from senders with no roster row.
    pub requester_email: Option<String>,
    /// Auto-attached from the requester's assignment at creation.
    pub asset_id: Option<String>,
    pub school_org_sourced_id: Option<String>,
    /// Roster FK retained from the original model. A technician is not a roster
    /// user, so this never names them; new assignment uses
    /// `assignee_console_user_id`.
    pub assignee_user_sourced_id: Option<String>,
    /// The technician (console_user, F1) who owns the ticket, if claimed.
    pub assignee_console_user_id: Option<String>,
    pub status: TicketStatus,
    pub priority: TicketPriority,
    pub category: Option<String>,
    pub subject: String,
    pub body: String,
    pub source: TicketSource,
    /// RFC 5322 `Message-ID` of the originating mail. Unique when present —
    /// the index is what makes email dedup an insert conflict.
    pub email_message_id: Option<String>,
    /// First-response target, from the priority at creation.
    pub sla_due_at: Option<DateTime<Utc>>,
    /// Resolution target, from the priority at creation. The second SLA the PRD
    /// promised — a ticket can meet its first-response deadline and still miss
    /// this one.
    pub resolution_due_at: Option<DateTime<Utc>>,
    /// When a technician first said something the requester could see.
    /// Internal notes deliberately do not count.
    pub first_response_at: Option<DateTime<Utc>>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub closed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Ticket {
    /// A minimal ticket. The number is assigned by the repository, not here —
    /// allocating one outside the insert transaction is how two tickets end up
    /// sharing it.
    pub fn new(id: impl Into<String>, subject: impl Into<String>) -> Self {
        let now = Utc::now();
        Self {
            id: id.into(),
            number: 0,
            requester_user_sourced_id: None,
            requester_email: None,
            asset_id: None,
            school_org_sourced_id: None,
            assignee_user_sourced_id: None,
            assignee_console_user_id: None,
            status: TicketStatus::default(),
            priority: TicketPriority::default(),
            category: None,
            subject: subject.into(),
            body: String::new(),
            source: TicketSource::default(),
            email_message_id: None,
            sla_due_at: None,
            resolution_due_at: None,
            first_response_at: None,
            resolved_at: None,
            closed_at: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// True when the SLA has run out and the ticket still needs work.
    ///
    /// A settled ticket is never breached, however late it was resolved —
    /// past-tense lateness belongs in a report, not in a queue badge that
    /// tells a technician what to do next.
    ///
    /// Nor is a ticket *waiting on its requester* breached. That is the whole
    /// point of [`TicketStatus::clock_runs`]: a clock that is paused cannot
    /// run out. Marking it past due would show a technician a badge they
    /// cannot clear by doing anything, which is how a queue stops being
    /// believed.
    pub fn is_breached(&self, now: DateTime<Utc>) -> bool {
        self.status.clock_runs() && self.sla_due_at.is_some_and(|due| due < now)
    }

    /// True when the *resolution* target has run out and the ticket still needs
    /// work. Same rules as [`Self::is_breached`] — a settled or paused ticket is
    /// never resolution-breached — just measured against `resolution_due_at`.
    pub fn is_resolution_breached(&self, now: DateTime<Utc>) -> bool {
        self.status.clock_runs() && self.resolution_due_at.is_some_and(|due| due < now)
    }

    /// Whether anyone has answered the requester yet.
    pub fn awaiting_first_response(&self) -> bool {
        self.first_response_at.is_none() && !self.status.is_settled()
    }
}

/// A comment on a ticket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TicketComment {
    pub id: i64,
    pub ticket_id: String,
    pub author_user_sourced_id: Option<String>,
    /// For email replies from senders with no roster row.
    pub author_email: Option<String>,
    pub body: String,
    /// Internal notes never reach the requester portal or an outbound email.
    pub is_internal: bool,
    pub source: TicketSource,
    pub email_message_id: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl TicketComment {
    /// Whether the requester wrote this — the same rule
    /// [`NewTicketComment::is_by_requester`] applies when it is appended.
    pub fn is_by_requester(&self, requester: &RequesterIdentity<'_>) -> bool {
        authored_by(
            self.author_user_sourced_id.as_deref(),
            self.author_email.as_deref(),
            requester,
        )
    }
}

/// A comment to append. No `id` and no `created_at` — the database assigns
/// both, which is what makes the thread append-only rather than authored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewTicketComment {
    pub ticket_id: String,
    pub author_user_sourced_id: Option<String>,
    pub author_email: Option<String>,
    pub body: String,
    pub is_internal: bool,
    pub source: TicketSource,
    pub email_message_id: Option<String>,
}

impl NewTicketComment {
    /// A visible reply from a roster user.
    pub fn reply(
        ticket_id: impl Into<String>,
        author: impl Into<String>,
        body: impl Into<String>,
    ) -> Self {
        Self {
            ticket_id: ticket_id.into(),
            author_user_sourced_id: Some(author.into()),
            author_email: None,
            body: body.into(),
            is_internal: false,
            source: TicketSource::Portal,
            email_message_id: None,
        }
    }

    /// A comment from whoever is signed in to the admin console.
    ///
    /// `author` is `None` because the console's sign-in is a shared district
    /// password, not a per-person account: Chalk genuinely does not know which
    /// technician typed this. Writing a roster id we do not have would be a
    /// worse answer than admitting it — `ticket_comments.author_user_sourced_id`
    /// is a foreign key into `users`, so an invented id is not even storable.
    ///
    /// When per-administrator accounts arrive, pass the id here and the thread
    /// starts naming people with no other change.
    pub fn from_console(
        ticket_id: impl Into<String>,
        author: Option<String>,
        body: impl Into<String>,
    ) -> Self {
        Self {
            ticket_id: ticket_id.into(),
            author_user_sourced_id: author,
            author_email: None,
            body: body.into(),
            is_internal: false,
            source: TicketSource::Portal,
            email_message_id: None,
        }
    }

    /// The same comment, hidden from the requester.
    pub fn internal(self) -> Self {
        Self {
            is_internal: true,
            ..self
        }
    }

    /// A note only technicians see.
    pub fn internal_note(
        ticket_id: impl Into<String>,
        author: impl Into<String>,
        body: impl Into<String>,
    ) -> Self {
        Self {
            is_internal: true,
            ..Self::reply(ticket_id, author, body)
        }
    }

    /// The same comment, also carrying the author's address. The portal sets
    /// it so a reply on a ticket that was mailed in — owned by address, with
    /// no roster id on the row — is still recognised as the requester's.
    pub fn with_author_email(self, email: Option<String>) -> Self {
        Self {
            author_email: email.filter(|e| !e.trim().is_empty()),
            ..self
        }
    }

    /// Whether the requester wrote this.
    pub fn is_by_requester(&self, requester: &RequesterIdentity<'_>) -> bool {
        authored_by(
            self.author_user_sourced_id.as_deref(),
            self.author_email.as_deref(),
            requester,
        )
    }

    /// Whether appending this is the technician's first response: visible to
    /// the requester, from a source IT answers through, not written by the
    /// requester themselves, and nobody has answered yet.
    pub fn is_first_response(
        &self,
        requester: &RequesterIdentity<'_>,
        already_answered: bool,
    ) -> bool {
        !already_answered
            && !self.is_internal
            && self.source.may_carry_first_response()
            && !self.is_by_requester(requester)
    }

    /// What appending this comment does to its ticket, as one patch the
    /// repository applies **in the same transaction** as the insert: the
    /// first-response stamp, and a requester's reply bringing a waiting or
    /// finished ticket back to IT ([`TicketStatus::after_requester_reply`]).
    ///
    /// One rule for both drivers. Each used to carry its own SQL for the
    /// stamp and they disagreed: Postgres' `IS DISTINCT FROM` never stamped a
    /// console reply on a mailed-in ticket (NULL is not distinct from NULL),
    /// and both stamped the requester's own emailed follow-up.
    pub fn ticket_patch(
        &self,
        requester: &RequesterIdentity<'_>,
        status: TicketStatus,
        already_answered: bool,
        now: DateTime<Utc>,
    ) -> TicketPatch {
        let mut patch = if !self.is_internal && self.is_by_requester(requester) {
            TicketPatch::status_change(status, status.after_requester_reply(), now)
        } else {
            TicketPatch::default()
        };
        if self.is_first_response(requester, already_answered) {
            patch.first_response_at = super::asset::Patch::Set(now);
        }
        patch
    }
}

/// A stored attachment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TicketAttachment {
    /// UUID, which doubles as the stem of the storage key.
    pub id: String,
    pub ticket_id: String,
    pub comment_id: Option<i64>,
    pub filename: String,
    pub content_type: String,
    pub size_bytes: i64,
    /// Of the bytes as stored. Lets a restore prove it got back what it put in.
    pub sha256: String,
    /// Opaque to everything but the `AttachmentStore` that wrote it.
    pub storage_key: String,
    pub created_at: DateTime<Utc>,
}

/// What a queue is filtered by.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TicketFilter {
    pub status: Option<TicketStatus>,
    pub priority: Option<TicketPriority>,
    pub assignee_user_sourced_id: Option<String>,
    /// Only tickets owned by this technician (console_user). Powers "my queue".
    pub assignee_console_user_id: Option<String>,
    pub requester_user_sourced_id: Option<String>,
    /// Only tickets raised by this person under *either* identity — the help
    /// portal's "my requests". A ticket mailed in before their account
    /// synced, or from an unauthenticated domain, carries only the address,
    /// and the portal already lets them open it; a list that showed only the
    /// roster-linked ones hid it from the page that lists their requests.
    pub requested_by: Option<RequesterMatch>,
    pub school_org_sourced_id: Option<String>,
    pub asset_id: Option<String>,
    /// Only tickets carrying this tag (exact, lowercased match).
    pub tag: Option<String>,
    /// `Some(true)` = only tickets nobody has picked up.
    pub unassigned: Option<bool>,
    /// Only tickets whose SLA has run out and which still need work.
    pub breached_only: bool,
    /// Case-insensitive substring over subject and body.
    pub search: Option<String>,
    pub sort: TicketSort,
    pub direction: super::page::SortDirection,
}

/// "This person's tickets": requester roster id, or requester address
/// (case-insensitive), whichever the row carries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequesterMatch {
    pub user_sourced_id: String,
    /// Absent for a roster user with no address; then only the id matches.
    pub email: Option<String>,
}

impl RequesterMatch {
    /// A roster user, by both of the identities a ticket can name them by.
    pub fn of(user: &super::user::User) -> Self {
        Self {
            user_sourced_id: user.sourced_id.clone(),
            email: user.email.clone(),
        }
    }

    /// The same person as the comment rules see an author.
    pub fn identity(&self) -> RequesterIdentity<'_> {
        RequesterIdentity {
            user_sourced_id: Some(&self.user_sourced_id),
            email: self.email.as_deref(),
        }
    }

    /// The address as the listing SQL compares it (`LOWER(requester_email)`),
    /// or `None` when there is no usable one.
    pub fn email_lowercase(&self) -> Option<String> {
        self.email
            .as_deref()
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty())
    }

    /// The same rule for one loaded ticket — what the portal's ownership
    /// check asks, so the list and the by-id check cannot disagree.
    pub fn matches(&self, ticket: &Ticket) -> bool {
        let by_roster = ticket.requester_user_sourced_id.as_deref() == Some(&self.user_sourced_id);
        let by_email = match (&ticket.requester_email, self.email_lowercase()) {
            (Some(a), Some(b)) => a.trim().to_ascii_lowercase() == b,
            _ => false,
        };
        by_roster || by_email
    }
}

/// Which schools' tickets a caller is allowed to see.
///
/// # Why this is a parameter and not a filter field
///
/// It started as `TicketFilter::school_org_sourced_ids` and was moved out,
/// because a filter field is a field a caller can forget. `TicketFilter`
/// derives `Default`, so every `..Default::default()` silently meant
/// "unrestricted" — a boundary that defaults to open is not a boundary, it is
/// a comment.
///
/// As a required argument to every listing method, omitting it does not
/// compile. [`Unrestricted`](Self::Unrestricted) still exists, but a caller has
/// to type it, which is the difference between a decision and an oversight.
///
/// It ANDs with whatever school the caller filtered on, so their own choice
/// narrows *within* the boundary and can never widen past it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TicketScope {
    /// The console admin, the CLI, a job — anyone acting for the district
    /// itself.
    Unrestricted,
    /// A scoped API token. An empty list is *no* schools rather than all of
    /// them: a grant that named nothing granted nothing.
    Schools(Vec<String>),
}

impl TicketScope {
    /// The schools to restrict to, or `None` for no restriction.
    pub fn schools(&self) -> Option<&[String]> {
        match self {
            Self::Unrestricted => None,
            Self::Schools(s) => Some(s),
        }
    }

    /// True when this scope can see nothing at all.
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Schools(s) if s.is_empty())
    }

    /// Whether one loaded ticket's school is inside this boundary — the
    /// by-id check, stated so it agrees row for row with the listing SQL
    /// (`school_org_sourced_id IN (...)`): a ticket with no school is visible
    /// only to an unrestricted caller, because a scope that names specific
    /// schools never named "none of them".
    ///
    /// Every by-id read or write of a ticket asks this, so a ticket a caller
    /// cannot find in their queue is also one they cannot open by guessing
    /// its id, and the other way round.
    pub fn permits(&self, school: Option<&str>) -> bool {
        match self {
            Self::Unrestricted => true,
            Self::Schools(schools) => school.is_some_and(|s| schools.iter().any(|x| x == s)),
        }
    }
}

/// Columns a queue may be ordered by.
///
/// A closed enum because the value is interpolated into `ORDER BY`; it exists
/// so that string can never carry caller input.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TicketSort {
    #[default]
    Number,
    CreatedAt,
    UpdatedAt,
    SlaDueAt,
    Priority,
    Status,
}

impl TicketSort {
    /// What to sort by, which is not always the column.
    ///
    /// `priority` and `status` are stored as words, and sorting words puts
    /// *low* above *normal* and *closed* above *open*. Both get a `CASE` over
    /// their rank instead. The literals come from the enums, never from user
    /// input, so this cannot carry anything injectable.
    pub fn order_expr(&self, alias: &str) -> String {
        match self {
            Self::Priority => case_rank(
                alias,
                "priority",
                TicketPriority::ALL
                    .iter()
                    .map(|p| (p.as_str(), p.severity_rank())),
            ),
            Self::Status => case_rank(
                alias,
                "status",
                TicketStatus::ALL
                    .iter()
                    .map(|s| (s.as_str(), s.workflow_rank())),
            ),
            other => format!("{alias}{}", other.as_sql_column()),
        }
    }

    pub fn as_sql_column(&self) -> &'static str {
        match self {
            Self::Number => "number",
            Self::CreatedAt => "created_at",
            Self::UpdatedAt => "updated_at",
            Self::SlaDueAt => "sla_due_at",
            Self::Priority => "priority",
            Self::Status => "status",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "number" => Self::Number,
            "created_at" => Self::CreatedAt,
            "updated_at" => Self::UpdatedAt,
            "sla_due_at" => Self::SlaDueAt,
            "priority" => Self::Priority,
            "status" => Self::Status,
            _ => return None,
        })
    }
}

/// `CASE col WHEN 'a' THEN 0 ... ELSE <n> END` — one expression both drivers
/// accept, built from the enum so a new variant cannot be left unranked and
/// silently sorted to the end.
fn case_rank<'a>(alias: &str, column: &str, ranks: impl Iterator<Item = (&'a str, i32)>) -> String {
    let mut out = format!("CASE {alias}{column}");
    let mut max = 0;
    for (value, rank) in ranks {
        out.push_str(&format!(" WHEN '{value}' THEN {rank}"));
        max = max.max(rank);
    }
    // A value the enum does not know about sorts last rather than first: an
    // unreadable row must not be the top of a triage queue.
    out.push_str(&format!(" ELSE {} END", max + 1));
    out
}

impl TicketFilter {
    /// The `ORDER BY` clause, optionally table-qualified.
    ///
    /// Lives here rather than in each driver so SQLite and Postgres cannot
    /// drift on column, direction or tiebreaker. `number` is the tiebreaker
    /// because it is unique and monotonic, which keeps paging stable.
    pub fn order_by_sql(&self, alias: &str) -> String {
        let dir = self.direction.as_sql();
        format!(
            "ORDER BY {} {dir}, {alias}number {dir}",
            self.sort.order_expr(alias)
        )
    }
}

/// A partial update to a ticket.
///
/// `None` means unchanged. Nullable columns use [`super::asset::Patch`] so a
/// deliberate clear is distinguishable from "leave it alone" — unassigning a
/// ticket and not mentioning the assignee must not be the same request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TicketPatch {
    pub status: Option<TicketStatus>,
    pub priority: Option<TicketPriority>,
    pub assignee_user_sourced_id: super::asset::Patch<String>,
    /// The technician who owns the ticket. `Clear` unassigns it.
    pub assignee_console_user_id: super::asset::Patch<String>,
    pub school_org_sourced_id: super::asset::Patch<String>,
    pub asset_id: super::asset::Patch<String>,
    pub category: super::asset::Patch<String>,
    pub subject: Option<String>,
    pub sla_due_at: super::asset::Patch<DateTime<Utc>>,
    pub resolution_due_at: super::asset::Patch<DateTime<Utc>>,
    pub first_response_at: super::asset::Patch<DateTime<Utc>>,
    pub resolved_at: super::asset::Patch<DateTime<Utc>>,
    pub closed_at: super::asset::Patch<DateTime<Utc>>,
}

impl TicketPatch {
    /// The patch for moving a ticket from `from` (the status the caller read)
    /// to `to`: the status and both stamps, written together in one UPDATE so
    /// no interleaving of two writers can leave a stamp describing a status
    /// the ticket is not in.
    ///
    /// Asking for the status a ticket already has is no write at all.
    /// Re-submitting "Resolved" used to re-stamp `resolved_at`, quietly moving
    /// "when was this fixed" to whenever somebody last pressed the button.
    pub fn status_change(from: TicketStatus, to: TicketStatus, now: DateTime<Utc>) -> Self {
        if from == to {
            return Self::default();
        }
        Self {
            status: Some(to),
            resolved_at: to.resolved_at_on_enter().patch(now),
            closed_at: to.closed_at_on_enter().patch(now),
            ..Self::default()
        }
    }

    /// True when applying this would change nothing but `updated_at`.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

#[cfg(test)]
mod tests;
