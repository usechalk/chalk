//! Ticket model tests.
//!
//! These cover the judgements encoded in the type rather than the field list:
//! when an SLA clock runs, what counts as breached, and what a first response
//! is. Each is a promise a district measures its helpdesk against.

use super::*;

fn ticket() -> Ticket {
    Ticket::new("t-1", "Screen is cracked")
}

/// The clock pauses while the district is waiting on its own user. An SLA that
/// ran during `waiting` would hold a technician to time they cannot spend.
#[test]
fn the_sla_clock_runs_only_while_the_ticket_is_actionable() {
    assert!(TicketStatus::Open.clock_runs());
    assert!(TicketStatus::InProgress.clock_runs());
    assert!(
        !TicketStatus::Waiting.clock_runs(),
        "waiting on the requester"
    );
    assert!(!TicketStatus::Resolved.clock_runs());
    assert!(!TicketStatus::Closed.clock_runs());
}

#[test]
fn only_resolved_and_closed_are_settled() {
    assert!(TicketStatus::Resolved.is_settled());
    assert!(TicketStatus::Closed.is_settled());
    for s in [
        TicketStatus::Open,
        TicketStatus::InProgress,
        TicketStatus::Waiting,
    ] {
        assert!(!s.is_settled(), "{s:?} still needs work");
    }
}

/// A settled ticket is never breached, however late it was resolved.
/// Past-tense lateness belongs in a report, not in a queue badge telling a
/// technician what to do next.
#[test]
fn a_settled_ticket_is_never_breached_however_late_it_was() {
    let now = Utc::now();
    let mut t = ticket();
    t.sla_due_at = Some(now - chrono::Duration::days(3));

    assert!(t.is_breached(now), "open and overdue");

    t.status = TicketStatus::Resolved;
    assert!(!t.is_breached(now), "resolved late is not breached now");

    t.status = TicketStatus::Closed;
    assert!(!t.is_breached(now));
}

/// Resolution breach follows the same rules as first-response breach, measured
/// against `resolution_due_at`: overdue-and-open breaches, a settled or
/// paused-on-the-requester ticket does not, and no target never breaches.
#[test]
fn resolution_breach_mirrors_first_response_breach() {
    let now = Utc::now();
    let mut t = ticket();
    t.resolution_due_at = Some(now - chrono::Duration::days(1));
    assert!(
        t.is_resolution_breached(now),
        "open and past resolution target"
    );

    t.status = TicketStatus::Resolved;
    assert!(!t.is_resolution_breached(now), "settled is never breached");

    t.status = TicketStatus::Waiting;
    assert!(
        !t.is_resolution_breached(now),
        "a clock paused on the requester cannot run out"
    );

    t.status = TicketStatus::Open;
    t.resolution_due_at = None;
    assert!(!t.is_resolution_breached(now), "no target, no breach");
}

/// A ticket with no SLA cannot breach one. Districts may never set targets at
/// all, and a badge claiming otherwise would be noise.
#[test]
fn a_ticket_with_no_sla_never_breaches() {
    let mut t = ticket();
    t.sla_due_at = None;
    assert!(!t.is_breached(Utc::now()));
    assert!(!t.is_breached(Utc::now() + chrono::Duration::days(365)));
}

/// The boundary is strict: due exactly now is not yet late.
#[test]
fn a_ticket_due_this_instant_is_not_yet_breached() {
    let now = Utc::now();
    let mut t = ticket();
    t.sla_due_at = Some(now);
    assert!(!t.is_breached(now));
    assert!(t.is_breached(now + chrono::Duration::seconds(1)));
}

/// Awaiting-first-response stops mattering once the ticket is settled — a
/// resolved ticket nobody commented on is finished, not neglected.
#[test]
fn awaiting_a_first_response_stops_at_settled() {
    let mut t = ticket();
    assert!(t.awaiting_first_response());

    t.first_response_at = Some(Utc::now());
    assert!(!t.awaiting_first_response());

    let mut untouched = ticket();
    untouched.status = TicketStatus::Resolved;
    assert!(
        !untouched.awaiting_first_response(),
        "resolved without a comment is done, not waiting"
    );
}

/// An internal note is internal by construction, so a helper cannot
/// accidentally produce a visible one.
#[test]
fn an_internal_note_is_internal_and_a_reply_is_not() {
    let note = NewTicketComment::internal_note("t-1", "tech-1", "ordered a part");
    assert!(note.is_internal);
    assert_eq!(note.ticket_id, "t-1");
    assert_eq!(note.author_user_sourced_id.as_deref(), Some("tech-1"));

    let reply = NewTicketComment::reply("t-1", "tech-1", "we have your device");
    assert!(!reply.is_internal);
}

/// A new ticket carries number zero: the repository allocates it inside the
/// insert transaction. Assigning one here would allocate outside that
/// transaction, which is how two tickets end up sharing a number.
#[test]
fn a_new_ticket_has_no_number_until_the_repository_gives_it_one() {
    assert_eq!(ticket().number, 0);
    assert_eq!(ticket().status, TicketStatus::Open);
    assert_eq!(ticket().priority, TicketPriority::Normal);
    assert_eq!(ticket().source, TicketSource::Portal);
}

/// Sort columns are a closed set, because the value is interpolated into
/// `ORDER BY` and must never carry caller input.
#[test]
fn only_known_sort_columns_parse() {
    for raw in [
        "number",
        "created_at",
        "updated_at",
        "sla_due_at",
        "priority",
        "status",
    ] {
        let parsed = TicketSort::parse(raw).unwrap_or_else(|| panic!("{raw} should parse"));
        assert_eq!(parsed.as_sql_column(), raw);
    }
    assert!(TicketSort::parse("subject; DROP TABLE tickets").is_none());
    assert!(TicketSort::parse("").is_none());
}

/// Paging is stable because the tiebreaker is unique and monotonic. Without
/// one, two tickets sharing a sort value can swap between pages and a
/// technician sees the same row twice or never.
#[test]
fn the_order_by_always_carries_a_unique_tiebreaker() {
    let f = TicketFilter {
        sort: TicketSort::Priority,
        ..Default::default()
    };
    let sql = f.order_by_sql("t.");
    assert!(sql.contains("t.priority"));
    assert!(sql.ends_with("t.number ASC"), "got {sql}");
}

// ---------------------------------------------------------------------------
// The breach rule, which used to exist in three disagreeing copies
// ---------------------------------------------------------------------------

/// The guard. `is_breached` (Rust) and `clock_running_sql_in` (both drivers)
/// must agree with `clock_runs` for **every** status, so adding a status or
/// changing which ones pause the clock cannot leave one of the three behind.
///
/// This is written as a sweep rather than three assertions because the bug it
/// replaces was precisely that someone updated one copy and not the others.
#[test]
fn the_breach_rule_agrees_with_the_clock_for_every_status() {
    let now = Utc::now();
    let sql = TicketStatus::clock_running_sql_in();

    for status in TicketStatus::ALL {
        let mut t = Ticket::new("t", "s");
        t.status = *status;
        t.sla_due_at = Some(now - chrono::Duration::hours(1));

        assert_eq!(
            t.is_breached(now),
            status.clock_runs(),
            "is_breached disagrees with clock_runs for {status}"
        );

        let in_sql = sql.contains(&format!("'{}'", status.as_str()));
        assert_eq!(
            in_sql,
            status.clock_runs(),
            "the SQL status list disagrees with clock_runs for {status}: {sql}"
        );
    }
}

/// A ticket waiting on its requester is never past due. The technician cannot
/// clear that badge by doing anything, and a badge you cannot act on is noise
/// that teaches people to ignore the ones that matter.
#[test]
fn a_ticket_waiting_on_its_requester_is_not_past_due() {
    let now = Utc::now();
    let mut t = Ticket::new("t", "Projector will not mirror");
    t.status = TicketStatus::Waiting;
    t.sla_due_at = Some(now - chrono::Duration::days(4));
    assert!(!t.is_breached(now));

    // ...and it becomes past due again the moment the requester answers and a
    // technician moves it back.
    t.status = TicketStatus::Open;
    assert!(t.is_breached(now));
}

/// No target set means nothing to miss.
#[test]
fn a_ticket_with_no_response_target_is_never_past_due() {
    let mut t = Ticket::new("t", "s");
    t.status = TicketStatus::Open;
    t.sla_due_at = None;
    assert!(!t.is_breached(Utc::now()));
}

// ---------------------------------------------------------------------------
// Sorting by things whose stored form is a word
// ---------------------------------------------------------------------------

/// Sorting by priority must order by severity. Alphabetically the stored
/// strings run high, low, normal, urgent — which puts *low* above *normal*
/// and buries *high*, the exact opposite of what a triage sort is for.
#[test]
fn priority_sorts_by_severity_not_alphabetically() {
    let mut ranked: Vec<_> = TicketPriority::ALL.iter().collect();
    ranked.sort_by_key(|p| p.severity_rank());
    assert_eq!(
        ranked.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
        vec!["low", "normal", "high", "urgent"]
    );

    let mut alphabetical: Vec<_> = TicketPriority::ALL.iter().map(|p| p.as_str()).collect();
    alphabetical.sort();
    assert_ne!(
        alphabetical,
        ranked.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
        "if these ever agree the CASE is pointless and this test is vacuous"
    );
}

#[test]
fn status_sorts_by_workflow_not_alphabetically() {
    let mut ranked: Vec<_> = TicketStatus::ALL.iter().collect();
    ranked.sort_by_key(|s| s.workflow_rank());
    assert_eq!(
        ranked.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        vec!["open", "in_progress", "waiting", "resolved", "closed"]
    );
}

/// Every rank must be distinct, or two priorities tie and the order becomes
/// whatever the storage engine felt like.
#[test]
fn ranks_are_distinct() {
    let mut p: Vec<_> = TicketPriority::ALL
        .iter()
        .map(|x| x.severity_rank())
        .collect();
    p.sort_unstable();
    p.dedup();
    assert_eq!(p.len(), TicketPriority::ALL.len());

    let mut s: Vec<_> = TicketStatus::ALL
        .iter()
        .map(|x| x.workflow_rank())
        .collect();
    s.sort_unstable();
    s.dedup();
    assert_eq!(s.len(), TicketStatus::ALL.len());
}

/// The generated `ORDER BY` mentions every variant, so adding one without a
/// rank cannot silently sort to the end.
#[test]
fn the_order_by_case_covers_every_variant() {
    let by_priority = TicketFilter {
        sort: TicketSort::Priority,
        ..Default::default()
    }
    .order_by_sql("t.");
    for p in TicketPriority::ALL {
        assert!(
            by_priority.contains(&format!("'{}'", p.as_str())),
            "{} missing from {by_priority}",
            p.as_str()
        );
    }
    assert!(by_priority.contains("t.number"), "stable tiebreaker kept");

    let by_status = TicketFilter {
        sort: TicketSort::Status,
        ..Default::default()
    }
    .order_by_sql("");
    for s in TicketStatus::ALL {
        assert!(by_status.contains(&format!("'{}'", s.as_str())));
    }
}

/// A sort that is a plain column stays a plain column — no CASE, no alias bug.
#[test]
fn ordinary_sorts_are_left_alone() {
    let sql = TicketFilter {
        sort: TicketSort::CreatedAt,
        ..Default::default()
    }
    .order_by_sql("t.");
    assert!(sql.starts_with("ORDER BY t.created_at "), "{sql}");
    assert!(!sql.contains("CASE"));
}

// ---------------------------------------------------------------------------
// TicketLifecycle (formal/tla/TicketLifecycle.tla)
// ---------------------------------------------------------------------------

fn spec() -> chalk_formal::Spec {
    chalk_formal::Spec::load("TicketLifecycle")
}

#[test]
fn conforms_to_tla_ticket_lifecycle() {
    let spec = spec();
    let config = crate::config::HelpdeskConfig::default();
    spec.assert_strings("Statuses", TicketStatus::ALL.iter().map(|s| s.as_str()));
    spec.assert_predicate(
        "ClockRuns",
        TicketStatus::ALL.iter(),
        |s| s.as_str(),
        |s| s.clock_runs(),
    );
    spec.assert_predicate(
        "SettledStatuses",
        TicketStatus::ALL.iter(),
        |s| s.as_str(),
        |s| s.is_settled(),
    );
    spec.assert_mapping(
        "WorkflowRank",
        TicketStatus::ALL.iter(),
        |s| s.as_str(),
        |s| s.workflow_rank(),
    );
    spec.assert_strings("Priorities", TicketPriority::ALL.iter().map(|p| p.as_str()));
    spec.assert_mapping(
        "SeverityRank",
        TicketPriority::ALL.iter(),
        |p| p.as_str(),
        |p| p.severity_rank(),
    );
    spec.assert_mapping(
        "ResponseHours",
        TicketPriority::ALL.iter(),
        |p| p.as_str(),
        |p| config.response_hours(**p).unwrap_or(0),
    );
    spec.assert_mapping(
        "ResolutionHours",
        TicketPriority::ALL.iter(),
        |p| p.as_str(),
        |p| config.resolution_hours(**p).unwrap_or(0),
    );
    spec.assert_mapping(
        "ResolvedAtOnEnter",
        TicketStatus::ALL.iter(),
        |s| s.as_str(),
        |s| s.resolved_at_on_enter().as_str(),
    );
    spec.assert_mapping(
        "ClosedAtOnEnter",
        TicketStatus::ALL.iter(),
        |s| s.as_str(),
        |s| s.closed_at_on_enter().as_str(),
    );
    spec.assert_mapping(
        "AfterRequesterReply",
        TicketStatus::ALL.iter(),
        |s| s.as_str(),
        |s| s.after_requester_reply().as_str(),
    );
    spec.assert_predicate(
        "FirstResponseSources",
        TicketSource::ALL.iter(),
        |s| s.as_str(),
        |s| s.may_carry_first_response(),
    );
}

/// The spec's breach rule is the code's: only a running clock can run out.
#[test]
fn the_breach_rule_is_the_specs_clock_set() {
    let clock = spec().strings("ClockRuns");
    let past = Utc::now() - chrono::Duration::hours(1);
    for status in TicketStatus::ALL {
        let mut t = ticket();
        t.status = *status;
        t.sla_due_at = Some(past);
        assert_eq!(t.is_breached(Utc::now()), clock.contains(status.as_str()));
    }
}

fn apply(t: &mut Ticket, patch: &TicketPatch) {
    use super::super::asset::Patch;
    let stamp = |cur: &mut Option<DateTime<Utc>>, p: &Patch<DateTime<Utc>>| match p {
        Patch::Set(v) => *cur = Some(*v),
        Patch::Clear => *cur = None,
        Patch::Unchanged => {}
    };
    if let Some(s) = patch.status {
        t.status = s;
    }
    stamp(&mut t.resolved_at, &patch.resolved_at);
    stamp(&mut t.closed_at, &patch.closed_at);
    stamp(&mut t.first_response_at, &patch.first_response_at);
}

/// The spec's `StampsConsistent`, checked over every pair of statuses and
/// every starting stamp combination the patch could meet.
#[test]
fn every_status_change_leaves_the_stamps_agreeing_with_the_status() {
    let now = Utc::now();
    for from in TicketStatus::ALL {
        for to in TicketStatus::ALL {
            for (resolved, closed) in [(false, false), (true, false), (true, true), (false, true)] {
                let mut t = ticket();
                t.status = *from;
                t.resolved_at = resolved.then_some(now);
                t.closed_at = closed.then_some(now);
                // Only start from states the invariant already allows.
                let consistent = |t: &Ticket| {
                    (t.status != TicketStatus::Resolved || t.resolved_at.is_some())
                        && (t.resolved_at.is_none() || t.status.is_settled())
                        && (t.closed_at.is_some() == (t.status == TicketStatus::Closed))
                };
                if !consistent(&t) {
                    continue;
                }
                apply(&mut t, &TicketPatch::status_change(*from, *to, now));
                assert!(consistent(&t), "{from:?} -> {to:?} left {t:?}");
            }
        }
    }
}

/// Regression: closed -> resolved kept `closed_at`, so a resolved ticket also
/// claimed to be closed and any report reading the stamp counted it twice.
#[test]
fn reopening_a_closed_ticket_to_resolved_clears_closed_at() {
    let now = Utc::now();
    let patch = TicketPatch::status_change(TicketStatus::Closed, TicketStatus::Resolved, now);
    assert_eq!(patch.closed_at, super::super::asset::Patch::Clear);
    assert_eq!(patch.resolved_at, super::super::asset::Patch::Set(now));
}

/// Regression: re-submitting the status a ticket already has re-stamped
/// `resolved_at`, moving "when was this fixed" to the latest button press.
#[test]
fn asking_for_the_current_status_writes_nothing() {
    for status in TicketStatus::ALL {
        let patch = TicketPatch::status_change(*status, *status, Utc::now());
        assert!(patch.is_empty(), "{status:?} -> itself must be a no-op");
    }
    assert!(
        !TicketPatch::status_change(TicketStatus::Open, TicketStatus::Closed, Utc::now())
            .is_empty()
    );
}

// ---- comment rules, against the spec's model of who wrote what ----------

const REQ_ID: &str = "u-lisa";
const REQ_EMAIL: &str = "lisa@example.edu";

fn requester(email_only: bool) -> RequesterIdentity<'static> {
    RequesterIdentity {
        user_sourced_id: (!email_only).then_some(REQ_ID),
        email: Some(REQ_EMAIL),
    }
}

/// The spec's four comment kinds, as the handlers really build them.
fn comment_of(kind: &str, authenticated: bool) -> NewTicketComment {
    match kind {
        "staff" => NewTicketComment::from_console("t-1", None, "on our way"),
        "requester_portal" => NewTicketComment::reply("t-1", REQ_ID, "any update?")
            .with_author_email(Some(REQ_EMAIL.into())),
        "requester_email" | "third_party_email" => {
            let (id, email) = if kind == "requester_email" {
                (REQ_ID, REQ_EMAIL)
            } else {
                ("u-other", "colleague@example.edu")
            };
            NewTicketComment {
                ticket_id: "t-1".into(),
                author_user_sourced_id: authenticated.then(|| id.to_string()),
                author_email: Some(email.into()),
                body: "by mail".into(),
                is_internal: false,
                source: TicketSource::Email,
                email_message_id: Some("m@x".into()),
            }
        }
        other => panic!("unknown comment kind {other}"),
    }
}

/// `Stamps` and `AuthoredByRequester` from the spec, for every kind, both
/// requester shapes and both authentication outcomes: first response is
/// exactly a staff comment, and only the requester's own replies reopen.
#[test]
fn comment_effects_match_the_spec_for_every_author() {
    let spec = spec();
    let sources = spec.strings("FirstResponseSources");
    let after = spec.mapping("AfterRequesterReply");
    let now = Utc::now();
    for kind in [
        "staff",
        "requester_portal",
        "requester_email",
        "third_party_email",
    ] {
        for authenticated in [false, true] {
            for email_only in [false, true] {
                let c = comment_of(kind, authenticated);
                let who = requester(email_only);
                let by_requester = kind.starts_with("requester_");
                assert_eq!(c.is_by_requester(&who), by_requester, "{kind}");
                let expect_stamp = sources.contains(c.source.as_str()) && !by_requester;
                assert_eq!(expect_stamp, kind == "staff", "the spec's own reading");
                for status in TicketStatus::ALL {
                    let patch = c.ticket_patch(&who, *status, false, now);
                    assert_eq!(
                        patch.first_response_at.is_unchanged(),
                        !expect_stamp,
                        "{kind} auth={authenticated} email_only={email_only}"
                    );
                    let target = match &after[status.as_str()] {
                        chalk_formal::Value::Str(s) => TicketStatus::parse(s).unwrap(),
                        v => panic!("AfterRequesterReply holds {v}"),
                    };
                    let moved_to = patch.status.unwrap_or(*status);
                    let expected = if by_requester { target } else { *status };
                    assert_eq!(moved_to, expected, "{kind} on {status:?}");
                }
            }
        }
    }
}

/// Regression: the requester's own emailed follow-up ("any update?") on a
/// mailed-in ticket stamped first response, clearing the breach badge for a
/// ticket nobody had answered.
#[test]
fn the_requesters_emailed_follow_up_is_not_a_first_response() {
    let c = comment_of("requester_email", false);
    assert!(!c.is_first_response(&requester(true), false));
    assert!(!c.is_first_response(&requester(false), false));
}

/// Regression: on Postgres a console reply (no roster author) to a ticket
/// with no roster requester never stamped, because NULL IS DISTINCT FROM
/// NULL is false. The rule is now one function both drivers call.
#[test]
fn a_console_reply_on_a_mailed_in_ticket_is_the_first_response() {
    let c = comment_of("staff", false);
    assert!(c.is_first_response(&requester(true), false));
    assert!(
        !c.is_first_response(&requester(true), true),
        "only the first"
    );
    assert!(
        !c.clone()
            .internal()
            .is_first_response(&requester(true), false),
        "an internal note never counts"
    );
}

/// Regression: "If it happens again, reply and it will come back to IT" —
/// a requester's reply on a finished or waiting ticket now reopens it, and
/// clears the stamps that described it as finished.
#[test]
fn a_requester_reply_brings_a_finished_ticket_back() {
    let now = Utc::now();
    let c = comment_of("requester_portal", false);
    for status in [
        TicketStatus::Resolved,
        TicketStatus::Closed,
        TicketStatus::Waiting,
    ] {
        let patch = c.ticket_patch(&requester(false), status, true, now);
        assert_eq!(patch.status, Some(TicketStatus::Open), "{status:?}");
        assert_eq!(patch.resolved_at, super::super::asset::Patch::Clear);
        assert_eq!(patch.closed_at, super::super::asset::Patch::Clear);
    }
    for status in [TicketStatus::Open, TicketStatus::InProgress] {
        assert!(c
            .ticket_patch(&requester(false), status, true, now)
            .is_empty());
    }
    // A colleague's mail does not reopen somebody else's ticket.
    let other = comment_of("third_party_email", true);
    assert!(other
        .ticket_patch(&requester(false), TicketStatus::Resolved, true, now)
        .is_empty());
}

#[test]
fn a_stored_comment_is_matched_to_its_requester_by_either_identity() {
    let c = TicketComment {
        id: 1,
        ticket_id: "t-1".into(),
        author_user_sourced_id: None,
        author_email: Some("LISA@example.edu ".into()),
        body: "b".into(),
        is_internal: false,
        source: TicketSource::Email,
        email_message_id: None,
        created_at: Utc::now(),
    };
    assert!(c.is_by_requester(&requester(false)));
    assert!(!c.is_by_requester(&RequesterIdentity::default()));
}

// ---- scope and ownership --------------------------------------------------

/// `TicketScope::permits` is the listing SQL's boundary asked of one row.
#[test]
fn the_by_id_scope_check_agrees_with_the_listing_predicate() {
    let scoped = TicketScope::Schools(vec!["org-a".into()]);
    assert!(scoped.permits(Some("org-a")));
    assert!(!scoped.permits(Some("org-b")));
    assert!(!scoped.permits(None), "IN (...) never matches NULL");
    assert!(!TicketScope::Schools(vec![]).permits(Some("org-a")));
    assert!(TicketScope::Unrestricted.permits(None));
    assert!(TicketScope::Unrestricted.permits(Some("org-b")));
}

#[test]
fn a_requester_match_finds_tickets_by_roster_id_or_address() {
    let me = RequesterMatch {
        user_sourced_id: REQ_ID.into(),
        email: Some(" Lisa@Example.edu".into()),
    };
    let mut by_id = ticket();
    by_id.requester_user_sourced_id = Some(REQ_ID.into());
    let mut by_mail = ticket();
    by_mail.requester_email = Some(REQ_EMAIL.into());
    let mut other = ticket();
    other.requester_email = Some("someone@example.edu".into());
    assert!(me.matches(&by_id));
    assert!(me.matches(&by_mail));
    assert!(!me.matches(&other));
    assert_eq!(me.email_lowercase().as_deref(), Some(REQ_EMAIL));
    let no_address = RequesterMatch {
        user_sourced_id: REQ_ID.into(),
        email: Some("  ".into()),
    };
    assert!(!no_address.matches(&by_mail));
    assert_eq!(no_address.email_lowercase(), None);
}
