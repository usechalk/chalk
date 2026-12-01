//! Routing rules — auto-assignment at ticket creation (migration 034).
//!
//! A rule matches on category and/or school (`None` is a wildcard) and names
//! the technician who gets the ticket. Matching lives here, in
//! [`best_match`], rather than in SQL: the table is tens of rows at most, and
//! "most specific wins" is a judgement worth unit-testing without a database.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// What an admin types in the category box to mean "any category" — a
/// catch-all has to be asked for by name rather than by leaving both
/// conditions blank.
pub const CATCH_ALL_CATEGORY: &str = "any";

/// One auto-assignment rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingRule {
    /// UUID.
    pub id: String,
    /// `None` matches any category.
    pub category: Option<String>,
    /// `None` matches any school.
    pub school_org_sourced_id: Option<String>,
    /// The technician (console_user) who gets the ticket.
    pub assignee_console_user_id: String,
    pub created_at: DateTime<Utc>,
}

impl RoutingRule {
    /// How specific this rule is: one point per named condition. A
    /// category+school rule (2) beats either alone (1), which beats a
    /// catch-all (0).
    fn specificity(&self) -> u8 {
        u8::from(self.category.is_some()) + u8::from(self.school_org_sourced_id.is_some())
    }

    /// Whether this rule matches a ticket's category and school. Category
    /// comparison is case-insensitive, matching how tags and categories are
    /// typed by hand.
    fn matches(&self, category: Option<&str>, school: Option<&str>) -> bool {
        let category_ok = match &self.category {
            None => true,
            Some(want) => category.is_some_and(|c| c.trim().eq_ignore_ascii_case(want.trim())),
        };
        let school_ok = match &self.school_org_sourced_id {
            None => true,
            Some(want) => school == Some(want.as_str()),
        };
        category_ok && school_ok
    }
}

/// The technician the most specific matching rule names, if any.
///
/// Ties on specificity go to the **oldest** rule, so adding a new rule can
/// never silently steal traffic from one an admin set up earlier — they must
/// delete the old rule to change the outcome, which is the deliberate act it
/// should be. Two rules created in the same instant fall back to the smaller
/// id, so the answer depends only on the rules themselves and never on the
/// order a driver happened to return them in (`max_by` keeps the *last* of
/// equal elements, which made such a tie order-dependent).
///
/// `eligible` says whether a rule's technician may still receive tickets. A
/// rule naming a suspended technician is passed over for the next-best one —
/// routing a ticket to an account that cannot sign in parks it where nobody
/// works it and keeps it out of the unassigned queue, the very outcome manual
/// assignment refuses.
pub fn best_match<'a>(
    rules: &'a [RoutingRule],
    category: Option<&str>,
    school: Option<&str>,
    eligible: impl Fn(&str) -> bool,
) -> Option<&'a RoutingRule> {
    rules
        .iter()
        .filter(|r| r.matches(category, school) && eligible(&r.assignee_console_user_id))
        .max_by(|a, b| {
            a.specificity()
                .cmp(&b.specificity())
                // Prefer the oldest, then the smallest id: "greater" here
                // means created earlier, then lexically smaller.
                .then_with(|| b.created_at.cmp(&a.created_at))
                .then_with(|| b.id.cmp(&a.id))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every technician may receive tickets.
    fn any(_: &str) -> bool {
        true
    }

    fn rule(
        id: &str,
        category: Option<&str>,
        school: Option<&str>,
        assignee: &str,
        minutes_ago: i64,
    ) -> RoutingRule {
        RoutingRule {
            id: id.into(),
            category: category.map(str::to_string),
            school_org_sourced_id: school.map(str::to_string),
            assignee_console_user_id: assignee.into(),
            created_at: Utc::now() - chrono::Duration::minutes(minutes_ago),
        }
    }

    #[test]
    fn the_most_specific_matching_rule_wins() {
        let rules = vec![
            rule("catch-all", None, None, "t-any", 30),
            rule("by-cat", Some("hardware"), None, "t-cat", 20),
            rule("both", Some("hardware"), Some("org-a"), "t-both", 10),
        ];
        let hit = best_match(&rules, Some("hardware"), Some("org-a"), any).unwrap();
        assert_eq!(hit.assignee_console_user_id, "t-both");

        let hit = best_match(&rules, Some("hardware"), Some("org-b"), any).unwrap();
        assert_eq!(
            hit.assignee_console_user_id, "t-cat",
            "school miss falls back"
        );

        let hit = best_match(&rules, Some("network"), None, any).unwrap();
        assert_eq!(hit.assignee_console_user_id, "t-any", "catch-all catches");
    }

    #[test]
    fn category_matching_ignores_case_and_padding() {
        let rules = vec![rule("r", Some("Hardware"), None, "t", 0)];
        assert!(best_match(&rules, Some("  hardware "), None, any).is_some());
        assert!(best_match(&rules, Some("software"), None, any).is_none());
        assert!(
            best_match(&rules, None, None, any).is_none(),
            "a category rule needs a category to match"
        );
    }

    #[test]
    fn a_tie_goes_to_the_oldest_rule() {
        let rules = vec![
            rule("old", Some("hardware"), None, "t-old", 60),
            rule("new", Some("hardware"), None, "t-new", 1),
        ];
        let hit = best_match(&rules, Some("hardware"), None, any).unwrap();
        assert_eq!(
            hit.assignee_console_user_id, "t-old",
            "a new rule cannot silently steal traffic from an existing one"
        );
    }

    #[test]
    fn no_match_routes_nowhere() {
        let rules = vec![rule("r", Some("hardware"), Some("org-a"), "t", 0)];
        assert!(best_match(&rules, Some("hardware"), Some("org-b"), any).is_none());
        assert!(best_match(&[], Some("anything"), None, any).is_none());
    }

    // -----------------------------------------------------------------------
    // TicketRouting (formal/tla/TicketRouting.tla)
    // -----------------------------------------------------------------------

    #[test]
    fn conforms_to_tla_ticket_routing() {
        let spec = chalk_formal::Spec::load("TicketRouting");
        let kinds = [
            ("catch_all", rule("a", None, None, "t", 0)),
            ("category_only", rule("b", Some("hw"), None, "t", 0)),
            ("school_only", rule("c", None, Some("org-a"), "t", 0)),
            ("both", rule("d", Some("hw"), Some("org-a"), "t", 0)),
        ];
        spec.assert_mapping(
            "Specificity",
            kinds.iter(),
            |(k, _)| *k,
            |(_, r)| i64::from(r.specificity()),
        );
        spec.assert_value("CatchAllWord", CATCH_ALL_CATEGORY);
    }

    /// The spec's rule universe, including the same-instant tie between
    /// rules 2 and 3: every listing order gives the same answer, and it is
    /// the most specific, oldest, smallest-id eligible rule.
    #[test]
    fn the_answer_does_not_depend_on_listing_order() {
        let created = Utc::now();
        let at = |age: i64| created + chrono::Duration::minutes(age);
        let mk =
            |id: &str, cat: Option<&str>, school: Option<&str>, tech: &str, age: i64| RoutingRule {
                id: id.into(),
                category: cat.map(str::to_string),
                school_org_sourced_id: school.map(str::to_string),
                assignee_console_user_id: tech.into(),
                created_at: at(age),
            };
        let universe = [
            mk("r1", None, None, "t1", 1),
            mk("r2", Some("hw"), None, "t2", 2),
            mk("r3", Some("hw"), None, "t1", 2),
            mk("r4", Some("hw"), Some("a"), "t2", 3),
        ];
        // Every ordering of rules 1-3 (rule 4 only adds a more specific
        // match for school "a").
        let orders: [[usize; 3]; 6] = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        for active in [vec!["t1", "t2"], vec!["t1"], vec!["t2"], vec![]] {
            let eligible = |t: &str| active.contains(&t);
            let mut answers = std::collections::BTreeSet::new();
            for order in orders {
                let mut rules: Vec<RoutingRule> =
                    order.iter().map(|i| universe[*i].clone()).collect();
                rules.push(universe[3].clone());
                answers
                    .insert(best_match(&rules, Some("hw"), None, eligible).map(|r| r.id.clone()));
            }
            assert_eq!(
                answers.len(),
                1,
                "order-dependent for {active:?}: {answers:?}"
            );
            let expected = match active.as_slice() {
                // r2 and r3 tie on specificity and age; r2 has the smaller id.
                ["t1", "t2"] | ["t2"] => Some("r2".to_string()),
                ["t1"] => Some("r3".to_string()),
                _ => None,
            };
            assert_eq!(answers.into_iter().next().unwrap(), expected, "{active:?}");
        }
    }
}
