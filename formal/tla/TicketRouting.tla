------------------------------ MODULE TicketRouting ------------------------------
(***************************************************************************)
(* Auto-assignment of a new ticket by routing rules.                       *)
(*                                                                         *)
(* Models: crates/model/src/models/routing.rs (best_match: specificity,   *)
(* oldest-wins ties, the eligibility filter), crates/services/src/        *)
(* ticket_service.rs (TicketService::route: rules, then the routable      *)
(* technicians, then best_match; any failure means unassigned) and        *)
(* crates/console/src/routing.rs (the settings page: a rule needs an      *)
(* active technician and a condition, "any" is the catch-all word).        *)
(*                                                                         *)
(* Abstractions: a fixed universe of four rules an admin may add or       *)
(* delete, two technicians who may be suspended and reinstated, and       *)
(* tickets arriving with any category/school combination. rules 2 and 3   *)
(* were created in the same instant, so ties on age happen. A driver may hand  *)
(* the rules back in any order, so best_match is evaluated over every     *)
(* ordering of the present rules.                                          *)
(*                                                                         *)
(* Properties: the routed technician is the one the most specific,        *)
(* oldest, smallest-id eligible rule names; the answer does not depend on *)
(* the order rules are listed in; a ticket is never routed to a suspended *)
(* technician; a newer rule never steals a tie from an older one; no      *)
(* matching eligible rule means unassigned.                                *)
(***************************************************************************)
\* @covers crates/model/src/models/routing.rs
\* @covers crates/services/src/ticket_service.rs
\* @covers crates/console/src/routing.rs
EXTENDS Naturals, FiniteSets, Sequences

\* ---- Conformance definitions: literal, and read by the Rust tests --------
\* One point per named condition.
Specificity == [catch_all |-> 0, category_only |-> 1, school_only |-> 1, both |-> 2]
\* What the settings form accepts in the category box to mean "any category".
CatchAllWord == "any"

CONSTANTS Techs

\* The rule universe: id (its rank in id order), category ("*" = any),
\* school ("*" = any), the technician, and created_at as an age tick
\* (smaller = older).
Rules == {
    [id |-> 1, cat |-> "*",  school |-> "*", tech |-> "t1", age |-> 1],
    [id |-> 2, cat |-> "hw", school |-> "*", tech |-> "t2", age |-> 2],
    [id |-> 3, cat |-> "hw", school |-> "*", tech |-> "t1", age |-> 2],
    [id |-> 4, cat |-> "hw", school |-> "a", tech |-> "t2", age |-> 3]
}
\* A matching value, and absence (which no named condition matches).
Cats    == {"hw", "none"}
Schools == {"a", "none"}

Kind(r) ==
    CASE r.cat = "*" /\ r.school = "*" -> "catch_all"
      [] r.cat # "*" /\ r.school = "*" -> "category_only"
      [] r.cat = "*" /\ r.school # "*" -> "school_only"
      [] OTHER                         -> "both"
Points(r) == Specificity[Kind(r)]

Matches(r, cat, school) ==
    /\ (r.cat = "*" \/ r.cat = cat)
    /\ (r.school = "*" \/ r.school = school)

\* best_match's order: more specific, then older, then smaller id.
Beats(a, b) ==
    \/ Points(a) > Points(b)
    \/ Points(a) = Points(b) /\ a.age < b.age
    \/ Points(a) = Points(b) /\ a.age = b.age /\ a.id < b.id

Candidates(rs, cat, school, ok) == {r \in rs : Matches(r, cat, school) /\ r.tech \in ok}
Best(rs, cat, school, ok) ==
    LET c == Candidates(rs, cat, school, ok) IN
    IF c = {} THEN "none"
    ELSE (CHOOSE r \in c : \A o \in c \ {r} : Beats(r, o)).tech

\* Iterator::max_by over a list: walks it in order and keeps the *last* of
\* equal elements, i.e. the running best is replaced unless it strictly
\* beats the next one. With `Beats` a strict total order (ids are unique)
\* there are no equal elements left, which is what makes the listing order
\* irrelevant; comparing on (specificity, age) alone left a same-instant
\* tie to whichever rule the driver listed last.
LastMax(seq) ==
    LET F[i \in 1..Len(seq)] ==
            IF i = 1 THEN seq[1]
            ELSE IF ~Beats(F[i-1], seq[i]) THEN seq[i] ELSE F[i-1]
    IN F[Len(seq)]
Orderings(S) == {s \in [1..Cardinality(S) -> S] : \A i, j \in 1..Cardinality(S) : i # j => s[i] # s[j]}
ListedBest(seq, cat, school, ok) ==
    LET kept == SelectSeq(seq, LAMBDA r : Matches(r, cat, school) /\ r.tech \in ok)
    IN IF Len(kept) = 0 THEN "none" ELSE LastMax(kept).tech

VARIABLES present, active, routed

vars == <<present, active, routed>>

\* The last routing decision (done = FALSE until the first ticket arrives).
RouteRec == [done : BOOLEAN, cat : Cats, school : Schools, tech : Techs \cup {"none"},
             ok : SUBSET Techs, rules : SUBSET Rules]

TypeOK ==
    /\ present \subseteq Rules
    /\ active \subseteq Techs
    /\ routed \in RouteRec

Init ==
    /\ present = {}
    /\ active = Techs
    /\ routed = [done |-> FALSE, cat |-> "none", school |-> "none", tech |-> "none",
                  ok |-> {}, rules |-> {}]

\* routing.rs create: only an active technician may be named.
AddRule(r) ==
    /\ r \notin present /\ r.tech \in active
    /\ present' = present \cup {r}
    /\ UNCHANGED <<active, routed>>

DeleteRule(r) ==
    /\ r \in present
    /\ present' = present \ {r}
    /\ UNCHANGED <<active, routed>>

Suspend(t)   == t \in active /\ active' = active \ {t} /\ UNCHANGED <<present, routed>>
Reinstate(t) == t \notin active /\ active' = active \cup {t} /\ UNCHANGED <<present, routed>>

\* TicketService::route, over the rules as the driver listed them (one
\* listing here; ListedIsBest covers every other order).
Route(cat, school) ==
    /\ routed' = [done |-> TRUE, cat |-> cat, school |-> school,
                  tech |-> ListedBest(CHOOSE seq \in Orderings(present) : TRUE, cat, school, active),
                  ok |-> active, rules |-> present]
    /\ UNCHANGED <<present, active>>

Next ==
    \/ \E r \in Rules : AddRule(r) \/ DeleteRule(r)
    \/ \E t \in Techs : Suspend(t) \/ Reinstate(t)
    \/ \E c \in Cats, s \in Schools : Route(c, s)

Spec == Init /\ [][Next]_vars

\* ---- Properties -----------------------------------------------------------
\* The last routed ticket went to the best eligible rule of the rules and
\* technicians it saw.
RoutedIsBest ==
    routed.done =>
        routed.tech = Best(routed.rules, routed.cat, routed.school, routed.ok)

\* Whatever order the driver lists the rules in, best_match answers the
\* most specific, oldest, smallest-id eligible match: so the decision is a
\* function of the rules, not of their listing order.
ListedIsBest ==
    \A c \in Cats, s \in Schools, p \in Orderings(present) :
        ListedBest(p, c, s, active) = Best(present, c, s, active)

\* Never to a suspended technician.
RoutedToActive == routed.done /\ routed.tech # "none" => routed.tech \in routed.ok

\* Nothing matching and eligible: unassigned.
NoMatchNoOwner ==
    routed.done /\ Candidates(routed.rules, routed.cat, routed.school, routed.ok) = {}
        => routed.tech = "none"

\* A strictly newer rule of the same specificity never changes the outcome.
NewerRuleNeverStealsTie ==
    \A n \in Rules \ present, c \in Cats, s \in Schools :
        LET cand == Candidates(present, c, s, active) IN
        (/\ cand # {}
         /\ \A r \in present : n.age > r.age
         /\ \A r \in cand : Points(r) >= Points(n))
          => Best(present \cup {n}, c, s, active) = Best(present, c, s, active)
=============================================================================
