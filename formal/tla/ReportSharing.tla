------------------------------ MODULE ReportSharing ------------------------------
(***************************************************************************)
(* Saved reports, the fleet dashboard, its tokened share links, and the   *)
(* daily digest.                                                           *)
(*                                                                         *)
(* Models: crates/model/src/models/report.rs (ReportDimension: the closed  *)
(* set of GROUP BY columns), crates/model/src/models/saved_view.rs (a      *)
(* saved query is an opaque string replayed through its page's own parser *)
(* under the viewer's own boundary), crates/console/src/report_builder.rs *)
(* (save, delete, run and export a report; saved_query), crates/console/  *)
(* src/reports.rs (the fixed reports: runway bands, by-school table),     *)
(* crates/console/src/dashboard.rs (collect, may_manage_shares, mint,     *)
(* revoke, the tokened view, digest_text / send_digest).                  *)
(*                                                                         *)
(* A share renders with no principal: it speaks for the district, shows   *)
(* bucket labels and counts only, and is minted, listed and revoked only  *)
(* by a principal who could see the whole district anyway (reports.build  *)
(* and no site boundary). Every other surface runs its filter through the *)
(* viewer's boundary, so a building technician's dashboard, report and    *)
(* export count their buildings. The digest is the share's numbers, sent  *)
(* to the configured alerts address only.                                  *)
(*                                                                         *)
(* Concurrency: two builders save and delete reports while dashboards    *)
(* render; a revoke races an anonymous open (the open checks the token,   *)
(* then renders); tokens are 256-bit random, so one is never minted twice.*)
(*                                                                         *)
(* Abstractions: three devices over two schools and the unassigned pool;  *)
(* reports group by school or status and filter by school or nothing      *)
(* (the stored filter is the inventory's canonical query string); a      *)
(* warranty date is its offset in days from today.                        *)
(*                                                                         *)
(* History: the dashboard's "Warranty ends within 90 days" card counted   *)
(* every device whose warranty ended before today + 90, so warranties     *)
(* that lapsed years ago kept it in alarm forever (WarrantyCardIsUpcoming);*)
(* each runway band linked only its upper edge, so "within 24 months: 30" *)
(* opened 80 devices and "no expiry recorded" opened the whole fleet      *)
(* (BandLinksOpenWhatTheyCount: the links now carry aue_from / aue=unknown);*)
(* the by-school table's "No school" row linked an empty `school`, which   *)
(* filters nothing, so it and its status cells opened the whole inventory  *)
(* (SchoolRowsOpenWhatTheyCount: they now carry no_school=true);           *)
(* the share form rendered for principals it would not mint for.          *)
(***************************************************************************)
\* @covers crates/model/src/models/report.rs
\* @covers crates/model/src/models/saved_view.rs
\* @covers crates/console/src/report_builder.rs
\* @covers crates/console/src/reports.rs
\* @covers crates/console/src/dashboard.rs
EXTENDS Integers, FiniteSets, Sequences

\* ---- Conformance definitions: literal, and read by the Rust tests --------
\* ReportDimension::ALL and the whitelisted column each groups on.
Dimensions       == {"school", "status", "asset_type", "source", "match_state"}
DimensionColumns == [school |-> "school_org_sourced_id", status |-> "status",
                     asset_type |-> "asset_type", source |-> "source",
                     match_state |-> "match_state"]
\* report_builder::REPORT_FILTER_KEYS: the inventory filters a report form
\* sets, each one of the inventory's own query keys.
ReportFilterKeys == {"status", "school", "source", "q"}
\* may_manage_shares, by permission and boundary.
MayManageShares  == [build_district |-> TRUE, build_site |-> FALSE,
                     view_district |-> FALSE, view_site |-> FALSE]
\* dashboard::WARRANTY_SOON_DAYS.
WarrantySoonDays == 90
\* reports::BAND_MONTHS: the runway boundaries, in months from today. A
\* band counts cumulative(i) - cumulative(i-1); its link is the range
\* [boundary(i-1), boundary(i)) (aue_from, aue_before).
BandMonths == <<0, 12, 24, 36>>
\* SavedView's wire shape: the query string travels as-is beside its name.
SavedViewJsonKeys == {"id", "name", "queryString", "createdAt"}
\* reports::school_key: the inventory query key a by-school row (and each of
\* its status cells) links with -- a school by its id, the devices with no
\* school by their own key.
SchoolRowKey == [school |-> "school", none |-> "no_school"]

CONSTANTS ReportIds, Tokens

Devices  == {"d1", "d2", "d3"}
School   == [d1 |-> "A", d2 |-> "B", d3 |-> "none"]
Status   == [d1 |-> "active", d2 |-> "repair", d3 |-> "repair"]
Warranty == [d1 |-> -400, d2 |-> 30, d3 |-> 120]
\* AUE in months from today; d3 has none recorded.
AueMonths == [d1 |-> -6, d2 |-> 18]
Dated == DOMAIN AueMonths
SchoolName == [A |-> "Alpha High", B |-> "Beta Middle", none |-> "No school"]
\* The dimensions and filters the model's reports use.
ModelDims    == {"school", "status"}
Filters      == {"any", "A"}
\* Principals, named by the MayManageShares key they fall under.
Kind  == [district |-> "build_district", builder |-> "build_site",
          viewer |-> "view_site", auditor |-> "view_district"]
Scope == [district |-> {"A", "B", "none"}, builder |-> {"A"},
          viewer |-> {"A"}, auditor |-> {"A", "B", "none"}]
Principals == DOMAIN Kind
District == "share"   \* the share and the digest: no principal at all
CanBuild(p) == Kind[p] \in {"build_district", "build_site"}
Manages(p)  == MayManageShares[Kind[p]]

\* scope_asset_filter: the share and the digest are unbounded.
Visible(who) == IF who = District THEN Devices
                ELSE {d \in Devices : School[d] \in Scope[who]}

Label(dim, d) == IF dim = "school" THEN SchoolName[School[d]] ELSE Status[d]
Labels == {SchoolName[s] : s \in DOMAIN SchoolName} \cup {"active", "repair"}

\* count_assets_by_dimension over the report's filter and the boundary.
Matching(r, who) == {d \in Visible(who) : r.filter = "any" \/ School[d] = r.filter}
Widget(r, who) ==
    [name |-> r.id,
     rows |-> {[label |-> l, count |-> Cardinality({d \in Matching(r, who) : Label(r.dim, d) = l})]
               : l \in {Label(r.dim, d) : d \in Matching(r, who)}}]
\* The dashboard's warranty card: ends on or after today, before the window
\* closes -- as the code computes it, by subtracting two counts.
Before(who, day) == Cardinality({d \in Visible(who) : Warranty[d] < day})
WarrantyCard(who) == Before(who, WarrantySoonDays) - Before(who, 0)

VARIABLES
    reports,    \* saved reports: [id, dim, filter]
    tokens,     \* live share tokens
    minted,     \* token -> who minted it ("" for never)
    revoked,    \* tokens revoked (never live again)
    opening,    \* an anonymous open in flight: [pc, token]
    shared,     \* how many share pages have rendered (capped at 1: seen one)
    sent,       \* where digests have gone
    breach      \* ghost: an open of an already-revoked token passed its check

vars == <<reports, tokens, minted, revoked, opening, shared, sent, breach>>

Render(who) ==
    [devices |-> Cardinality(Visible(who)),
     warranty |-> WarrantyCard(who),
     widgets |-> {Widget(r, who) : r \in reports}]

Reports == [id: ReportIds, dim: ModelDims, filter: Filters]

TypeOK ==
    /\ reports \subseteq Reports
    /\ tokens \subseteq Tokens /\ revoked \subseteq Tokens
    /\ minted \in [Tokens -> Principals \cup {""}]
    /\ opening \in [pc: {"idle", "checked", "not_found"}, token: Tokens]
    /\ shared \in 0..1
    /\ sent \subseteq {"alerts", "viewer"}
    /\ breach \in BOOLEAN

Init ==
    /\ reports = {} /\ tokens = {} /\ revoked = {}
    /\ minted = [t \in Tokens |-> ""]
    /\ opening = [pc |-> "idle", token |-> CHOOSE t \in Tokens : TRUE]
    /\ shared = 0 /\ sent = {} /\ breach = FALSE

\* POST /devices/reports/custom (reports.build): save the canonical filter.
Save(p, id, dim, f) ==
    /\ CanBuild(p)
    /\ ~\E r \in reports : r.id = id
    /\ reports' = reports \cup {[id |-> id, dim |-> dim, filter |-> f]}
    /\ UNCHANGED <<tokens, minted, revoked, opening, shared, sent, breach>>

\* POST /devices/reports/custom/{id}/delete (reports.build).
Delete(p, id) ==
    /\ CanBuild(p)
    /\ reports' = {r \in reports : r.id # id}
    /\ UNCHANGED <<tokens, minted, revoked, opening, shared, sent, breach>>

\* POST /devices/dashboard/share (reports.build at the route): mints only for
\* a share manager; anyone else is sent back with nothing minted.
Mint(p, t) ==
    /\ CanBuild(p)
    /\ minted[t] = ""
    /\ IF Manages(p)
         THEN /\ tokens' = tokens \cup {t} /\ minted' = [minted EXCEPT ![t] = p]
         ELSE UNCHANGED <<tokens, minted>>
    /\ UNCHANGED <<reports, revoked, opening, shared, sent, breach>>

\* POST /devices/dashboard/share/{token}/revoke: the row is deleted.
Revoke(p, t) ==
    /\ CanBuild(p) /\ Manages(p) /\ t \in tokens
    /\ tokens' = tokens \ {t} /\ revoked' = revoked \cup {t}
    /\ UNCHANGED <<reports, minted, opening, shared, sent, breach>>

\* GET /share/dashboard/{token}: dashboard_share_exists, then render.
OpenCheck(t) ==
    /\ opening.pc \in {"idle", "not_found"}
    /\ opening' = [pc |-> IF t \in tokens THEN "checked" ELSE "not_found", token |-> t]
    /\ breach' = (breach \/ (t \in revoked /\ opening'.pc = "checked"))
    /\ UNCHANGED <<reports, tokens, minted, revoked, shared, sent>>

OpenRender ==
    /\ opening.pc = "checked"
    /\ shared' = 1   \* it shows Render(District): see ShareShowsCountsOnly
    /\ opening' = [opening EXCEPT !.pc = "idle"]
    /\ UNCHANGED <<reports, tokens, minted, revoked, sent, breach>>

\* send_digest: Render(District) as text, to [chalk] alerts_email -- never to
\* whoever pressed the button.
SendDigest ==
    /\ sent' = sent \cup {"alerts"}
    /\ UNCHANGED <<reports, tokens, minted, revoked, opening, shared, breach>>

Next ==
    \/ \E p \in Principals, id \in ReportIds, dim \in ModelDims, f \in Filters : Save(p, id, dim, f)
    \/ \E p \in Principals, id \in ReportIds : Delete(p, id)
    \/ \E p \in Principals, t \in Tokens : Mint(p, t) \/ Revoke(p, t)
    \/ \E t \in Tokens : OpenCheck(t)
    \/ OpenRender
    \/ SendDigest

Spec == Init /\ [][Next]_vars

\* ---- Properties ------------------------------------------------------------

\* Every live link was minted by a principal who could see the district.
OnlyDistrictPrincipalsMint == \A t \in tokens : minted[t] # "" /\ Manages(minted[t])

\* The manage list (dashboard_page) shows tokens to share managers only.
Listed(p) == IF Manages(p) THEN tokens ELSE {}
TokensListedOnlyToManagers == \A p \in Principals : Listed(p) # {} => Manages(p)

\* Revocation kills the link: a revoked token is never live again, and no
\* open that checks after the revoke lands gets past the check. (An open
\* that passed its check just before still renders: it is linearised there.)
RevokedLinksAreDead == revoked \cap tokens = {} /\ ~breach

\* The share and the digest (both Render(District)) carry bucket labels and
\* counts, never a device; the digest goes to the alerts address only.
CountsOnly(v) ==
    \A w \in v.widgets : \A row \in w.rows : row.label \in Labels /\ row.label \notin Devices
ShareShowsCountsOnly ==
    /\ CountsOnly(Render(District))
    /\ sent \subseteq {"alerts"}

\* A scoped principal's numbers are their schools' numbers: no bucket names a
\* school outside the boundary, and every count is a count of devices they
\* may see. The district's (and the share's) cover everything.
CountsStayInScope ==
    \A who \in Principals \cup {District} :
        LET v == Render(who) IN
        /\ v.devices = Cardinality(Visible(who))
        /\ \A w \in v.widgets : \A row \in w.rows :
              /\ row.count <= Cardinality(Visible(who))
              /\ \A s \in DOMAIN SchoolName :
                    (row.label = SchoolName[s] /\ who # District) => s \in Scope[who]

\* Each widget's buckets are disjoint and add up to the report's devices.
WidgetsAddUp ==
    \A who \in Principals \cup {District}, r \in reports :
        LET rows == Widget(r, who).rows
            RECURSIVE Sum(_)
            Sum(S) == IF S = {} THEN 0 ELSE LET x == CHOOSE x \in S : TRUE IN x.count + Sum(S \ {x})
        IN Sum(rows) = Cardinality(Matching(r, who))

\* ---- The reports page's runway --------------------------------------------
Cum(who, i) == Cardinality({d \in Dated \cap Visible(who) : AueMonths[d] < BandMonths[i]})
BandCount(who, i) == Cum(who, i) - (IF i = 1 THEN 0 ELSE Cum(who, i - 1))
\* What a band's link opens: the inventory's own range filter.
Opened(who, i) == {d \in Dated \cap Visible(who) :
                     /\ AueMonths[d] < BandMonths[i]
                     /\ (i = 1 \/ AueMonths[d] >= BandMonths[i - 1])}

\* Every band's link opens exactly the devices its count covers, and the
\* "no expiry recorded" link (aue=unknown) exactly the undated ones.
BandLinksOpenWhatTheyCount ==
    \A who \in Principals \cup {District} :
        /\ \A i \in 1..Len(BandMonths) : Cardinality(Opened(who, i)) = BandCount(who, i)
        /\ Cardinality(Visible(who) \ Dated) =
               Cardinality(Visible(who)) - Cardinality(Dated \cap Visible(who))

\* ---- The reports page's by-school table ----------------------------------
\* A row per school the viewer's devices sit at, a cell per status.
TableSchools(who) == {School[d] : d \in Visible(who)}
RowCount(who, s, st) ==
    Cardinality({d \in Visible(who) : School[d] = s /\ (st = "any" \/ Status[d] = st)})
\* The query pair a row links with.
RowLink(s) == IF s = "none" THEN <<SchoolRowKey.none, "true">> ELSE <<SchoolRowKey.school, s>>
\* What the inventory opens for one pair (devices.rs to_asset_filter):
\* `school=<id>` that school, `no_school=true` the devices with none, and
\* anything else -- an empty `school` among it -- no constraint at all.
Opens(who, link) ==
    CASE link[1] = "school" /\ link[2] # "" -> {d \in Visible(who) : School[d] = link[2]}
      [] link[1] = "no_school"            -> {d \in Visible(who) : School[d] = "none"}
      [] OTHER                            -> Visible(who)

\* Every by-school row, and every status cell in it, opens exactly the
\* devices it counted -- the "No school" row included.
SchoolRowsOpenWhatTheyCount ==
    \A who \in Principals \cup {District} : \A s \in TableSchools(who) :
        \A st \in {"any", "active", "repair"} :
            Cardinality({d \in Opens(who, RowLink(s)) : st = "any" \/ Status[d] = st})
                = RowCount(who, s, st)

\* The warranty card counts warranties that end within the window, not ones
\* that already ended.
WarrantyCardIsUpcoming ==
    \A who \in Principals \cup {District} :
        WarrantyCard(who) =
            Cardinality({d \in Visible(who) : 0 <= Warranty[d] /\ Warranty[d] < WarrantySoonDays})
=============================================================================
