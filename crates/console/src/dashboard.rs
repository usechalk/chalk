//! The fleet dashboard (GP-5): every saved report as a widget, the live
//! operational numbers above them, a tokened read-only share link, and the
//! same content as an email digest.
//!
//! Deliberately server-rendered: bars are widths computed here and drawn by
//! CSS, so the page needs no chart library and the share view carries no
//! scripts at all. The share renders **counts only** — bucket labels and
//! numbers, never device rows or student names — which is what makes handing
//! the URL to a superintendent safe by construction.

use std::sync::Arc;

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::response::{Html, IntoResponse, Redirect, Response};
use chalk_core::models::asset::AssetFilter;
use chrono::Utc;

use crate::AppState;

pub const DASHBOARD_PATH: &str = "/devices/dashboard";
pub const SHARE_PREFIX: &str = "/share/dashboard/";

/// The "warranty ends soon" window, in days from today.
pub const WARRANTY_SOON_DAYS: i64 = 90;

pub struct StatCard {
    pub label: &'static str,
    pub value: i64,
    /// Console-only drill-down; stripped on the share view.
    pub href: &'static str,
    pub alarm: bool,
}

pub struct WidgetRow {
    pub label: String,
    pub count: i64,
    /// 0–100, of the widget's largest bucket — the bar width.
    pub pct: i64,
}

pub struct Widget {
    pub name: String,
    pub total: i64,
    pub rows: Vec<WidgetRow>,
}

pub struct DashboardData {
    pub stats: Vec<StatCard>,
    pub widgets: Vec<Widget>,
}

/// Gather everything the dashboard shows. The session view passes the
/// caller's principal so scoped technicians see their schools' numbers; the
/// share and the digest pass `None` and speak for the district.
pub async fn collect(
    state: &Arc<AppState>,
    principal: Option<&crate::authz::Principal>,
) -> DashboardData {
    let scope_filter = |f: AssetFilter| match principal {
        Some(p) => p.scope_asset_filter(f),
        None => f,
    };
    let mut stats = Vec::new();
    if let Some(assets) = &state.assets {
        let total = assets
            .count_assets(&scope_filter(AssetFilter::default()))
            .await
            .unwrap_or(0);
        stats.push(StatCard {
            label: "Devices",
            value: total,
            href: "/devices",
            alarm: false,
        });
        let unassigned = assets
            .count_assets(&scope_filter(AssetFilter {
                assigned: Some(false),
                ..Default::default()
            }))
            .await
            .unwrap_or(0);
        stats.push(StatCard {
            label: "Unassigned",
            value: unassigned,
            href: "/devices?assigned=unassigned",
            alarm: false,
        });
        // Ends within the window, not "ended at any point before its end":
        // `warranty_before` is an upper bound, and alone it counted every
        // warranty that lapsed years ago, so any fleet with an old device
        // showed this card in alarm forever. Same subtraction as the
        // reports page's bands.
        let today = Utc::now().date_naive();
        let warranty_before = |day| {
            scope_filter(AssetFilter {
                warranty_before: Some(day),
                ..Default::default()
            })
        };
        let by_window_end = assets
            .count_assets(&warranty_before(
                today + chrono::Duration::days(WARRANTY_SOON_DAYS),
            ))
            .await
            .unwrap_or(0);
        let already_ended = assets
            .count_assets(&warranty_before(today))
            .await
            .unwrap_or(0);
        let expiring = (by_window_end - already_ended).max(0);
        stats.push(StatCard {
            label: "Warranty ends within 90 days",
            value: expiring,
            href: "/devices/reports",
            alarm: expiring > 0,
        });
    }
    if let Some(custody) = &state.custody {
        let mut open = custody.list_open_custody().await.unwrap_or_default();
        // The loans count is a count of devices, so it obeys the same site
        // boundary as the device counts above it.
        if let (Some(p), Some(assets)) = (principal, &state.assets) {
            if p.scope.schools().is_some() {
                let mut inside = Vec::with_capacity(open.len());
                for loan in open {
                    if matches!(
                        assets.get_asset(&loan.asset_id).await,
                        Ok(Some(a)) if p.permits_school(a.school_org_sourced_id.as_deref())
                    ) {
                        inside.push(loan);
                    }
                }
                open = inside;
            }
        }
        let now = Utc::now();
        let overdue = open.iter().filter(|c| c.is_overdue(now)).count() as i64;
        stats.push(StatCard {
            label: "Devices out",
            value: open.len() as i64,
            href: "/devices/circulation",
            alarm: false,
        });
        stats.push(StatCard {
            label: "Overdue",
            value: overdue,
            href: "/devices/circulation",
            alarm: overdue > 0,
        });
    }
    if let Some(items) = &state.items {
        let mut low = 0i64;
        for item in items.list_all_items().await.unwrap_or_default() {
            let issued = items.issued_quantity(&item.id).await.unwrap_or(0);
            let consumed = items.repair_consumed_quantity(&item.id).await.unwrap_or(0);
            if item.is_low(item.available(issued, consumed)) {
                low += 1;
            }
        }
        stats.push(StatCard {
            label: "Items low on stock",
            value: low,
            href: "/items",
            alarm: low > 0,
        });
    }

    let mut widgets = Vec::new();
    if let Some(reports) = &state.asset_reports {
        for report in reports.list_asset_reports().await.unwrap_or_default() {
            let q: crate::devices::DevicesQuery =
                serde_urlencoded::from_str(&report.query).unwrap_or_default();
            let filter = scope_filter(q.to_asset_filter());
            let buckets = reports
                .count_assets_by_dimension(&filter, report.group_by)
                .await
                .unwrap_or_default();
            let max = buckets.iter().map(|b| b.count).max().unwrap_or(0).max(1);
            let total = buckets.iter().map(|b| b.count).sum();
            let mut rows = Vec::with_capacity(buckets.len());
            for b in &buckets {
                rows.push(WidgetRow {
                    // The report page's own labels (school names, not ids),
                    // so a widget reads the same as the report it shows.
                    label: crate::report_builder::bucket_label(
                        state,
                        report.group_by,
                        &b.group_value,
                    )
                    .await,
                    count: b.count,
                    pct: b.count * 100 / max,
                });
            }
            widgets.push(Widget {
                name: report.name.clone(),
                total,
                rows,
            });
        }
    }
    DashboardData { stats, widgets }
}

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "devices/dashboard.html")]
pub struct DashboardTemplate {
    pub nav: crate::nav::Nav,
    pub stats: Vec<StatCard>,
    pub widgets: Vec<Widget>,
    /// False on the tokened share: no nav links, no manage forms.
    pub console: bool,
    pub shares: Vec<String>,
    /// The "Create a share link" form: [`may_manage_shares`] only.
    pub can_share: bool,
    /// The "Email the digest now" form: reports.build, as its route requires.
    pub can_email: bool,
    pub public_base: String,
    pub csrf_token: String,
    /// The outcome of the action that redirected here, if any.
    pub notice: Option<Notice>,
}

/// `?notice=` after "Email the digest now": it was handed to the mailer.
pub const DIGEST_SENT: &str = "digest_sent";
/// `?notice=` after "Email the digest now": nothing was sent.
pub const DIGEST_FAILED: &str = "digest_failed";

/// A one-line outcome shown above the dashboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Notice {
    /// The alert modifier: `success` or `danger`.
    pub kind: &'static str,
    pub message: &'static str,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default)]
pub struct DashboardNoticeQuery {
    pub notice: String,
}

impl DashboardNoticeQuery {
    /// Closed set of codes, never reflected text: a crafted link must not be
    /// able to put words of its choosing on the page. The codes are the ones
    /// [`email_now`] redirects with, so the button's outcome is always said —
    /// it used to redirect with a notice the page never rendered, so a
    /// failed send looked exactly like a sent one.
    pub fn notice(&self) -> Option<Notice> {
        match self.notice.as_str() {
            DIGEST_SENT => Some(Notice {
                kind: "success",
                message: "The digest was sent to the alerts address.",
            }),
            DIGEST_FAILED => Some(Notice {
                kind: "danger",
                message: "The digest was not sent. It needs an alerts address and a mail \
                          server configured; the server log says which is missing or what \
                          the mail server answered.",
            }),
            _ => None,
        }
    }
}

/// Whether this principal may see, mint and revoke share links.
///
/// A share speaks for the whole district (it renders with no principal), so
/// handing out its token is only for a principal who could see the whole
/// district anyway: report-building permission AND no site boundary. Before
/// this, the manage list printed every live token to anyone who could open
/// the dashboard — a building technician with only `reports.view` could open
/// a token and read district-wide numbers, and one with `reports.build`
/// could mint a district-wide link of their own.
pub(crate) fn may_manage_shares(principal: &crate::authz::Principal) -> bool {
    principal.allows(chalk_core::models::permission::Permission::ReportsBuild)
        && principal.scope.schools().is_none()
}

/// `GET /devices/dashboard`
pub async fn dashboard_page(
    State(state): State<Arc<AppState>>,
    Query(notice): Query<DashboardNoticeQuery>,
    axum::Extension(csrf): axum::Extension<crate::csrf::CsrfToken>,
    axum::Extension(principal): axum::Extension<crate::authz::Principal>,
) -> Response {
    let data = collect(&state, Some(&principal)).await;
    let shares = match &state.dashboard_shares {
        Some(s) if may_manage_shares(&principal) => {
            s.list_dashboard_shares().await.unwrap_or_default()
        }
        _ => Vec::new(),
    };
    DashboardTemplate {
        nav: crate::nav::Nav::new(&state.config, "devices"),
        stats: data.stats,
        widgets: data.widgets,
        console: true,
        shares,
        can_share: state.dashboard_shares.is_some() && may_manage_shares(&principal),
        can_email: principal.allows(chalk_core::models::permission::Permission::ReportsBuild),
        public_base: state.config.chalk.public_url.clone().unwrap_or_default(),
        csrf_token: csrf.0,
        notice: notice.notice(),
    }
    .into_response()
}

/// `POST /devices/dashboard/share` — mint a link.
pub async fn create_share(
    State(state): State<Arc<AppState>>,
    axum::Extension(principal): axum::Extension<crate::authz::Principal>,
) -> Response {
    let Some(shares) = state.dashboard_shares.clone() else {
        return Redirect::to(DASHBOARD_PATH).into_response();
    };
    if !may_manage_shares(&principal) {
        return Redirect::to(DASHBOARD_PATH).into_response();
    }
    let token = crate::csrf::generate_csrf_token();
    if let Err(e) = shares.create_dashboard_share(&token).await {
        tracing::error!("create_dashboard_share failed: {e}");
    }
    Redirect::to(DASHBOARD_PATH).into_response()
}

/// `POST /devices/dashboard/share/{token}/revoke`
pub async fn revoke_share(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
    axum::Extension(principal): axum::Extension<crate::authz::Principal>,
) -> Response {
    if let (Some(shares), true) = (
        state.dashboard_shares.clone(),
        may_manage_shares(&principal),
    ) {
        if let Err(e) = shares.revoke_dashboard_share(&token).await {
            // A revoke that silently fails leaves a link live that the
            // operator believes is dead.
            tracing::error!("could not revoke a dashboard share: {e}");
        }
    }
    Redirect::to(DASHBOARD_PATH).into_response()
}

/// `GET /share/dashboard/{token}` — the read-only view, no session.
pub async fn shared_dashboard(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
) -> Response {
    let Some(shares) = state.dashboard_shares.clone() else {
        return not_found();
    };
    match shares.dashboard_share_exists(&token).await {
        Ok(true) => {}
        _ => return not_found(),
    }
    let data = collect(&state, None).await;
    SharedDashboardTemplate {
        stats: data.stats,
        widgets: data.widgets,
    }
    .into_response()
}

/// The tokened view: a standalone document with no console chrome at all.
#[derive(Template, askama_web::WebTemplate)]
#[template(path = "devices/dashboard_shared.html")]
pub struct SharedDashboardTemplate {
    pub stats: Vec<StatCard>,
    pub widgets: Vec<Widget>,
}

/// The same numbers as plain text, for the scheduled digest email.
pub fn digest_text(data: &DashboardData) -> String {
    let mut out = String::from("Chalk fleet digest\n\n");
    for s in &data.stats {
        out.push_str(&format!("{}: {}\n", s.label, s.value));
    }
    for w in &data.widgets {
        out.push_str(&format!("\n{} ({} devices)\n", w.name, w.total));
        for r in &w.rows {
            out.push_str(&format!("  {}: {}\n", r.label, r.count));
        }
    }
    out
}

/// Send the digest to `[chalk] alerts_email`, when both it and a mailer are
/// configured. `chalk serve` calls this once a day when
/// `[chalk] daily_digest = true`; it is also the "email it now" button.
pub async fn send_digest(state: &Arc<AppState>) -> bool {
    let (Some(mailer), Some(to)) = (
        state.mailer.clone(),
        state.config.chalk.alerts_email.clone(),
    ) else {
        // Said in the log because the page's "not sent" notice points here.
        tracing::warn!(
            "fleet digest not sent: {}",
            match (
                state.mailer.is_some(),
                state.config.chalk.alerts_email.is_some()
            ) {
                (false, false) => "no mail server and no [chalk] alerts_email configured",
                (false, true) => "no mail server configured",
                _ => "no [chalk] alerts_email configured",
            }
        );
        return false;
    };
    let data = collect(state, None).await;
    match mailer
        .send_email(&chalk_core::mail::EmailMessage::new(
            &to,
            "Chalk fleet digest",
            digest_text(&data),
        ))
        .await
    {
        Ok(()) => true,
        Err(e) => {
            tracing::error!("fleet digest not sent: {e}");
            false
        }
    }
}

/// `POST /devices/dashboard/email` — the send-now button.
pub async fn email_now(State(state): State<Arc<AppState>>) -> Response {
    let sent = send_digest(&state).await;
    let notice = if sent { DIGEST_SENT } else { DIGEST_FAILED };
    Redirect::to(&format!("{DASHBOARD_PATH}?notice={notice}")).into_response()
}

fn not_found() -> Response {
    (
        axum::http::StatusCode::NOT_FOUND,
        Html("<h1>No such dashboard.</h1>".to_string()),
    )
        .into_response()
}

#[cfg(test)]
mod tests;
