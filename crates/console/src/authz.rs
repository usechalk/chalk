//! Route-level authorization (GP-2): the one table that says what each route
//! demands, consulted by the auth middleware before any handler runs.
//!
//! # Why a central table and not per-handler checks
//!
//! A check inside a handler is a check someone forgets on the next handler.
//! Here every route's requirement is declared in one match, the middleware
//! enforces it uniformly, and two guards keep the table honest:
//! `scripts/route-permission-lint.sh` fails the build when a route in
//! `lib.rs` has no entry here, and the tests below drive the real router to
//! prove the declarations mean what they say. An unmapped **mutating** route
//! fails closed at runtime as the last line of defense.
//!
//! GET routes with no entry are allowed (reads were never gated per-surface
//! before GP-2, and row-level site scoping still filters what they show),
//! but the lint forces a declaration anyway so the omission is a decision,
//! not an accident.

use axum::http::Method;
use chalk_core::models::console_user::Actor;
use chalk_core::models::permission::Permission;
use chalk_core::models::site_scope::SiteScope;
use std::collections::HashSet;

/// Methods that never change state. Every other method is mutating: the
/// route gate refuses it on an undeclared route, and the CSRF middleware
/// demands a token for it. One list for both, so they cannot disagree about
/// what a "write" is (the CSRF check used to cover only POST/PUT/DELETE).
pub const SAFE_METHODS: [Method; 3] = [Method::GET, Method::HEAD, Method::OPTIONS];

/// A method that changes state: anything not in [`SAFE_METHODS`].
pub fn is_mutating(method: &Method) -> bool {
    !SAFE_METHODS.contains(method)
}

/// What a route demands of the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAuthz {
    /// No session at all (login, the staff portal, tokened public forms).
    /// The middleware never consults the table for these — `is_public_path`
    /// runs first — but declaring them keeps the lint's ledger complete.
    Public,
    /// Any authenticated principal: their own account, their own exit.
    SelfService,
    /// Requires the permission; the route only reads.
    Read(Permission),
    /// Requires the permission; the route mutates.
    Write(Permission),
}

/// The requirement for one `(method, matched route template)` pair.
///
/// Templates are axum's (`/devices/{id}/checkout`), taken from `MatchedPath`
/// so this never re-implements routing. `None` means "not declared" — which
/// the middleware refuses for mutating methods.
pub fn route_authz(method: &Method, matched: &str) -> Option<RouteAuthz> {
    use Permission as P;
    use RouteAuthz::{Public, Read, SelfService, Write};
    let get = *method == Method::GET || *method == Method::HEAD;
    Some(match matched {
        // -- No session: auth flows, the staff help portal, tokened public
        // surfaces, unauthenticated plumbing. `is_public_path` handles these
        // before the table is consulted.
        "/health"
        | "/static/js/instrument.js"
        | "/static/htmx-2.0.4.min.js"
        | "/static/bricolage-grotesque.woff2"
        | "/login"
        | "/login/totp"
        | "/login/sso"
        | "/login/sso/callback"
        | "/login/verify"
        | "/set-password"
        | "/help/signin"
        | "/help/verify"
        | "/help/signout"
        | "/help"
        | "/help/new"
        | "/help/kb"
        | "/help/kb/{id}"
        | "/help/{id}"
        | "/help/{id}/reply"
        | "/inbound/email"
        | "/csat/{token}/{score}"
        | "/attest/{token}" => Public,

        // -- Any signed-in principal.
        "/"
        | "/logout"
        | "/account/security"
        | "/account/security/totp/start"
        | "/account/security/totp/confirm"
        | "/account/security/totp/disable" => SelfService,

        // -- Devices: looking.
        "/devices"
        | "/devices/export.csv"
        | "/devices/unmatched"
        | "/devices/history"
        | "/devices/scan"
        | "/devices/labels"
        | "/devices/labels/{id}"
        | "/devices/{id}" => Read(P::AssetsView),
        // The audit walk mutates nothing server-side — its state rides in the
        // form — so its POST demands only the view permission.
        "/devices/audit" if get => Read(P::AssetsView),
        "/devices/audit" => Write(P::AssetsView),

        // -- Devices: changing local records. Form GETs carry the write
        // permission too: an edit form a caller can never submit is not a
        // read, it is a dead end.
        "/devices/new" | "/devices/{id}/edit" | "/devices/import" | "/devices/{id}/resolve" => {
            if get {
                Read(P::AssetsEdit)
            } else {
                Write(P::AssetsEdit)
            }
        }
        "/devices/{id}/ignore" | "/devices/unmatched/bulk-ignore" => Write(P::AssetsEdit),
        "/share/dashboard/{token}" => Public,
        "/devices/dashboard" => Read(P::ReportsView),
        "/devices/dashboard/share"
        | "/devices/dashboard/share/{token}/revoke"
        | "/devices/dashboard/email" => Write(P::ReportsBuild),
        "/devices/purchase-orders" => {
            if get {
                Read(P::AssetsEdit)
            } else {
                Write(P::AssetsEdit)
            }
        }
        "/devices/purchase-orders/{id}/delete" => Write(P::AssetsEdit),
        "/settings/funding-sources" => {
            if get {
                Read(P::SettingsView)
            } else {
                Write(P::AssetsEdit)
            }
        }
        "/settings/funding-sources/{id}/delete" => Write(P::AssetsEdit),
        "/devices/{id}/lost" | "/devices/{id}/found" => Write(P::AssetsEdit),

        // -- Devices: connectors, sync, and the change-set pipeline out to
        // remote consoles.
        "/devices/connect" | "/devices/sync" => {
            if get {
                Read(P::AssetsSync)
            } else {
                Write(P::AssetsSync)
            }
        }
        "/devices/connect/test"
        | "/devices/changes"
        | "/devices/changes/{id}/exclude"
        | "/devices/changes/{id}/commit"
        | "/devices/changes/{id}/discard" => Write(P::AssetsSync),
        "/devices/sync/status" | "/devices/changes/{id}" => Read(P::AssetsSync),

        // -- Circulation and attestation.
        "/devices/circulation" => Read(P::CustodyView),
        "/devices/{id}/checkout" | "/devices/{id}/checkin" => Write(P::CustodyManage),
        "/devices/attestations" => Read(P::CustodyView),
        "/devices/attestations/start" | "/devices/attestations/resend" => Write(P::CustodyManage),

        // -- Money and repairs.
        "/devices/{id}/repairs" | "/devices/{id}/repairs/close" | "/devices/{id}/repairs/parts" => {
            Write(P::RepairsManage)
        }
        "/devices/{id}/charges" => Write(P::FeesAssess),
        "/charges/{id}/waive" | "/charges/{id}/settle" => Write(P::FeesWaive),

        // -- Quantity items.
        "/items" if get => Read(P::ItemsView),
        "/items" => Write(P::ItemsManage),
        "/items/{id}" => Read(P::ItemsView),
        "/items/{id}/issue"
        | "/items/{id}/adjust"
        | "/items/{id}/delete"
        | "/items/{id}/holdings/{holding_id}/return" => Write(P::ItemsManage),

        // -- Reports.
        "/devices/reports"
        | "/devices/reports/custom/{id}"
        | "/devices/reports/custom/{id}/export.csv" => Read(P::ReportsView),
        "/devices/reports/custom" if get => Read(P::ReportsView),
        "/devices/reports/custom" => Write(P::ReportsBuild),
        "/devices/reports/custom/{id}/delete" => Write(P::ReportsBuild),

        // -- Help desk.
        "/tickets" | "/tickets/analytics" | "/tickets/{id}" | "/attachments/{id}" => {
            Read(P::TicketsView)
        }
        "/tickets/new" if get => Read(P::TicketsWork),
        "/tickets/new" => Write(P::TicketsWork),
        "/tickets/{id}/comment"
        | "/tickets/{id}/status"
        | "/tickets/{id}/assign"
        | "/tickets/{id}/reclassify"
        | "/tickets/{id}/tags" => Write(P::TicketsWork),
        "/tickets/views" | "/tickets/views/{id}/delete" => Write(P::TicketsConfigure),

        // -- Knowledge base (console side).
        "/kb" if get => Read(P::KbView),
        "/kb" => Write(P::KbEdit),
        "/kb/{id}" if get => Read(P::KbView),
        "/kb/{id}" | "/kb/{id}/delete" => Write(P::KbEdit),

        // -- Identity surfaces.
        "/identity"
        | "/identity/sessions"
        | "/identity/badges"
        | "/identity/auth-log"
        | "/identity/saml-setup"
        | "/identity/saml-cert.pem"
        | "/users"
        | "/users/{id}" => Read(P::IdentityView),
        "/identity/badges/{user_id}/generate"
        | "/identity/badges/issue"
        | "/identity/badges/{id}/revoke" => Write(P::IdentityBadges),
        "/sso-partners" | "/sso-partners/{id}" => Read(P::IdentityView),
        "/sso-partners/new" | "/sso-partners/{id}/edit" => {
            if get {
                Read(P::IdentitySso)
            } else {
                Write(P::IdentitySso)
            }
        }
        "/sso-partners/{id}/toggle" => Write(P::IdentitySso),

        // -- Sync operations: dashboards are viewable with settings.view
        // (ReadOnly kept its look-at-everything contract), config and
        // triggers demand the connector permission.
        "/sync"
        | "/sync/history"
        | "/google-sync"
        | "/google-sync/history"
        | "/google-sync/users"
        | "/ad-sync"
        | "/ad-sync/history"
        | "/ad-sync/users"
        | "/migration"
        | "/migration/clever"
        | "/migration/classlink" => Read(P::SettingsView),
        "/sync/trigger"
        | "/sync/schedule"
        | "/google-sync/trigger"
        | "/google-sync/schedule"
        | "/ad-sync/trigger" => Write(P::SettingsSyncConfig),
        "/sync/settings" | "/google-sync/settings" | "/identity/settings" | "/ad-sync/settings" => {
            if get {
                Read(P::SettingsSyncConfig)
            } else {
                Write(P::SettingsSyncConfig)
            }
        }

        // -- Settings and administration.
        "/settings" => Read(P::SettingsView),
        "/settings/audit-log" => Read(P::AuditView),
        "/settings/api-tokens" => {
            if get {
                Read(P::ApiTokensManage)
            } else {
                Write(P::ApiTokensManage)
            }
        }
        "/settings/api-tokens/{id}/revoke" => Write(P::ApiTokensManage),
        // GET included: the account list was admin-only before GP-2 too.
        "/settings/console-users" => {
            if get {
                Read(P::ConsoleUsersManage)
            } else {
                Write(P::ConsoleUsersManage)
            }
        }
        "/settings/console-users/{id}/toggle" => Write(P::ConsoleUsersManage),
        "/settings/console-users/{id}/access" | "/settings/permission-sets" => {
            if get {
                Read(P::ConsoleUsersManage)
            } else {
                Write(P::ConsoleUsersManage)
            }
        }
        "/settings/permission-sets/{id}/delete" => Write(P::ConsoleUsersManage),
        "/settings/canned-responses" if get => Read(P::SettingsView),
        "/settings/canned-responses" | "/settings/canned-responses/{id}/delete" => {
            Write(P::TicketsConfigure)
        }
        "/settings/routing-rules" if get => Read(P::SettingsView),
        "/settings/routing-rules" | "/settings/routing-rules/{id}/delete" => {
            Write(P::TicketsConfigure)
        }
        "/webhooks" | "/webhooks/{id}" => Read(P::SettingsView),
        "/webhooks/new" | "/webhooks/{id}/edit" => {
            if get {
                Read(P::WebhooksManage)
            } else {
                Write(P::WebhooksManage)
            }
        }
        "/webhooks/{id}/delete" | "/webhooks/{id}/test" => Write(P::WebhooksManage),

        _ => return None,
    })
}

/// The audit `actor_kind` category for a signed-in console identity: an
/// administrator or a technician, by console role.
///
/// Coarser than the `actor` string (which names the person). A read-only
/// account never reaches a write handler, so it lands in the technician
/// bucket harmlessly. One definition for every page that writes an audit row
/// — the device editor, the circulation desk, the fee ledger and the
/// unmatched queue each used to carry their own copy.
pub fn console_actor_kind(actor: &Actor) -> chalk_core::models::asset::ActorKind {
    use chalk_core::models::asset::ActorKind;
    use chalk_core::models::console_user::ConsoleRole;
    match actor.role {
        ConsoleRole::Admin => ActorKind::Admin,
        ConsoleRole::Technician | ConsoleRole::ReadOnly => ActorKind::Technician,
    }
}

/// The resolved caller: identity plus what they may do and where.
///
/// Sits in request extensions beside [`Actor`] — `Actor` answers "who did
/// this" for audit lines, `Principal` answers "may they" for handlers that
/// need row-level scope.
#[derive(Debug, Clone)]
pub struct Principal {
    pub actor: Actor,
    pub permissions: HashSet<Permission>,
    pub scope: SiteScope,
}

impl Principal {
    pub fn allows(&self, p: Permission) -> bool {
        self.permissions.contains(&p)
    }

    /// Apply this principal's site boundary to an asset filter, pushed into
    /// SQL so pagination and counts agree with what the caller may see.
    ///
    /// Composes with whatever the caller already filtered: their choice
    /// narrows *within* the boundary (intersection), never widens past it.
    pub fn scope_asset_filter(
        &self,
        mut f: chalk_core::models::asset::AssetFilter,
    ) -> chalk_core::models::asset::AssetFilter {
        if let Some((schools, pool)) = self.school_boundary(&f.school_org_sourced_ids) {
            f.school_org_sourced_ids = schools;
            f.include_unscoped_school = pool;
        }
        f
    }

    /// The same boundary over the device event log: every granted school at
    /// once, and the unassigned pool exactly when the grant includes it, so a
    /// site-scoped history reads the whole of what its owner may see.
    pub fn scope_event_filter(
        &self,
        mut f: chalk_core::models::asset::AssetEventFilter,
    ) -> chalk_core::models::asset::AssetEventFilter {
        if let Some((schools, pool)) = self.school_boundary(&f.school_org_sourced_ids) {
            f.school_org_sourced_ids = schools;
            f.include_unscoped_school = pool;
        }
        f
    }

    /// The school IN-list and pool flag this principal's boundary imposes on
    /// a filter whose own IN-list is `chosen` (empty for none), or `None`
    /// when there is no boundary. Stated once for every filter it applies to.
    ///
    /// Composes by intersection: the caller's choice narrows within the
    /// boundary, never widens past it.
    fn school_boundary(&self, chosen: &[String]) -> Option<(Vec<String>, bool)> {
        let granted = self.scope.schools()?;
        let mut schools: Vec<String> = if chosen.is_empty() {
            granted.to_vec()
        } else {
            chosen
                .iter()
                .filter(|s| granted.contains(s))
                .cloned()
                .collect()
        };
        if schools.is_empty() {
            // Empty after intersecting (or an empty grant): an impossible id
            // keeps the IN-list present so the boundary cannot silently
            // vanish into "unrestricted".
            schools = vec!["\u{0}no-school".to_string()];
        }
        Some((schools, self.scope.includes_unscoped()))
    }

    /// The object-level check for a loaded row: is this school (or the lack
    /// of one) inside the boundary?
    pub fn permits_school(&self, school: Option<&str>) -> bool {
        self.scope.permits(school)
    }

    /// The district itself: full permissions, no site boundary. What the
    /// shared admin password, the local-dev shortcut, and any principal
    /// without a console-user row resolve to.
    pub fn unrestricted(actor: Actor) -> Self {
        Self {
            permissions: Permission::ALL.iter().copied().collect(),
            scope: SiteScope::Unrestricted,
            actor,
        }
    }

    /// Nothing, nowhere: what an unreadable grant resolves to. Fail closed,
    /// so a store error can never be the reason someone sees more.
    pub fn denied(actor: Actor) -> Self {
        Self {
            permissions: HashSet::new(),
            scope: SiteScope::Schools {
                schools: Vec::new(),
                include_unscoped: false,
            },
            actor,
        }
    }
}

/// What a session's actor resolves to on one request.
#[derive(Debug, Clone)]
pub enum Resolution {
    /// The account is active; here is what it may do, and where.
    Granted(Principal),
    /// The session names an account that is disabled or no longer exists.
    /// The session is over: the middleware deletes it and sends the person
    /// to sign in, so a disable bites on the next request.
    SignedOut,
    /// The account could not be read. Nothing is served (fail closed): we
    /// cannot tell an active account from a disabled one.
    Unavailable,
}

/// Whether a roster user may hold a magic-link console session: an active,
/// enabled Administrator. Checked when the link is redeemed and again on
/// every request, so the two can never disagree.
pub(crate) fn roster_admin_may_sign_in(user: &chalk_core::models::user::User) -> bool {
    use chalk_core::models::common::{RoleType, Status};
    user.role == RoleType::Administrator && user.status == Status::Active && user.enabled_user
}

impl crate::AppState {
    /// Resolve what this actor may do and where, live on every request.
    ///
    /// Live rather than session-denormalized on purpose: disabling an
    /// account, revoking a permission or narrowing a scope must bite on the
    /// *next request*, not at the next login. The role is read live too;
    /// the one captured in the session is only a label.
    ///
    /// The ladder (`formal/tla/ConsoleAuthorization.tla` models it):
    /// - a roster id (a magic-link sign-in): unrestricted while the roster
    ///   still lists an active Administrator under it, signed out once it
    ///   does not, unavailable if the roster cannot be read
    ///   (`formal/tla/ConsoleSession.tla`, DemotedAdminServedNothing);
    /// - no console-user id (shared admin, CLI): unrestricted;
    /// - no account store wired at all: the role preset, unscoped;
    /// - the account row unreadable: [`Resolution::Unavailable`];
    /// - the account missing or disabled: [`Resolution::SignedOut`];
    /// - no custom set assigned: the role preset;
    /// - the assigned set readable: exactly that set;
    /// - the assigned set missing or unreadable: [`Principal::denied`].
    ///
    /// Every store failure narrows. This used to fall back to the role
    /// preset with no site boundary on any error, so a database hiccup
    /// widened a site-scoped, custom-set technician to the whole district.
    pub async fn resolve_principal(&self, actor: &Actor) -> Resolution {
        use chalk_core::models::permission::{preset_for, ConsoleAccess, ConsoleAuthz};
        if let Some(sourced_id) = actor.roster_user_id() {
            return match self.repo.get_user(sourced_id).await {
                Ok(Some(user)) if roster_admin_may_sign_in(&user) => {
                    Resolution::Granted(Principal::unrestricted(actor.clone()))
                }
                // Removed from the SIS, demoted, disabled: over now, not when
                // the session's 24 hours run out.
                Ok(_) => Resolution::SignedOut,
                Err(e) => {
                    tracing::warn!("roster administrator {sourced_id} unreadable: {e}");
                    Resolution::Unavailable
                }
            };
        }
        let Some(user_id) = actor.console_user_id() else {
            return Resolution::Granted(Principal::unrestricted(actor.clone()));
        };
        let access = match (&self.permission_sets, &self.console_users) {
            (Some(store), _) => store.get_console_access(user_id).await,
            (None, Some(users)) => users.get_console_user(user_id).await.map(|user| {
                user.map(|u| ConsoleAccess {
                    role: u.role,
                    status: u.status,
                    authz: ConsoleAuthz::default(),
                })
            }),
            (None, None) => {
                return Resolution::Granted(Principal {
                    permissions: preset_for(actor.role).into_iter().collect(),
                    scope: SiteScope::Unrestricted,
                    actor: actor.clone(),
                })
            }
        };
        let access = match access {
            Ok(Some(access)) => access,
            Ok(None) => return Resolution::SignedOut,
            Err(e) => {
                tracing::warn!("console access for {user_id} unreadable: {e}");
                return Resolution::Unavailable;
            }
        };
        if !access.status.may_sign_in() {
            return Resolution::SignedOut;
        }
        let actor = Actor {
            role: access.role,
            ..actor.clone()
        };
        let permissions = match (&access.authz.permission_set_id, &self.permission_sets) {
            (None, _) | (Some(_), None) => preset_for(access.role).into_iter().collect(),
            (Some(set_id), Some(store)) => match store.get_permission_set(set_id).await {
                Ok(Some(set)) => set.permissions.into_iter().collect(),
                // Missing or unreadable: nothing, never the role preset — a
                // custom set exists to be NARROWER than the role.
                Ok(None) => return Resolution::Granted(Principal::denied(actor)),
                Err(e) => {
                    tracing::warn!("permission set {set_id} unreadable: {e}");
                    return Resolution::Granted(Principal::denied(actor));
                }
            },
        };
        Resolution::Granted(Principal {
            permissions,
            scope: access.authz.site_scope(),
            actor,
        })
    }
}

#[cfg(test)]
mod tests;
