//! The seam's proof: presets reproduce pre-GP-2 behavior exactly, the table
//! means what it declares when driven through the real router, and a custom
//! set narrows what a session can do without a re-login.

use super::*;
use crate::{router, AppState};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use chalk_core::config::ChalkConfig;
use chalk_core::db::repository::{
    AdminSessionRepository, ChalkRepository, ConsoleUserRepository, PermissionSetRepository,
};
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::models::audit::AdminSession;
use chalk_core::models::console_user::{ConsoleRole, ConsoleUser, ConsoleUserStatus};
use chalk_core::models::permission::{ConsoleAuthz, PermissionSet};
use chrono::{Duration, Utc};
use std::sync::Arc;
use tower::ServiceExt;

struct Fx {
    state: Arc<AppState>,
    repo: Arc<SqliteRepository>,
}

/// A state with a password set (so sessions are enforced) and EVERY
/// repository wired via `wire_all` — a page must 403 because of a
/// permission, never 404 because a repository is absent, or these tests
/// measure nothing (the vacuous-fixture trap, three times bitten).
async fn fixture() -> Fx {
    let pool = DatabasePool::new_sqlite_memory().await.unwrap();
    let repo = match pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
        DatabasePool::Postgres(_) => unreachable!(),
    };
    let mut config = crate::tests::default_config();
    config.chalk.admin_password_hash = Some(crate::auth::hash_password("unused").unwrap());
    let state = Arc::new(crate::tests::wire_all(repo.clone(), config));
    Fx { state, repo }
}

async fn user_with_session(fx: &Fx, id: &str, role: ConsoleRole) -> String {
    fx.repo
        .create_console_user(&ConsoleUser {
            id: id.into(),
            email: format!("{id}@district.test"),
            display_name: id.into(),
            password_hash: None,
            role,
            status: ConsoleUserStatus::Active,
            totp_secret: None,
            totp_confirmed: false,
            totp_recovery: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        })
        .await
        .unwrap();
    let token = format!("tok-{id}");
    fx.repo
        .create_admin_session(&AdminSession {
            token: token.clone(),
            created_at: Utc::now(),
            expires_at: Utc::now() + Duration::hours(1),
            ip_address: None,
            actor_id: Some(format!("console_user:{id}")),
            actor_label: Some(id.into()),
            actor_role: Some(role.as_str().into()),
        })
        .await
        .unwrap();
    token
}

async fn request(fx: &Fx, method: &str, path: &str, token: &str) -> StatusCode {
    let csrf = crate::csrf::generate_csrf_token();
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(
            "cookie",
            format!("chalk_session={token}; chalk_csrf={csrf}"),
        )
        .header("x-csrf-token", &csrf);
    if method == "POST" {
        builder = builder.header("content-type", "application/x-www-form-urlencoded");
    }
    router(fx.state.clone())
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status()
}

/// Behavior parity: a technician can do everything but touch console
/// accounts; read-only can look but not change; both exactly as before GP-2.
#[tokio::test]
async fn presets_reproduce_the_pre_gp2_contract() {
    let fx = fixture().await;
    let tech = user_with_session(&fx, "tech", ConsoleRole::Technician).await;
    let ro = user_with_session(&fx, "ro", ConsoleRole::ReadOnly).await;
    let admin = user_with_session(&fx, "boss", ConsoleRole::Admin).await;

    // Console-account management stays admin-only, GETs included.
    assert_eq!(
        request(&fx, "GET", "/settings/console-users", &tech).await,
        StatusCode::FORBIDDEN
    );
    assert_ne!(
        request(&fx, "GET", "/settings/console-users", &admin).await,
        StatusCode::FORBIDDEN
    );

    // A technician still works tickets and the circulation desk.
    for path in ["/tickets", "/devices/circulation", "/devices"] {
        assert_eq!(request(&fx, "GET", path, &tech).await, StatusCode::OK);
    }

    // Read-only: every view opens, every mutation is refused.
    for path in ["/devices", "/tickets", "/settings", "/settings/audit-log"] {
        assert_eq!(request(&fx, "GET", path, &ro).await, StatusCode::OK);
    }
    for (m, p) in [
        ("POST", "/devices/changes"),
        ("POST", "/tickets/views"),
        ("POST", "/kb"),
        ("POST", "/webhooks/x/delete"),
    ] {
        assert_eq!(request(&fx, m, p, &ro).await, StatusCode::FORBIDDEN);
    }
}

/// A custom set narrows a live session on the next request — no re-login.
#[tokio::test]
async fn a_custom_set_bites_without_a_new_session() {
    let fx = fixture().await;
    let tech = user_with_session(&fx, "desk", ConsoleRole::Technician).await;

    // Starts with the full technician preset.
    assert_eq!(
        request(&fx, "GET", "/devices/sync", &tech).await,
        StatusCode::OK
    );

    // Assign a circulation-desk-only set mid-session.
    fx.repo
        .create_permission_set(&PermissionSet {
            id: "ps-desk".into(),
            name: "Circulation desk".into(),
            permissions: vec![
                chalk_core::models::permission::Permission::AssetsView,
                chalk_core::models::permission::Permission::CustodyView,
                chalk_core::models::permission::Permission::CustodyManage,
            ],
            created_at: Utc::now(),
            updated_at: Utc::now(),
        })
        .await
        .unwrap();
    fx.repo
        .set_console_authz(
            "desk",
            &ConsoleAuthz {
                permission_set_id: Some("ps-desk".into()),
                include_unscoped: false,
                sites: vec![],
            },
        )
        .await
        .unwrap();

    // Same session token: circulation still opens, the sync surface and the
    // help-desk queue no longer do.
    assert_eq!(
        request(&fx, "GET", "/devices/circulation", &tech).await,
        StatusCode::OK
    );
    assert_eq!(
        request(&fx, "GET", "/devices/sync", &tech).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&fx, "GET", "/tickets", &tech).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&fx, "POST", "/devices/changes", &tech).await,
        StatusCode::FORBIDDEN
    );
}

/// The local-dev shortcut (no password, no magic link) stays wide open and
/// carries an unrestricted principal — self-host unaffected.
#[tokio::test]
async fn the_open_console_is_still_the_unrestricted_admin() {
    let pool = DatabasePool::new_sqlite_memory().await.unwrap();
    let repo = match pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
        DatabasePool::Postgres(_) => unreachable!(),
    };
    let chalk_repo: Arc<dyn ChalkRepository> = repo.clone();
    let state = Arc::new(AppState::new(chalk_repo, ChalkConfig::generate_default()));
    let res = router(state)
        .oneshot(
            Request::builder()
                .uri("/settings")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

/// Every route the router serves must have a declaration. This walks the
/// route table extracted from `lib.rs` at compile time via the lint script's
/// same source, in spirit — here we assert the mutating arms directly: any
/// route the table does not know is refused when mutating.
#[tokio::test]
async fn an_undeclared_mutating_route_fails_closed() {
    let fx = fixture().await;
    let admin = user_with_session(&fx, "root", ConsoleRole::Admin).await;
    // A POST that matches no declared arm (the route does not even exist —
    // axum 404s first; the middleware's fail-closed covers routes that exist
    // but were forgotten in the table, which the unit check below pins).
    assert_eq!(
        route_authz(&Method::POST, "/some/new/surface"),
        None,
        "unknown templates must resolve to None, which the middleware refuses"
    );
    // And a declared one still works for the admin.
    assert_ne!(
        request(&fx, "GET", "/devices", &admin).await,
        StatusCode::FORBIDDEN
    );
}

/// The table itself: spot-pin the arms whose misdeclaration would be a
/// security bug, so a refactor cannot silently flip them.
#[test]
fn the_sensitive_arms_are_declared_as_expected() {
    use Permission as P;
    for (m, path, want) in [
        (
            Method::GET,
            "/settings/console-users",
            RouteAuthz::Read(P::ConsoleUsersManage),
        ),
        (
            Method::POST,
            "/settings/console-users",
            RouteAuthz::Write(P::ConsoleUsersManage),
        ),
        (
            Method::POST,
            "/charges/{id}/waive",
            RouteAuthz::Write(P::FeesWaive),
        ),
        (
            Method::POST,
            "/devices/changes/{id}/commit",
            RouteAuthz::Write(P::AssetsSync),
        ),
        (
            Method::POST,
            "/devices/{id}/checkout",
            RouteAuthz::Write(P::CustodyManage),
        ),
        (Method::GET, "/login", RouteAuthz::Public),
        (Method::POST, "/logout", RouteAuthz::SelfService),
    ] {
        assert_eq!(route_authz(&m, path), Some(want), "{m} {path}");
    }
}

/// Site scoping end to end through the real router: a technician granted one
/// school sees only that school's rows, cannot reach another school's device
/// or ticket even by id, and the unassigned pool appears exactly when the
/// per-user grant says so.
#[tokio::test]
async fn a_site_grant_bounds_lists_details_and_by_id_writes() {
    use chalk_core::db::repository::{
        AssetRepository, CustodyRepository, OrgRepository, TicketRepository,
    };
    use chalk_core::models::asset::Asset;
    use chalk_core::models::common::{OrgType, Status};
    use chalk_core::models::org::Org;

    let fx = fixture().await;
    let tech = user_with_session(&fx, "site-tech", ConsoleRole::Technician).await;

    for (sid, name) in [("org-a", "Alpha High"), ("org-b", "Beta Middle")] {
        fx.repo
            .upsert_org(&Org {
                sourced_id: sid.into(),
                status: Status::Active,
                date_last_modified: Utc::now(),
                metadata: None,
                name: name.into(),
                org_type: OrgType::School,
                identifier: None,
                parent: None,
                children: vec![],
            })
            .await
            .unwrap();
    }
    for (id, school) in [
        ("d-alpha", Some("org-a")),
        ("d-beta", Some("org-b")),
        ("d-pool", None),
    ] {
        let mut a = Asset::new(id);
        a.asset_tag = Some(format!("TAG-{id}"));
        a.school_org_sourced_id = school.map(str::to_string);
        fx.repo.create_asset(&a).await.unwrap();
    }
    let mut t = chalk_core::models::ticket::Ticket::new("t-beta", "Beta printer");
    t.school_org_sourced_id = Some("org-b".into());
    fx.repo.create_ticket(&t).await.unwrap();

    // Grant org-a only, no unassigned pool.
    fx.repo
        .set_console_authz(
            "site-tech",
            &ConsoleAuthz {
                permission_set_id: None,
                include_unscoped: false,
                sites: vec!["org-a".into()],
            },
        )
        .await
        .unwrap();

    // The inventory shows Alpha's device and neither the other school's nor
    // the unassigned pool.
    let (status, html) = get_body(&fx, "/devices", &tech).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("TAG-d-alpha"));
    assert!(!html.contains("TAG-d-beta"), "another school's row leaked");
    assert!(!html.contains("TAG-d-pool"), "the pool needs its grant");

    // Out-of-scope detail reads as absent; in-scope opens.
    let (status, _) = get_body(&fx, "/devices/d-beta", &tech).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = get_body(&fx, "/devices/d-alpha", &tech).await;
    assert_eq!(status, StatusCode::OK);

    // A by-id write on the out-of-scope device fails without touching it.
    let code = request(&fx, "POST", "/devices/d-beta/checkout", &tech).await;
    assert_ne!(code, StatusCode::OK, "checkout must not land");
    assert!(
        fx.repo
            .open_custody_for_asset("d-beta")
            .await
            .unwrap()
            .is_none(),
        "no loan may exist on the out-of-scope device"
    );

    // The ticket queue hides the other school's ticket, and its detail 404s.
    let (_, html) = get_body(&fx, "/tickets", &tech).await;
    assert!(!html.contains("Beta printer"));
    let (status, _) = get_body(&fx, "/tickets/t-beta", &tech).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Granting the unassigned pool makes exactly the NULL-school row appear.
    fx.repo
        .set_console_authz(
            "site-tech",
            &ConsoleAuthz {
                permission_set_id: None,
                include_unscoped: true,
                sites: vec!["org-a".into()],
            },
        )
        .await
        .unwrap();
    let (_, html) = get_body(&fx, "/devices", &tech).await;
    assert!(html.contains("TAG-d-pool"), "the grant shows the pool");
    assert!(
        !html.contains("TAG-d-beta"),
        "the grant must not widen schools"
    );
}

async fn get_body(fx: &Fx, uri: &str, token: &str) -> (StatusCode, String) {
    let res = router(fx.state.clone())
        .oneshot(
            Request::builder()
                .uri(uri)
                .header("cookie", format!("chalk_session={token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&body).to_string())
}

/// The analytics seam (AN-1): events fire only when a sink is wired, carry
/// the route TEMPLATE and role — and the event type is structurally unable
/// to carry PII, which this test demonstrates by exhausting its fields.
#[tokio::test]
async fn analytics_captures_templates_and_roles_never_identities() {
    use chalk_core::analytics::{AnalyticsEvent, AnalyticsSink};
    use std::sync::Mutex;

    struct Capture(Mutex<Vec<AnalyticsEvent>>);
    impl AnalyticsSink for Capture {
        fn capture(&self, e: AnalyticsEvent) {
            self.0.lock().unwrap().push(e);
        }
    }

    let pool = DatabasePool::new_sqlite_memory().await.unwrap();
    let repo = match pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
        DatabasePool::Postgres(_) => unreachable!(),
    };
    let mut config = crate::tests::default_config();
    config.chalk.admin_password_hash = Some(crate::auth::hash_password("unused").unwrap());
    let sink = Arc::new(Capture(Mutex::new(Vec::new())));
    let state = Arc::new(crate::tests::wire_all(repo.clone(), config).with_analytics(sink.clone()));
    let tech = {
        // The account must exist: a session naming no account is signed out.
        repo.create_console_user(&ConsoleUser {
            id: "cu-1".into(),
            email: "maya@district.test".into(),
            display_name: "Maya Chen".into(),
            password_hash: None,
            role: ConsoleRole::Technician,
            status: ConsoleUserStatus::Active,
            totp_secret: None,
            totp_confirmed: false,
            totp_recovery: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        })
        .await
        .unwrap();
        repo.create_admin_session(&chalk_core::models::audit::AdminSession {
            token: "an-tok".into(),
            created_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::hours(1),
            ip_address: None,
            actor_id: Some("console_user:cu-1".into()),
            actor_label: Some("Maya Chen".into()),
            actor_role: Some("technician".into()),
        })
        .await
        .unwrap();
        "an-tok"
    };

    // A pageview with an id in the URL, and a mutating action.
    let _ = router(state.clone())
        .oneshot(
            Request::builder()
                .uri("/tickets/some-real-uuid-value")
                .header("cookie", format!("chalk_session={tech}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let csrf = crate::csrf::generate_csrf_token();
    let _ = router(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/tickets/some-real-uuid-value/status")
                .header("cookie", format!("chalk_session={tech}; chalk_csrf={csrf}"))
                .header("x-csrf-token", &csrf)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from("status=resolved"))
                .unwrap(),
        )
        .await
        .unwrap();

    let events = sink.0.lock().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].name, "console_pageview");
    assert_eq!(
        events[0].route, "/tickets/{id}",
        "template, never the real id"
    );
    assert_eq!(events[1].name, "console_action");
    assert_eq!(events[1].route, "/tickets/{id}/status");
    assert_eq!(events[1].role, "technician");
    // The no-PII property, demonstrated: serialize every field of every
    // event and assert the actor's name and the URL's id are absent.
    for e in events.iter() {
        let flat = format!("{} {} {} {}", e.name, e.route, e.method, e.role);
        assert!(!flat.contains("Maya"), "identity leaked into analytics");
        assert!(!flat.contains("some-real-uuid"), "raw path leaked");
    }
}

/// No sink, no events — and more importantly, nothing to disable: the
/// self-host privacy property is the absent wiring, which the serve_wiring
/// test's documented exception pins on the `chalk serve` side.
#[tokio::test]
async fn without_a_sink_the_console_emits_nothing() {
    let fx = fixture().await;
    assert!(
        fx.state.analytics.is_none(),
        "fixtures mirror chalk serve: no sink unless a test wires one"
    );
}

// ---------------------------------------------------------------------------
// ConsoleAuthorization: conformance and the bugs its model found
// ---------------------------------------------------------------------------

fn kind_of(decl: Option<RouteAuthz>) -> (&'static str, &'static str) {
    match decl {
        Some(RouteAuthz::Public) => ("public", ""),
        Some(RouteAuthz::SelfService) => ("self", ""),
        Some(RouteAuthz::Read(p)) => ("read", p.as_str()),
        Some(RouteAuthz::Write(p)) => ("write", p.as_str()),
        None => ("undeclared", ""),
    }
}

/// The spec's literal facts are the code's: roles, the permission enum,
/// the read half, the derived presets, the safe methods, a sample of the
/// route table, and what a store failure resolves to.
#[test]
fn conforms_to_tla_console_authorization() {
    use chalk_core::models::permission::preset_for;
    use chalk_formal::Value;
    let spec = chalk_formal::Spec::load("ConsoleAuthorization");
    spec.assert_strings("Roles", ConsoleRole::ALL.iter().map(|r| r.as_str()));
    spec.assert_strings("Permissions", Permission::ALL.iter().map(|p| p.as_str()));
    spec.assert_predicate(
        "ReadPermissions",
        Permission::ALL.iter().copied(),
        |p| p.as_str(),
        |p| p.is_read(),
    );
    spec.assert_mapping(
        "Presets",
        ConsoleRole::ALL.iter().copied(),
        |r| r.as_str(),
        |r| {
            Value::Set(
                preset_for(*r)
                    .iter()
                    .map(|p| Value::Str(p.as_str().to_string()))
                    .collect(),
            )
        },
    );
    spec.assert_strings("SafeMethods", SAFE_METHODS.iter().map(|m| m.as_str()));
    spec.assert_strings(
        "FailClosedPermissions",
        Principal::denied(Actor::shared_admin())
            .permissions
            .iter()
            .map(|p| p.as_str()),
    );
    let public_path_routes = spec.strings("PublicPathRoutes");
    let Value::Set(rows) = spec.value("RouteTable") else {
        panic!("RouteTable is a set");
    };
    for row in rows {
        let Value::Tuple(cols) = row else {
            panic!("RouteTable rows are tuples")
        };
        let [Value::Str(method), Value::Str(path), Value::Str(kind), Value::Str(perm)] =
            cols.as_slice()
        else {
            panic!("RouteTable rows are <<method, path, kind, permission>>");
        };
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        assert_eq!(
            kind_of(route_authz(&method, path)),
            (kind.as_str(), perm.as_str()),
            "{method} {path}"
        );
        // A declared route under a public path skips the gate, so the spec
        // must know it as one whose handler authorizes itself.
        if kind == "read" || kind == "write" {
            let concrete = path.replace("{id}", "some-id");
            assert_eq!(
                crate::auth::is_public_path(&concrete),
                public_path_routes.contains(path.as_str()),
                "{path}"
            );
        }
    }
}

/// A store whose reads can be made to fail or come back empty, so the
/// resolution ladder's failure rungs can be driven.
struct FlakySets {
    inner: Arc<SqliteRepository>,
    access_fails: bool,
    set_read: SetRead,
}

#[derive(Clone, Copy)]
enum SetRead {
    Real,
    Fails,
    Missing,
}

#[async_trait::async_trait]
impl PermissionSetRepository for FlakySets {
    async fn create_permission_set(&self, set: &PermissionSet) -> chalk_core::error::Result<()> {
        self.inner.create_permission_set(set).await
    }
    async fn get_permission_set(
        &self,
        id: &str,
    ) -> chalk_core::error::Result<Option<PermissionSet>> {
        match self.set_read {
            SetRead::Real => self.inner.get_permission_set(id).await,
            SetRead::Fails => Err(chalk_core::error::ChalkError::Config("down".into())),
            SetRead::Missing => Ok(None),
        }
    }
    async fn list_permission_sets(&self) -> chalk_core::error::Result<Vec<PermissionSet>> {
        self.inner.list_permission_sets().await
    }
    async fn update_permission_set(&self, set: &PermissionSet) -> chalk_core::error::Result<bool> {
        self.inner.update_permission_set(set).await
    }
    async fn delete_permission_set(&self, id: &str) -> chalk_core::error::Result<bool> {
        self.inner.delete_permission_set(id).await
    }
    async fn get_console_authz(&self, id: &str) -> chalk_core::error::Result<Option<ConsoleAuthz>> {
        self.inner.get_console_authz(id).await
    }
    async fn get_console_access(
        &self,
        id: &str,
    ) -> chalk_core::error::Result<Option<chalk_core::models::permission::ConsoleAccess>> {
        if self.access_fails {
            return Err(chalk_core::error::ChalkError::Config("down".into()));
        }
        self.inner.get_console_access(id).await
    }
    async fn set_console_authz(
        &self,
        id: &str,
        authz: &ConsoleAuthz,
    ) -> chalk_core::error::Result<bool> {
        self.inner.set_console_authz(id, authz).await
    }
}

/// A site-scoped technician on a narrow custom set, the account the old
/// fallback widened to the whole district.
async fn scoped_desk_tech(fx: &Fx) -> String {
    let token = user_with_session(fx, "desk-tech", ConsoleRole::Technician).await;
    fx.repo
        .create_permission_set(&PermissionSet {
            id: "ps-desk".into(),
            name: "Desk".into(),
            permissions: vec![Permission::AssetsView, Permission::CustodyView],
            created_at: Utc::now(),
            updated_at: Utc::now(),
        })
        .await
        .unwrap();
    fx.repo
        .set_console_authz(
            "desk-tech",
            &ConsoleAuthz {
                permission_set_id: Some("ps-desk".into()),
                include_unscoped: false,
                sites: vec!["org-a".into()],
            },
        )
        .await
        .unwrap();
    token
}

fn flaky_state(fx: &Fx, access_fails: bool, set_read: SetRead) -> AppState {
    let mut config = crate::tests::default_config();
    config.chalk.admin_password_hash = Some(crate::auth::hash_password("unused").unwrap());
    crate::tests::wire_all(fx.repo.clone(), config).with_permission_sets(Arc::new(FlakySets {
        inner: fx.repo.clone(),
        access_fails,
        set_read,
    }))
}

fn desk_actor() -> Actor {
    Actor {
        id: "console_user:desk-tech".into(),
        label: "desk-tech".into(),
        role: ConsoleRole::Technician,
    }
}

/// Regression (ConsoleAuthorization `FailClosed`): an unreadable assigned
/// set used to fall back to the role preset with no site boundary, so a
/// database hiccup handed a one-school circulation clerk every technician
/// permission district-wide. It now resolves to nothing, nowhere.
#[tokio::test]
async fn an_unreadable_permission_set_resolves_to_nothing() {
    let fx = fixture().await;
    scoped_desk_tech(&fx).await;
    for set_read in [SetRead::Fails, SetRead::Missing] {
        let state = flaky_state(&fx, false, set_read);
        let Resolution::Granted(p) = state.resolve_principal(&desk_actor()).await else {
            panic!("the account itself was readable and active");
        };
        assert!(p.permissions.is_empty(), "no permission survives");
        assert!(!p.permits_school(Some("org-a")) && !p.permits_school(None));
    }
    // Readable, it is exactly the set and the grant.
    let Resolution::Granted(p) = flaky_state(&fx, false, SetRead::Real)
        .resolve_principal(&desk_actor())
        .await
    else {
        panic!("granted")
    };
    assert!(p.allows(Permission::CustodyView) && !p.allows(Permission::TicketsView));
    assert!(p.permits_school(Some("org-a")) && !p.permits_school(Some("org-b")));
}

/// Regression (ConsoleAuthorization `FailClosed`): an unreadable account row
/// used to resolve to the role preset, unscoped. Now nothing is served: the
/// middleware answers 503 rather than guess whether the account is active.
#[tokio::test]
async fn an_unreadable_account_is_served_nothing() {
    let fx = fixture().await;
    let token = scoped_desk_tech(&fx).await;
    let state = Arc::new(flaky_state(&fx, true, SetRead::Real));
    assert!(matches!(
        state.resolve_principal(&desk_actor()).await,
        Resolution::Unavailable
    ));
    let res = router(state.clone())
        .oneshot(
            Request::builder()
                .uri("/devices")
                .header("cookie", format!("chalk_session={token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// Regression (ConsoleAuthorization `NoWidening`): disabling an account used
/// to leave its sessions working for up to 24 hours, because nothing on the
/// request path read the account's status. The next request now signs it
/// out and deletes the session.
#[tokio::test]
async fn a_disabled_account_is_signed_out_on_its_next_request() {
    let fx = fixture().await;
    let token = user_with_session(&fx, "leaver", ConsoleRole::Technician).await;
    assert_eq!(
        request(&fx, "GET", "/tickets", &token).await,
        StatusCode::OK
    );

    let mut u = fx.repo.get_console_user("leaver").await.unwrap().unwrap();
    u.status = ConsoleUserStatus::Disabled;
    fx.repo.update_console_user(&u).await.unwrap();

    assert_eq!(
        request(&fx, "GET", "/tickets", &token).await,
        StatusCode::SEE_OTHER,
        "back to sign-in"
    );
    assert!(
        fx.repo.get_admin_session(&token).await.unwrap().is_none(),
        "the session is gone, not just refused"
    );
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("cookie", format!("chalk_session={token}").parse().unwrap());
    assert!(crate::auth::admin_principal(&fx.state, &headers)
        .await
        .is_none());
}

/// A session naming an account that no longer exists is signed out too.
#[tokio::test]
async fn a_session_for_a_missing_account_is_signed_out() {
    let fx = fixture().await;
    fx.repo
        .create_admin_session(&AdminSession {
            token: "tok-ghost".into(),
            created_at: Utc::now(),
            expires_at: Utc::now() + Duration::hours(1),
            ip_address: None,
            actor_id: Some("console_user:ghost".into()),
            actor_label: Some("Ghost".into()),
            actor_role: Some("admin".into()),
        })
        .await
        .unwrap();
    assert_eq!(
        request(&fx, "GET", "/settings", "tok-ghost").await,
        StatusCode::SEE_OTHER
    );
}

/// The role is read live: a session stamped `admin` at sign-in cannot
/// manage accounts once the row says read_only.
#[tokio::test]
async fn the_role_is_read_live_not_from_the_session() {
    let fx = fixture().await;
    let token = user_with_session(&fx, "demoted", ConsoleRole::ReadOnly).await;
    fx.repo
        .create_admin_session(&AdminSession {
            token: "tok-stale-admin".into(),
            created_at: Utc::now(),
            expires_at: Utc::now() + Duration::hours(1),
            ip_address: None,
            actor_id: Some("console_user:demoted".into()),
            actor_label: Some("demoted".into()),
            actor_role: Some("admin".into()),
        })
        .await
        .unwrap();
    for t in [token.as_str(), "tok-stale-admin"] {
        assert_eq!(
            request(&fx, "GET", "/settings/console-users", t).await,
            StatusCode::FORBIDDEN
        );
    }
}

/// get_console_access reads role, status, set and every grant together.
#[tokio::test]
async fn console_access_reads_the_whole_account_in_one_statement() {
    let fx = fixture().await;
    scoped_desk_tech(&fx).await;
    fx.repo
        .set_console_authz(
            "desk-tech",
            &ConsoleAuthz {
                permission_set_id: Some("ps-desk".into()),
                include_unscoped: true,
                sites: vec!["org-b".into(), "org-a".into()],
            },
        )
        .await
        .unwrap();
    let access = fx
        .repo
        .get_console_access("desk-tech")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(access.role, ConsoleRole::Technician);
    assert_eq!(access.status, ConsoleUserStatus::Active);
    assert_eq!(access.authz.permission_set_id.as_deref(), Some("ps-desk"));
    assert!(access.authz.include_unscoped);
    assert_eq!(access.authz.sites, vec!["org-a", "org-b"]);
    // No grants: one row, no sites (district-wide).
    user_with_session(&fx, "wide", ConsoleRole::Technician).await;
    let wide = fx.repo.get_console_access("wide").await.unwrap().unwrap();
    assert!(wide.authz.sites.is_empty());
    assert_eq!(
        fx.repo.get_console_authz("wide").await.unwrap(),
        Some(wide.authz)
    );
    assert!(fx
        .repo
        .get_console_access("nobody")
        .await
        .unwrap()
        .is_none());
}

/// Regression: the access page rendered an unreadable grant as the default
/// (district-wide, role preset), so saving the form as shown widened a
/// site-scoped account. It refuses to render instead.
#[tokio::test]
async fn the_access_page_refuses_to_render_an_unreadable_grant() {
    let fx = fixture().await;
    scoped_desk_tech(&fx).await;
    // The open console (no password) skips session resolution, so the
    // request reaches the handler with the flaky store behind it.
    let state = Arc::new(
        crate::tests::wire_all(fx.repo.clone(), crate::tests::default_config())
            .with_permission_sets(Arc::new(FlakySets {
                inner: fx.repo.clone(),
                access_fails: true,
                set_read: SetRead::Real,
            })),
    );
    let res = router(state)
        .oneshot(
            Request::builder()
                .uri("/settings/console-users/desk-tech/access")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

fn scoped(schools: &[&str], pool: bool) -> Principal {
    let mut p = Principal::unrestricted(chalk_core::models::console_user::Actor::shared_admin());
    p.scope = SiteScope::Schools {
        schools: schools.iter().map(|s| s.to_string()).collect(),
        include_unscoped: pool,
    };
    p
}

/// The event-log boundary is the asset boundary, stated once: every granted
/// school at once, the pool exactly with its grant, intersection with a
/// caller's own list, an impossible id for an empty result, and nothing at
/// all for the district.
#[test]
fn the_event_boundary_is_the_asset_boundary() {
    use chalk_core::models::asset::{AssetEventFilter, AssetFilter};
    let tech = scoped(&["org-a", "org-c"], true);
    let events = tech.scope_event_filter(AssetEventFilter::default());
    assert_eq!(events.school_org_sourced_ids, ["org-a", "org-c"]);
    assert!(events.include_unscoped_school);
    let assets = tech.scope_asset_filter(AssetFilter::default());
    assert_eq!(assets.school_org_sourced_ids, events.school_org_sourced_ids);
    assert_eq!(
        assets.include_unscoped_school,
        events.include_unscoped_school
    );

    let narrowed = tech.scope_event_filter(AssetEventFilter {
        school_org_sourced_ids: vec!["org-c".into(), "org-b".into()],
        ..Default::default()
    });
    assert_eq!(narrowed.school_org_sourced_ids, ["org-c"], "intersection");

    let nobody = scoped(&[], false).scope_event_filter(AssetEventFilter::default());
    assert_eq!(nobody.school_org_sourced_ids.len(), 1);
    assert!(nobody.school_org_sourced_ids[0].starts_with('\u{0}'));
    assert!(!nobody.include_unscoped_school);

    let district = Principal::unrestricted(chalk_core::models::console_user::Actor::shared_admin())
        .scope_event_filter(AssetEventFilter::default());
    assert!(district.school_org_sourced_ids.is_empty(), "no boundary");
}

/// One audit-kind mapping for every page that writes an audit row.
#[test]
fn console_actor_kind_maps_admins_and_everyone_else() {
    use chalk_core::models::asset::ActorKind;
    use chalk_core::models::console_user::Actor;
    for role in ConsoleRole::ALL {
        let actor = Actor {
            id: "console_user:x".into(),
            label: "X".into(),
            role: *role,
        };
        let want = if *role == ConsoleRole::Admin {
            ActorKind::Admin
        } else {
            ActorKind::Technician
        };
        assert_eq!(console_actor_kind(&actor), want, "{role:?}");
    }
    assert_eq!(console_actor_kind(&Actor::shared_admin()), ActorKind::Admin);
}
