use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::extract::connect_info::IntoMakeServiceWithConnectInfo;
use axum::http::HeaderValue;
use axum::Router;
use chalk_core::config::{ChalkConfig, DatabaseDriver};
use chalk_core::db::postgres::PostgresRepository;
use chalk_core::db::repository::ChalkRepository;
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::models::sso::{SsoPartner, SsoPartnerSource, SsoProtocol};
use chalk_idp::classlink_compat::{classlink_compat_router, ClassLinkCompatState};
use chalk_idp::clever_compat::{clever_compat_router, CleverCompatState};
use chalk_idp::oidc::{oidc_router, OidcState};
use chalk_idp::routes::{router as idp_router, IdpState};
use chalk_telemetry::{
    Cadence, ScheduledReports, TelemetryCollector, TelemetryInput, TelemetryReport,
    TelemetryReporter,
};
use chrono::{DateTime, Utc};
use tokio::net::TcpListener;
use tower::ServiceExt;
use tower_http::set_header::SetResponseHeaderLayer;
use tracing::{info, warn};

/// Env var that makes an unauthenticated console a deliberate choice.
const ALLOW_UNAUTHENTICATED: &str = "CHALK_ALLOW_UNAUTHENTICATED";

/// Refuse to serve a console that nothing authenticates.
///
/// `auth_middleware` skips authentication entirely when there is no
/// `admin_password_hash` and no magic-link login. That was meant as a
/// local-development convenience, but `serve` binds `0.0.0.0` and always has,
/// so it is not confined to the laptop it was written for: the roster, the help
/// desk and every ticket attachment are served to anyone who can reach the
/// port.
///
/// `chalk init` writes a password hash, so reaching this state takes a
/// hand-edited config — which is exactly the case worth catching, because
/// nothing in the UI or the logs distinguishes an open console from a closed
/// one. It looks completely normal right up until it doesn't.
///
/// The opt-out exists because one legitimate deployment shape has no password
/// here: Chalk behind a reverse proxy that authenticates in front of it. That
/// operator sets one variable and moves on. Everyone else gets a startup
/// failure naming the fix instead of a quiet exposure.
fn assert_the_console_is_not_wide_open(config: &ChalkConfig) -> anyhow::Result<()> {
    // Only the password, deliberately. `auth_middleware` also accepts a
    // magic-link session, but `serve` never calls `with_magic_login` — that is
    // wired by the hosted runtime, which does its own check at startup. Testing
    // for it here would be testing for something this binary cannot produce.
    if config.chalk.admin_password_hash.is_some() {
        return Ok(());
    }
    if std::env::var(ALLOW_UNAUTHENTICATED)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
    {
        warn!(
            "The admin console has no password and no magic-link login. It is serving to \
             everyone who can reach this port, and {ALLOW_UNAUTHENTICATED} says that is \
             intended. Only leave this on if something in front of Chalk is doing the \
             authenticating."
        );
        return Ok(());
    }
    anyhow::bail!(
        "refusing to start: [chalk] has no `admin_password_hash`, so the console would \
         serve the roster, help desk and every attachment to anyone who can reach this \
         port. Set one with:\n\
         \n    printf '%s' 'your-password' | chalk passwords admin-hash\n\n\
         and paste the line it prints under [chalk] in your chalk.toml. If Chalk sits \
         behind a proxy that authenticates for it, set {ALLOW_UNAUTHENTICATED}=true to \
         say so deliberately."
    );
}

/// How long a supervisor waits before restarting a background task that
/// ended, so one that dies at once does not spin.
const RESTART_DELAY: std::time::Duration = std::time::Duration::from_secs(5);

/// Run the `serve` command: start the admin console web server.
///
/// `shutdown` is installed by `main` before anything else happens (see
/// [`ShutdownSignals`]); the server drains and returns when it fires.
pub async fn run(config_path: &str, port: u16, shutdown: ShutdownSignals) -> anyhow::Result<()> {
    let config = ChalkConfig::load(Path::new(config_path))?;
    config.validate()?;
    assert_the_console_is_not_wide_open(&config)?;

    // 1.4 breaking change: `sis.provider` is no longer implicitly PowerSchool.
    // Surface the misconfiguration loudly at startup so operators upgrading
    // from <=1.3 with `enabled = true` but no provider key notice immediately.
    if config.sis.enabled && config.sis.provider.is_none() {
        warn!(
            "sis.enabled = true but sis.provider is not set. SIS sync will refuse to run. \
             Add `provider = \"powerschool\"` (or another supported provider) under [sis] \
             in your config."
        );
    }

    let (pool, pg_schema) = match config.chalk.database.driver {
        DatabaseDriver::Sqlite => {
            let path = config
                .chalk
                .database
                .path
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("SQLite path not configured"))?;
            let connect_str = format!("sqlite:{}?mode=rwc", path);
            (DatabasePool::new_sqlite(&connect_str).await?, None)
        }
        DatabaseDriver::Postgres => {
            let url = config
                .chalk
                .database
                .url
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("PostgreSQL url not configured"))?;
            let schema = config
                .chalk
                .database
                .schema
                .as_deref()
                .expect("config validation guarantees schema is set for postgres");
            let pool = DatabasePool::new_postgres(url, schema).await?;
            pool.run_migrations_postgres(schema).await?;
            (pool, Some(schema.to_string()))
        }
    };

    let repo: Arc<dyn ChalkRepository> = match &pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p.clone())),
        DatabasePool::Postgres(p) => Arc::new(PostgresRepository::new(
            p.clone(),
            pg_schema.clone().expect("postgres schema set above"),
        )),
    };

    // The asset repository is a standalone trait, so it is constructed
    // alongside `repo` rather than reached through it.
    // One concrete repository, handed over as both traits — they are separate
    // traits for mocking reasons, not because they are separate stores.
    #[allow(clippy::type_complexity)]
    let (assets, asset_events, jobs_repo, sync_state, roster, change_sets): (
        Arc<dyn chalk_core::db::repository::AssetRepository>,
        Arc<dyn chalk_core::db::repository::AssetEventRepository>,
        Arc<dyn chalk_core::db::repository::JobRepository>,
        Arc<dyn chalk_core::db::repository::GoogleDeviceSyncRepository>,
        Arc<dyn chalk_core::db::repository::UserRepository>,
        Arc<dyn chalk_core::db::repository::ChangeSetRepository>,
    ) = match &pool {
        DatabasePool::Sqlite(p) => {
            let r = Arc::new(SqliteRepository::new(p.clone()));
            (r.clone(), r.clone(), r.clone(), r.clone(), r.clone(), r)
        }
        DatabasePool::Postgres(p) => {
            let r = Arc::new(PostgresRepository::new(
                p.clone(),
                pg_schema.clone().expect("postgres schema set above"),
            ));
            (r.clone(), r.clone(), r.clone(), r.clone(), r.clone(), r)
        }
    };
    // The helpdesk's own repository. Built the same way as the tenant config
    // one rather than added to the tuple above, so adding a module does not
    // reshuffle six existing bindings.
    let tickets: Arc<dyn chalk_core::db::repository::TicketRepository> = match &pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p.clone())),
        DatabasePool::Postgres(p) => Arc::new(PostgresRepository::new(
            p.clone(),
            pg_schema.clone().expect("postgres schema set above"),
        )),
    };
    let console_users: Arc<dyn chalk_core::db::repository::ConsoleUserRepository> = match &pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p.clone())),
        DatabasePool::Postgres(p) => Arc::new(PostgresRepository::new(
            p.clone(),
            pg_schema.clone().expect("postgres schema set above"),
        )),
    };
    let charges: Arc<dyn chalk_core::db::repository::ChargeRepository> = match &pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p.clone())),
        DatabasePool::Postgres(p) => Arc::new(PostgresRepository::new(
            p.clone(),
            pg_schema.clone().expect("postgres schema set above"),
        )),
    };
    let canned_responses: Arc<dyn chalk_core::db::repository::CannedResponseRepository> =
        match &pool {
            DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p.clone())),
            DatabasePool::Postgres(p) => Arc::new(PostgresRepository::new(
                p.clone(),
                pg_schema.clone().expect("postgres schema set above"),
            )),
        };
    let saved_views: Arc<dyn chalk_core::db::repository::SavedViewRepository> = match &pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p.clone())),
        DatabasePool::Postgres(p) => Arc::new(PostgresRepository::new(
            p.clone(),
            pg_schema.clone().expect("postgres schema set above"),
        )),
    };
    let routing_rules: Arc<dyn chalk_core::db::repository::RoutingRuleRepository> = match &pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p.clone())),
        DatabasePool::Postgres(p) => Arc::new(PostgresRepository::new(
            p.clone(),
            pg_schema.clone().expect("postgres schema set above"),
        )),
    };
    let custody: Arc<dyn chalk_core::db::repository::CustodyRepository> = match &pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p.clone())),
        DatabasePool::Postgres(p) => Arc::new(PostgresRepository::new(
            p.clone(),
            pg_schema.clone().expect("postgres schema set above"),
        )),
    };
    let attestations: Arc<dyn chalk_core::db::repository::AttestationRepository> = match &pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p.clone())),
        DatabasePool::Postgres(p) => Arc::new(PostgresRepository::new(
            p.clone(),
            pg_schema.clone().expect("postgres schema set above"),
        )),
    };
    let items: Arc<dyn chalk_core::db::repository::ItemRepository> = match &pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p.clone())),
        DatabasePool::Postgres(p) => Arc::new(PostgresRepository::new(
            p.clone(),
            pg_schema.clone().expect("postgres schema set above"),
        )),
    };
    let asset_reports: Arc<dyn chalk_core::db::repository::AssetReportRepository> = match &pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p.clone())),
        DatabasePool::Postgres(p) => Arc::new(PostgresRepository::new(
            p.clone(),
            pg_schema.clone().expect("postgres schema set above"),
        )),
    };
    let permission_sets: Arc<dyn chalk_core::db::repository::PermissionSetRepository> = match &pool
    {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p.clone())),
        DatabasePool::Postgres(p) => Arc::new(PostgresRepository::new(
            p.clone(),
            pg_schema.clone().expect("postgres schema set above"),
        )),
    };
    let procurement: Arc<dyn chalk_core::db::repository::ProcurementRepository> = match &pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p.clone())),
        DatabasePool::Postgres(p) => Arc::new(PostgresRepository::new(
            p.clone(),
            pg_schema.clone().expect("postgres schema set above"),
        )),
    };
    let dashboard_shares: Arc<dyn chalk_core::db::repository::DashboardShareRepository> =
        match &pool {
            DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p.clone())),
            DatabasePool::Postgres(p) => Arc::new(PostgresRepository::new(
                p.clone(),
                pg_schema.clone().expect("postgres schema set above"),
            )),
        };
    let repairs: Arc<dyn chalk_core::db::repository::RepairRepository> = match &pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p.clone())),
        DatabasePool::Postgres(p) => Arc::new(PostgresRepository::new(
            p.clone(),
            pg_schema.clone().expect("postgres schema set above"),
        )),
    };
    let kb: Arc<dyn chalk_core::db::repository::KbRepository> = match &pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p.clone())),
        DatabasePool::Postgres(p) => Arc::new(PostgresRepository::new(
            p.clone(),
            pg_schema.clone().expect("postgres schema set above"),
        )),
    };
    let csat: Arc<dyn chalk_core::db::repository::CsatRepository> = match &pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p.clone())),
        DatabasePool::Postgres(p) => Arc::new(PostgresRepository::new(
            p.clone(),
            pg_schema.clone().expect("postgres schema set above"),
        )),
    };
    let tenant_config_inner: Arc<dyn chalk_core::db::repository::TenantConfigRepo> = match &pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p.clone())),
        DatabasePool::Postgres(p) => Arc::new(PostgresRepository::new(
            p.clone(),
            pg_schema.clone().expect("postgres schema set above"),
        )),
    };
    let change_sets_for_jobs = change_sets.clone();
    let jobs_for_console = jobs_repo.clone();
    let runs_for_console = sync_state.clone();
    let assets_for_jobs = assets.clone();
    let events_for_jobs = asset_events.clone();
    let state_for_jobs = sync_state;
    let roster_for_jobs = roster;

    // Sealed per-tenant config, if a master key is on disk.
    //
    // `chalk init` writes `chalk.key`, so this is present on any install set up
    // the normal way. An install missing it — an upgrade from before the key
    // existed, or a hand-assembled data directory — keeps the previous
    // behaviour: settings pages say "not configured" and TOML remains the only
    // source. That is a degraded mode, not a failure, so it warns rather than
    // refusing to start a server that otherwise works.
    let key_path = super::init::master_key_path(&config);
    let sealing: Option<Arc<dyn chalk_core::db::repository::TenantConfigRepo>> =
        match chalk_core::db::sealing::SealingConfigRepo::load_key(&key_path) {
            Ok(master_key) => {
                info!("Per-tenant configuration is stored sealed in the database");
                Some(Arc::new(chalk_core::db::sealing::SealingConfigRepo::new(
                    tenant_config_inner,
                    master_key,
                )))
            }
            Err(e) => {
                warn!(
                    "no usable master key at {} ({e}); settings pages will stay \
                     read-only and configuration comes from chalk.toml alone",
                    key_path.display()
                );
                None
            }
        };

    // The worker gets the same sealed config the console writes to, so a key
    // uploaded through the browser is the one the next sync uses.
    let sealing_for_jobs = sealing.clone();

    // The console dogfoods its own IdP (SS-6): a per-boot OIDC client whose
    // secret lives only in this process. Requires the IdP to actually mount
    // (module + enabled + signing key) and a public URL for the redirects.
    let console_sso: Option<std::sync::Arc<chalk_console::ConsoleSso>> =
        if config.modules.roster_sso && config.idp.enabled && load_signing_key(&config).is_some() {
            config.chalk.public_url.clone().map(|base| {
                let secret = chalk_console::csrf::generate_csrf_token();
                std::sync::Arc::new(chalk_console::ConsoleSso {
                    client_id: chalk_idp::oidc::CONSOLE_CLIENT_ID.to_string(),
                    client_secret: secret,
                    authorize_url: format!("{base}/idp/oidc/authorize"),
                    token_url: format!("{base}/idp/oidc/token"),
                    userinfo_url: format!("{base}/idp/oidc/userinfo"),
                    redirect_uri: format!("{base}/login/sso/callback"),
                })
            })
        } else {
            None
        };

    let mut state = chalk_console::AppState::new(repo.clone(), config.clone())
        .with_assets(assets, asset_events)
        .with_device_sync(jobs_for_console, runs_for_console)
        .with_change_sets(change_sets)
        .with_tickets(tickets)
        .with_console_users(console_users)
        .with_charges(charges)
        .with_canned_responses(canned_responses)
        .with_saved_views(saved_views)
        .with_routing_rules(routing_rules)
        .with_csat(csat)
        .with_kb(kb)
        .with_custody(custody)
        .with_attestations(attestations)
        .with_items(items)
        .with_asset_reports(asset_reports)
        .with_permission_sets(permission_sets)
        .with_procurement(procurement)
        .with_dashboard_shares(dashboard_shares)
        .with_repairs(repairs)
        // Attachments live beside the database, so backing up the data
        // directory backs up the whole install — the property `docker-compose`
        // and every restore instruction already rely on.
        .with_attachments(Arc::new(chalk_core::attachments::FsAttachmentStore::new(
            chalk_core::attachments::default_root(&config.chalk.data_dir),
        )));

    // Outbound mail, if this district configured a server of its own.
    //
    // Note `with_mailer`, not `with_magic_login`: the latter selects how the
    // *admin console* authenticates, and configuring SMTP so the help desk can
    // send a sign-in link must not take away the operator's password.
    if let Some(smtp) = config.mail.clone() {
        info!(
            "Outbound mail via {}:{} ({})",
            smtp.host, smtp.port, smtp.security
        );
        state = state.with_mailer(Arc::new(chalk_core::mail::SmtpMailer::new(smtp)));
    } else if config.modules.helpdesk {
        info!(
            "No [mail] configured — staff cannot sign in to the help portal by email.              The portal says so rather than promising a link it cannot send."
        );
    }
    if let Some(repo) = sealing {
        state = state.with_tenant_config(repo);
    }
    if let Some(sso) = &console_sso {
        state = state.with_console_sso(sso.clone());
        info!("Console SSO via the local IdP is available on the login page");
    }
    // Every SSO-partner change the console makes (and every settings save)
    // calls this hook; the IdP routes are rebuilt on the next request.
    let partner_changes = Arc::new(AtomicU64::new(0));
    let changes = partner_changes.clone();
    state = state.with_sso_invalidator(
        String::new(),
        Arc::new(move |_tenant: &str| {
            changes.fetch_add(1, Ordering::SeqCst);
        }),
    );
    let state = Arc::new(state);

    // One stop request for every background task, sent when the shutdown
    // signal arrives: supervisors stop restarting, and the job worker
    // finishes the job in hand and claims no other (see `Drain`).
    let mut drain = Drain::new();

    // The daily fleet digest (GP-5): one email a day to [chalk] alerts_email
    // when daily_digest is on. A plain 24-hour loop rather than a job row —
    // a missed tick during downtime costs one digest, which is the right
    // price for zero new machinery.
    if config.chalk.daily_digest {
        let digest_state = state.clone();
        supervise("fleet_digest", RESTART_DELAY, drain.stop(), move || {
            let digest_state = digest_state.clone();
            async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(24 * 60 * 60)).await;
                    if chalk_console::dashboard::send_digest(&digest_state).await {
                        tracing::info!("fleet digest sent");
                    }
                }
            }
        });
    }
    // The background worker. Started before the server binds so an operator
    // never sees a queue that accepts work nothing is draining.
    //
    // Spawning it here rather than reaching into the console is the whole
    // point of the job design: the console enqueues rows through
    // `JobRepository` and knows nothing about `chalk-devices`, while this
    // binary — which already depends on it — supplies the handler.
    // Started whenever a credential could exist in either source. Gating on
    // the TOML flag alone would leave the worker down on exactly the install
    // that just configured Google through the console.
    if config.device_sync.enabled
        || sealing_for_jobs.is_some()
        || config.mdm.intune.is_configured()
        || config.mdm.jamf.is_configured()
    {
        let config = config.clone();
        let stop = drain.stop();
        // Rebuilt on every (re)start: `run_until` consumes the runner. Its
        // supervisor is awaited on shutdown, so a running job is finished
        // and settled instead of cancelled with its lease held.
        let worker = supervise("job_worker", RESTART_DELAY, drain.stop(), move || {
            crate::jobs::build_runner(
                config.clone(),
                jobs_repo.clone(),
                (
                    assets_for_jobs.clone(),
                    events_for_jobs.clone(),
                    state_for_jobs.clone(),
                    roster_for_jobs.clone(),
                ),
                sealing_for_jobs.clone(),
                change_sets_for_jobs.clone(),
            )
            .run_until(stop.clone().requested())
        });
        drain.wait_for("job_worker", worker);
        info!("Background job worker started");
    } else {
        info!("Device sync disabled — background job worker not started");
    }

    // The webhook retry worker. Without it a delivery whose first attempt
    // failed sat in `retrying` until someone ran `chalk webhook
    // retry-pending` by hand, although the partner docs promise automatic
    // retries. Claims make it safe beside that command.
    let retry_repo = repo.clone();
    supervise("webhook_retry", RESTART_DELAY, drain.stop(), move || {
        webhook_retry_loop(retry_repo.clone())
    });
    info!("Webhook retry worker started");

    // Anonymous telemetry, only with `[chalk.telemetry] enabled = true`
    // (formal/tla/Telemetry.tla): one report shortly after startup, then one
    // a day. The schedule is built here, once, so a restart after a panic
    // keeps it. The task is not awaited at shutdown and a failed report is
    // logged and dropped: telemetry can neither fail nor hold up the server.
    if let Some(telemetry) = TelemetryTask::from_config(&config, repo.clone(), Cadence::DAILY) {
        info!(
            "Anonymous telemetry is on: a report goes to {} {} minutes after startup and \
             once a day after that. RUST_LOG=chalk_telemetry=debug logs each report's body.",
            telemetry.endpoint(),
            Cadence::DAILY.first.as_secs() / 60
        );
        supervise("telemetry", RESTART_DELAY, drain.stop(), move || {
            telemetry.clone().run()
        });
    }

    // Serving SAML, OIDC, the launcher portal and the Clever/ClassLink compat
    // endpoints is Chalk acting as an identity provider *for the rest of the
    // district* — the `roster_sso` module. `idp.enabled` remains the operator's
    // own switch; the module is whether this deployment has the capability at
    // all, and a module the tenant does not have must not be reachable however
    // the rest of the file is configured.
    if config.idp.enabled && !idp_mounted(&config) {
        info!("IDP configured but the roster/SSO module is off — not mounting it");
    }
    let idp = IdpRoutes {
        config: config.clone(),
        repo: repo.clone(),
        console_sso: console_sso.clone(),
        signing_key: load_signing_key(&config),
        signing_cert: load_signing_cert(&config),
    };
    if idp.mounted() && config.idp.google.is_some() {
        warn!(
            "The [idp.google] config section is deprecated. \
             Consider migrating to [[sso_partners]] format for Google SSO."
        );
    }
    let app = Arc::new(LiveApp::new(chalk_console::router(state), idp, partner_changes).await)
        .into_router();

    // Add security headers
    let app = app
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::REFERRER_POLICY,
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        ));

    let addr = format!("0.0.0.0:{}", port);
    let listener = match TcpListener::bind(&addr).await {
        Ok(listener) => listener,
        Err(e) => {
            // The workers are already running: a job claimed before the bind
            // failed is finished, not cut off, before the error exits.
            drain.finish().await;
            return Err(e.into());
        }
    };

    println!("Chalk admin console listening on http://{}", addr);
    info!("Starting server on {}", addr);

    let stopper = drain.stopper();
    let served = axum::serve(listener, with_peer_addresses(app))
        .with_graceful_shutdown(async move {
            let name = shutdown.wait().await;
            info!("Received {name}, shutting down");
            // Stop claiming jobs now, while in-flight requests drain.
            stopper.request();
        })
        .await;
    // Requests are drained; wait for the job in hand before exiting.
    drain.finish().await;
    served?;

    info!("Server shut down gracefully");
    Ok(())
}

/// The service `axum::serve` runs: the app, with each connection's peer
/// address attached as `ConnectInfo<SocketAddr>`.
///
/// Without it no handler could see the peer, so the console's login limiter
/// (`rate_limit_key`) fell back to the rightmost `X-Forwarded-For` entry,
/// which the client writes itself when nothing sits in front of Chalk:
/// a script could put a fresh address on every attempt and never run out
/// of tries. With the peer known, a client that connects directly is charged
/// to its own address whatever its headers say.
fn with_peer_addresses(app: Router) -> IntoMakeServiceWithConnectInfo<Router, SocketAddr> {
    app.into_make_service_with_connect_info::<SocketAddr>()
}

/// A stop request shared by every background task. Cheap to clone; once
/// sent it stays sent.
#[derive(Clone)]
struct StopRequest(tokio::sync::watch::Receiver<bool>);

impl StopRequest {
    fn is_requested(&self) -> bool {
        *self.0.borrow()
    }

    /// Resolve once the stop has been requested (at once if it already was).
    async fn requested(mut self) {
        // An error means the sender is gone: nothing can ask any more, so
        // treat it as asked.
        let _ = self.0.wait_for(|stop| *stop).await;
    }
}

/// Sends the stop request.
struct Stopper(tokio::sync::watch::Sender<bool>);

impl Stopper {
    fn request(&self) {
        self.0.send_replace(true);
    }
}

/// Graceful shutdown of the background tasks.
///
/// Every supervisor stops restarting its task once the stop is requested.
/// The tasks registered with [`wait_for`](Self::wait_for) (the job worker)
/// are also awaited: `JobRunner::run_until` finishes the job in hand and
/// claims no other, so shutdown no longer cancels a job mid-run, leaving its
/// lease for the next start's sweep to fail. The rest (webhook retries, the
/// digest) are cancelled where they stand when the runtime drops; their
/// work is retried from durable state.
struct Drain {
    stopper: Arc<Stopper>,
    stop: StopRequest,
    awaited: Vec<(&'static str, tokio::task::JoinHandle<()>)>,
}

impl Drain {
    fn new() -> Self {
        let (tx, rx) = tokio::sync::watch::channel(false);
        Self {
            stopper: Arc::new(Stopper(tx)),
            stop: StopRequest(rx),
            awaited: Vec::new(),
        }
    }

    /// The stop request, for a supervisor or a task to watch.
    fn stop(&self) -> StopRequest {
        self.stop.clone()
    }

    /// What the shutdown signal handler calls to request the stop.
    fn stopper(&self) -> Arc<Stopper> {
        self.stopper.clone()
    }

    /// Await this supervisor before exiting.
    fn wait_for(&mut self, name: &'static str, task: tokio::task::JoinHandle<()>) {
        self.awaited.push((name, task));
    }

    /// Request the stop (if the signal handler has not already) and wait for
    /// every awaited task to return.
    async fn finish(self) {
        self.stopper.request();
        for (name, task) in self.awaited {
            info!("Waiting for {name} to finish its current work");
            if let Err(e) = task.await {
                warn!("{name} did not stop cleanly: {e}");
            }
        }
    }
}

/// Everything the IdP's routes are built from, besides the partner list.
struct IdpRoutes {
    config: ChalkConfig,
    repo: Arc<dyn ChalkRepository>,
    console_sso: Option<Arc<chalk_console::ConsoleSso>>,
    signing_key: Option<Vec<u8>>,
    signing_cert: Option<String>,
}

impl IdpRoutes {
    /// Whether this install serves the IdP at all.
    fn mounted(&self) -> bool {
        idp_mounted(&self.config)
    }

    /// The SSO partners as they are now: TOML, database, legacy Google, and
    /// the per-boot console client (SS-6), whose secret lives only in this
    /// process so the IdP and the console agree on it.
    async fn partners(&self) -> Vec<SsoPartner> {
        let mut partners = resolve_sso_partners(&self.config, self.repo.as_ref()).await;
        if let Some(sso) = &self.console_sso {
            partners.push(SsoPartner {
                id: "chalk-console".to_string(),
                name: "Chalk Console".to_string(),
                logo_url: None,
                protocol: SsoProtocol::Oidc,
                enabled: true,
                source: SsoPartnerSource::Toml,
                tenant_id: None,
                roles: Vec::new(),
                audience: None,
                saml_entity_id: None,
                saml_acs_url: None,
                oidc_client_id: Some(sso.client_id.clone()),
                oidc_client_secret: Some(sso.client_secret.clone()),
                oidc_redirect_uris: vec![sso.redirect_uri.clone()],
                launch_url: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            });
        }
        partners
    }

    /// SAML and the login pages at /idp, OIDC at /idp/oidc (with a signing
    /// key), the Clever and ClassLink compat routes at the root (while an
    /// enabled partner of that kind exists), and the portal at /portal.
    async fn build(&self) -> Router {
        if !self.mounted() {
            return Router::new();
        }
        let partners = self.partners().await;
        let (config, repo) = (&self.config, &self.repo);
        let public_url = config
            .chalk
            .public_url
            .clone()
            .unwrap_or_else(|| "https://chalk.local".to_string());
        let of_kind = |protocol: SsoProtocol| -> Vec<SsoPartner> {
            partners
                .iter()
                .filter(|p| p.protocol == protocol)
                .cloned()
                .collect()
        };
        let any_enabled =
            |protocol: SsoProtocol| partners.iter().any(|p| p.protocol == protocol && p.enabled);

        let idp_state = Arc::new(IdpState::new(
            repo.clone(),
            config.clone(),
            partners.clone(),
            self.signing_key.clone(),
            self.signing_cert.clone(),
        ));
        let mut app = Router::new().nest("/idp", idp_router(idp_state));

        if let Some(key) = &self.signing_key {
            let oidc_state = Arc::new(OidcState::new(
                repo.clone(),
                partners.clone(),
                key.clone(),
                public_url.clone(),
            ));
            app = app.nest("/idp/oidc", oidc_router(oidc_state));
        }

        if any_enabled(SsoProtocol::CleverCompat) {
            match &self.signing_key {
                Some(key) => {
                    let clever_state = Arc::new(CleverCompatState::new(
                        repo.clone(),
                        of_kind(SsoProtocol::CleverCompat),
                        key.clone(),
                        public_url.clone(),
                        config.chalk.instance_name.replace(' ', "-").to_lowercase(),
                        config.chalk.instance_name.clone(),
                    ));
                    app = app.merge(clever_compat_router(clever_state));
                }
                None => warn!("Clever-compatible partners configured but no signing key available"),
            }
        }

        if any_enabled(SsoProtocol::ClassLinkCompat) {
            match &self.signing_key {
                Some(key) => {
                    let classlink_state = Arc::new(ClassLinkCompatState::new(
                        repo.clone(),
                        of_kind(SsoProtocol::ClassLinkCompat),
                        key.clone(),
                        public_url,
                    ));
                    app = app.merge(classlink_compat_router(classlink_state));
                }
                None => {
                    warn!("ClassLink-compatible partners configured but no signing key available")
                }
            }
        }

        let partner_count = partners.len();
        let portal_state = Arc::new(IdpState::new(
            repo.clone(),
            config.clone(),
            partners,
            self.signing_key.clone(),
            self.signing_cert.clone(),
        ));
        info!("IdP routes built for {partner_count} SSO partner(s)");
        app.nest("/portal", chalk_idp::portal::portal_router(portal_state))
    }
}

/// The app every request is answered by, with the IdP's routes kept in step
/// with the SSO partners.
///
/// They used to be built once, at boot. A partner added, edited, disabled
/// or deleted in the console afterwards changed the portal at once (it reads
/// the database) while SAML, OIDC, Clever and ClassLink kept answering from
/// the boot-time list until a restart: a new app's sign-ins were refused, a
/// disabled one kept working, and the Clever/ClassLink routes did not exist
/// at all unless such a partner did at boot. Now each change the console
/// makes bumps `changes` (the SSO invalidator hook, which the hosted runtime
/// uses for the same purpose), and the next request rebuilds the routes
/// before it is answered. A rebuild starts a fresh login throttle, as a
/// hosted tenant's does.
struct LiveApp {
    console: Router,
    idp: IdpRoutes,
    changes: Arc<AtomicU64>,
    current: tokio::sync::RwLock<(u64, Router)>,
    rebuilding: tokio::sync::Mutex<()>,
}

impl LiveApp {
    async fn new(console: Router, idp: IdpRoutes, changes: Arc<AtomicU64>) -> Self {
        let seen = changes.load(Ordering::SeqCst);
        let router = console.clone().merge(idp.build().await);
        Self {
            console,
            idp,
            changes,
            current: tokio::sync::RwLock::new((seen, router)),
            rebuilding: tokio::sync::Mutex::new(()),
        }
    }

    /// The current app, if no partner changed since it was built.
    async fn fresh(&self) -> Option<Router> {
        let current = self.current.read().await;
        (current.0 == self.changes.load(Ordering::SeqCst)).then(|| current.1.clone())
    }

    /// The app to answer a request with, rebuilt first if it is stale.
    async fn router(&self) -> Router {
        if let Some(router) = self.fresh().await {
            return router;
        }
        let _one_rebuild_at_a_time = self.rebuilding.lock().await;
        if let Some(router) = self.fresh().await {
            return router;
        }
        // The change count is read BEFORE the partners are: a change that
        // lands while they are being read leaves this build marked stale,
        // so the next request builds again rather than losing the change.
        let seen = self.changes.load(Ordering::SeqCst);
        let router = self.console.clone().merge(self.idp.build().await);
        *self.current.write().await = (seen, router.clone());
        router
    }

    /// One router that hands each request to the current app.
    fn into_router(self: Arc<Self>) -> Router {
        Router::new().fallback_service(tower::service_fn(move |req: axum::extract::Request| {
            let live = self.clone();
            async move { live.router().await.oneshot(req).await }
        }))
    }
}

/// Keep a background task running for the life of the server.
///
/// Every long-running task `serve` starts goes through here. A bare
/// `tokio::spawn` whose task panics (a handler bug, an `expect` on a bad
/// row) or returns just ends: the panic lands in a `JoinHandle` nobody
/// holds, and the job queue, webhook retries or digest stop until the next
/// restart while the console keeps accepting work for them. The supervisor
/// logs the death at error level and starts a fresh instance after `delay`.
///
/// It stops when `stop` is requested (a task that returns after that is
/// done, not dead) or when the runtime shuts down and cancels it. The
/// returned handle resolves when it has stopped.
fn supervise<F, Fut>(
    name: &'static str,
    delay: std::time::Duration,
    stop: StopRequest,
    mut start: F,
) -> tokio::task::JoinHandle<()>
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        loop {
            if stop.is_requested() {
                return;
            }
            let ended = tokio::spawn(start()).await;
            if stop.is_requested() {
                return;
            }
            match ended {
                Ok(()) => tracing::error!("background task {name} stopped; restarting it"),
                Err(e) if e.is_panic() => {
                    tracing::error!("background task {name} panicked; restarting it")
                }
                // Cancelled: the runtime is going down with the server.
                Err(_) => return,
            }
            tokio::select! {
                () = stop.clone().requested() => return,
                () = tokio::time::sleep(delay) => {}
            }
        }
    })
}

/// Drain the webhook retry queue forever, on the engine's poll interval. A
/// failed pass (the database briefly unreachable) is logged and the loop
/// carries on — the queue is durable, so the next pass picks up the rest.
async fn webhook_retry_loop(repo: Arc<dyn ChalkRepository>) {
    let engine = chalk_core::webhooks::delivery::WebhookDeliveryEngine::new();
    let interval = engine.poll_interval();
    loop {
        if let Err(e) = engine.process_pending_retries(repo.as_ref()).await {
            warn!("webhook retry pass failed: {e}");
        }
        tokio::time::sleep(interval).await;
    }
}

/// Whether this install serves the IdP: the roster/SSO module is on and
/// `[idp] enabled` says so.
fn idp_mounted(config: &ChalkConfig) -> bool {
    config.modules.roster_sso && config.idp.enabled
}

/// Most sync runs [`sis_syncs_since`] reads back: a day of one a minute.
const MAX_SYNC_RUNS_READ: i64 = 24 * 60;

/// Anonymous telemetry for `serve`, when the operator opted in.
///
/// Each time a report falls due it reads the numbers from the database: the
/// student count (which the collector buckets), the SIS sync runs of the
/// last 24 hours, and the hours since startup. Only `TelemetryReport`'s
/// fields leave the process; if the numbers cannot be read, nothing does.
struct TelemetryTask {
    schedule: ScheduledReports,
    collector: TelemetryCollector,
    input: TelemetryInput,
    repo: Arc<dyn ChalkRepository>,
    sync_provider: &'static str,
    started: tokio::time::Instant,
}

impl TelemetryTask {
    /// The task, with its schedule starting now, or `None` unless
    /// `[chalk.telemetry] enabled = true`: then no reporter exists and
    /// nothing is ever sent.
    fn from_config(
        config: &ChalkConfig,
        repo: Arc<dyn ChalkRepository>,
        cadence: Cadence,
    ) -> Option<Arc<Self>> {
        let reporter = TelemetryReporter::opted_in(
            config.chalk.telemetry.enabled,
            config.chalk.telemetry.endpoint.clone(),
        )?;
        Some(Arc::new(Self {
            schedule: ScheduledReports::new(reporter, cadence),
            collector: TelemetryCollector::new(env!("CARGO_PKG_VERSION").to_string()),
            input: telemetry_input(config),
            repo,
            sync_provider: super::status::sync_run_provider_label(config),
            started: tokio::time::Instant::now(),
        }))
    }

    fn endpoint(&self) -> &str {
        self.schedule.endpoint()
    }

    /// Report on the schedule until cancelled.
    async fn run(self: Arc<Self>) {
        self.schedule.run(|| self.collect()).await
    }

    /// This moment's report, or `None` if the database cannot say.
    async fn collect(&self) -> Option<TelemetryReport> {
        let since = Utc::now() - chrono::Duration::hours(24);
        let counts = async {
            let students = self.repo.get_user_counts().await?.students;
            let syncs = sis_syncs_since(self.repo.as_ref(), self.sync_provider, since).await?;
            chalk_core::error::Result::Ok((students, syncs))
        };
        match counts.await {
            Ok((students, syncs)) => Some(self.collector.collect_report(
                &self.input,
                u64::try_from(students).unwrap_or(0),
                syncs,
                u32::try_from(self.started.elapsed().as_secs() / 3600).unwrap_or(u32::MAX),
            )),
            Err(e) => {
                tracing::debug!(
                    "no telemetry report this time: the counts could not be read ({e})"
                );
                None
            }
        }
    }
}

/// What the collector is told about this install: the SIS *type* (never
/// its URL), the database driver, and which features are on. Nothing that
/// names the district.
fn telemetry_input(config: &ChalkConfig) -> TelemetryInput {
    let sis_provider = match (&config.sis.provider, config.sis.enabled) {
        (Some(provider), true) => provider.wire_name(),
        _ => "none",
    };
    let db_driver = match config.chalk.database.driver {
        DatabaseDriver::Sqlite => "sqlite",
        DatabaseDriver::Postgres => "postgres",
    };
    TelemetryInput {
        sis_provider: sis_provider.to_string(),
        db_driver: db_driver.to_string(),
        idp_enabled: idp_mounted(config),
        google_sync_enabled: config.google_sync.enabled,
        agent_enabled: config.agent.enabled,
        marketplace_enabled: config.marketplace.enabled,
    }
}

/// Sync runs recorded under `provider` that started at or after `since`.
/// Runs are numbered as they start, so this reads back from the latest one
/// and stops at the first older run (or after [`MAX_SYNC_RUNS_READ`]).
async fn sis_syncs_since(
    repo: &dyn ChalkRepository,
    provider: &str,
    since: DateTime<Utc>,
) -> chalk_core::error::Result<u32> {
    let Some(latest) = repo.get_latest_sync_run(provider).await? else {
        return Ok(0);
    };
    let mut count = 0u32;
    let floor = (latest.id - MAX_SYNC_RUNS_READ).max(0);
    let mut id = latest.id;
    while id > floor {
        if let Some(run) = repo.get_sync_run(id).await? {
            if run.started_at < since {
                break;
            }
            if run.provider == provider {
                count += 1;
            }
        }
        id -= 1;
    }
    Ok(count)
}

/// Resolve SSO partners from TOML config, database, and legacy Google config.
///
/// Priority: TOML entries take precedence over DB entries (matched by entity_id
/// or client_id). Legacy `[idp.google]` config is synthesized as a partner if
/// no matching partner already exists.
async fn resolve_sso_partners(config: &ChalkConfig, repo: &dyn ChalkRepository) -> Vec<SsoPartner> {
    let mut partners: Vec<SsoPartner> = Vec::new();
    let now = Utc::now();

    // 1. Load from TOML config
    for (i, cfg) in config.sso_partners.iter().enumerate() {
        let protocol = match cfg.protocol.as_str() {
            "saml" => SsoProtocol::Saml,
            "oidc" => SsoProtocol::Oidc,
            "clever-compatible" | "clever_compat" => SsoProtocol::CleverCompat,
            "classlink-compatible" | "classlink_compat" => SsoProtocol::ClassLinkCompat,
            other => {
                warn!(
                    "Unknown SSO protocol '{}' for partner '{}', skipping",
                    other, cfg.name
                );
                continue;
            }
        };

        let id = match protocol {
            SsoProtocol::Saml => cfg
                .saml_entity_id
                .clone()
                .unwrap_or_else(|| format!("toml-saml-{i}")),
            SsoProtocol::Oidc | SsoProtocol::CleverCompat | SsoProtocol::ClassLinkCompat => cfg
                .oidc_client_id
                .clone()
                .unwrap_or_else(|| format!("toml-oidc-{i}")),
            SsoProtocol::Link => format!("toml-link-{i}"),
        };

        partners.push(SsoPartner {
            id,
            name: cfg.name.clone(),
            logo_url: cfg.logo_url.clone(),
            protocol,
            enabled: cfg.enabled,
            source: SsoPartnerSource::Toml,
            tenant_id: None,
            roles: cfg.roles.clone(),
            audience: None,
            saml_entity_id: cfg.saml_entity_id.clone(),
            saml_acs_url: cfg.saml_acs_url.clone(),
            oidc_client_id: cfg.oidc_client_id.clone(),
            oidc_client_secret: cfg.oidc_client_secret.clone(),
            oidc_redirect_uris: cfg.oidc_redirect_uris.clone(),
            launch_url: None,
            created_at: now,
            updated_at: now,
        });
    }

    // 2. Load from database (DB-sourced or marketplace-sourced partners)
    match repo.list_sso_partners().await {
        Ok(db_partners) => {
            for db_partner in db_partners {
                // Skip if a TOML partner already covers this entity_id or client_id
                let already_exists = partners.iter().any(|p| {
                    if let (Some(a), Some(b)) = (&p.saml_entity_id, &db_partner.saml_entity_id) {
                        if a == b {
                            return true;
                        }
                    }
                    if let (Some(a), Some(b)) = (&p.oidc_client_id, &db_partner.oidc_client_id) {
                        if a == b {
                            return true;
                        }
                    }
                    false
                });

                if !already_exists {
                    partners.push(db_partner);
                }
            }
        }
        Err(e) => {
            warn!("Failed to load SSO partners from database: {e}");
        }
    }

    // 3. Synthesize Google SSO as a partner if configured and not already present
    if let Some(ref google) = config.idp.google {
        let google_entity_id = &google.google_entity_id;
        let already_exists = partners
            .iter()
            .any(|p| p.saml_entity_id.as_deref() == Some(google_entity_id));

        if !already_exists {
            partners.push(SsoPartner {
                id: format!("google-{}", google.workspace_domain),
                name: format!("Google Workspace ({})", google.workspace_domain),
                logo_url: None,
                protocol: SsoProtocol::Saml,
                enabled: true,
                source: SsoPartnerSource::Toml,
                tenant_id: None,
                roles: vec![],
                audience: None,
                saml_entity_id: Some(google_entity_id.clone()),
                saml_acs_url: Some(google.google_acs_url.clone()),
                oidc_client_id: None,
                oidc_client_secret: None,
                oidc_redirect_uris: vec![],
                launch_url: None,
                created_at: now,
                updated_at: now,
            });
        }
    }

    partners
}

/// Load the SAML signing private key from disk.
fn load_signing_key(config: &ChalkConfig) -> Option<Vec<u8>> {
    let key_path = config.idp.saml_key_path.as_deref()?;
    match std::fs::read(key_path) {
        Ok(bytes) => {
            info!("Loaded SAML signing key from {key_path}");
            Some(bytes)
        }
        Err(e) => {
            warn!("Failed to load SAML signing key from {key_path}: {e}");
            None
        }
    }
}

/// Load the SAML signing certificate from disk.
fn load_signing_cert(config: &ChalkConfig) -> Option<String> {
    let cert_path = config.idp.saml_cert_path.as_deref()?;
    match std::fs::read_to_string(cert_path) {
        Ok(pem) => {
            // Strip PEM headers/footers and whitespace for embedding in XML
            let cert_base64 = pem
                .lines()
                .filter(|l| !l.starts_with("-----"))
                .collect::<Vec<_>>()
                .join("");
            info!("Loaded SAML signing certificate from {cert_path}");
            Some(cert_base64)
        }
        Err(e) => {
            warn!("Failed to load SAML signing certificate from {cert_path}: {e}");
            None
        }
    }
}

/// The signals that stop `serve` gracefully.
///
/// Only Ctrl-C used to be handled. SIGTERM is what `docker stop`, systemd
/// and Kubernetes send, and in the image `chalk` is PID 1 (the entrypoint
/// `exec`s it), where a signal with no handler is *ignored*: every
/// `docker stop` waited out its timeout and ended in SIGKILL, cutting off
/// in-flight requests instead of draining them.
///
/// `main` installs these before it does anything else for `serve`. They
/// used to be installed after the listener bound, so a stop request during
/// startup (migrations can take a while) was ignored the same way, and the
/// server came up and ran until it was killed.
pub(crate) struct ShutdownSignals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
}

impl ShutdownSignals {
    /// Names, as logged, of every signal that stops the server.
    #[cfg(unix)]
    const NAMES: [&'static str; 2] = ["SIGINT", "SIGTERM"];
    #[cfg(not(unix))]
    const NAMES: [&'static str; 1] = ["SIGINT"];

    /// Install the handlers now. A signal delivered any time after this is
    /// held until [`wait`](Self::wait) collects it.
    pub(crate) fn install() -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            Ok(Self {
                interrupt: signal(SignalKind::interrupt())?,
                terminate: signal(SignalKind::terminate())?,
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {})
        }
    }

    /// Resolve when a shutdown signal arrives, naming it.
    async fn wait(self) -> &'static str {
        #[cfg(unix)]
        {
            let (mut interrupt, mut terminate) = (self.interrupt, self.terminate);
            tokio::select! {
                _ = interrupt.recv() => Self::NAMES[0],
                _ = terminate.recv() => Self::NAMES[1],
            }
        }
        #[cfg(not(unix))]
        {
            tokio::signal::ctrl_c()
                .await
                .expect("failed to install CTRL+C handler");
            Self::NAMES[0]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serialises the env-var tests below; the environment is per-process.
    static ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A migrated in-memory SQLite repository.
    async fn memory_repo() -> Arc<dyn ChalkRepository> {
        match DatabasePool::new_sqlite_memory().await.unwrap() {
            DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
            DatabasePool::Postgres(_) => unreachable!(),
        }
    }

    fn config_without_a_password() -> ChalkConfig {
        let mut config = ChalkConfig::generate_default();
        config.chalk.admin_password_hash = None;
        config
    }

    /// `serve` binds `0.0.0.0`, so "no password" is not a private laptop
    /// setting — it publishes the roster, the help desk and every ticket
    /// attachment to the whole network, with nothing in the UI or the logs to
    /// say so.
    #[test]
    fn a_console_with_no_password_refuses_to_serve() {
        let _guard = ENV.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var(ALLOW_UNAUTHENTICATED);

        let err = assert_the_console_is_not_wide_open(&config_without_a_password())
            .expect_err("an unauthenticated console must not start");
        let msg = err.to_string();
        // The operator needs the way out, not just the refusal — the command
        // that produces a hash did not exist before this guard did.
        assert!(
            msg.contains("admin passwords admin-hash") || msg.contains("admin-hash"),
            "{msg}"
        );
        assert!(msg.contains(ALLOW_UNAUTHENTICATED), "{msg}");
    }

    #[test]
    fn a_console_with_a_password_serves_normally() {
        let _guard = ENV.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var(ALLOW_UNAUTHENTICATED);

        // Set explicitly: `generate_default()` leaves it `None` — it is
        // `chalk init` that writes a hash — so taking the default here would
        // have quietly tested the unauthenticated case twice.
        let mut config = ChalkConfig::generate_default();
        config.chalk.admin_password_hash = Some("$argon2id$v=19$m=19456,t=2,p=1$x$y".to_string());
        assert!(assert_the_console_is_not_wide_open(&config).is_ok());
    }

    /// Chalk behind an authenticating reverse proxy is a real deployment, so
    /// the guard has to have a door. It just has to be one somebody opened on
    /// purpose.
    #[test]
    fn the_opt_out_is_honoured_but_only_when_it_says_yes() {
        let _guard = ENV.lock().unwrap_or_else(|e| e.into_inner());

        for truthy in ["1", "true", "TRUE", "yes"] {
            std::env::set_var(ALLOW_UNAUTHENTICATED, truthy);
            assert!(
                assert_the_console_is_not_wide_open(&config_without_a_password()).is_ok(),
                "{truthy:?} should have opted out"
            );
        }
        // Anything else is not consent. "false" and "0" are the obvious ones;
        // an empty value is the one that matters, because that is what an
        // unset variable looks like in a half-written unit file.
        for falsy in ["", "false", "0", "no", "maybe"] {
            std::env::set_var(ALLOW_UNAUTHENTICATED, falsy);
            assert!(
                assert_the_console_is_not_wide_open(&config_without_a_password()).is_err(),
                "{falsy:?} must not be read as consent"
            );
        }
        std::env::remove_var(ALLOW_UNAUTHENTICATED);
    }

    /// `docker stop` sends SIGTERM, and `chalk` is PID 1 in the image, so an
    /// unhandled SIGTERM was ignored until the SIGKILL that follows it. Both
    /// signals are held from `install` on, even before anyone waits: that is
    /// what lets `main` install them before startup begins.
    #[cfg(unix)]
    #[tokio::test]
    async fn stop_signals_are_caught_from_install_on() {
        for (flag, name) in [("-TERM", "SIGTERM"), ("-INT", "SIGINT")] {
            let signals = ShutdownSignals::install().expect("install handlers");
            let status = std::process::Command::new("kill")
                .args([flag, &std::process::id().to_string()])
                .status()
                .expect("run kill");
            assert!(status.success());
            // Delivered before anyone waits, as during startup.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let caught = tokio::time::timeout(std::time::Duration::from_secs(5), signals.wait())
                .await
                .unwrap_or_else(|_| panic!("{name} must end the wait"));
            assert_eq!(caught, name);
        }
    }

    /// A background task that panicked or returned used to stay dead: the
    /// queue it drained stopped until the next restart, with nothing but a
    /// stderr line to say so.
    #[tokio::test]
    async fn a_supervised_task_is_restarted_after_it_panics_or_returns() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let starts = Arc::new(AtomicUsize::new(0));
        let counter = starts.clone();
        let drain = Drain::new();
        let _supervisor = supervise(
            "test_task",
            std::time::Duration::from_millis(10),
            drain.stop(),
            move || {
                let n = counter.fetch_add(1, Ordering::SeqCst);
                async move {
                    match n {
                        0 => panic!("first run panics"),
                        1 => {} // second run returns
                        _ => std::future::pending::<()>().await,
                    }
                }
            },
        );
        for _ in 0..200 {
            if starts.load(Ordering::SeqCst) >= 3 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!(
            "the task was started {} time(s); it must come back after a panic and a return",
            starts.load(Ordering::SeqCst)
        );
    }

    /// Once the stop is requested a supervisor stops restarting its task and
    /// its handle resolves, so shutdown can await it.
    #[tokio::test]
    async fn a_stopped_supervisor_does_not_restart_its_task() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let starts = Arc::new(AtomicUsize::new(0));
        let counter = starts.clone();
        let drain = Drain::new();
        let supervisor = supervise(
            "test_task",
            std::time::Duration::from_millis(5),
            drain.stop(),
            move || {
                counter.fetch_add(1, Ordering::SeqCst);
                async {}
            },
        );
        while starts.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        drain.stopper().request();
        tokio::time::timeout(std::time::Duration::from_secs(5), supervisor)
            .await
            .expect("the supervisor must stop once asked")
            .unwrap();
        let after = starts.load(Ordering::SeqCst);
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert_eq!(
            starts.load(Ordering::SeqCst),
            after,
            "no restart after stop"
        );
    }

    /// Holds the job it is handed until released.
    struct GatedHandler {
        started: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    #[async_trait::async_trait]
    impl chalk_core::jobs::JobHandler for GatedHandler {
        fn kind(&self) -> chalk_core::models::job::JobKind {
            chalk_core::models::job::JobKind::GoogleDeviceSync
        }

        async fn run(&self, _job: &chalk_core::models::job::Job) -> chalk_core::error::Result<()> {
            self.started.notify_one();
            self.release.notified().await;
            Ok(())
        }
    }

    /// Regression: the job worker had no stop hook, so shutdown cancelled a
    /// running job; it kept its lease and the next start's sweep failed it.
    /// `serve` now drains it exactly as wired here: the supervisor is awaited,
    /// the job in hand finishes and settles, and nothing more is claimed.
    #[tokio::test]
    async fn shutdown_waits_for_the_job_in_hand_and_claims_no_more() {
        use chalk_core::db::repository::JobRepository;
        use chalk_core::jobs::JobRunner;
        use chalk_core::models::job::{JobKind, JobStatus, NewJob};

        let pool = DatabasePool::new_sqlite_memory().await.unwrap();
        let DatabasePool::Sqlite(p) = pool else {
            unreachable!()
        };
        let repo = Arc::new(SqliteRepository::new(p));
        let first = repo
            .enqueue(&NewJob::now(JobKind::GoogleDeviceSync))
            .await
            .unwrap();
        let handler = Arc::new(GatedHandler {
            started: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });

        let mut drain = Drain::new();
        let stop = drain.stop();
        let (jobs, h) = (repo.clone(), handler.clone());
        let worker = supervise("job_worker", RESTART_DELAY, drain.stop(), move || {
            JobRunner::new(jobs.clone())
                .register(h.clone())
                .with_poll_interval(std::time::Duration::from_millis(5))
                .run_until(stop.clone().requested())
        });
        drain.wait_for("job_worker", worker);

        handler.started.notified().await;
        let second = repo
            .enqueue(&NewJob::now(JobKind::GoogleDeviceSync))
            .await
            .unwrap();
        let shutdown = tokio::spawn(drain.finish());
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            !shutdown.is_finished(),
            "shutdown must wait for the job in hand"
        );

        handler.release.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(5), shutdown)
            .await
            .expect("shutdown completes once the job is settled")
            .unwrap();
        let first = repo.get_job(&first.id).await.unwrap().unwrap();
        assert_eq!(first.status, JobStatus::Succeeded);
        let second = repo.get_job(&second.id).await.unwrap().unwrap();
        assert_eq!(second.status, JobStatus::Queued, "claimed after the stop");
    }

    /// Regression: `serve` ran without connect info, so the console's login
    /// limiter never saw the peer and charged the rightmost X-Forwarded-For
    /// entry, which a client connecting directly writes itself: a fresh
    /// address per attempt meant unlimited attempts. Served the way `run`
    /// serves, a direct peer is charged to its own address.
    #[tokio::test]
    async fn a_direct_peer_is_charged_whatever_it_forwards() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use chalk_console::auth::LOGIN_BUCKET_CAPACITY;

        let repo = memory_repo().await;
        let mut config = ChalkConfig::generate_default();
        config.chalk.admin_password_hash =
            Some(chalk_console::auth::hash_password("right").unwrap());
        config.idp.enabled = false;
        let app = || {
            let state = Arc::new(chalk_console::AppState::new(repo.clone(), config.clone()));
            let idp = IdpRoutes {
                config: config.clone(),
                repo: repo.clone(),
                console_sso: None,
                signing_key: None,
                signing_cert: None,
            };
            async move {
                Arc::new(
                    LiveApp::new(
                        chalk_console::router(state),
                        idp,
                        Arc::new(AtomicU64::new(0)),
                    )
                    .await,
                )
                .into_router()
            }
        };
        let attempt = |n: u32| {
            Request::builder()
                .method("POST")
                .uri("/login")
                .header("content-type", "application/x-www-form-urlencoded")
                // Every entry rotates: no proxy appended anything.
                .header("x-forwarded-for", format!("198.51.100.{n}"))
                .body(Body::from("password=wrong"))
                .unwrap()
        };

        // Without the peer address, rotating the header never runs dry.
        let blind = app().await;
        for n in 0..=LOGIN_BUCKET_CAPACITY {
            let status = blind.clone().oneshot(attempt(n)).await.unwrap().status();
            assert_ne!(status, StatusCode::TOO_MANY_REQUESTS);
        }

        // As served: each connection carries its peer address.
        let served = with_peer_addresses(app().await);
        let mut last = StatusCode::OK;
        for n in 0..=LOGIN_BUCKET_CAPACITY {
            let peer = SocketAddr::from(([203, 0, 113, 9], 40_000 + n as u16));
            let connection = served.clone().oneshot(peer).await.unwrap();
            last = connection.oneshot(attempt(n)).await.unwrap().status();
        }
        assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    }

    /// The text of `fn` starting at `signature`, up to its closing brace.
    fn fn_body<'a>(src: &'a str, signature: &str) -> &'a str {
        let start = src
            .find(signature)
            .unwrap_or_else(|| panic!("{signature} not found"));
        let len = src[start..].find("\n}\n").expect("function end");
        &src[start..start + len]
    }

    #[test]
    fn conforms_to_tla_serve_lifecycle() {
        let spec = chalk_formal::Spec::load("ServeLifecycle");
        let src = include_str!("serve.rs");
        let shipped = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        let run = fn_body(shipped, "pub async fn run(");
        let main = fn_body(include_str!("../main.rs"), "async fn main()");

        // Each step's marker, in StartupSteps order; the first two are in
        // main, which calls serve::run after them.
        let steps: [(&str, &str, &str); 9] = [
            ("install_signals", main, "ShutdownSignals::install()"),
            ("resolve_config", main, "resolve_config_path(cli.config"),
            ("load_config", run, "ChalkConfig::load("),
            (
                "auth_guard",
                run,
                "assert_the_console_is_not_wide_open(&config)",
            ),
            ("migrate", run, "run_migrations_postgres("),
            ("wire_state", run, "chalk_console::AppState::new("),
            ("spawn_workers", run, "supervise("),
            ("bind", run, "TcpListener::bind("),
            ("serve", run, "axum::serve("),
        ];
        spec.assert_value(
            "StartupSteps",
            chalk_formal::Value::Tuple(
                steps
                    .iter()
                    .map(|(name, _, _)| chalk_formal::Value::from(*name))
                    .collect(),
            ),
        );
        let at = |body: &str, marker: &str| {
            body.find(marker)
                .unwrap_or_else(|| panic!("startup marker {marker:?} not found"))
        };
        for pair in steps.windows(2) {
            let ((a, body_a, marker_a), (b, body_b, marker_b)) = (pair[0], pair[1]);
            if std::ptr::eq(body_a, body_b) {
                assert!(
                    at(body_a, marker_a) < at(body_b, marker_b),
                    "startup step {a} must come before {b}"
                );
            }
        }

        // Every background task, by its supervisor name; the ones started
        // unconditionally sit at the top level of run, outside any `if`.
        let name_after = |rest: &str| rest[..rest.find('"').unwrap()].to_string();
        spec.assert_strings(
            "BackgroundTasks",
            run.match_indices("supervise(\"")
                .map(|(i, m)| name_after(&run[i + m.len()..])),
        );
        spec.assert_strings(
            "AlwaysStarted",
            run.lines()
                .filter_map(|l| l.strip_prefix("    supervise(\""))
                .map(name_after),
        );
        // Nothing in run spawns around the supervisor (restarts themselves
        // are checked by a_supervised_task_is_restarted_after_it_panics_or_returns).
        spec.assert_value(
            "Supervised",
            !run.contains("tokio::spawn(") && !run.contains(".run_forever());"),
        );

        // Shutdown drains the job worker: it runs with a stop hook, its
        // supervisor is awaited, the graceful-shutdown future sends the stop,
        // and both exits after spawn_workers (a failed bind, the end of
        // serving) wait for it. The behaviour itself is tested by
        // shutdown_waits_for_the_job_in_hand_and_claims_no_more.
        let serve_at = at(run, "axum::serve(");
        let finishes: Vec<usize> = run
            .match_indices("drain.finish().await")
            .map(|(i, _)| i)
            .collect();
        let graceful = &run[serve_at..];
        let graceful = &graceful[..graceful.find("\n        .await;").unwrap()];
        spec.assert_value(
            "ShutdownDrainsJobs",
            run.contains(".run_until(stop.clone().requested())")
                && run.contains("drain.wait_for(\"job_worker\", worker)")
                && graceful.contains("stopper.request()")
                && finishes.len() == 2
                && (at(run, "TcpListener::bind(")..serve_at).contains(&finishes[0])
                && finishes[1] > serve_at,
        );
        spec.assert_value(
            "PeerAddressAttached",
            run.contains("axum::serve(listener, with_peer_addresses(app))"),
        );

        #[cfg(unix)]
        spec.assert_strings("StopSignals", ShutdownSignals::NAMES);

        // The live IdP routes: the console's hook is wired, and a rebuild
        // reads the change count before the partners.
        let rebuild = fn_body(shipped, "    async fn router(&self) -> Router {");
        let read_first = run.contains(".with_sso_invalidator(")
            && rebuild.find("self.changes.load(") < rebuild.find("self.idp.build()")
            && rebuild.contains("self.changes.load(");
        spec.assert_value("ChangeCountReadFirst", read_first);
    }

    /// A partner added after boot used to be refused by OIDC, Clever and
    /// ClassLink (whose routes did not even exist without one at boot) until
    /// a restart, and a disabled one kept working. The routes now follow the
    /// partner rows as soon as the console announces a change.
    #[tokio::test]
    async fn sso_partner_changes_reach_the_idp_without_a_restart() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};

        let repo = memory_repo().await;
        let mut config = ChalkConfig::generate_default();
        config.modules.roster_sso = true;
        config.idp.enabled = true;
        config.chalk.public_url = Some("https://chalk.example".into());
        let (_, key_pem) = chalk_idp::certs::generate_saml_keypair("Chalk IDP").unwrap();
        let idp = IdpRoutes {
            config,
            repo: repo.clone(),
            console_sso: None,
            signing_key: Some(key_pem.into_bytes()),
            signing_cert: None,
        };
        let changes = Arc::new(AtomicU64::new(0));
        let app = Arc::new(LiveApp::new(Router::new(), idp, changes.clone()).await).into_router();
        let get = |uri: String| {
            let app = app.clone();
            async move {
                app.oneshot(Request::get(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap()
                    .status()
            }
        };
        let cb = "https%3A%2F%2Fapp.example%2Fcb";
        let clever = format!("/oauth/authorize?client_id=late-clever&redirect_uri={cb}");
        let oidc = format!(
            "/idp/oidc/authorize?client_id=late-oidc&redirect_uri={cb}&response_type=code&scope=openid"
        );
        let partner = |id: &str, protocol: SsoProtocol, enabled: bool| SsoPartner {
            id: id.to_string(),
            name: id.to_string(),
            logo_url: None,
            protocol,
            enabled,
            source: SsoPartnerSource::Database,
            tenant_id: None,
            roles: Vec::new(),
            audience: None,
            saml_entity_id: None,
            saml_acs_url: None,
            oidc_client_id: Some(id.to_string()),
            oidc_client_secret: Some("s".into()),
            oidc_redirect_uris: vec!["https://app.example/cb".into()],
            launch_url: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        assert_eq!(get(clever.clone()).await, StatusCode::NOT_FOUND);
        assert!(get(oidc.clone()).await.is_client_error());

        repo.upsert_sso_partner(&partner("late-clever", SsoProtocol::CleverCompat, true))
            .await
            .unwrap();
        repo.upsert_sso_partner(&partner("late-oidc", SsoProtocol::Oidc, true))
            .await
            .unwrap();
        // What the console's invalidator hook does after a partner write.
        changes.fetch_add(1, Ordering::SeqCst);
        // Known client, no session: off to the login page.
        assert!(get(clever.clone()).await.is_redirection());
        assert!(get(oidc.clone()).await.is_redirection());

        repo.upsert_sso_partner(&partner("late-oidc", SsoProtocol::Oidc, false))
            .await
            .unwrap();
        changes.fetch_add(1, Ordering::SeqCst);
        assert!(
            get(oidc).await.is_client_error(),
            "a disabled partner must stop working without a restart"
        );
    }

    /// The analytics seam from the binary's side: serve wires no sink, and
    /// the console emits only the spec's event names.
    #[test]
    fn conforms_to_tla_platform_seams_wiring() {
        let spec = chalk_formal::Spec::load("PlatformSeams");
        let src = include_str!("serve.rs");
        let shipped = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        // Spelled in two halves so this test is not itself a call site.
        let builder = format!(".with_{}(", "analytics");
        spec.assert_value("ServeWiresAnalytics", shipped.contains(&builder));

        let auth = include_str!("../../../console/src/auth.rs");
        let start = auth
            .find("sink.capture(chalk_core::analytics::AnalyticsEvent {")
            .expect("the console's capture site");
        let capture = &auth[start..start + auth[start..].find("});").unwrap()];
        let names: Vec<String> = capture
            .split('"')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect();
        spec.assert_strings("EventNames", names);
    }

    /// Before `serve` ran a retry worker, a failed first attempt was never
    /// retried unless an operator ran `chalk webhook retry-pending`.
    #[tokio::test]
    async fn the_webhook_retry_worker_finishes_due_deliveries() {
        use chalk_core::webhooks::models::{
            DeliveryStatus, WebhookDelivery, WebhookEndpoint, WebhookMode, WebhookSecurityMode,
            WebhookSource,
        };
        let repo = memory_repo().await;
        let now = Utc::now();
        // Disabled, so the worker settles the row without any network.
        repo.upsert_webhook_endpoint(&WebhookEndpoint {
            id: "wh".into(),
            name: "Hook".into(),
            url: "https://hook.example/in".into(),
            secret: "test-secret".into(),
            enabled: false,
            mode: WebhookMode::Batched,
            security_mode: WebhookSecurityMode::SignOnly,
            source: WebhookSource::Database,
            tenant_id: None,
            scoping: Default::default(),
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
        repo.create_webhook_delivery(&WebhookDelivery {
            id: 0,
            webhook_endpoint_id: "wh".into(),
            event_id: "evt".into(),
            sync_run_id: 1,
            status: DeliveryStatus::Retrying,
            http_status: Some(503),
            response_body: None,
            attempt_count: 1,
            next_retry_at: Some(now - chrono::Duration::seconds(5)),
            payload: Some("{}".into()),
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

        let worker = tokio::spawn(webhook_retry_loop(repo.clone()));
        let mut settled = false;
        for _ in 0..50 {
            let rows = repo.list_deliveries_by_webhook("wh", 10).await.unwrap();
            if rows[0].status == DeliveryStatus::Failed {
                settled = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        worker.abort();
        assert!(settled, "the worker must process the due delivery");
    }

    /// A report at once and then not for a day, so a send that should not
    /// happen shows up within milliseconds.
    fn report_at_once() -> Cadence {
        Cadence {
            first: std::time::Duration::ZERO,
            ..Cadence::DAILY
        }
    }

    /// Start the telemetry worker the way `run` does, on `cadence`.
    fn spawn_telemetry(
        config: &ChalkConfig,
        repo: Arc<dyn ChalkRepository>,
        drain: &Drain,
        cadence: Cadence,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let telemetry = TelemetryTask::from_config(config, repo, cadence)?;
        Some(supervise(
            "telemetry",
            RESTART_DELAY,
            drain.stop(),
            move || telemetry.clone().run(),
        ))
    }

    /// A district's config, with telemetry `enabled` or not and aimed at
    /// `endpoint`.
    fn telemetry_config(enabled: bool, endpoint: String) -> ChalkConfig {
        let mut config = ChalkConfig::generate_default();
        config.chalk.instance_name = "Springfield Unified".into();
        config.chalk.public_url = Some("https://chalk.springfield.example".into());
        config.sis.enabled = true;
        config.sis.provider = Some(chalk_core::config::SisProvider::PowerSchool);
        config.idp.enabled = false;
        config.google_sync.enabled = true;
        config.agent.enabled = false;
        config.marketplace.enabled = false;
        config.chalk.telemetry.enabled = enabled;
        config.chalk.telemetry.endpoint = Some(endpoint);
        config
    }

    /// What `server` has received once it holds at least `n` requests.
    async fn received_at_least(server: &wiremock::MockServer, n: usize) -> Vec<wiremock::Request> {
        for _ in 0..100 {
            let received = server.received_requests().await.unwrap();
            if received.len() >= n {
                return received;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("the endpoint never received {n} telemetry request(s)");
    }

    /// Opt-in only: with `enabled` false (or left at its default) nothing
    /// reaches the endpoint, even one the config names, and no worker runs.
    #[tokio::test]
    async fn telemetry_left_off_sends_nothing() {
        let server = wiremock::MockServer::start().await;
        let drain = Drain::new();
        let off = telemetry_config(false, server.uri());
        let mut default = ChalkConfig::generate_default();
        default.chalk.telemetry.endpoint = Some(server.uri());

        let workers = [
            spawn_telemetry(&off, memory_repo().await, &drain, report_at_once()),
            spawn_telemetry(&default, memory_repo().await, &drain, report_at_once()),
        ];
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        assert!(server.received_requests().await.unwrap().is_empty());
        assert!(workers.iter().all(Option::is_none), "no telemetry worker");
    }

    /// Opted in, serve sends one report, holding the anonymous payload's
    /// fields and nothing that names the district, and no second one before
    /// the interval.
    #[tokio::test]
    async fn an_opted_in_server_sends_one_anonymous_report() {
        use wiremock::matchers::{method, path};
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(method("POST"))
            .and(path("/v1/report"))
            .respond_with(wiremock::ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let repo = memory_repo().await;
        for provider in ["powerschool", "oneroster_csv", "powerschool"] {
            repo.create_sync_run(provider).await.unwrap();
        }
        let config = telemetry_config(true, format!("{}/v1/report", server.uri()));
        let drain = Drain::new();
        let worker = spawn_telemetry(&config, repo, &drain, report_at_once()).expect("opted in");

        received_at_least(&server, 1).await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), 1, "one report, then none until tomorrow");
        worker.abort();

        let body: serde_json::Value = serde_json::from_slice(&received[0].body).unwrap();
        let spec = chalk_formal::Spec::load("Telemetry");
        spec.assert_strings("ReportFields", body.as_object().unwrap().keys().cloned());
        assert_eq!(body["chalk_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(body["sis_provider"], "powerschool");
        assert_eq!(body["db_driver"], "sqlite");
        assert_eq!(body["student_count_bucket"], "0");
        assert_eq!(body["features_enabled"], serde_json::json!(["google_sync"]));
        assert_eq!(body["sync_count_24h"], 2, "this provider's runs only");
        assert_eq!(body["uptime_hours"], 0);
        let raw = String::from_utf8_lossy(&received[0].body).to_lowercase();
        for private in ["springfield", "chalk.springfield.example", "/var/lib/chalk"] {
            assert!(!raw.contains(private), "{private} leaked: {raw}");
        }
    }

    /// A refused report is logged and the worker carries on to the next one;
    /// a POST that hangs is not waited for at shutdown.
    #[tokio::test]
    async fn a_failing_telemetry_endpoint_neither_fails_nor_holds_up_serve() {
        use wiremock::matchers::method;
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(method("POST"))
            .respond_with(wiremock::ResponseTemplate::new(500))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(method("POST"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(30)),
            )
            .mount(&server)
            .await;
        let config = telemetry_config(true, server.uri());
        let drain = Drain::new();
        let every_tick = Cadence {
            first: std::time::Duration::ZERO,
            every: std::time::Duration::from_millis(50),
        };
        let worker =
            spawn_telemetry(&config, memory_repo().await, &drain, every_tick).expect("opted in");

        // The second report went out after the first was refused...
        received_at_least(&server, 2).await;
        assert!(!worker.is_finished(), "the worker is still running");
        // ...and hangs; stopping the server does not wait for it.
        tokio::time::timeout(std::time::Duration::from_secs(1), drain.finish())
            .await
            .expect("shutdown is not held up by a telemetry POST");
    }

    /// Only this provider's runs, only the recent ones.
    #[tokio::test]
    async fn sis_syncs_since_counts_recent_runs_of_the_provider() {
        let repo = memory_repo().await;
        let day_ago = Utc::now() - chrono::Duration::hours(24);
        assert_eq!(
            sis_syncs_since(repo.as_ref(), "skyward", day_ago)
                .await
                .unwrap(),
            0
        );
        for provider in ["skyward", "powerschool", "skyward", "skyward"] {
            repo.create_sync_run(provider).await.unwrap();
        }
        let count = |since| sis_syncs_since(repo.as_ref(), "skyward", since);
        assert_eq!(count(day_ago).await.unwrap(), 3);
        let later = Utc::now() + chrono::Duration::hours(1);
        assert_eq!(count(later).await.unwrap(), 0, "none started since");
    }

    /// The collector hears the SIS type and the driver, never a name.
    #[test]
    fn telemetry_input_names_kinds_never_the_district() {
        let mut config = telemetry_config(true, String::new());
        config.sis.provider = Some(chalk_core::config::SisProvider::InfiniteCampus);
        config.chalk.database.driver = DatabaseDriver::Postgres;
        config.modules.roster_sso = true;
        config.idp.enabled = true;
        let input = telemetry_input(&config);
        assert_eq!(input.sis_provider, "infinite_campus");
        assert_eq!(input.db_driver, "postgres");
        assert!(input.idp_enabled && input.google_sync_enabled);
        assert!(!input.agent_enabled && !input.marketplace_enabled);

        config.sis.enabled = false;
        config.modules.roster_sso = false;
        let input = telemetry_input(&config);
        assert_eq!(
            input.sis_provider, "none",
            "a switched-off SIS is not reported"
        );
        assert!(
            !input.idp_enabled,
            "the IdP is not served without its module"
        );
    }

    /// The wiring facts of the Telemetry spec: off by default, the schedule
    /// built once before its supervisor on the daily cadence, and shutdown
    /// not waiting for the task.
    #[test]
    fn conforms_to_tla_telemetry_wiring() {
        let spec = chalk_formal::Spec::load("Telemetry");
        let src = include_str!("serve.rs");
        let shipped = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        let run: String = fn_body(shipped, "pub async fn run(")
            .split_whitespace()
            .collect();

        // Off in what `chalk init` writes and in a config that never says.
        spec.assert_value(
            "OnByDefault",
            ChalkConfig::generate_default().chalk.telemetry.enabled,
        );
        let silent: ChalkConfig =
            toml::from_str("[chalk]\ninstance_name = \"T\"\ndata_dir = \"/tmp/c\"\n").unwrap();
        spec.assert_value("OnByDefault", silent.chalk.telemetry.enabled);

        let built = run.find("TelemetryTask::from_config(&config,repo.clone(),Cadence::DAILY)");
        let spawned = run.find(
            "supervise(\"telemetry\",RESTART_DELAY,drain.stop(),move||{telemetry.clone().run()});",
        );
        spec.assert_value(
            "ScheduleSurvivesRestart",
            matches!((built, spawned), (Some(b), Some(s)) if b < s),
        );
        spec.assert_value(
            "ShutdownAwaitsTelemetry",
            run.contains("drain.wait_for(\"telemetry\""),
        );

        // The spec takes an unset endpoint (DefaultEndpoint) as one the
        // endpoint rule accepts: the reporter's real default must pass it.
        let default = TelemetryReporter::opted_in(true, None).unwrap();
        spec.assert_value("DefaultEndpoint", default.endpoint());
        let mut config = ChalkConfig::generate_default();
        config.chalk.telemetry.endpoint = Some(default.endpoint().to_string());
        config.chalk.telemetry.validate().unwrap();
    }

    /// A malformed telemetry endpoint stops `chalk serve` before it touches
    /// the database, with an error naming the key, rather than a warning
    /// logged every day once telemetry is on.
    #[tokio::test]
    async fn serve_refuses_a_malformed_telemetry_endpoint() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chalk.toml");
        std::fs::write(
            &path,
            format!(
                "[chalk]\ninstance_name = \"T\"\ndata_dir = \"{}\"\n\n\
                 [chalk.database]\ndriver = \"sqlite\"\npath = \"{}\"\n\n\
                 [chalk.telemetry]\nenabled = true\n\
                 endpoint = \"http://telemetry.district.example/v1/report\"\n",
                dir.path().display(),
                dir.path().join("chalk.db").display(),
            ),
        )
        .unwrap();
        let signals = ShutdownSignals::install().unwrap();
        let err = run(path.to_str().unwrap(), 0, signals).await.unwrap_err();
        assert!(
            err.to_string().contains("chalk.telemetry.endpoint"),
            "{err}"
        );
        assert!(
            !dir.path().join("chalk.db").exists(),
            "refused before the database"
        );
    }
}
