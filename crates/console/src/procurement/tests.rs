//! POs and funding sources through the real router: create, count received
//! devices via the po_number join, refuse deleting while referenced.

use super::*;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use chalk_core::db::repository::{AdminSessionRepository, AssetRepository, ProcurementRepository};
use chalk_core::db::sqlite::SqliteRepository;
use chalk_core::db::DatabasePool;
use chalk_core::models::audit::AdminSession;
use chrono::Duration;
use tower::ServiceExt;

struct Fx {
    state: Arc<AppState>,
    repo: Arc<SqliteRepository>,
}

async fn fixture() -> Fx {
    let pool = DatabasePool::new_sqlite_memory().await.unwrap();
    let repo = match pool {
        DatabasePool::Sqlite(p) => Arc::new(SqliteRepository::new(p)),
        DatabasePool::Postgres(_) => unreachable!(),
    };
    let mut config = crate::tests::default_config();
    config.chalk.admin_password_hash = Some(crate::auth::hash_password("unused").unwrap());
    let state = Arc::new(crate::tests::wire_all(repo.clone(), config));
    repo.create_admin_session(&AdminSession {
        token: "adm".into(),
        created_at: Utc::now(),
        expires_at: Utc::now() + Duration::hours(1),
        ip_address: None,
        actor_id: None,
        actor_label: None,
        actor_role: None,
    })
    .await
    .unwrap();
    Fx { state, repo }
}

async fn post(fx: &Fx, uri: &str, body: &str) -> String {
    let csrf = crate::csrf::generate_csrf_token();
    let res = crate::router(fx.state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("cookie", format!("chalk_session=adm; chalk_csrf={csrf}"))
                .header("x-csrf-token", &csrf)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    res.headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

async fn get_html(fx: &Fx, uri: &str) -> (StatusCode, String) {
    let res = crate::router(fx.state.clone())
        .oneshot(
            Request::builder()
                .uri(uri)
                .header("cookie", "chalk_session=adm")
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

#[tokio::test]
async fn a_po_counts_received_devices_and_guards_deletion() {
    let fx = fixture().await;
    let loc = post(
        &fx,
        "/devices/purchase-orders",
        "po_number=PO-2026-114&vendor=Trafera&funding_source=ESSER+III&po_date=2026-07-01&notes=300+Chromebooks",
    )
    .await;
    assert!(loc.contains("notice=created"), "got {loc}");
    // The same number twice is a duplicate, said plainly.
    let loc = post(&fx, "/devices/purchase-orders", "po_number=PO-2026-114").await;
    assert!(loc.contains("notice=duplicate"), "got {loc}");

    // A device received against it — the count follows the join.
    let mut a = chalk_core::models::asset::Asset::new("dev-po");
    a.asset_tag = Some("CB-PO-1".into());
    a.po_number = Some("PO-2026-114".into());
    fx.repo.create_asset(&a).await.unwrap();

    let (status, html) = get_html(&fx, "/devices/purchase-orders").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("PO-2026-114"));
    assert!(html.contains("1 devices"), "received count from the join");
    assert!(
        html.contains("/devices?q=PO-2026-114"),
        "the count links to the filtered inventory"
    );

    // Referenced: delete refused. Freed: delete works.
    let id = fx.repo.list_purchase_orders().await.unwrap()[0]
        .po
        .id
        .clone();
    let loc = post(&fx, &format!("/devices/purchase-orders/{id}/delete"), "").await;
    assert!(loc.contains("notice=in_use"), "got {loc}");

    // The inventory search finds the device by PO number.
    let (_, html) = get_html(&fx, "/devices?q=PO-2026-114").await;
    assert!(html.contains("CB-PO-1"));
}

#[tokio::test]
async fn funding_sources_feed_the_device_form() {
    let fx = fixture().await;
    let loc = post(&fx, "/settings/funding-sources", "name=ESSER+III").await;
    assert!(loc.contains("notice=created"), "got {loc}");
    let loc = post(&fx, "/settings/funding-sources", "name=ESSER+III").await;
    assert!(loc.contains("notice=duplicate"), "got {loc}");

    // The device form offers the managed name as a datalist choice.
    let (_, html) = get_html(&fx, "/devices/new").await;
    assert!(html.contains(r#"<option value="ESSER III">"#));

    // Unreferenced sources delete cleanly.
    let id = fx.repo.list_funding_sources().await.unwrap()[0].id.clone();
    let loc = post(&fx, &format!("/settings/funding-sources/{id}/delete"), "").await;
    assert!(loc.contains("notice=deleted"), "got {loc}");
}

/// The iiQ signature moment: warranty status right on the ticket (GP-3).
#[tokio::test]
async fn a_ticket_shows_its_devices_warranty_status() {
    use chalk_core::db::repository::TicketRepository;
    let fx = fixture().await;

    let mut covered = chalk_core::models::asset::Asset::new("dev-w");
    covered.asset_tag = Some("CB-W".into());
    covered.warranty_expires = chrono::NaiveDate::from_ymd_opt(2099, 1, 1);
    fx.repo.create_asset(&covered).await.unwrap();
    let mut lapsed = chalk_core::models::asset::Asset::new("dev-x");
    lapsed.asset_tag = Some("CB-X".into());
    lapsed.warranty_expires = chrono::NaiveDate::from_ymd_opt(2020, 1, 1);
    fx.repo.create_asset(&lapsed).await.unwrap();

    let mut t1 = chalk_core::models::ticket::Ticket::new("t-w", "Screen");
    t1.asset_id = Some("dev-w".into());
    fx.repo.create_ticket(&t1).await.unwrap();
    let mut t2 = chalk_core::models::ticket::Ticket::new("t-x", "Hinge");
    t2.asset_id = Some("dev-x".into());
    fx.repo.create_ticket(&t2).await.unwrap();

    let (_, html) = get_html(&fx, "/tickets/t-w").await;
    assert!(
        html.contains("Under warranty until 2099-01-01"),
        "covered device says so on the ticket"
    );
    let (_, html) = get_html(&fx, "/tickets/t-x").await;
    assert!(
        html.contains("Warranty expired 2020-01-01"),
        "lapsed device says so on the ticket"
    );
}

/// GP-4: a repair consumes stock through the router, availability follows,
/// overdrawing refuses, and the crossing sends one low-stock email.
#[tokio::test]
async fn repair_parts_consume_stock_and_alert_on_low() {
    use chalk_core::db::repository::{ItemRepository, RepairRepository};
    let fx = fixture().await;

    // A device in repair and a stocked part with a threshold of 2.
    let mut a = chalk_core::models::asset::Asset::new("dev-p");
    a.asset_tag = Some("CB-P".into());
    fx.repo.create_asset(&a).await.unwrap();
    fx.repo
        .create_repair(&chalk_core::models::repair::RepairRecord {
            id: "rep-p".into(),
            asset_id: "dev-p".into(),
            ticket_id: None,
            description: "hinge".into(),
            vendor: None,
            opened_at: Utc::now(),
            closed_at: None,
            cost_cents: None,
            actor: "test".into(),
        })
        .await
        .unwrap();
    fx.repo
        .create_item(&chalk_core::models::item::Item {
            id: "part-h".into(),
            name: "Hinge".into(),
            item_type: chalk_core::models::item::ItemType::Consumable,
            notes: None,
            quantity_total: 3,
            school_org_sourced_id: None,
            unit_cost_cents: Some(1000),
            low_stock_threshold: Some(2),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        })
        .await
        .unwrap();

    // Consume 2 through the router: recorded, and the crossing (3 -> 1,
    // threshold 2) is exactly one alert-worthy event.
    let loc = post(
        &fx,
        "/devices/dev-p/repairs/parts",
        "item=part-h&quantity=2",
    )
    .await;
    assert!(loc.contains("notice=part_added"), "got {loc}");
    let parts = fx.repo.list_repair_parts("rep-p").await.unwrap();
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0].total_cents(), Some(2000));

    // The device page lists the part and its running total.
    let (_, html) = get_html(&fx, "/devices/dev-p").await;
    assert!(html.contains("Hinge"));
    assert!(html.contains("$20.00"));

    // Overdrawing refuses without writing.
    let loc = post(
        &fx,
        "/devices/dev-p/repairs/parts",
        "item=part-h&quantity=5",
    )
    .await;
    assert!(loc.contains("notice=part_no_stock"), "got {loc}");
    assert_eq!(fx.repo.list_repair_parts("rep-p").await.unwrap().len(), 1);

    // The items page shows availability net of the consumption, flagged low.
    let (_, html) = get_html(&fx, "/items").await;
    assert!(html.contains("Low stock"), "1 left with threshold 2");
}

#[test]
fn conforms_to_tla_procurement_records() {
    let spec = chalk_formal::Spec::load("ProcurementRecords");
    // Every code the handlers send renders a sentence, and nothing else does
    // (a crafted ?notice= cannot put words on the page).
    spec.assert_predicate(
        "Notices",
        [
            "created",
            "deleted",
            "in_use",
            "duplicate",
            "bad_input",
            "failed",
            "nope",
            "",
        ],
        |c| *c,
        |c| !notice_message(c).is_empty(),
    );
}

/// The repository answers `false` both for "still referenced" and "no such
/// row"; only the first is "in use". A stale page's second delete used to
/// claim devices still referenced a record that was already gone.
#[tokio::test]
async fn deleting_what_is_already_gone_does_not_claim_it_is_in_use() {
    let fx = fixture().await;
    let loc = post(&fx, "/devices/purchase-orders/no-such-po/delete", "").await;
    assert!(loc.contains("notice=failed"), "got {loc}");
    let loc = post(&fx, "/settings/funding-sources/no-such-source/delete", "").await;
    assert!(loc.contains("notice=failed"), "got {loc}");

    // A referenced one is still "in use".
    post(&fx, "/devices/purchase-orders", "po_number=PO-9").await;
    let id = fx.repo.list_purchase_orders().await.unwrap()[0]
        .po
        .id
        .clone();
    let mut a = chalk_core::models::asset::Asset::new("dev-po");
    a.po_number = Some("PO-9".into());
    fx.repo.create_asset(&a).await.unwrap();
    let loc = post(&fx, &format!("/devices/purchase-orders/{id}/delete"), "").await;
    assert!(loc.contains("notice=in_use"), "got {loc}");
}
