//! Repairs and fees — the F3 charges ledger, surfaced (WS-12).
//!
//! # Assessment only, forever
//!
//! Chalk records that a district assessed a fee, waived it, or saw it settled
//! in the district's own payment system. There is no gateway, no card entry,
//! and no balance a family can pay *here* — that is decision D14/D22, and it
//! is what keeps "Chalk does not take payment-card details" true.
//!
//! # Corrections are new rows
//!
//! A charge's amount is immutable once recorded (the repository offers no way
//! to change it). A mistake is corrected by waiving the wrong charge and
//! assessing the right one, so the ledger reads like a ledger.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use chalk_core::models::asset::{AssetStatus, DeskAction, NewAssetEvent};
use chalk_core::models::charge::{ChargeKind, ChargeStatus, NewCharge};
use chalk_core::models::console_user::Actor;
use chalk_core::models::repair::RepairRecord;
use chrono::Utc;
use serde::Deserialize;

use crate::AppState;

fn back(asset_id: &str, notice: &str) -> Response {
    Redirect::to(&format!("/devices/{asset_id}?notice={notice}")).into_response()
}

/// `"129.99"` → `12999`. Whole dollars, or dollars-dot-cents; nothing else.
///
/// Deliberately strict: money typed at a desk should either parse exactly or
/// be retyped, because "close enough" on a fee becomes a phone call from a
/// parent. Only ASCII digits are accepted on either side of the point — no
/// sign (every amount here is a positive charge, and `i64::from_str` would
/// otherwise read `"-0.50"` as fifty cents and `"1.-5"` as ninety-five) — and
/// an amount too large for `i64` cents is refused rather than overflowing.
pub fn parse_dollars_to_cents(input: &str) -> Option<i64> {
    let s = input.trim().trim_start_matches('$').replace(',', "");
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    let (dollars, cents) = match s.split_once('.') {
        None => (s.as_str(), "00"),
        Some((dollars, cents)) => (dollars, cents),
    };
    if !digits(dollars) || !digits(cents) || cents.len() != 2 {
        return None;
    }
    dollars
        .parse::<i64>()
        .ok()?
        .checked_mul(100)?
        .checked_add(cents.parse::<i64>().ok()?)
}

/// Cents → `"$129.99"`; a negative amount renders as `"-$0.50"`, never as a
/// positive one (integer division drops the sign below one dollar).
pub fn format_cents(cents: i64) -> String {
    let sign = if cents < 0 { "-" } else { "" };
    let abs = cents.unsigned_abs();
    format!("{sign}${}.{:02}", abs / 100, abs % 100)
}

// ---------------------------------------------------------------------------
// Repairs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct OpenRepairForm {
    pub description: String,
    pub vendor: String,
}

/// The by-id boundary check (GP-2): the target device must exist AND sit in
/// the principal's site scope, or the action reads as a plain failure.
async fn asset_in_scope(
    assets: &Arc<dyn chalk_core::db::repository::AssetRepository>,
    principal: &crate::authz::Principal,
    id: &str,
) -> bool {
    scoped_asset(assets, principal, id).await.is_some()
}

/// The device behind a by-id desk action, if it exists and sits in the
/// principal's site scope.
async fn scoped_asset(
    assets: &Arc<dyn chalk_core::db::repository::AssetRepository>,
    principal: &crate::authz::Principal,
    id: &str,
) -> Option<chalk_core::models::asset::Asset> {
    match assets.get_asset(id).await {
        Ok(Some(a)) if principal.permits_school(a.school_org_sourced_id.as_deref()) => Some(a),
        _ => None,
    }
}

/// The notice for a desk action refused because the device's status does not
/// allow it (opening a repair on a retired device, marking a device found
/// that was never lost).
pub(crate) const WRONG_STATUS: &str = "wrong_status";

/// `POST /devices/{id}/repairs` — open a repair and put the device in the
/// Repair status through the audited path. Allowed from Active or Storage
/// only ([`DeskAction::OpenRepair`]): opening a repair on a retired or lost
/// device must not pull it back into service.
pub async fn open_repair(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    axum::Extension(actor): axum::Extension<Actor>,
    axum::Extension(principal): axum::Extension<crate::authz::Principal>,
    axum::Form(form): axum::Form<OpenRepairForm>,
) -> Response {
    let (Some(repairs), Some(assets)) = (state.repairs.clone(), state.assets.clone()) else {
        return back(&id, "failed");
    };
    let Some(asset) = scoped_asset(&assets, &principal, &id).await else {
        return back(&id, "failed");
    };
    let description = form.description.trim();
    if description.is_empty() {
        return back(&id, "repair_no_description");
    }
    if let Ok(Some(_)) = repairs.open_repair_for_asset(&id).await {
        return back(&id, "repair_open");
    }
    if !DeskAction::OpenRepair.allowed_from(asset.status) {
        return back(&id, WRONG_STATUS);
    }

    let record = RepairRecord {
        id: uuid::Uuid::new_v4().to_string(),
        asset_id: id.clone(),
        ticket_id: None,
        description: description.to_string(),
        vendor: {
            let v = form.vendor.trim();
            (!v.is_empty()).then(|| v.to_string())
        },
        opened_at: Utc::now(),
        closed_at: None,
        cost_cents: None,
        actor: actor.audit_actor(),
    };
    match repairs.create_repair(&record).await {
        Ok(true) => {}
        // Another request opened one between the check above and here — the
        // repository refused atomically, so there is still exactly one.
        Ok(false) => return back(&id, "repair_open"),
        Err(e) => {
            tracing::error!("could not open repair for {id}: {e}");
            return back(&id, "failed");
        }
    }

    let patch = DeskAction::OpenRepair.patch();
    let event = NewAssetEvent {
        asset_id: id.clone(),
        actor: record.actor.clone(),
        actor_kind: crate::custody::console_actor_kind(&actor),
        event_type: chalk_core::models::asset::AssetEventType::StatusChanged,
        payload: Some(serde_json::json!({
            "field": "status",
            "new": "repair",
            "repair": record.id,
        })),
    };
    match assets.apply_patch_with_event(&id, &patch, &event).await {
        Ok(true) => back(&id, "repair_opened"),
        outcome => {
            // The status moved (marked lost, retired) after the check above:
            // the compare-and-set refused, so withdraw the record rather than
            // leave a repair open on a device that is not in repair.
            if let Err(e) = &outcome {
                tracing::error!(
                    "repair {} opened but the status write failed: {e}",
                    record.id
                );
            }
            if let Err(e) = repairs.close_repair(&record.id, None).await {
                tracing::error!("could not withdraw repair {}: {e}", record.id);
            }
            back(
                &id,
                if outcome.is_ok() {
                    WRONG_STATUS
                } else {
                    "failed"
                },
            )
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct CloseRepairForm {
    /// Dollars, e.g. `129.99`. Optional — a warranty repair costs nothing.
    pub cost: String,
    /// `"1"` also assesses the cost as a repair fee to the current holder.
    pub assess: String,
    /// `"1"` marks the assessed fee insurance-applied.
    pub insurance: String,
}

/// `POST /devices/{id}/repairs/parts` — consume stock for the open repair
/// (GP-4). The decrement is atomic in the repository; a part that would
/// overdraw the stock refuses cleanly. When the consumption drops available
/// stock to the item's low-stock threshold and a mailer is configured, one
/// email goes out — at the crossing, not on every page view.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default)]
pub struct AddPartForm {
    pub item: String,
    pub quantity: String,
}

pub async fn add_repair_part(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    axum::Extension(actor): axum::Extension<Actor>,
    axum::Extension(principal): axum::Extension<crate::authz::Principal>,
    axum::Form(form): axum::Form<AddPartForm>,
) -> Response {
    let (Some(repairs), Some(items), Some(assets)) = (
        state.repairs.clone(),
        state.items.clone(),
        state.assets.clone(),
    ) else {
        return back(&id, "failed");
    };
    if !asset_in_scope(&assets, &principal, &id).await {
        return back(&id, "failed");
    }
    let Ok(Some(open)) = repairs.open_repair_for_asset(&id).await else {
        return back(&id, "repair_none");
    };
    let quantity: i64 = form.quantity.trim().parse().unwrap_or(1);
    let item_id = form.item.trim();
    match items.consume_for_repair(item_id, &open.id, quantity).await {
        Ok(Some((part, level))) => {
            if let Err(e) = state
                .repo
                .log_admin_action(
                    "repair_part_consumed",
                    Some(&format!(
                        "{} x{} on {} by {}",
                        part.item_name,
                        part.quantity,
                        id,
                        actor.audit_actor()
                    )),
                    None,
                )
                .await
            {
                tracing::warn!("could not audit a repair part: {e}");
            }
            // Low-stock check at the crossing, from the level the consuming
            // transaction itself read — not a fresh read another movement
            // could already have changed.
            if let Ok(Some(item)) = items.get_item(item_id).await {
                crate::items::alert_on_low_stock_crossing(
                    &state,
                    &item,
                    level,
                    &format!("a repair used {}", part.quantity),
                )
                .await;
            }
            back(&id, "part_added")
        }
        Ok(None) => back(&id, "part_no_stock"),
        Err(e) => {
            tracing::error!("consume_for_repair failed: {e}");
            back(&id, "failed")
        }
    }
}

/// `POST /devices/{id}/repairs/close` — close the open repair with its final
/// cost, return the device to Active, and optionally assess the cost as a fee
/// to whoever holds the device.
pub async fn close_repair(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    axum::Extension(actor): axum::Extension<Actor>,
    axum::Extension(principal): axum::Extension<crate::authz::Principal>,
    axum::Form(form): axum::Form<CloseRepairForm>,
) -> Response {
    let (Some(repairs), Some(assets)) = (state.repairs.clone(), state.assets.clone()) else {
        return back(&id, "failed");
    };
    if !asset_in_scope(&assets, &principal, &id).await {
        return back(&id, "failed");
    }
    let Ok(Some(open)) = repairs.open_repair_for_asset(&id).await else {
        return back(&id, "repair_none");
    };
    let cost_cents = {
        let c = form.cost.trim();
        if c.is_empty() {
            None
        } else {
            match parse_dollars_to_cents(c) {
                Some(v) if v >= 0 => Some(v),
                _ => return back(&id, "bad_amount"),
            }
        }
    };
    match repairs.close_repair(&open.id, cost_cents).await {
        Ok(true) => {}
        _ => return back(&id, "failed"),
    }

    // Optionally assess the cost to the holder — refused in words when there
    // is no cost or nobody holds the device.
    let mut notice = "repair_closed";
    if form.assess.trim() == "1" {
        match (cost_cents, state.charges.clone()) {
            (Some(cents), Some(charges)) if cents > 0 => {
                let holder = assets
                    .get_asset(&id)
                    .await
                    .ok()
                    .flatten()
                    .and_then(|a| a.assigned_user_sourced_id);
                match holder {
                    Some(user) => {
                        let charge = NewCharge {
                            asset_id: Some(id.clone()),
                            user_sourced_id: Some(user),
                            ticket_id: open.ticket_id.clone(),
                            kind: ChargeKind::RepairFee,
                            amount_cents: cents,
                            status: ChargeStatus::Assessed,
                            insurance_applied: form.insurance.trim() == "1",
                            reason: Some(open.description.clone()),
                            actor: actor.audit_actor(),
                        };
                        if let Err(e) = charges.create_charge(&charge).await {
                            tracing::error!("repair closed but the fee failed: {e}");
                            notice = "fee_failed";
                        } else {
                            notice = "repair_closed_fee";
                            notify_family(
                                &state,
                                charge.user_sourced_id.as_deref().unwrap_or_default(),
                                "A repair fee was assessed",
                                &format!(
                                    "A {} repair fee was assessed: {}. Contact the school \
                                     office with any questions.",
                                    format_cents(cents),
                                    open.description
                                ),
                            )
                            .await;
                        }
                    }
                    None => notice = "fee_no_holder",
                }
            }
            _ => notice = "fee_no_cost",
        }
    }

    // Back to Active only from Repair: a device retired or marked lost while
    // the repair was open keeps that status (the compare-and-set refuses),
    // and closing the record does not put it back into service.
    let patch = DeskAction::CloseRepair.patch();
    let event = NewAssetEvent {
        asset_id: id.clone(),
        actor: actor.audit_actor(),
        actor_kind: crate::custody::console_actor_kind(&actor),
        event_type: chalk_core::models::asset::AssetEventType::Repaired,
        payload: Some(serde_json::json!({
            "repair": open.id,
            "costCents": cost_cents,
        })),
    };
    if let Err(e) = assets.apply_patch_with_event(&id, &patch, &event).await {
        tracing::error!("repair {} closed but the status write failed: {e}", open.id);
        notice = "failed";
    }

    // The repair is done — tell whoever holds the device it is ready.
    if let Ok(Some(asset)) = assets.get_asset(&id).await {
        if let Some(holder) = asset.assigned_user_sourced_id.as_deref() {
            notify_family(
                &state,
                holder,
                "Your device is ready",
                &format!(
                    "The repair is complete ({}). It is ready for pickup.",
                    open.description
                ),
            )
            .await;
        }
    }
    back(&id, notice)
}

// ---------------------------------------------------------------------------
// Fees
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct AssessForm {
    pub kind: String,
    /// Dollars.
    pub amount: String,
    /// Roster sourced_id; empty means the device's current holder.
    pub user: String,
    pub reason: String,
    pub insurance: String,
}

/// `POST /devices/{id}/charges` — assess a fee against a person for this
/// device. Assessment only: recording that the district is owed, never taking
/// the money.
pub async fn assess_charge(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    axum::Extension(actor): axum::Extension<Actor>,
    axum::Extension(principal): axum::Extension<crate::authz::Principal>,
    axum::Form(form): axum::Form<AssessForm>,
) -> Response {
    let (Some(charges), Some(assets)) = (state.charges.clone(), state.assets.clone()) else {
        return back(&id, "failed");
    };
    if !asset_in_scope(&assets, &principal, &id).await {
        return back(&id, "failed");
    }
    let Some(cents) = parse_dollars_to_cents(&form.amount) else {
        return back(&id, "bad_amount");
    };
    if cents <= 0 {
        return back(&id, "bad_amount");
    }
    let kind = ChargeKind::parse(form.kind.trim()).unwrap_or(ChargeKind::Other);

    let user = {
        let u = form.user.trim();
        if u.is_empty() {
            assets
                .get_asset(&id)
                .await
                .ok()
                .flatten()
                .and_then(|a| a.assigned_user_sourced_id)
        } else {
            Some(u.to_string())
        }
    };
    let Some(user) = user else {
        return back(&id, "fee_no_holder");
    };

    let charge = NewCharge {
        asset_id: Some(id.clone()),
        user_sourced_id: Some(user),
        ticket_id: None,
        kind,
        amount_cents: cents,
        status: ChargeStatus::Assessed,
        insurance_applied: form.insurance.trim() == "1",
        reason: {
            let r = form.reason.trim();
            (!r.is_empty()).then(|| r.to_string())
        },
        actor: actor.audit_actor(),
    };
    match charges.create_charge(&charge).await {
        Ok(_) => {
            notify_family(
                &state,
                charge.user_sourced_id.as_deref().unwrap_or_default(),
                "A fee was assessed",
                &format!(
                    "A {} fee was assessed{}. Contact the school office with any questions.",
                    format_cents(cents),
                    charge
                        .reason
                        .as_deref()
                        .map(|r| format!(": {r}"))
                        .unwrap_or_default()
                ),
            )
            .await;
            back(&id, "fee_assessed")
        }
        Err(e) => {
            tracing::error!("could not assess a fee on {id}: {e}");
            back(&id, "failed")
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DispositionForm {
    /// Where to land afterwards — the user page that showed the button.
    pub user: String,
}

/// `POST /charges/{id}/waive`
pub async fn waive_charge(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    axum::Extension(principal): axum::Extension<crate::authz::Principal>,
    axum::Form(form): axum::Form<DispositionForm>,
) -> Response {
    set_disposition(state, id, principal, ChargeStatus::Waived, form.user).await
}

/// `POST /charges/{id}/settle` — settled in the district's own system, not
/// paid to Chalk. The name is the boundary.
pub async fn settle_charge(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    axum::Extension(principal): axum::Extension<crate::authz::Principal>,
    axum::Form(form): axum::Form<DispositionForm>,
) -> Response {
    set_disposition(
        state,
        id,
        principal,
        ChargeStatus::SettledExternally,
        form.user,
    )
    .await
}

async fn set_disposition(
    state: Arc<AppState>,
    id: String,
    principal: crate::authz::Principal,
    status: ChargeStatus,
    user: String,
) -> Response {
    let Some(charges) = state.charges.clone() else {
        return Redirect::to("/").into_response();
    };
    let Ok(Some(charge)) = charges.get_charge(&id).await else {
        return Redirect::to("/").into_response();
    };
    // Money-out on a charge follows the charge's device school; a charge
    // with no device (a user-only fee) is district property and needs the
    // unassigned-pool grant.
    let in_scope = match (&charge.asset_id, &state.assets) {
        (Some(aid), Some(assets)) => asset_in_scope(assets, &principal, aid).await,
        _ => principal.permits_school(None),
    };
    if !in_scope {
        return Redirect::to("/").into_response();
    }
    // Waived and settled are final. The check here explains nothing to the
    // caller (the page only offers the buttons on outstanding charges); the
    // repository's compare-and-set is what holds when two tabs race.
    if charge.status.can_transition_to(status) {
        // Insurance flag is preserved: write back the charge's own value.
        match charges
            .update_charge_status(&id, status, charge.insurance_applied)
            .await
        {
            Ok(true) => {}
            Ok(false) => tracing::info!("charge {id} was disposed of by another request first"),
            Err(e) => tracing::error!("could not update charge {id}: {e}"),
        }
    }
    let user = user.trim();
    if user.is_empty() {
        Redirect::to("/").into_response()
    } else {
        Redirect::to(&format!("/users/{}", urlencoding::encode(user))).into_response()
    }
}

// ---------------------------------------------------------------------------
// Lost / stolen
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct LostForm {
    /// Police report number, when there is one. Recorded in the audit event
    /// and appended to the device notes so it stays findable.
    pub police_report: String,
    /// Dollars — assess a loss-replacement fee to the holder. Optional.
    pub replacement: String,
    pub insurance: String,
}

/// `POST /devices/{id}/lost` — mark a device lost or stolen, record the police
/// report, and optionally assess the replacement cost to whoever held it.
pub async fn mark_lost(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    axum::Extension(actor): axum::Extension<Actor>,
    axum::Extension(principal): axum::Extension<crate::authz::Principal>,
    axum::Form(form): axum::Form<LostForm>,
) -> Response {
    let Some(assets) = state.assets.clone() else {
        return back(&id, "failed");
    };
    let Some(asset) = scoped_asset(&assets, &principal, &id).await else {
        return back(&id, "failed");
    };
    let police = form.police_report.trim().to_string();
    let replacement = form.replacement.trim();
    let replacement_cents = if replacement.is_empty() {
        None
    } else {
        match parse_dollars_to_cents(replacement) {
            Some(cents) => Some(cents),
            None => return back(&id, "bad_amount"),
        }
    };
    if !DeskAction::MarkLost.allowed_from(asset.status) {
        return back(&id, WRONG_STATUS);
    }

    // Status + the report, audited, as a compare-and-set FIRST: only the
    // request that actually moves the device to Lost goes on to assess the
    // replacement fee, so a double-click (or two technicians) cannot charge
    // the family twice. The report also lands in the notes so it survives on
    // the device page, not only in the event log.
    let mut patch = DeskAction::MarkLost.patch();
    if !police.is_empty() {
        let existing = asset.notes.clone().unwrap_or_default();
        let line = format!("Lost/stolen — police report {police}");
        patch.notes = chalk_core::models::asset::Patch::Set(if existing.trim().is_empty() {
            line
        } else {
            format!("{existing}\n{line}")
        });
    }
    let event = NewAssetEvent {
        asset_id: id.clone(),
        actor: actor.audit_actor(),
        actor_kind: crate::custody::console_actor_kind(&actor),
        event_type: chalk_core::models::asset::AssetEventType::StatusChanged,
        payload: Some(serde_json::json!({
            "field": "status",
            "new": "lost",
            "policeReport": if police.is_empty() { None } else { Some(police.clone()) },
        })),
    };
    match assets.apply_patch_with_event(&id, &patch, &event).await {
        Ok(true) => {}
        Ok(false) => return back(&id, WRONG_STATUS),
        Err(e) => {
            tracing::error!("could not mark {id} lost: {e}");
            return back(&id, "failed");
        }
    }

    // The replacement fee, to whoever held it. Marking lost does not clear
    // the holder, so the row read above still names them.
    let mut notice = "marked_lost";
    if let Some(cents) = replacement_cents {
        match (&asset.assigned_user_sourced_id, state.charges.clone()) {
            (Some(user), Some(charges)) if cents > 0 => {
                let charge = NewCharge {
                    asset_id: Some(id.clone()),
                    user_sourced_id: Some(user.clone()),
                    ticket_id: None,
                    kind: ChargeKind::LossReplacement,
                    amount_cents: cents,
                    status: ChargeStatus::Assessed,
                    insurance_applied: form.insurance.trim() == "1",
                    reason: Some(if police.is_empty() {
                        "Device lost or stolen".to_string()
                    } else {
                        format!("Device lost or stolen — police report {police}")
                    }),
                    actor: actor.audit_actor(),
                };
                match charges.create_charge(&charge).await {
                    Ok(_) => {
                        notice = "marked_lost_fee";
                        notify_family(
                            &state,
                            user,
                            "A replacement fee was assessed",
                            &format!(
                                "A {} replacement fee was assessed for a lost device. \
                                 Contact the school office with any questions.",
                                format_cents(cents)
                            ),
                        )
                        .await;
                    }
                    Err(e) => {
                        tracing::error!("could not assess a replacement fee on {id}: {e}");
                        notice = "fee_failed";
                    }
                }
            }
            (None, _) => notice = "fee_no_holder",
            _ => {}
        }
    }
    back(&id, notice)
}

/// `POST /devices/{id}/found` — a lost device turned up.
pub async fn mark_found(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    axum::Extension(actor): axum::Extension<Actor>,
    axum::Extension(principal): axum::Extension<crate::authz::Principal>,
) -> Response {
    let Some(assets) = state.assets.clone() else {
        return back(&id, "failed");
    };
    if !asset_in_scope(&assets, &principal, &id).await {
        return back(&id, "failed");
    }
    // Lost → Active only. The button sits on every device page, and without
    // the compare-and-set "Mark found" on a retired device put it back into
    // service.
    let patch = DeskAction::MarkFound.patch();
    let event = NewAssetEvent {
        asset_id: id.clone(),
        actor: actor.audit_actor(),
        actor_kind: crate::custody::console_actor_kind(&actor),
        event_type: chalk_core::models::asset::AssetEventType::StatusChanged,
        payload: Some(serde_json::json!({
            "field": "status",
            "new": AssetStatus::Active.as_str(),
            "reason": "found",
        })),
    };
    match assets.apply_patch_with_event(&id, &patch, &event).await {
        Ok(true) => back(&id, "marked_found"),
        Ok(false) => back(&id, WRONG_STATUS),
        Err(e) => {
            tracing::error!("could not mark {id} found: {e}");
            back(&id, "failed")
        }
    }
}

// ---------------------------------------------------------------------------
// Family notifications
// ---------------------------------------------------------------------------

/// Email the roster user behind a lifecycle moment — checkout, repair done,
/// fee assessed. Silent when no mailer is configured or the person has no
/// email: a notification is a courtesy, never a gate on the desk.
pub(crate) async fn notify_family(
    state: &Arc<AppState>,
    user_sourced_id: &str,
    subject: &str,
    body: &str,
) {
    let Some(mailer) = state.mailer.clone() else {
        return;
    };
    let Ok(Some(user)) = state.repo.get_user(user_sourced_id).await else {
        return;
    };
    let Some(email) = user.email.clone().filter(|e| !e.trim().is_empty()) else {
        return;
    };
    let message = chalk_core::mail::EmailMessage::new(email.clone(), subject, body);
    if let Err(e) = mailer.send_email(&message).await {
        tracing::error!("could not send a family notification to {email}: {e}");
    }
}

#[cfg(test)]
mod tests;
