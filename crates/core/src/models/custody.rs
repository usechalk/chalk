//! Custody records — the 1:1 circulation loop (migration 037).
//!
//! The asset's `assigned_user_sourced_id` says who holds a device *now*. A
//! custody record is the story around it: when they took it, when it is due
//! back, what condition it left in, whether the device agreement was
//! acknowledged, and — once checked in — when it returned and in what shape.
//! At most one open record per asset, enforced by a partial unique index.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::asset::AssetStatus;

/// The statuses a device may be handed out from. A device in repair, lost,
/// retired or deprovisioned is not on the desk to give anyone; the check-out
/// enforces this as a compare-and-set on the asset row, inside the same
/// transaction that opens the loan.
pub const CHECKOUT_STATUSES: &[AssetStatus] = &[AssetStatus::Active, AssetStatus::Storage];

/// Whether a device in `status` may be checked out.
pub fn can_check_out(status: AssetStatus) -> bool {
    CHECKOUT_STATUSES.contains(&status)
}

/// One loan of one device to one person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustodyRecord {
    /// UUID.
    pub id: String,
    pub asset_id: String,
    pub user_sourced_id: String,
    pub checked_out_at: DateTime<Utc>,
    /// `None` means no return date was set — a 1:1 device kept all year.
    pub due_at: Option<DateTime<Utc>>,
    /// `None` while the loan is open.
    pub checked_in_at: Option<DateTime<Utc>>,
    /// Free text, as the desk described it at hand-out.
    pub condition_out: Option<String>,
    /// Free text at return. `None` until checked in.
    pub condition_in: Option<String>,
    /// The device agreement was acknowledged at checkout.
    pub agreement_acknowledged: bool,
    /// Who ran the desk — an audit actor string, same convention as asset
    /// events.
    pub actor: String,
    /// The drawn signature, as a `data:image/png;base64,…` URL, when one was
    /// captured at checkout. The mark and the agreement it accepted live on
    /// the same row.
    pub signature_png: Option<String>,
    /// When the signature was drawn. `None` when no signature was captured.
    pub signed_at: Option<DateTime<Utc>>,
    /// A temporary swap: the holder keeps their primary device assignment on
    /// the broken machine while carrying this one.
    pub loaner: bool,
}

impl CustodyRecord {
    pub fn is_open(&self) -> bool {
        self.checked_in_at.is_none()
    }

    /// Open and past its due date.
    pub fn is_overdue(&self, now: DateTime<Utc>) -> bool {
        self.is_open() && self.due_at.is_some_and(|due| due < now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> CustodyRecord {
        CustodyRecord {
            id: "c-1".into(),
            asset_id: "a-1".into(),
            user_sourced_id: "u-1".into(),
            checked_out_at: Utc::now(),
            due_at: None,
            checked_in_at: None,
            condition_out: None,
            condition_in: None,
            agreement_acknowledged: true,
            actor: "console:admin".into(),
            loaner: false,
            signature_png: None,
            signed_at: None,
        }
    }

    #[test]
    fn only_a_device_on_the_shelf_or_in_service_is_handed_out() {
        let allowed: Vec<AssetStatus> = AssetStatus::ALL
            .iter()
            .copied()
            .filter(|s| can_check_out(*s))
            .collect();
        assert_eq!(allowed, vec![AssetStatus::Active, AssetStatus::Storage]);
    }

    #[test]
    fn overdue_needs_an_open_loan_and_a_past_due_date() {
        let now = Utc::now();
        let mut r = record();
        assert!(!r.is_overdue(now), "no due date, never overdue");

        r.due_at = Some(now - chrono::Duration::days(1));
        assert!(r.is_overdue(now), "open and past due");

        r.checked_in_at = Some(now);
        assert!(!r.is_overdue(now), "returned late is history, not overdue");
    }
}
