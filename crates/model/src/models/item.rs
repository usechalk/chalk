//! Quantity item classes (SS-4): accessories and consumables.
//!
//! Devices are serialized — one row, one serial, one holder. Everything else
//! a district hands out is counted: chargers, hotspots, styluses, screen
//! protectors. One table, two rules: an **accessory** comes back (its holding
//! stays open until returned), a **consumable** is consumed at issue and its
//! holding is the permanent record of where stock went.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemType {
    Accessory,
    Consumable,
}

impl ItemType {
    pub fn as_str(&self) -> &'static str {
        match self {
            ItemType::Accessory => "accessory",
            ItemType::Consumable => "consumable",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "accessory" => Some(ItemType::Accessory),
            "consumable" => Some(ItemType::Consumable),
            _ => None,
        }
    }

    pub const ALL: [ItemType; 2] = [ItemType::Accessory, ItemType::Consumable];

    /// Whether a holding of this type can be handed back. A consumable's
    /// holding never closes: it is the record of where the stock went.
    pub fn is_returnable(&self) -> bool {
        matches!(self, ItemType::Accessory)
    }
}

/// One counted stock line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Item {
    /// UUID.
    pub id: String,
    pub name: String,
    pub item_type: ItemType,
    pub notes: Option<String>,
    /// Total stock the district owns, issued or not.
    pub quantity_total: i64,
    /// What one unit costs, for repair-cost rollups (GP-4). Captured onto
    /// each consumption row at the price current then.
    pub unit_cost_cents: Option<i64>,
    /// Alert threshold: available stock at or below this is called out on
    /// the items page and, when a mailer is configured, emailed once per
    /// crossing (GP-4).
    pub low_stock_threshold: Option<i64>,
    pub school_org_sourced_id: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Item {
    /// Stock on the shelf: the total less what is out with people and what
    /// repairs consumed. The one formula the items page, the dashboard and
    /// every stock movement share.
    pub fn available(&self, issued: i64, consumed: i64) -> i64 {
        self.quantity_total - issued - consumed
    }

    /// At or under the alert threshold.
    pub fn is_low(&self, available: i64) -> bool {
        self.low_stock_threshold.is_some_and(|t| available <= t)
    }
}

/// Available stock either side of one stock movement, read inside the same
/// transaction that made the movement.
///
/// Returned by the repository rather than recomputed by the caller with
/// fresh reads afterwards: two movements racing each other would each read
/// the *other's* result, and the low-stock alert would fire twice or never.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StockLevel {
    pub before: i64,
    pub after: i64,
}

impl StockLevel {
    /// True when this movement took available stock from above `threshold`
    /// to at-or-below it — the one moment the low-stock email is sent, so a
    /// shelf that stays low does not mail on every issue.
    pub fn crossed_low(&self, threshold: Option<i64>) -> bool {
        threshold.is_some_and(|t| self.before > t && self.after <= t)
    }
}

/// One issue of some quantity to one person.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ItemHolding {
    /// UUID.
    pub id: String,
    pub item_id: String,
    pub user_sourced_id: String,
    pub quantity: i64,
    pub issued_at: DateTime<Utc>,
    /// `None` while held. A consumable's holding never closes — consumption
    /// is permanent, and the row is the ledger of where stock went.
    pub returned_at: Option<DateTime<Utc>>,
    pub actor: String,
}

impl ItemHolding {
    pub fn open(&self) -> bool {
        self.returned_at.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_types_round_trip_and_junk_is_refused() {
        for t in [ItemType::Accessory, ItemType::Consumable] {
            assert_eq!(ItemType::parse(t.as_str()), Some(t));
        }
        assert_eq!(ItemType::parse("device"), None);
    }

    #[test]
    fn the_low_stock_alert_fires_on_the_crossing_only() {
        let t = Some(5);
        assert!(StockLevel {
            before: 6,
            after: 5
        }
        .crossed_low(t));
        assert!(StockLevel {
            before: 9,
            after: 0
        }
        .crossed_low(t));
        assert!(
            !StockLevel {
                before: 5,
                after: 4
            }
            .crossed_low(t),
            "already low"
        );
        assert!(
            !StockLevel {
                before: 8,
                after: 6
            }
            .crossed_low(t),
            "still above"
        );
        assert!(
            !StockLevel {
                before: 4,
                after: 7
            }
            .crossed_low(t),
            "a return"
        );
        assert!(!StockLevel {
            before: 6,
            after: 5
        }
        .crossed_low(None));
    }

    #[test]
    fn availability_subtracts_holdings_and_repair_use() {
        let now = Utc::now();
        let item = Item {
            id: "i".into(),
            name: "Charger".into(),
            item_type: ItemType::Accessory,
            notes: None,
            quantity_total: 10,
            unit_cost_cents: None,
            low_stock_threshold: Some(3),
            school_org_sourced_id: None,
            created_at: now,
            updated_at: now,
        };
        assert_eq!(item.available(4, 3), 3);
        assert!(item.is_low(3));
        assert!(!item.is_low(4));
    }
}

/// One consumption of stock by a repair (GP-4, migration 049).
///
/// `item_name` and `unit_cost_cents` are copies taken at consumption time:
/// the parts list on a closed repair is a record, and records do not change
/// when the catalog does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairPart {
    pub id: String,
    pub repair_id: String,
    pub item_id: String,
    pub item_name: String,
    pub quantity: i64,
    pub unit_cost_cents: Option<i64>,
    pub created_at: DateTime<Utc>,
}

impl RepairPart {
    /// Line total, when the unit cost was known.
    pub fn total_cents(&self) -> Option<i64> {
        self.unit_cost_cents.map(|c| c * self.quantity)
    }
}
