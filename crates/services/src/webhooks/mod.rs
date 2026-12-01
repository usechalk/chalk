//! Webhook system for notifying external services of data changes.

pub mod changeset;
pub mod crypto;
pub mod delivery;
pub use chalk_model::webhooks::models;
pub mod scoping;
