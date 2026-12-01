//! Chalk Services — SIS connectors, the OneRoster CSV codec, platform
//! migration importers, and the domain services (sync, change plan/commit,
//! jobs, tickets, inbound mail, attachments, webhooks). Storage is reached
//! only through chalk-model's repository traits: chalk-db is a
//! dev-dependency, so a persistence edit never recompiles this crate.

pub mod asset_csv;
pub mod attachments;
pub mod change_commit;
pub mod change_plan;
pub mod connectors;
pub mod csv_import;
pub mod inbound_email;
pub mod jobs;
pub mod migration;
pub mod oneroster_csv;
pub mod passwords;
pub mod remote_write;
pub mod sync;
pub mod ticket_service;
pub mod webhooks;
