//! Chalk Core — the facade over the domain crates.
//!
//! The domain is split for build speed: `chalk-model` (types, config,
//! repository ports, foundation helpers), `chalk-db` (the SQLite/Postgres
//! repositories) and `chalk-services` (connectors and domain services). This
//! crate only re-exports them, so every `chalk_core::…` path keeps naming the
//! same item, and implementing a re-exported trait is implementing the
//! original.

pub use chalk_db::db;
pub use chalk_model::{
    analytics, auth, config, cookies, crypto, email, error, http, ldap, mail, models, totp,
};
pub use chalk_services::{
    asset_csv, attachments, change_commit, change_plan, connectors, csv_import, inbound_email,
    jobs, migration, oneroster_csv, passwords, remote_write, sync, ticket_service, webhooks,
};
