//! Chalk Core — SIS engine, OneRoster schema, data normalization, and database layer.
//!
//! The model layer (types, config, repository ports, foundation helpers)
//! lives in `chalk-model`; it is re-exported here so every `chalk_core::…`
//! path keeps working.

pub use chalk_db::db;
pub use chalk_model::{
    analytics, auth, config, cookies, crypto, email, error, http, ldap, mail, models, totp,
};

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
