//! Chalk Model — the bottom of the domain: OneRoster and product data types,
//! configuration, the repository ports (traits only), and the foundation
//! helpers (errors, crypto, auth, cookies, the mail seam) that everything
//! else builds on. No storage driver and no service logic lives here, so an
//! edit in persistence or a connector never recompiles it.

pub mod analytics;
pub mod auth;
pub mod config;
pub mod cookies;
pub mod crypto;
pub mod email;
pub mod error;
pub mod http;
pub mod ldap;
pub mod mail;
pub mod models;
pub mod repository;
pub mod totp;
pub mod webhooks;
