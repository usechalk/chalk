//! Chalk AD Sync -- directory user provisioning and OU management.
//!
//! This crate creates and disables accounts in Active Directory or OpenLDAP
//! (`[ad_sync] directory`; the per-server schema is `flavor`), manages
//! Organizational Units, and syncs deltas over LDAP; `entra` provisions
//! Entra ID over Microsoft Graph.

pub mod client;
pub mod entra;
pub mod flavor;
pub mod models;
pub mod ou;
pub mod password;
pub mod sync;
pub mod username;
