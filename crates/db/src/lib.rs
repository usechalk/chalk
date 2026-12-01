//! Chalk DB — persistence: pool setup, migrations, secret sealing, and the
//! SQLite and Postgres implementations of chalk-model's repository ports.
//! Services never link this crate (only their tests do); they reach storage
//! through the traits in `chalk_model::repository`.

pub mod db;
