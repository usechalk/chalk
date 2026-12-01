//! Authentication logic for password, QR badge, and picture password login.

use std::collections::HashMap;
use std::sync::Mutex;

use chalk_core::db::repository::ChalkRepository;
use chalk_core::error::{ChalkError, Result};
use chalk_core::models::user::User;
use chrono::{DateTime, Duration, Utc};

use crate::compat_common::is_login_eligible;

/// Failed sign-in attempts allowed per username within one window.
pub const MAX_FAILED_LOGINS: u32 = 5;
/// Length of the throttle window, from the first reserved attempt.
pub const LOCKOUT_WINDOW_MINUTES: i64 = 15;
/// Above this many tracked usernames, expired windows are swept.
const THROTTLE_SWEEP_THRESHOLD: usize = 10_000;

/// Per-username brute-force throttle for the IdP's password and picture
/// logins. A picture password is a short sequence over twelve pictures, so
/// with no limit at all a few thousand requests would open any account.
///
/// An attempt *reserves* a slot before the credential is checked
/// ([`LoginThrottle::try_begin`]) and a successful login hands it back
/// ([`LoginThrottle::succeeded`]). Check and count are one step under the
/// lock, so concurrent guessers cannot all pass the check before any of them
/// is counted (formal/tla/IdpPortalSession.tla, `GuessesBounded`).
///
/// In-memory and per-process, like the console's login limiter.
#[derive(Debug, Default)]
pub struct LoginThrottle {
    entries: Mutex<HashMap<String, ThrottleEntry>>,
}

#[derive(Debug, Clone, Copy)]
struct ThrottleEntry {
    reserved: u32,
    window_start: DateTime<Utc>,
}

/// A reserved attempt. Dropping it without calling `succeeded` keeps the
/// slot used, which is what counts a failure.
#[derive(Debug)]
#[must_use = "a successful login must give its reservation back"]
pub struct LoginAttempt {
    key: String,
    window_start: DateTime<Utc>,
}

fn throttle_key(username: &str) -> String {
    username.trim().to_lowercase()
}

impl LoginThrottle {
    pub fn new() -> Self {
        Self::default()
    }

    fn window_open(entry: &ThrottleEntry, now: DateTime<Utc>) -> bool {
        now < entry.window_start + Duration::minutes(LOCKOUT_WINDOW_MINUTES)
    }

    /// Reserve an attempt for `username`, or `None` if it is locked out
    /// until the current window ends.
    pub fn try_begin(&self, username: &str, now: DateTime<Utc>) -> Option<LoginAttempt> {
        let key = throttle_key(username);
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if entries.len() > THROTTLE_SWEEP_THRESHOLD {
            entries.retain(|_, e| Self::window_open(e, now));
        }
        let entry = entries.entry(key.clone()).or_insert(ThrottleEntry {
            reserved: 0,
            window_start: now,
        });
        if !Self::window_open(entry, now) {
            *entry = ThrottleEntry {
                reserved: 0,
                window_start: now,
            };
        }
        if entry.reserved >= MAX_FAILED_LOGINS {
            return None;
        }
        entry.reserved += 1;
        Some(LoginAttempt {
            key,
            window_start: entry.window_start,
        })
    }

    /// The attempt's credentials were right: give its slot back. Only within
    /// the window it was taken from, so a straggler cannot free a slot in a
    /// newer window.
    pub fn succeeded(&self, attempt: LoginAttempt) {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = entries.get_mut(&attempt.key) {
            if entry.window_start == attempt.window_start {
                entry.reserved = entry.reserved.saturating_sub(1);
            }
        }
    }
}

/// Refuse a correctly authenticated account that may not sign in. Checked
/// after the credential, so the answer reveals nothing to someone without it.
fn ensure_eligible(user: User) -> Result<User> {
    if is_login_eligible(&user) {
        Ok(user)
    } else {
        Err(ChalkError::Auth("this account is disabled".into()))
    }
}

/// Hash a password using Argon2id.
pub fn hash_password(password: &str) -> Result<String> {
    chalk_core::auth::hash_password(password)
        .map_err(|e| ChalkError::Auth(format!("failed to hash password: {e}")))
}

/// Verify a password against an Argon2id hash.
pub fn verify_password(hash: &str, password: &str) -> Result<bool> {
    chalk_core::auth::verify_password(hash, password)
        .map_err(|e| ChalkError::Auth(format!("invalid password hash: {e}")))
}

/// Authenticate a user by username and password.
pub async fn authenticate_password<R: ChalkRepository + ?Sized>(
    repo: &R,
    username: &str,
    password: &str,
) -> Result<User> {
    let normalized = username.to_lowercase();
    let user = repo
        .get_user_by_username(&normalized)
        .await?
        .ok_or_else(|| ChalkError::Auth("invalid credentials".into()))?;

    let hash = repo
        .get_password_hash(&user.sourced_id)
        .await?
        .ok_or_else(|| ChalkError::Auth("no password set for user".into()))?;

    // Argon2id verify is ~100ms CPU-bound; offload so it can't starve a
    // tokio worker thread under concurrent login pressure.
    let pwd = password.to_string();
    let verify_hash = hash.clone();
    let valid = tokio::task::spawn_blocking(move || verify_password(&verify_hash, &pwd))
        .await
        .map_err(|e| ChalkError::Auth(format!("argon2 verify task panicked: {e}")))??;
    if !valid {
        return Err(ChalkError::Auth("invalid credentials".into()));
    }

    ensure_eligible(user)
}

/// Authenticate a user by QR badge token.
pub async fn authenticate_qr_badge<R: ChalkRepository + ?Sized>(
    repo: &R,
    badge_token: &str,
) -> Result<User> {
    let badge = repo
        .get_badge_by_token(crate::qr::badge_token_from_scan(badge_token))
        .await?
        .ok_or_else(|| ChalkError::Auth("invalid badge token".into()))?;

    if !badge.is_active {
        return Err(ChalkError::Auth("badge has been revoked".into()));
    }

    let user = repo
        .get_user(&badge.user_sourced_id)
        .await?
        .ok_or_else(|| ChalkError::Auth("user not found for badge".into()))?;

    ensure_eligible(user)
}

/// Authenticate a user by picture password.
pub async fn authenticate_picture_password<R: ChalkRepository + ?Sized>(
    repo: &R,
    username: &str,
    image_sequence: &[String],
) -> Result<User> {
    let normalized = username.to_lowercase();
    let user = repo
        .get_user_by_username(&normalized)
        .await?
        .ok_or_else(|| ChalkError::Auth("invalid credentials".into()))?;

    // An empty stored sequence is no picture password: it would otherwise be
    // matched by submitting no pictures at all.
    let pp = repo
        .get_picture_password(&user.sourced_id)
        .await?
        .filter(|pp| !pp.image_sequence.is_empty())
        .ok_or_else(|| ChalkError::Auth("no picture password set for user".into()))?;

    if !crate::picture::verify_sequence(&pp.image_sequence, image_sequence) {
        return Err(ChalkError::Auth("invalid picture password".into()));
    }

    ensure_eligible(user)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify_password() {
        let hash = hash_password("mysecretpassword").unwrap();
        assert!(hash.starts_with("$argon2"));
        assert!(verify_password(&hash, "mysecretpassword").unwrap());
        assert!(!verify_password(&hash, "wrongpassword").unwrap());
    }

    #[test]
    fn hash_produces_different_salts() {
        let hash1 = hash_password("password").unwrap();
        let hash2 = hash_password("password").unwrap();
        assert_ne!(hash1, hash2);
    }

    #[test]
    fn verify_invalid_hash_returns_error() {
        let result = verify_password("not-a-valid-hash", "password");
        assert!(result.is_err());
    }

    #[test]
    fn hash_empty_password() {
        let hash = hash_password("").unwrap();
        assert!(verify_password(&hash, "").unwrap());
        assert!(!verify_password(&hash, "notempty").unwrap());
    }
}
