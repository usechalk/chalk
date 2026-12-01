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

    #[test]
    fn throttle_locks_after_the_limit_and_reopens_with_the_window() {
        let t = LoginThrottle::new();
        let now = Utc::now();
        for _ in 0..MAX_FAILED_LOGINS {
            drop(t.try_begin("Stu", now).expect("under the limit"));
        }
        assert!(
            t.try_begin("stu", now).is_none(),
            "locked, case-insensitively"
        );
        assert!(t.try_begin("other", now).is_some(), "per username");
        let later = now + Duration::minutes(LOCKOUT_WINDOW_MINUTES);
        assert!(t.try_begin("stu", later).is_some(), "a new window");
    }

    #[test]
    fn a_success_gives_back_only_its_own_windows_slot() {
        let t = LoginThrottle::new();
        let now = Utc::now();
        for _ in 0..10 {
            let a = t.try_begin("stu", now).unwrap();
            t.succeeded(a);
        }
        // A straggler from an old window must not free a slot in a new one.
        let old = t.try_begin("stu", now).unwrap();
        let later = now + Duration::minutes(LOCKOUT_WINDOW_MINUTES + 1);
        for _ in 0..MAX_FAILED_LOGINS {
            drop(t.try_begin("stu", later).unwrap());
        }
        t.succeeded(old);
        assert!(t.try_begin("stu", later).is_none());
    }

    /// Check-and-count is one step: however many threads guess at once, no
    /// more than MAX_FAILED_LOGINS get to check a credential in a window.
    #[test]
    fn concurrent_guessers_cannot_exceed_the_limit() {
        let t = std::sync::Arc::new(LoginThrottle::new());
        let now = Utc::now();
        let admitted: u32 = (0..16)
            .map(|_| {
                let t = t.clone();
                std::thread::spawn(move || u32::from(t.try_begin("stu", now).is_some()))
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .sum();
        assert_eq!(admitted, MAX_FAILED_LOGINS);
    }

    async fn repo_with_user(enabled: bool) -> chalk_core::db::sqlite::SqliteRepository {
        use chalk_core::db::repository::{
            OrgRepository, PicturePasswordRepository, UserRepository,
        };
        use chalk_core::models::common::{OrgType, RoleType, Status};
        use chalk_core::models::idp::PicturePassword;
        let pool = chalk_core::db::DatabasePool::new_sqlite_memory()
            .await
            .unwrap();
        let repo = match pool {
            chalk_core::db::DatabasePool::Sqlite(p) => {
                chalk_core::db::sqlite::SqliteRepository::new(p)
            }
            chalk_core::db::DatabasePool::Postgres(_) => unreachable!(),
        };
        repo.upsert_org(&chalk_core::models::org::Org {
            sourced_id: "org-1".into(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            name: "S".into(),
            org_type: OrgType::School,
            identifier: None,
            parent: None,
            children: vec![],
        })
        .await
        .unwrap();
        repo.upsert_user(&User {
            sourced_id: "u1".into(),
            status: Status::Active,
            date_last_modified: Utc::now(),
            metadata: None,
            username: "kid".into(),
            user_ids: vec![],
            enabled_user: enabled,
            given_name: "K".into(),
            family_name: "D".into(),
            middle_name: None,
            role: RoleType::Student,
            identifier: None,
            email: None,
            sms: None,
            phone: None,
            agents: vec![],
            orgs: vec!["org-1".into()],
            grades: vec![],
        })
        .await
        .unwrap();
        repo.upsert_picture_password(&PicturePassword {
            user_sourced_id: "u1".into(),
            image_sequence: vec![],
        })
        .await
        .unwrap();
        repo
    }

    /// A stored empty sequence would be matched by submitting no pictures.
    #[tokio::test]
    async fn an_empty_picture_password_never_authenticates() {
        let repo = repo_with_user(true).await;
        let err = authenticate_picture_password(&repo, "kid", &[])
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no picture password"), "{err}");
    }

    #[tokio::test]
    async fn a_disabled_account_is_refused_after_the_credential() {
        use chalk_core::db::repository::PasswordRepository;
        let repo = repo_with_user(false).await;
        repo.set_password_hash("u1", &hash_password("pw").unwrap())
            .await
            .unwrap();
        let wrong = authenticate_password(&repo, "kid", "nope")
            .await
            .unwrap_err();
        assert!(
            wrong.to_string().contains("invalid credentials"),
            "no hint without the secret"
        );
        let right = authenticate_password(&repo, "kid", "pw").await.unwrap_err();
        assert!(right.to_string().contains("disabled"), "{right}");
    }
}
