//! Access token model for OAuth/SSO token storage.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

/// An OAuth access token issued to a client on behalf of a user.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct AccessToken {
    pub token: String,
    pub client_id: String,
    pub user_sourced_id: String,
    pub scopes: String,
    pub created_at: String,
    pub expires_at: String,
    pub revoked_at: Option<String>,
}

impl AccessToken {
    /// A new, unrevoked token valid for `ttl_secs` from `now`. Timestamps are
    /// RFC 3339, the format both repositories store and return.
    pub fn issue(
        token: String,
        client_id: &str,
        user_sourced_id: &str,
        scopes: &str,
        now: DateTime<Utc>,
        ttl_secs: i64,
    ) -> Self {
        Self {
            token,
            client_id: client_id.to_string(),
            user_sourced_id: user_sourced_id.to_string(),
            scopes: scopes.to_string(),
            created_at: now.to_rfc3339(),
            expires_at: (now + Duration::seconds(ttl_secs)).to_rfc3339(),
            revoked_at: None,
        }
    }

    /// Whether a bearer presenting this token may be served at `now`: not
    /// revoked, and strictly before its expiry. An expiry that does not parse
    /// is treated as expired: a token whose lifetime cannot be read is not
    /// one to honour.
    pub fn is_usable_at(&self, now: DateTime<Utc>) -> bool {
        if self.revoked_at.is_some() {
            return false;
        }
        DateTime::parse_from_rfc3339(&self.expires_at)
            .map(|exp| now < exp.with_timezone(&Utc))
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issued_token_is_usable_until_expiry_then_not() {
        let now = Utc::now();
        let t = AccessToken::issue("tok".into(), "client", "user", "openid", now, 3600);
        assert!(t.is_usable_at(now));
        assert!(t.is_usable_at(now + Duration::seconds(3599)));
        assert!(!t.is_usable_at(now + Duration::seconds(3600)));
        assert_eq!(t.client_id, "client");
        assert_eq!(t.scopes, "openid");
    }

    #[test]
    fn revoked_or_unreadable_tokens_are_never_usable() {
        let now = Utc::now();
        let mut t = AccessToken::issue("tok".into(), "c", "u", "", now, 3600);
        t.revoked_at = Some(now.to_rfc3339());
        assert!(!t.is_usable_at(now));
        let mut t = AccessToken::issue("tok".into(), "c", "u", "", now, 3600);
        t.expires_at = "not a timestamp".into();
        assert!(!t.is_usable_at(now));
    }

    #[test]
    fn access_token_round_trip() {
        let token = AccessToken {
            token: "tok-abc123".to_string(),
            client_id: "client-001".to_string(),
            user_sourced_id: "user-001".to_string(),
            scopes: "openid profile".to_string(),
            created_at: "2025-06-01T12:00:00Z".to_string(),
            expires_at: "2025-06-01T13:00:00Z".to_string(),
            revoked_at: None,
        };
        let json = serde_json::to_string(&token).unwrap();
        let back: AccessToken = serde_json::from_str(&json).unwrap();
        assert_eq!(back.token, "tok-abc123");
        assert_eq!(back.client_id, "client-001");
        assert!(back.revoked_at.is_none());
    }

    #[test]
    fn access_token_with_revocation() {
        let token = AccessToken {
            token: "tok-def456".to_string(),
            client_id: "client-002".to_string(),
            user_sourced_id: "user-002".to_string(),
            scopes: "openid".to_string(),
            created_at: "2025-06-01T12:00:00Z".to_string(),
            expires_at: "2025-06-01T13:00:00Z".to_string(),
            revoked_at: Some("2025-06-01T12:30:00Z".to_string()),
        };
        assert!(token.revoked_at.is_some());
    }
}
