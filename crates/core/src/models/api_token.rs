//! API tokens for OneRoster REST API authentication.
//!
//! A token is minted as 32 random bytes hex-encoded, prefixed with `chk_`.
//! The full plaintext is shown to the admin exactly once at creation; only
//! the SHA-256 hash is persisted, alongside a short prefix for UI display.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::token_scope::TokenScope;

/// A single API token row. `token_hash` is the SHA-256 of the plaintext;
/// the plaintext is never stored. `token_prefix` is the first 8 chars of the
/// plaintext (after the `chk_` marker) so the admin can identify a token
/// in the UI without seeing the secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiToken {
    pub id: String,
    pub name: String,
    pub token_hash: String,
    pub token_prefix: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    /// Optional read scope. `None` means unrestricted (the OSS default —
    /// the token sees all tenant data). The hosted marketplace sets a scope
    /// when a district authorizes an app so the app reads only the shared
    /// schools/grades/subjects/sections/fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<TokenScope>,
}

impl ApiToken {
    pub fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }
}

/// Marker every plaintext token starts with, so one is recognisable in a
/// log or an env var.
pub const TOKEN_PREFIX: &str = "chk_";
/// Random bytes behind a token (hex-encoded after the prefix).
pub const TOKEN_RANDOM_BYTES: usize = 32;
/// Characters of the plaintext (after the prefix) kept for display.
pub const DISPLAY_PREFIX_CHARS: usize = 8;

/// SHA-256 hex digest of a plaintext token: what is stored, and what the
/// bearer gate looks a presented token up by. One function for both ends.
pub fn token_digest(plaintext: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(plaintext.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl ApiToken {
    /// Mint a token: random plaintext, its digest, and its display prefix.
    /// The plaintext lives only in the returned [`NewApiToken`].
    pub fn mint(
        name: &str,
        scope: Option<TokenScope>,
        now: DateTime<Utc>,
    ) -> NewApiToken {
        use rand::Rng;
        let mut bytes = [0u8; TOKEN_RANDOM_BYTES];
        rand::rng().fill_bytes(&mut bytes);
        let random: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let plaintext = format!("{TOKEN_PREFIX}{random}");
        let token = ApiToken {
            id: uuid::Uuid::new_v4().to_string(),
            name: name.to_string(),
            token_hash: token_digest(&plaintext),
            token_prefix: random.chars().take(DISPLAY_PREFIX_CHARS).collect(),
            created_at: now,
            last_used_at: None,
            revoked_at: None,
            scope,
        };
        NewApiToken { token, plaintext }
    }
}

/// Newly-minted token — returned exactly once from `create_api_token` so the
/// admin can copy the plaintext. The plaintext is NOT persisted.
#[derive(Debug, Clone)]
pub struct NewApiToken {
    pub token: ApiToken,
    pub plaintext: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::token_scope::OneRosterResource;

    /// ApiTokenLifecycle's literal facts are the code's: the token's shape
    /// and the resource families a scope names.
    #[test]
    fn conforms_to_tla_api_token_lifecycle() {
        let spec = chalk_formal::Spec::load("ApiTokenLifecycle");
        spec.assert_value("TokenPrefix", TOKEN_PREFIX);
        spec.assert_int("TokenRandomBytes", TOKEN_RANDOM_BYTES as i64);
        spec.assert_int("DisplayPrefixChars", DISPLAY_PREFIX_CHARS as i64);
        spec.assert_int("DigestHexChars", token_digest("x").len() as i64);
        spec.assert_strings(
            "Resources",
            OneRosterResource::ALL.iter().map(|r| {
                serde_json::to_value(r)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_string()
            }),
        );
    }

    /// The minted shape: prefix + hex, stored only as its digest, displayed
    /// by the first characters after the prefix, active until revoked.
    #[test]
    fn a_minted_token_is_stored_as_its_digest() {
        let now = Utc::now();
        let NewApiToken { token, plaintext } = ApiToken::mint("ci", None, now);
        assert!(plaintext.starts_with(TOKEN_PREFIX));
        assert_eq!(plaintext.len(), TOKEN_PREFIX.len() + 2 * TOKEN_RANDOM_BYTES);
        assert_eq!(token.token_hash, token_digest(&plaintext));
        assert_ne!(token.token_hash, plaintext);
        assert_eq!(
            token.token_prefix,
            plaintext[TOKEN_PREFIX.len()..TOKEN_PREFIX.len() + DISPLAY_PREFIX_CHARS]
        );
        assert!(token.is_active());
        assert_eq!(token.created_at, now);
        let again = ApiToken::mint("ci", None, now);
        assert_ne!(again.plaintext, plaintext, "fresh randomness per mint");
    }

    #[test]
    fn the_digest_is_sha256_hex() {
        assert_eq!(
            token_digest("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
