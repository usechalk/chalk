//! Self-signed certificate generation for SAML signing.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chalk_core::error::{ChalkError, Result};
use rcgen::{CertificateParams, KeyPair};
use rsa::traits::PublicKeyParts;
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Size of the RSA key `generate_saml_keypair` creates.
pub const GENERATED_KEY_BITS: usize = 2048;
/// Key type, use and algorithm of every JWK the IdP publishes.
pub const JWK_KTY: &str = "RSA";
pub const JWK_USE: &str = "sig";
pub const JWK_ALG: &str = "RS256";

/// Generate a self-signed SAML keypair.
/// Returns (cert_pem, key_pem).
///
/// # Why this generates RSA explicitly
///
/// `rcgen::KeyPair::generate()` defaults to **ECDSA P-256**, and every keypair
/// this function produced was therefore ECDSA. But `build_signed_saml_response`
/// signs with `rsa::pkcs1v15`, and the `<ds:SignatureMethod>` it writes
/// advertises `rsa-sha256`, so it could never load one of these keys — it
/// failed with "unknown/unsupported algorithm OID" every single time.
///
/// That failure was not visible. The caller in `routes.rs` catches it, logs a
/// warning, and falls back to `build_saml_response` — the **unsigned** builder.
/// So every SAML assertion Chalk issued from a generated keypair went out with
/// no `<ds:Signature>` at all: rejected by any Service Provider that validates
/// them, and accepted without authentication by any that does not.
///
/// rcgen cannot generate RSA keys itself, so the key comes from the `rsa` crate
/// and is handed to rcgen as PEM — the same thing the SAML tests were already
/// doing to produce a key they could actually sign with.
pub fn generate_saml_keypair(common_name: &str) -> Result<(String, String)> {
    use rsa::pkcs8::EncodePrivateKey;

    let mut params = CertificateParams::new(vec![common_name.to_string()])
        .map_err(|e| ChalkError::Idp(format!("failed to create cert params: {e}")))?;
    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        rcgen::DnValue::Utf8String(common_name.to_string()),
    );

    // 2048 bits: the floor every SAML Service Provider accepts, and what the
    // signer's SHA-256 pairing expects.
    let mut rng = rsa::rand_core::OsRng;
    let private = rsa::RsaPrivateKey::new(&mut rng, GENERATED_KEY_BITS)
        .map_err(|e| ChalkError::Idp(format!("failed to generate RSA key: {e}")))?;
    let key_pem = private
        .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
        .map_err(|e| ChalkError::Idp(format!("failed to encode RSA key: {e}")))?
        .to_string();

    let key_pair = KeyPair::from_pem(&key_pem)
        .map_err(|e| ChalkError::Idp(format!("failed to load generated key: {e}")))?;

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| ChalkError::Idp(format!("failed to self-sign certificate: {e}")))?;

    Ok((cert.pem(), key_pem))
}

/// The PEM encodings `parse_rsa_private_key` accepts.
pub const KEY_ENCODINGS: [&str; 2] = ["pkcs1", "pkcs8"];

/// Parse the IdP's RSA signing key from PEM, accepting PKCS#8
/// (`-----BEGIN PRIVATE KEY-----`, what `generate_saml_keypair` and so
/// `chalk init` write) or PKCS#1 (`-----BEGIN RSA PRIVATE KEY-----`).
///
/// The OIDC JWKS endpoint used to accept PKCS#1 only, so on every install
/// whose key came from `chalk init` it answered 500 and no relying party could
/// fetch the key to verify an id_token. Every reader of the key goes through
/// here now.
pub fn parse_rsa_private_key(pem: &str) -> std::result::Result<rsa::RsaPrivateKey, String> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;

    match rsa::RsaPrivateKey::from_pkcs8_pem(pem) {
        Ok(key) => Ok(key),
        Err(pkcs8_err) => rsa::RsaPrivateKey::from_pkcs1_pem(pem)
            .map_err(|pkcs1_err| format!("pkcs8 error: {pkcs8_err}; pkcs1 error: {pkcs1_err}")),
    }
}

/// A published RSA signing key (RFC 7517).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Jwk {
    pub kty: &'static str,
    #[serde(rename = "use")]
    pub use_: &'static str,
    pub alg: &'static str,
    pub kid: String,
    pub n: String,
    pub e: String,
}

/// A JWK Set document (`/jwks`).
#[derive(Debug, Clone, Serialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

/// The JWK for the signing key in `pem`, with its kid.
///
/// The kid is the key's RFC 7638 thumbprint rather than a fixed string. A
/// relying party caches the JWKS by kid and refetches only for a kid it does
/// not know, so with a constant kid a rotated key was never fetched: every RP
/// went on verifying new id_tokens against the old cached key, and rejecting
/// them, until its cache happened to expire. A kid derived from the key
/// changes exactly when the key does.
pub fn jwk_from_pem(pem: &[u8]) -> std::result::Result<Jwk, String> {
    let pem = std::str::from_utf8(pem).map_err(|e| format!("invalid PEM encoding: {e}"))?;
    let public = parse_rsa_private_key(pem)?.to_public_key();
    let n = URL_SAFE_NO_PAD.encode(public.n().to_bytes_be());
    let e = URL_SAFE_NO_PAD.encode(public.e().to_bytes_be());
    let kid = rsa_jwk_thumbprint(&n, &e);
    Ok(Jwk {
        kty: JWK_KTY,
        use_: JWK_USE,
        alg: JWK_ALG,
        kid,
        n,
        e,
    })
}

/// RFC 7638 thumbprint of an RSA JWK given its base64url `n` and `e`: the
/// required members, lexicographically ordered with no whitespace, SHA-256,
/// base64url. Base64url values never need JSON escaping.
pub fn rsa_jwk_thumbprint(n: &str, e: &str) -> String {
    let canonical = format!(r#"{{"e":"{e}","kty":"{JWK_KTY}","n":"{n}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// The JWK Set publishing the one key the IdP signs with.
pub fn jwks_for_key(pem: &[u8]) -> std::result::Result<JwkSet, String> {
    Ok(JwkSet {
        keys: vec![jwk_from_pem(pem)?],
    })
}

/// Sign `claims` as an RS256 JWT whose `kid` names the published key.
///
/// Lives here, beside the JWK it must agree with, so every endpoint that
/// issues an id_token (OIDC and the Clever-compatible one) signs through the
/// same function: the header's kid is always the kid the JWKS publishes.
pub fn sign_id_token<T: Serialize>(
    signing_key: &[u8],
    claims: &T,
) -> std::result::Result<String, String> {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

    let kid = jwk_from_pem(signing_key)?.kid;
    let encoding_key =
        EncodingKey::from_rsa_pem(signing_key).map_err(|e| format!("signing key error: {e}"))?;
    let mut jwt_header = Header::new(Algorithm::RS256);
    jwt_header.kid = Some(kid);
    encode(&jwt_header, claims, &encoding_key).map_err(|e| format!("JWT encoding error: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pem_pair() -> (String, String) {
        use rsa::pkcs1::EncodeRsaPrivateKey;
        use rsa::pkcs8::EncodePrivateKey;
        let mut rng = rsa::rand_core::OsRng;
        let key = rsa::RsaPrivateKey::new(&mut rng, GENERATED_KEY_BITS).unwrap();
        (
            key.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
                .unwrap()
                .to_string(),
            key.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
                .unwrap()
                .to_string(),
        )
    }

    #[test]
    fn conforms_to_tla_signing_key_rotation() {
        let spec = chalk_formal::Spec::load("SigningKeyRotation");
        spec.assert_strings("KeyEncodings", KEY_ENCODINGS);
        let fields = spec.mapping("JwkFields");
        assert_eq!(fields["kty"], chalk_formal::Value::from(JWK_KTY));
        assert_eq!(fields["use"], chalk_formal::Value::from(JWK_USE));
        assert_eq!(fields["alg"], chalk_formal::Value::from(JWK_ALG));
        assert_eq!(fields.len(), 3);
        spec.assert_int("GeneratedKeyBits", GENERATED_KEY_BITS as i64);

        // KidDerivedFromKey: two keys never share a kid, and one key always
        // has the same kid whichever PEM encoding it was read from.
        let (pkcs1, pkcs8) = pem_pair();
        let (other, _) = pem_pair();
        let a1 = jwk_from_pem(pkcs1.as_bytes()).unwrap();
        let a8 = jwk_from_pem(pkcs8.as_bytes()).unwrap();
        let b = jwk_from_pem(other.as_bytes()).unwrap();
        spec.assert_value("KidDerivedFromKey", a1.kid == a8.kid && a1.kid != b.kid);
        assert_eq!(a1, a8, "the same key must publish the same JWK");
    }

    /// The default key `chalk init` writes (PKCS#8, from
    /// `generate_saml_keypair`) must be publishable. The OIDC JWKS handler
    /// parsed PKCS#1 only and answered 500 for exactly this key.
    #[test]
    fn the_generated_keypair_publishes_a_jwk() {
        let (_cert, key_pem) = generate_saml_keypair("idp.example.com").unwrap();
        assert!(key_pem.contains("BEGIN PRIVATE KEY"));
        let jwks = jwks_for_key(key_pem.as_bytes()).expect("PKCS#8 key must publish");
        assert_eq!(jwks.keys.len(), 1);
        let jwk = &jwks.keys[0];
        assert_eq!(jwk.alg, "RS256");
        assert!(URL_SAFE_NO_PAD.decode(&jwk.n).is_ok());
        assert_eq!(URL_SAFE_NO_PAD.decode(&jwk.kid).unwrap().len(), 32);
    }

    /// RFC 7638 §3.1 worked example: this key's thumbprint is fixed by the
    /// RFC, so the kid derivation is checked against an outside oracle.
    #[test]
    fn kid_is_the_rfc7638_thumbprint() {
        let n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
        assert_eq!(
            rsa_jwk_thumbprint(n, "AQAB"),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
    }

    /// Every id_token issuer signs through `sign_id_token`, so its header kid
    /// must be the kid the JWKS publishes and the signature must verify
    /// against the published key.
    #[test]
    fn signed_id_token_names_and_verifies_against_the_published_key() {
        use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};

        let (_pkcs1, pkcs8) = pem_pair();
        let claims =
            serde_json::json!({"sub": "user-1", "aud": "client-1", "exp": 4_102_444_800_i64});
        let token = sign_id_token(pkcs8.as_bytes(), &claims).unwrap();

        let jwk = jwk_from_pem(pkcs8.as_bytes()).unwrap();
        let header = decode_header(&token).unwrap();
        assert_eq!(header.alg, Algorithm::RS256);
        assert_eq!(header.kid.as_deref(), Some(jwk.kid.as_str()));

        let key = DecodingKey::from_rsa_components(&jwk.n, &jwk.e).unwrap();
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_audience(&["client-1"]);
        let decoded = decode::<serde_json::Value>(&token, &key, &validation).unwrap();
        assert_eq!(decoded.claims["sub"], "user-1");

        assert!(sign_id_token(b"not a key", &claims).is_err());
    }

    #[test]
    fn unparseable_keys_are_reported_not_published() {
        assert!(
            jwk_from_pem(b"-----BEGIN PRIVATE KEY-----\nxx\n-----END PRIVATE KEY-----").is_err()
        );
        assert!(jwk_from_pem(&[0xff, 0xfe]).is_err());
    }

    /// The keypair this function generates must be one the SAML signer can
    /// actually use.
    ///
    /// Nothing asserted this before. The existing tests checked the PEM headers
    /// and that the strings were non-empty, which an ECDSA key satisfies
    /// perfectly — so a keypair the signer could never load looked correct to
    /// the entire suite, and the only symptom in production was a `warn!` line
    /// followed by every assertion going out unsigned.
    ///
    /// This is the seam that matters: generation and signing live in different
    /// modules and each was internally consistent. Only using one against the
    /// other catches it.
    #[test]
    fn a_generated_keypair_can_actually_sign_a_saml_assertion() {
        let (cert_pem, key_pem) = generate_saml_keypair("idp.example.com").unwrap();

        let xml = crate::saml::build_signed_saml_response(
            "student@example.com",
            "https://idp.example.com",
            "https://sp.example.com/acs",
            "https://sp.example.com",
            Some("req-1"),
            key_pem.as_bytes(),
            &cert_pem,
        )
        .expect("a freshly generated keypair must be usable by the signer");

        // And the result is genuinely signed, not the unsigned builder's output.
        assert!(
            xml.contains("<ds:Signature"),
            "assertion carries no signature"
        );
        assert!(
            xml.contains("<ds:SignatureValue>"),
            "no SignatureValue element"
        );
        assert!(
            xml.contains("rsa-sha256"),
            "SignatureMethod should advertise rsa-sha256"
        );
    }

    /// The key must be RSA specifically, because `<ds:SignatureMethod>` says so.
    #[test]
    fn the_generated_key_is_rsa() {
        use rsa::pkcs8::DecodePrivateKey;
        let (_, key_pem) = generate_saml_keypair("idp.example.com").unwrap();
        rsa::RsaPrivateKey::from_pkcs8_pem(&key_pem)
            .expect("the generated key must parse as RSA, matching the advertised rsa-sha256");
    }

    #[test]
    fn generates_valid_pem_cert() {
        let (cert_pem, _key_pem) = generate_saml_keypair("chalk.example.com").unwrap();
        assert!(cert_pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(cert_pem.contains("-----END CERTIFICATE-----"));
    }

    #[test]
    fn generates_valid_pem_key() {
        let (_cert_pem, key_pem) = generate_saml_keypair("chalk.example.com").unwrap();
        assert!(key_pem.starts_with("-----BEGIN PRIVATE KEY-----"));
        assert!(key_pem.contains("-----END PRIVATE KEY-----"));
    }

    #[test]
    fn different_calls_produce_different_keys() {
        let (cert1, key1) = generate_saml_keypair("test1.com").unwrap();
        let (cert2, key2) = generate_saml_keypair("test2.com").unwrap();
        assert_ne!(cert1, cert2);
        assert_ne!(key1, key2);
    }

    #[test]
    fn cert_and_key_are_nonempty() {
        let (cert_pem, key_pem) = generate_saml_keypair("test.com").unwrap();
        assert!(cert_pem.len() > 100);
        assert!(key_pem.len() > 100);
    }
}
