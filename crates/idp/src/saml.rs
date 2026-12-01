//! SAML 2.0 metadata and response XML generation, signing, and AuthnRequest parsing.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use chrono::Utc;
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::SignatureEncoding;
use rsa::{pkcs1v15::SigningKey, signature::Signer};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Parsed SAML AuthnRequest fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAuthnRequest {
    pub issuer: String,
    pub request_id: String,
    pub acs_url: Option<String>,
}

/// The assertion's NameID format.
pub const NAME_ID_FORMAT: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
/// The signature algorithm SignedInfo advertises (and the signer uses).
pub const SIGNATURE_METHOD: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
/// The canonicalization both the Reference and SignedInfo declare.
pub const CANONICALIZATION: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
/// How long an assertion is valid for after issue.
pub const ASSERTION_VALIDITY_MINUTES: i64 = 5;

/// Escape character data the way Exclusive XML Canonicalization writes it:
/// `&`, `<`, `>` and carriage return, nothing else. Emitting exactly c14n's
/// form keeps the bytes Chalk digests identical to the bytes a Service
/// Provider re-canonicalizes.
pub(crate) fn c14n_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(c),
        }
    }
    out
}

/// Escape an attribute value the way Exclusive XML Canonicalization writes
/// it: `&`, `<`, `"`, tab, newline and carriage return (not `>`).
///
/// Every value interpolated into the XML goes through this or
/// [`c14n_text`]. None did before, and `InResponseTo` comes from the login
/// form's `saml_request_id`, which is whatever the browser sends: a quote in
/// it closed the attribute and let a user inject elements into an assertion
/// the IdP then signed.
pub(crate) fn c14n_attr(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(c),
        }
    }
    out
}

/// Generate IDP metadata XML.
/// The bindings the metadata advertises for `SingleSignOnService`. Both point
/// at the one SSO URL, and `routes.rs` answers both there (GET for
/// HTTP-Redirect, a form POST for HTTP-POST).
pub const SSO_BINDINGS: [&str; 2] = [
    "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
    "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
];

pub fn generate_metadata(entity_id: &str, sso_url: &str, cert_pem: &str) -> String {
    // Strip PEM headers/footers and whitespace for the X509Certificate element
    let cert_base64 = cert_pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<Vec<&str>>()
        .join("");
    let entity_id = c14n_attr(entity_id);
    let sso_url = c14n_attr(sso_url);
    let cert_base64 = c14n_text(&cert_base64);
    let sso_services: String = SSO_BINDINGS
        .iter()
        .map(|binding| {
            format!(
                "\n    <md:SingleSignOnService Binding=\"{binding}\"\n                            Location=\"{sso_url}\"/>"
            )
        })
        .collect();

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
                     entityID="{entity_id}">
  <md:IDPSSODescriptor WantAuthnRequestsSigned="false"
                       protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data>
          <ds:X509Certificate>{cert_base64}</ds:X509Certificate>
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:NameIDFormat>{NAME_ID_FORMAT}</md:NameIDFormat>{sso_services}
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#
    )
}

/// The `<samlp:Response>` envelope around an assertion. Not itself signed or
/// canonicalized, but its attributes are escaped like everything else.
fn wrap_response(
    entity_id: &str,
    acs_url: &str,
    request_id: Option<&str>,
    issue_instant: &str,
    assertion: &str,
) -> String {
    let response_id = format!("_resp_{}", Uuid::new_v4());
    let in_response_to = request_id
        .map(|id| format!(r#" InResponseTo="{}""#, c14n_attr(id)))
        .unwrap_or_default();
    let destination = c14n_attr(acs_url);
    let issuer = c14n_text(entity_id);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                ID="{response_id}"
                Version="2.0"
                IssueInstant="{issue_instant}"
                Destination="{destination}"{in_response_to}>
  <saml:Issuer>{issuer}</saml:Issuer>
  <samlp:Status>
    <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
  </samlp:Status>
  {assertion}
</samlp:Response>"#
    )
}

/// Build an unsigned SAML 2.0 response XML, returning both full response and the assertion XML.
///
/// The assertion is written in Exclusive XML Canonicalization form — one
/// space between attributes, attributes in canonical order, explicit end
/// tags, c14n escaping — because that is the form a Service Provider
/// re-canonicalizes it to before checking the Reference digest. It used to be
/// pretty-printed (attributes on separate lines, self-closing tags), so the
/// digest Chalk published could never match what a conforming SP computed.
fn build_saml_response_parts(
    user_email: &str,
    entity_id: &str,
    acs_url: &str,
    audience: &str,
    request_id: Option<&str>,
) -> (String, String, String) {
    let assertion_id = format!("_assert_{}", Uuid::new_v4());
    let now = Utc::now();
    let issue_instant = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let not_before = issue_instant.clone();
    let not_on_or_after = (now + chrono::Duration::minutes(ASSERTION_VALIDITY_MINUTES))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let session_not_on_or_after = (now + chrono::Duration::hours(8))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();

    // Canonical attribute order is by name; InResponseTo < NotOnOrAfter < Recipient.
    let in_response_to = request_id
        .map(|id| format!(r#" InResponseTo="{}""#, c14n_attr(id)))
        .unwrap_or_default();
    let issuer = c14n_text(entity_id);
    let name_id = c14n_text(user_email);
    let recipient = c14n_attr(acs_url);
    let audience = c14n_text(audience);

    let assertion = format!(
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{assertion_id}" IssueInstant="{issue_instant}" Version="2.0">
    <saml:Issuer>{issuer}</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="{NAME_ID_FORMAT}">{name_id}</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData{in_response_to} NotOnOrAfter="{not_on_or_after}" Recipient="{recipient}"></saml:SubjectConfirmationData>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="{not_before}" NotOnOrAfter="{not_on_or_after}">
      <saml:AudienceRestriction>
        <saml:Audience>{audience}</saml:Audience>
      </saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="{issue_instant}" SessionNotOnOrAfter="{session_not_on_or_after}">
      <saml:AuthnContext>
        <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>
      </saml:AuthnContext>
    </saml:AuthnStatement>
  </saml:Assertion>"#
    );

    let full = wrap_response(entity_id, acs_url, request_id, &issue_instant, &assertion);

    (full, assertion, assertion_id)
}

/// The one way to produce a SAML response for a login.
///
/// # Why this exists
///
/// Three call sites used to choose for themselves: sign if a key is
/// configured, and on failure log a warning and emit an unsigned assertion
/// instead. That fallback is how a signing key that could never load survived —
/// every assertion went out unsigned and the only trace was a `warn!`.
///
/// Removing it from one site left two, found later by grep. A grep-based guard
/// cannot distinguish them either, because the legitimate unsigned path (no key
/// configured at all) looks identical a few lines away. So the choice moved
/// here, where the two cases are different arms of one match and "signed
/// failed, send it unsigned" is not something a caller can express.
///
/// - No key configured: unsigned, which is a deployment that never promised
///   otherwise.
/// - Key configured: signed, or an error. Never a silent downgrade — the
///   `SignedInfo` advertises `rsa-sha256`, and a leniently configured Service
///   Provider will accept an unsigned assertion as a valid login.
pub fn build_response_for_login(
    signing: Option<(&[u8], &str)>,
    user_email: &str,
    entity_id: &str,
    acs_url: &str,
    audience: &str,
    request_id: Option<&str>,
) -> Result<String, String> {
    match signing {
        Some((key_pem, cert_pem)) => build_signed_saml_response(
            user_email, entity_id, acs_url, audience, request_id, key_pem, cert_pem,
        ),
        None => Ok(build_saml_response(
            user_email, entity_id, acs_url, audience, request_id,
        )),
    }
}

/// Build an unsigned SAML 2.0 response XML.
///
/// Not public: callers go through [`build_response_for_login`], so the decision
/// to send an unsigned assertion is made in exactly one place.
pub(crate) fn build_saml_response(
    user_email: &str,
    entity_id: &str,
    acs_url: &str,
    audience: &str,
    request_id: Option<&str>,
) -> String {
    let (full, _, _) =
        build_saml_response_parts(user_email, entity_id, acs_url, audience, request_id);
    full
}

/// Build a signed SAML 2.0 response with an enveloped XML signature in the Assertion.
///
/// The signing uses RSA-SHA256 with an enveloped signature per the XML-DSig spec.
pub fn build_signed_saml_response(
    user_email: &str,
    entity_id: &str,
    acs_url: &str,
    audience: &str,
    request_id: Option<&str>,
    signing_key_pem: &[u8],
    signing_cert_pem: &str,
) -> Result<String, String> {
    let (_, assertion_xml, assertion_id) =
        build_saml_response_parts(user_email, entity_id, acs_url, audience, request_id);

    // Parse RSA private key
    let key_str = std::str::from_utf8(signing_key_pem)
        .map_err(|e| format!("invalid UTF-8 in signing key: {e}"))?;
    let private_key = rsa::RsaPrivateKey::from_pkcs8_pem(key_str)
        .map_err(|e| format!("failed to parse RSA private key: {e}"))?;

    // The digest must cover exactly the bytes a Service Provider will have in
    // front of it after applying the enveloped-signature transform — that is,
    // this document with the `<ds:Signature>` element removed and *everything
    // else left alone*.
    //
    // This used to digest `assertion_xml` as it stands before the signature is
    // spliced in. That is not the same string: the splice injects "\n    "
    // ahead of the signature, and removing the element leaves that whitespace
    // behind. So the SP recomputed a different digest and rejected the
    // assertion — a valid signature over a Reference that did not match, which
    // an SP reports as a generic validation failure.
    //
    // Building the post-removal document explicitly, from the same pieces the
    // final document is assembled from, keeps the two definitions from drifting
    // apart again.
    let issuer_close = "</saml:Issuer>";
    let insert_pos = assertion_xml
        .find(issuer_close)
        .map(|pos| pos + issuer_close.len())
        .ok_or_else(|| "could not find Issuer element in assertion".to_string())?;
    const SIGNATURE_INDENT: &str = "\n    ";

    let digest_input = format!(
        "{}{}{}",
        &assertion_xml[..insert_pos],
        SIGNATURE_INDENT,
        &assertion_xml[insert_pos..]
    );
    let digest_value = {
        let mut hasher = Sha256::new();
        hasher.update(digest_input.as_bytes());
        BASE64.encode(hasher.finalize())
    };

    // Build SignedInfo, in the exclusive-c14n form the SP verifies the
    // signature over (explicit end tags, no self-closing elements).
    let reference_uri = c14n_attr(&format!("#{assertion_id}"));
    let signed_info = format!(
        r##"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <ds:CanonicalizationMethod Algorithm="{CANONICALIZATION}"></ds:CanonicalizationMethod>
      <ds:SignatureMethod Algorithm="{SIGNATURE_METHOD}"></ds:SignatureMethod>
      <ds:Reference URI="{reference_uri}">
        <ds:Transforms>
          <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform>
          <ds:Transform Algorithm="{CANONICALIZATION}"></ds:Transform>
        </ds:Transforms>
        <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>
        <ds:DigestValue>{digest_value}</ds:DigestValue>
      </ds:Reference>
    </ds:SignedInfo>"##
    );

    // Sign the SignedInfo
    // `Sha256` here must be rsa's, not ours. rsa 0.9 is built against digest
    // 0.10 while sha2 0.11 moved to digest 0.11, so handing it our `Sha256`
    // fails a trait bound that reads like a missing impl rather than the
    // two-versions-in-one-graph problem it actually is. rsa re-exports the sha2
    // it was compiled against for exactly this.
    //
    // The digest computed above stays on our sha2: SHA-256 is SHA-256, so both
    // produce identical bytes, and only the type identity differs.
    let signing_key = SigningKey::<rsa::sha2::Sha256>::new(private_key);
    let signature = signing_key.sign(signed_info.as_bytes());
    let signature_value = BASE64.encode(signature.to_bytes());

    // Strip PEM headers from cert for KeyInfo
    let cert_base64 = signing_cert_pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<Vec<&str>>()
        .join("");

    // Build the Signature element
    let signature_block = format!(
        r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    {signed_info}
    <ds:SignatureValue>{signature_value}</ds:SignatureValue>
    <ds:KeyInfo>
      <ds:X509Data>
        <ds:X509Certificate>{cert_base64}</ds:X509Certificate>
      </ds:X509Data>
    </ds:KeyInfo>
  </ds:Signature>"##
    );

    // Spliced at the position the digest above was computed against, with the
    // same indent. Removing `signature_block` from this yields `digest_input`
    // byte for byte, which is what the SP will hash.
    let signed_assertion = format!(
        "{}{}{}{}",
        &assertion_xml[..insert_pos],
        SIGNATURE_INDENT,
        signature_block,
        &assertion_xml[insert_pos..]
    );

    // Build the full response with the signed assertion
    let issue_instant = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    Ok(wrap_response(
        entity_id,
        acs_url,
        request_id,
        &issue_instant,
        &signed_assertion,
    ))
}

/// Parse a SAML AuthnRequest from a base64-encoded, optionally DEFLATE-compressed string.
///
/// Supports both plain base64 and base64(deflate(xml)) formats as used in HTTP-Redirect binding.
pub fn parse_authn_request(saml_request: &str) -> Result<ParsedAuthnRequest, String> {
    let decoded = BASE64
        .decode(saml_request.trim())
        .map_err(|e| format!("base64 decode failed: {e}"))?;

    // Try DEFLATE decompression first, fall back to raw XML
    let xml_bytes = match try_inflate(&decoded) {
        Some(inflated) => inflated,
        None => decoded,
    };

    let xml_str = std::str::from_utf8(&xml_bytes)
        .map_err(|e| format!("invalid UTF-8 in AuthnRequest: {e}"))?;

    parse_authn_request_xml(xml_str)
}

/// Try to inflate DEFLATE-compressed data. Returns None if not valid DEFLATE.
fn try_inflate(data: &[u8]) -> Option<Vec<u8>> {
    use flate2::read::DeflateDecoder;
    use std::io::Read;

    let mut decoder = DeflateDecoder::new(data);
    let mut result = Vec::new();
    decoder.read_to_end(&mut result).ok()?;
    // Only return if we got valid XML-like output
    if result.starts_with(b"<") || result.starts_with(b"<?") {
        Some(result)
    } else {
        None
    }
}

/// Parse AuthnRequest XML using quick-xml to extract issuer, request ID, and ACS URL.
fn parse_authn_request_xml(xml: &str) -> Result<ParsedAuthnRequest, String> {
    use quick_xml::events::Event;
    use quick_xml::reader::Reader;
    use quick_xml::XmlVersion;

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut request_id = String::new();
    let mut acs_url: Option<String> = None;
    let mut issuer = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) | Ok(Event::Empty(ref e)) => {
                let name = e.local_name().into_inner();

                if name == "AuthnRequest" {
                    for attr in e.attributes().flatten() {
                        let key = attr.key.local_name().into_inner();
                        let val = attr
                            .normalized_value(XmlVersion::Implicit1_0)
                            .unwrap_or_default()
                            .to_string();
                        if key == "ID" {
                            request_id = val;
                        } else if key == "AssertionConsumerServiceURL"
                            || key == "AssertionConsumerServiceUrl"
                        {
                            acs_url = Some(val);
                        } else {
                            // Check full attribute name (with namespace prefix)
                            let full_key = attr.key.into_inner();
                            if full_key == "AssertionConsumerServiceURL"
                                || full_key.ends_with("AssertionConsumerServiceURL")
                            {
                                acs_url = Some(val);
                            }
                        }
                    }
                }
                if name == "Issuer" {
                    if let Ok(Event::Text(ref t)) = reader.read_event() {
                        issuer = t.xml_content(XmlVersion::Implicit1_0).to_string();
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("XML parse error: {e}")),
            _ => {}
        }
    }

    if request_id.is_empty() {
        return Err("AuthnRequest missing ID attribute".to_string());
    }
    if issuer.is_empty() {
        return Err("AuthnRequest missing Issuer element".to_string());
    }

    Ok(ParsedAuthnRequest {
        issuer,
        request_id,
        acs_url,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_CERT: &str = "-----BEGIN CERTIFICATE-----\n\
        MIIBkTCCATagAwIBAgIUAbcdefg=\n\
        -----END CERTIFICATE-----";

    #[test]
    fn metadata_contains_entity_id() {
        let xml = generate_metadata(
            "https://chalk.example.com",
            "https://chalk.example.com/saml/sso",
            SAMPLE_CERT,
        );
        assert!(xml.contains(r#"entityID="https://chalk.example.com""#));
    }

    #[test]
    fn metadata_contains_sso_url() {
        let xml = generate_metadata(
            "https://chalk.example.com",
            "https://chalk.example.com/saml/sso",
            SAMPLE_CERT,
        );
        assert!(xml.contains(r#"Location="https://chalk.example.com/saml/sso""#));
    }

    #[test]
    fn metadata_contains_certificate() {
        let xml = generate_metadata(
            "https://chalk.example.com",
            "https://chalk.example.com/saml/sso",
            SAMPLE_CERT,
        );
        assert!(xml.contains("MIIBkTCCATagAwIBAgIUAbcdefg="));
        // PEM headers should be stripped
        assert!(!xml.contains("-----BEGIN CERTIFICATE-----"));
    }

    #[test]
    fn metadata_contains_name_id_format() {
        let xml = generate_metadata("eid", "sso", SAMPLE_CERT);
        assert!(xml.contains("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"));
    }

    #[test]
    fn saml_response_contains_email() {
        let xml = build_saml_response(
            "student@school.edu",
            "https://chalk.example.com",
            "https://accounts.google.com/samlrp/acs",
            "google.com",
            None,
        );
        assert!(xml.contains("student@school.edu"));
    }

    #[test]
    fn saml_response_contains_issuer() {
        let xml = build_saml_response(
            "user@test.com",
            "https://chalk.example.com",
            "https://acs.example.com",
            "audience",
            None,
        );
        assert!(xml.contains("<saml:Issuer>https://chalk.example.com</saml:Issuer>"));
    }

    #[test]
    fn saml_response_contains_destination() {
        let xml = build_saml_response(
            "user@test.com",
            "entity",
            "https://acs.example.com",
            "audience",
            None,
        );
        assert!(xml.contains(r#"Destination="https://acs.example.com""#));
    }

    #[test]
    fn saml_response_contains_audience() {
        let xml = build_saml_response("user@test.com", "entity", "acs", "google.com", None);
        assert!(xml.contains("<saml:Audience>google.com</saml:Audience>"));
    }

    #[test]
    fn saml_response_with_request_id() {
        let xml = build_saml_response(
            "user@test.com",
            "entity",
            "acs",
            "audience",
            Some("req-123"),
        );
        assert!(xml.contains(r#"InResponseTo="req-123""#));
    }

    #[test]
    fn saml_response_without_request_id() {
        let xml = build_saml_response("user@test.com", "entity", "acs", "audience", None);
        assert!(!xml.contains("InResponseTo"));
    }

    #[test]
    fn saml_response_has_unique_ids() {
        let xml1 = build_saml_response("u@t.com", "e", "a", "aud", None);
        let xml2 = build_saml_response("u@t.com", "e", "a", "aud", None);
        // Each response should have unique IDs
        assert_ne!(xml1, xml2);
    }

    #[test]
    fn saml_response_contains_success_status() {
        let xml = build_saml_response("u@t.com", "e", "a", "aud", None);
        assert!(xml.contains("urn:oasis:names:tc:SAML:2.0:status:Success"));
    }

    #[test]
    fn saml_response_contains_authn_statement() {
        let xml = build_saml_response("u@t.com", "e", "a", "aud", None);
        assert!(xml.contains("AuthnStatement"));
        assert!(xml.contains("urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"));
    }

    // -- Signing tests --

    fn generate_test_key_and_cert() -> (Vec<u8>, String) {
        use rsa::pkcs8::EncodePrivateKey;

        // Generate an RSA key pair for signing
        // rsa 0.9 is built against rand_core 0.6 while rand 0.9 uses 0.9, so an
        // RNG from `rand` no longer satisfies its bound. Take the one rsa itself
        // re-exports rather than pinning rand back.
        let mut rng = rsa::rand_core::OsRng;
        let private_key = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let key_pem = private_key
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string()
            .into_bytes();

        // Use rcgen with the RSA key to generate a self-signed cert
        let key_pair =
            rcgen::KeyPair::from_pem(&String::from_utf8(key_pem.clone()).unwrap()).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["chalk.test".to_string()])
            .unwrap()
            .self_signed(&key_pair)
            .unwrap();
        let cert_pem = cert.pem();

        (key_pem, cert_pem)
    }

    #[test]
    fn signed_response_contains_signature_element() {
        let (key, cert) = generate_test_key_and_cert();
        let xml = build_signed_saml_response(
            "user@test.com",
            "https://chalk.test",
            "https://acs.test/saml",
            "audience",
            None,
            &key,
            &cert,
        )
        .unwrap();

        assert!(xml.contains("<ds:Signature"));
        assert!(xml.contains("<ds:SignedInfo"));
        assert!(xml.contains("<ds:SignatureValue>"));
        assert!(xml.contains("<ds:DigestValue>"));
        assert!(xml.contains("<ds:X509Certificate>"));
        assert!(xml.contains("<ds:KeyInfo>"));
    }

    #[test]
    fn signed_response_contains_correct_algorithms() {
        let (key, cert) = generate_test_key_and_cert();
        let xml = build_signed_saml_response(
            "user@test.com",
            "entity",
            "acs",
            "audience",
            None,
            &key,
            &cert,
        )
        .unwrap();

        assert!(xml.contains("rsa-sha256"));
        assert!(xml.contains("xml-exc-c14n#"));
        assert!(xml.contains("enveloped-signature"));
    }

    #[test]
    fn signed_response_preserves_saml_content() {
        let (key, cert) = generate_test_key_and_cert();
        let xml = build_signed_saml_response(
            "user@test.com",
            "https://chalk.test",
            "https://acs.test",
            "audience",
            Some("req-456"),
            &key,
            &cert,
        )
        .unwrap();

        assert!(xml.contains("user@test.com"));
        assert!(xml.contains("<saml:Issuer>https://chalk.test</saml:Issuer>"));
        assert!(xml.contains(r#"InResponseTo="req-456""#));
        assert!(xml.contains("urn:oasis:names:tc:SAML:2.0:status:Success"));
    }

    /// With no signing key configured, an unsigned assertion is correct — that
    /// deployment never advertised otherwise.
    #[test]
    fn no_configured_key_yields_an_unsigned_assertion() {
        let xml = build_response_for_login(
            None,
            "student@example.com",
            "https://idp.example.com",
            "https://sp.example.com/acs",
            "https://sp.example.com",
            None,
        )
        .expect("an unsigned response is not a failure");
        assert!(!xml.contains("<ds:Signature"));
    }

    /// With a key configured, the result is signed or it is an error. There is
    /// no third outcome, and that is the point of routing every caller through
    /// this function: the old code let each site decide, and two of three chose
    /// to emit an unsigned assertion when signing failed.
    #[test]
    fn a_configured_key_that_cannot_sign_is_an_error_not_a_downgrade() {
        let err = build_response_for_login(
            Some((
                b"-----BEGIN PRIVATE KEY-----\nnonsense\n-----END PRIVATE KEY-----",
                "cert",
            )),
            "student@example.com",
            "https://idp.example.com",
            "https://sp.example.com/acs",
            "https://sp.example.com",
            None,
        )
        .expect_err("an unusable key must not produce an assertion at all");
        assert!(err.contains("key"), "{err}");
    }

    /// And a working key produces a signed one.
    #[test]
    fn a_working_key_yields_a_signed_assertion() {
        let (cert_pem, key_pem) = crate::certs::generate_saml_keypair("idp.example.com").unwrap();
        let xml = build_response_for_login(
            Some((key_pem.as_bytes(), &cert_pem)),
            "student@example.com",
            "https://idp.example.com",
            "https://sp.example.com/acs",
            "https://sp.example.com",
            None,
        )
        .expect("a working key must sign");
        assert!(xml.contains("<ds:SignatureValue>"));
    }

    /// The `<ds:DigestValue>` we publish must equal the digest a Service
    /// Provider computes after applying the enveloped-signature transform.
    ///
    /// An SP checks two things, and a valid signature only satisfies the first.
    /// The second is that the Reference digest matches the element it points
    /// at, recomputed with the `<ds:Signature>` removed. That check failed:
    /// the digest was taken over the assertion *before* the signature was
    /// spliced in, but the splice injects an indent that removal leaves
    /// behind — so the SP hashed a string two characters longer than the one
    /// we hashed, and rejected a correctly signed assertion.
    ///
    /// This is the half that a "does it sign?" test cannot see, and it is why
    /// fixing the RSA key alone did not make SSO work.
    #[test]
    fn the_published_digest_matches_what_a_service_provider_recomputes() {
        let (cert_pem, key_pem) = crate::certs::generate_saml_keypair("idp.example.com").unwrap();
        let xml = build_signed_saml_response(
            "student@example.com",
            "https://idp.example.com",
            "https://sp.example.com/acs",
            "https://sp.example.com",
            Some("req-1"),
            key_pem.as_bytes(),
            &cert_pem,
        )
        .unwrap();

        let ds = xml.find("<ds:DigestValue>").expect("DigestValue") + "<ds:DigestValue>".len();
        let de = xml.find("</ds:DigestValue>").expect("DigestValue closed");
        let published = &xml[ds..de];

        // The enveloped-signature transform: take the referenced Assertion and
        // drop its Signature element, changing nothing else.
        let a_start = xml.find("<saml:Assertion").expect("Assertion");
        let a_end =
            xml.find("</saml:Assertion>").expect("Assertion closed") + "</saml:Assertion>".len();
        let assertion = &xml[a_start..a_end];
        let s_start = assertion.find("<ds:Signature").expect("Signature");
        let s_end =
            assertion.find("</ds:Signature>").expect("Signature closed") + "</ds:Signature>".len();
        let stripped = format!("{}{}", &assertion[..s_start], &assertion[s_end..]);

        let mut hasher = Sha256::new();
        hasher.update(stripped.as_bytes());
        let recomputed = BASE64.encode(hasher.finalize());

        assert_eq!(
            published, recomputed,
            "a Service Provider would reject this assertion: the Reference \
             digest does not match the element it points at"
        );
    }

    /// Verify the signature the way a Service Provider would, instead of only
    /// asserting that signing returned `Ok`.
    ///
    /// Nothing here checked the signature cryptographically before, so the
    /// suite would have passed just as happily with the wrong hash, the wrong
    /// padding, or a signature over the wrong bytes — and the failure would
    /// have surfaced as districts being unable to log in through SSO, with the
    /// SP reporting only "invalid signature".
    ///
    /// This matters more since the sha2 0.11 upgrade: the signer now takes its
    /// `Sha256` from rsa's re-export while the digest above uses ours, and the
    /// compiler cannot tell us those agree at runtime.
    #[test]
    fn the_emitted_signature_verifies_against_the_signing_key() {
        use rsa::pkcs1v15::{Signature, VerifyingKey};
        use rsa::pkcs8::DecodePrivateKey;
        use rsa::signature::Verifier;

        let (key_pem, cert_pem) = generate_test_key_and_cert();
        let xml = build_signed_saml_response(
            "user@test.com",
            "https://idp.example.com",
            "https://sp.example.com/acs",
            "https://sp.example.com",
            Some("req-1"),
            &key_pem,
            &cert_pem,
        )
        .expect("signing should succeed");

        // The bytes that were signed, taken back out of the document.
        let start = xml.find("<ds:SignedInfo").expect("SignedInfo present");
        let end =
            xml.find("</ds:SignedInfo>").expect("SignedInfo closed") + "</ds:SignedInfo>".len();
        let signed_info = &xml[start..end];

        let sig_start = xml
            .find("<ds:SignatureValue>")
            .expect("SignatureValue present")
            + "<ds:SignatureValue>".len();
        let sig_end = xml
            .find("</ds:SignatureValue>")
            .expect("SignatureValue closed");
        let sig_bytes = BASE64
            .decode(xml[sig_start..sig_end].trim())
            .expect("signature is base64");

        let private_key = rsa::RsaPrivateKey::from_pkcs8_pem(
            std::str::from_utf8(&key_pem).expect("key is utf-8"),
        )
        .expect("key parses");
        let verifying_key = VerifyingKey::<rsa::sha2::Sha256>::new(private_key.to_public_key());
        let signature = Signature::try_from(sig_bytes.as_slice()).expect("signature decodes");

        verifying_key
            .verify(signed_info.as_bytes(), &signature)
            .expect("a Service Provider must be able to verify this signature");

        // And a tampered document must not verify, or the check above proves
        // nothing about what the signature covers.
        let tampered = signed_info.replace("sha256", "sha512");
        assert!(
            verifying_key
                .verify(tampered.as_bytes(), &signature)
                .is_err(),
            "a modified SignedInfo still verified"
        );
    }

    #[test]
    fn signed_response_invalid_key_returns_error() {
        let result = build_signed_saml_response(
            "user@test.com",
            "entity",
            "acs",
            "audience",
            None,
            b"not-a-valid-key",
            "not-a-cert",
        );
        assert!(result.is_err());
    }

    // -- AuthnRequest parsing tests --

    #[test]
    fn parse_authn_request_plain_base64() {
        let xml = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                             xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                             ID="_req_abc123"
                             Version="2.0"
                             IssueInstant="2024-01-01T00:00:00Z"
                             AssertionConsumerServiceURL="https://app.example.com/saml/consume">
          <saml:Issuer>https://app.example.com</saml:Issuer>
        </samlp:AuthnRequest>"#;

        let encoded = BASE64.encode(xml.as_bytes());
        let parsed = parse_authn_request(&encoded).unwrap();

        assert_eq!(parsed.issuer, "https://app.example.com");
        assert_eq!(parsed.request_id, "_req_abc123");
        assert_eq!(
            parsed.acs_url.as_deref(),
            Some("https://app.example.com/saml/consume")
        );
    }

    #[test]
    fn parse_authn_request_normalizes_escaped_attribute_value() {
        let xml = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                             xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                             ID="_req_escaped"
                             AssertionConsumerServiceURL="https://app.example.com/saml/consume?a=1&amp;b=2">
          <saml:Issuer>https://app.example.com</saml:Issuer>
        </samlp:AuthnRequest>"#;

        let parsed = parse_authn_request(&BASE64.encode(xml.as_bytes())).unwrap();

        assert_eq!(
            parsed.acs_url.as_deref(),
            Some("https://app.example.com/saml/consume?a=1&b=2")
        );
    }

    #[test]
    fn parse_authn_request_deflated() {
        use flate2::write::DeflateEncoder;
        use flate2::Compression;
        use std::io::Write;

        let xml = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                             xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                             ID="_req_deflated"
                             Version="2.0"
                             IssueInstant="2024-01-01T00:00:00Z">
          <saml:Issuer>https://sp.example.com</saml:Issuer>
        </samlp:AuthnRequest>"#;

        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(xml.as_bytes()).unwrap();
        let compressed = encoder.finish().unwrap();
        let encoded = BASE64.encode(&compressed);

        let parsed = parse_authn_request(&encoded).unwrap();
        assert_eq!(parsed.issuer, "https://sp.example.com");
        assert_eq!(parsed.request_id, "_req_deflated");
        assert!(parsed.acs_url.is_none());
    }

    #[test]
    fn parse_authn_request_without_acs_url() {
        let xml = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                             xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                             ID="_req_no_acs"
                             Version="2.0">
          <saml:Issuer>https://sp.example.com</saml:Issuer>
        </samlp:AuthnRequest>"#;

        let encoded = BASE64.encode(xml.as_bytes());
        let parsed = parse_authn_request(&encoded).unwrap();

        assert_eq!(parsed.issuer, "https://sp.example.com");
        assert_eq!(parsed.request_id, "_req_no_acs");
        assert!(parsed.acs_url.is_none());
    }

    #[test]
    fn parse_authn_request_missing_id_returns_error() {
        let xml = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                             xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                             Version="2.0">
          <saml:Issuer>https://sp.example.com</saml:Issuer>
        </samlp:AuthnRequest>"#;

        let encoded = BASE64.encode(xml.as_bytes());
        let result = parse_authn_request(&encoded);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("missing ID"));
    }

    #[test]
    fn parse_authn_request_missing_issuer_returns_error() {
        let xml = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                             ID="_req_no_issuer"
                             Version="2.0">
        </samlp:AuthnRequest>"#;

        let encoded = BASE64.encode(xml.as_bytes());
        let result = parse_authn_request(&encoded);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("missing Issuer"));
    }

    #[test]
    fn parse_authn_request_invalid_base64_returns_error() {
        let result = parse_authn_request("!!!not-base64!!!");
        assert!(result.is_err());
    }

    // -- Canonical form and escaping --

    /// A minimal Exclusive XML Canonicalization (without comments) of one
    /// element subtree: namespace declarations rendered where first visibly
    /// used, attributes in canonical order, explicit end tags, c14n
    /// escaping. Enough to check that what Chalk digests and signs is what a
    /// Service Provider recomputes, which is the property that matters.
    fn exc_c14n(xml: &str) -> String {
        use quick_xml::events::{BytesStart, Event};
        use quick_xml::reader::Reader;
        use quick_xml::XmlVersion;

        fn split(qname: &str) -> (&str, &str) {
            qname.split_once(':').unwrap_or(("", qname))
        }
        fn lookup(scopes: &[Vec<(String, String)>], prefix: &str) -> Option<String> {
            scopes
                .iter()
                .rev()
                .flat_map(|s| s.iter().rev())
                .find(|(p, _)| p == prefix)
                .map(|(_, u)| u.clone())
        }
        fn open(
            e: &BytesStart,
            declared: &mut Vec<Vec<(String, String)>>,
            rendered: &mut Vec<Vec<(String, String)>>,
            out: &mut String,
        ) -> String {
            let name = e.name().as_ref().to_string();
            let mut decls = Vec::new();
            let mut attrs = Vec::new();
            for a in e.attributes() {
                let a = a.unwrap();
                let key = a.key.as_ref().to_string();
                let value = a
                    .normalized_value(XmlVersion::Implicit1_0)
                    .unwrap()
                    .into_owned();
                if key == "xmlns" {
                    decls.push((String::new(), value));
                } else if let Some(p) = key.strip_prefix("xmlns:") {
                    decls.push((p.to_string(), value));
                } else {
                    attrs.push((key, value));
                }
            }
            declared.push(decls);
            let mut used = vec![split(&name).0.to_string()];
            used.extend(
                attrs
                    .iter()
                    .filter(|(k, _)| k.contains(':'))
                    .map(|(k, _)| split(k).0.to_string()),
            );
            let mut ns: Vec<(String, String)> = Vec::new();
            for prefix in used {
                let Some(uri) = lookup(declared, &prefix) else {
                    continue;
                };
                let already = lookup(rendered, &prefix).as_deref() == Some(uri.as_str());
                if !already && !ns.iter().any(|(p, _)| *p == prefix) {
                    ns.push((prefix, uri));
                }
            }
            ns.sort();
            let mut keyed: Vec<((String, String), String, String)> = attrs
                .into_iter()
                .map(|(k, v)| {
                    let (prefix, local) = split(&k);
                    let uri = if prefix.is_empty() {
                        String::new()
                    } else {
                        lookup(declared, prefix).unwrap_or_default()
                    };
                    ((uri, local.to_string()), k.clone(), v)
                })
                .collect();
            keyed.sort();
            out.push('<');
            out.push_str(&name);
            for (prefix, uri) in &ns {
                let attr = if prefix.is_empty() {
                    "xmlns".to_string()
                } else {
                    format!("xmlns:{prefix}")
                };
                out.push_str(&format!(" {attr}=\"{}\"", c14n_attr(uri)));
            }
            for (_, k, v) in keyed {
                out.push_str(&format!(" {k}=\"{}\"", c14n_attr(&v)));
            }
            out.push('>');
            rendered.push(ns);
            name
        }

        let mut reader = Reader::from_str(xml);
        reader.config_mut().trim_text(false);
        let mut out = String::new();
        let mut declared: Vec<Vec<(String, String)>> = Vec::new();
        let mut rendered: Vec<Vec<(String, String)>> = Vec::new();
        loop {
            match reader.read_event().unwrap() {
                Event::Start(e) => {
                    open(&e, &mut declared, &mut rendered, &mut out);
                }
                Event::Empty(e) => {
                    let name = open(&e, &mut declared, &mut rendered, &mut out);
                    out.push_str(&format!("</{name}>"));
                    declared.pop();
                    rendered.pop();
                }
                Event::End(e) => {
                    out.push_str(&format!("</{}>", e.name().as_ref()));
                    declared.pop();
                    rendered.pop();
                }
                Event::Text(t) => out.push_str(&c14n_text(&t.xml_content(XmlVersion::Implicit1_0))),
                Event::GeneralRef(r) => {
                    let resolved = match r.resolve_char_ref().unwrap() {
                        Some(c) => c.to_string(),
                        None => match &*r {
                            "amp" => "&".to_string(),
                            "lt" => "<".to_string(),
                            "gt" => ">".to_string(),
                            "quot" => "\"".to_string(),
                            "apos" => "'".to_string(),
                            other => panic!("unknown entity {other}"),
                        },
                    };
                    out.push_str(&c14n_text(&resolved));
                }
                Event::Eof => break,
                _ => {}
            }
        }
        out
    }

    /// The canonicalizer above must itself behave like c14n, or the fixed-
    /// point checks below prove nothing.
    #[test]
    fn the_test_canonicalizer_reorders_expands_and_escapes() {
        let pretty = "<a:x xmlns:a=\"urn:a\" xmlns:b=\"urn:unused\" zz=\"1\"\n     id=\"q&quot;&gt;\"><a:y/>t&amp;&gt;</a:x>";
        assert_eq!(
            exc_c14n(pretty),
            "<a:x xmlns:a=\"urn:a\" id=\"q&quot;>\" zz=\"1\"><a:y></a:y>t&amp;&gt;</a:x>"
        );
    }

    fn element<'a>(xml: &'a str, open: &str, close: &str) -> &'a str {
        let start = xml.find(open).expect(open);
        let end = xml[start..].find(close).expect(close) + start + close.len();
        &xml[start..end]
    }

    /// What a Service Provider verifies: the assertion minus its Signature,
    /// canonicalized, must be the bytes digested; SignedInfo, canonicalized,
    /// must be the bytes signed. Both are now c14n fixed points. The old
    /// pretty-printed assertion (attributes on separate lines, self-closing
    /// tags) and SignedInfo were not, so no conforming SP could verify them.
    fn signed_bytes_are_canonical(xml: &str) -> bool {
        let assertion = element(xml, "<saml:Assertion", "</saml:Assertion>");
        let sig = element(assertion, "<ds:Signature", "</ds:Signature>");
        let digested = assertion.replacen(sig, "", 1);
        let signed_info = element(xml, "<ds:SignedInfo", "</ds:SignedInfo>");
        exc_c14n(&digested) == digested && exc_c14n(signed_info) == signed_info
    }

    #[test]
    fn conforms_to_tla_saml_sso() {
        let spec = chalk_formal::Spec::load("SamlSso");
        spec.assert_int("AssertionValidityMinutes", ASSERTION_VALIDITY_MINUTES);
        spec.assert_value("NameIdFormat", NAME_ID_FORMAT);
        spec.assert_value("SignatureMethod", SIGNATURE_METHOD);
        spec.assert_value("Canonicalization", CANONICALIZATION);
        let printable = (0x20u8..0x7f).map(char::from);
        spec.assert_strings(
            "EscapedInText",
            printable
                .clone()
                .filter(|c| c14n_text(&c.to_string()) != c.to_string())
                .map(String::from),
        );
        spec.assert_strings(
            "EscapedInAttributes",
            printable
                .filter(|c| c14n_attr(&c.to_string()) != c.to_string())
                .map(String::from),
        );
        let (key, cert) = generate_test_key_and_cert();
        let xml = build_signed_saml_response(
            "o'brien&co@example.com",
            "https://idp.example.com",
            "https://sp.example.com/acs?a=1&b=2",
            "https://sp.example.com",
            Some("_req \"1\" <x>"),
            &key,
            &cert,
        )
        .unwrap();
        spec.assert_value("SignedFormIsCanonical", signed_bytes_are_canonical(&xml));
    }

    #[test]
    fn the_unsigned_assertion_is_canonical_too() {
        let xml = build_saml_response("a@b.c", "https://idp", "https://sp/acs", "sp", Some("r1"));
        let assertion = element(&xml, "<saml:Assertion", "</saml:Assertion>");
        assert_eq!(exc_c14n(assertion), assertion);
    }

    /// `InResponseTo` comes from the login form, which the browser controls.
    /// Unescaped, a quote closed the attribute and the rest was parsed as
    /// elements inside an assertion the IdP then signed.
    #[test]
    fn attacker_values_cannot_inject_markup() {
        use quick_xml::events::Event;
        use quick_xml::reader::Reader;
        use quick_xml::XmlVersion;

        let evil = r#"x"/><saml:Attribute Name="role"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute><z a=""#;
        let email = "a<b>&\"c\"@example.com";
        let xml = build_saml_response(email, "https://idp", "https://sp/acs", "sp", Some(evil));
        let mut reader = Reader::from_str(&xml);
        let mut in_response_to = Vec::new();
        let mut names = Vec::new();
        loop {
            match reader
                .read_event()
                .expect("the response must stay well-formed")
            {
                Event::Start(e) | Event::Empty(e) => {
                    names.push(e.name().as_ref().to_string());
                    for a in e.attributes() {
                        let a = a.unwrap();
                        if a.key.as_ref() == "InResponseTo" {
                            in_response_to.push(
                                a.normalized_value(XmlVersion::Implicit1_0)
                                    .unwrap()
                                    .into_owned(),
                            );
                        }
                    }
                }
                Event::Eof => break,
                _ => {}
            }
        }
        assert!(!names.iter().any(|n| n == "saml:Attribute"), "{names:?}");
        assert_eq!(
            in_response_to,
            [evil, evil],
            "Response and SubjectConfirmationData"
        );
        assert!(xml.contains("a&lt;b&gt;&amp;\"c\"@example.com"));
    }
}
