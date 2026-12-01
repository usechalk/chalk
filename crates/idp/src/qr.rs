//! QR code generation and badge token utilities.

use chalk_core::error::{ChalkError, Result};
use image::Luma;
use qrcode::QrCode;
use uuid::Uuid;

/// Generate a QR code PNG image from the given data string.
pub fn generate_qr_png(data: &str) -> Result<Vec<u8>> {
    let code = QrCode::new(data.as_bytes())
        .map_err(|e| ChalkError::Idp(format!("failed to create QR code: {e}")))?;

    let image = code.render::<Luma<u8>>().build();
    let mut png_bytes: Vec<u8> = Vec::new();
    let encoder = image::codecs::png::PngEncoder::new(&mut png_bytes);
    image::ImageEncoder::write_image(
        encoder,
        image.as_raw(),
        image.width(),
        image.height(),
        image::ExtendedColorType::L8,
    )
    .map_err(|e| ChalkError::Idp(format!("failed to encode QR code PNG: {e}")))?;

    Ok(png_bytes)
}

/// Generate a unique badge token using UUID v4.
pub fn generate_badge_token() -> String {
    Uuid::new_v4().to_string()
}

/// What a printed badge's QR code encodes ahead of the token itself.
pub const BADGE_QR_PREFIX: &str = "chalk-badge:";

/// The text a badge's QR code encodes for `token`.
pub fn badge_qr_payload(token: &str) -> String {
    format!("{BADGE_QR_PREFIX}{token}")
}

/// The badge token in what the login form received: either the bare token
/// typed by hand, or the whole QR payload as a scanner (which types what it
/// reads) delivers it. Without this a scanned badge never matched, because
/// the lookup was for `chalk-badge:<token>`.
pub fn badge_token_from_scan(input: &str) -> &str {
    let trimmed = input.trim();
    trimmed
        .strip_prefix(BADGE_QR_PREFIX)
        .map(str::trim)
        .unwrap_or(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_png_bytes() {
        let png = generate_qr_png("https://chalk.example.com/badge/test-token").unwrap();
        // PNG magic bytes
        assert!(png.len() > 8);
        assert_eq!(&png[..4], &[0x89, b'P', b'N', b'G']);
    }

    #[test]
    fn generates_png_for_short_data() {
        let png = generate_qr_png("hello").unwrap();
        assert!(!png.is_empty());
        assert_eq!(&png[..4], &[0x89, b'P', b'N', b'G']);
    }

    #[test]
    fn badge_token_is_unique() {
        let token1 = generate_badge_token();
        let token2 = generate_badge_token();
        assert_ne!(token1, token2);
    }

    #[test]
    fn badge_token_is_valid_uuid() {
        let token = generate_badge_token();
        assert!(Uuid::parse_str(&token).is_ok());
    }

    #[test]
    fn scanned_payload_and_typed_token_name_the_same_badge() {
        let token = generate_badge_token();
        let payload = badge_qr_payload(&token);
        assert!(payload.starts_with(BADGE_QR_PREFIX));
        assert_eq!(badge_token_from_scan(&payload), token);
        assert_eq!(badge_token_from_scan(&token), token);
        assert_eq!(badge_token_from_scan(&format!("  {payload}\n")), token);
    }

    #[test]
    fn badge_token_has_correct_format() {
        let token = generate_badge_token();
        // UUID v4 format: 8-4-4-4-12 hex characters
        assert_eq!(token.len(), 36);
        assert_eq!(token.chars().filter(|&c| c == '-').count(), 4);
    }
}
