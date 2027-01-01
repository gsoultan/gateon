// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Time-based one-time passwords (RFC 6238), as authenticator apps make them.

use aws_lc_rs::hmac;
use beerus::{Error, Result};
use data_encoding::{BASE32_NOPAD, BASE64};
use qrcode::render::svg;
use qrcode::{EcLevel, QrCode};

use super::secret;

const PERIOD: i64 = 30;

/// A new secret, as an app is given it.
///
/// # Errors
/// As [`secret::random`].
pub fn new_secret() -> Result<String> {
    Ok(BASE32_NOPAD.encode(&secret::random::<20>()?))
}

/// The time step a code belongs to, when it is the current one or a
/// neighbour. Clocks drift, and people type slowly.
pub fn step_of(secret: &str, code: &str, now: i64) -> Option<i64> {
    let key = BASE32_NOPAD.decode(secret.as_bytes()).ok()?;
    let current = now.div_euclid(PERIOD);
    [current, current - 1, current + 1].into_iter().find(|step| secret::is_same(&code_at(&key, *step), code.trim()))
}

/// The code of one time step.
fn code_at(key: &[u8], step: i64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let offset = usize::from(tag.as_ref().last().copied().unwrap_or_default() & 0xf);
    let word = tag.as_ref().get(offset..offset + 4).and_then(|b| b.try_into().ok()).map_or(0, u32::from_be_bytes);
    format!("{:06}", (word & 0x7fff_ffff) % 1_000_000)
}

/// The code an app shows at `now`, for tests that are the app.
#[cfg(test)]
pub fn code(secret: &str, now: i64) -> String {
    code_at(&BASE32_NOPAD.decode(secret.as_bytes()).unwrap_or_default(), now.div_euclid(PERIOD))
}

/// A picture an authenticator app reads the secret from, as a `data:` URL.
///
/// # Errors
/// When the name is too long for a QR code.
pub fn qr_code(account: &str, secret: &str) -> Result<String> {
    let account: String = account
        .bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { char::from(b).to_string() } else { format!("%{b:02X}") })
        .collect();
    let url = format!("otpauth://totp/Gateon:{account}?algorithm=SHA1&digits=6&issuer=Gateon&period={PERIOD}&secret={secret}");
    let code = QrCode::with_error_correction_level(url, EcLevel::M)
        .map_err(|e| Error::internal_msg(format!("the QR code could not be drawn: {e}")))?;
    let picture = code.render::<svg::Color<'_>>().min_dimensions(256, 256).build();
    Ok(format!("data:image/svg+xml;base64,{}", BASE64.encode(picture.as_bytes())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_those_of_the_rfc() {
        // RFC 6238, appendix B, the last six of its eight digits.
        let key = b"12345678901234567890";
        for (time, code) in [(59, "287082"), (1_111_111_109, "081804"), (1_234_567_890, "005924"), (20_000_000_000, "353130")] {
            assert_eq!(code_at(key, time / PERIOD), code);
            assert_eq!(step_of(&BASE32_NOPAD.encode(key), code, time + PERIOD), Some(time / PERIOD));
            assert_eq!(step_of(&BASE32_NOPAD.encode(key), code, time + 2 * PERIOD), None);
        }
    }

    #[test]
    fn a_picture_is_drawn_for_any_name() {
        for name in ["root", "ann@example.com", "élodie & co"] {
            assert!(qr_code(name, "JBSWY3DPEHPK3PXP").is_ok_and(|q| q.starts_with("data:image/svg+xml;base64,")), "{name}");
        }
    }
}
