// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Random values, password hashes, and secrets kept in the database.

use std::sync::LazyLock;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::rand;
use beerus::{Error, Result};
use data_encoding::{BASE32_NOPAD, BASE64};

use super::fail;

/// bcrypt's cost: 2^10 rounds.
const COST: u32 = 10;
const PREFIX: &str = "enc:";

/// Random bytes from the operating system's generator.
///
/// # Errors
/// When it gives none.
pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0; N];
    rand::fill(&mut out).map_err(|_| Error::internal_msg("the system's random generator failed"))?;
    Ok(out)
}

/// A random identifier in the form of a version 4 UUID.
///
/// # Errors
/// As [`random`].
pub fn identifier() -> Result<String> {
    let n = u128::from_be_bytes(random()?);
    let n = n & !(0xf000_u128 << 64) | (0x4000_u128 << 64);
    let n = n & !(0xc000_u128 << 48) | (0x8000_u128 << 48);
    let [a, b, c, d, e] = [n >> 96, n >> 80 & 0xffff, n >> 64 & 0xffff, n >> 48 & 0xffff, n & 0xffff_ffff_ffff];
    Ok(format!("{a:08x}-{b:04x}-{c:04x}-{d:04x}-{e:012x}"))
}

/// Whether two secrets are the same, in a time that does not say where they
/// differ.
pub fn is_same(a: &str, b: &str) -> bool {
    verify_slices_are_equal(a.as_bytes(), b.as_bytes()).is_ok()
}

/// A password's hash. Takes tens of milliseconds.
///
/// # Errors
/// When bcrypt refuses it.
pub fn hash(password: &str) -> Result<String> {
    bcrypt::hash(password, COST).map_err(|e| Error::internal_msg("the password could not be hashed").with_cause(e))
}

/// Whether `password` is the one `hash` was made from. With no hash it takes
/// as long and says no, so an account that does not exist answers like one
/// that does.
pub fn is_password(hash: Option<&str>, password: &str) -> bool {
    static NOBODY: LazyLock<String> = LazyLock::new(|| bcrypt::hash("gateon: no such account", COST).unwrap_or_default());
    let matches = bcrypt::verify(password, hash.unwrap_or(&NOBODY)).unwrap_or(false);
    matches && hash.is_some()
}

/// Ten one-time codes, and their hashes.
///
/// # Errors
/// As [`random`] and [`hash`].
pub fn recovery_codes() -> Result<(Vec<String>, Vec<String>)> {
    let codes = (0..10).map(|_| Ok(BASE32_NOPAD.encode(&random::<10>()?))).collect::<Result<Vec<_>>>()?;
    let hashes = codes.iter().map(|code| hash(code)).collect::<Result<Vec<_>>>()?;
    Ok((codes, hashes))
}

/// Which of `hashes` a recovery code belongs to, however it was typed.
pub fn find_recovery_code(hashes: &[&str], code: &str) -> Option<usize> {
    let code: String = code.chars().filter(|c| !c.is_whitespace() && *c != '-').flat_map(char::to_uppercase).collect();
    if code.len() != 16 {
        return None;
    }
    hashes.iter().position(|hash| is_password(Some(hash), &code))
}

/// A key that seals secrets before they are stored.
pub struct Seal(LessSafeKey);

impl std::fmt::Debug for Seal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Seal(..)")
    }
}

impl Seal {
    /// A seal under `key`.
    ///
    /// # Errors
    /// When the cipher refuses the key.
    pub fn new(key: &[u8; 32]) -> Result<Self> {
        let key = UnboundKey::new(&AES_256_GCM, key).map_err(|_| Error::internal_msg("the cipher refused its key"))?;
        Ok(Self(LessSafeKey::new(key)))
    }

    /// `plain`, encrypted.
    ///
    /// # Errors
    /// As [`random`].
    pub fn close(&self, plain: &str) -> Result<String> {
        let nonce: [u8; NONCE_LEN] = random()?;
        let mut body = plain.as_bytes().to_vec();
        self.0
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut body)
            .map_err(|_| Error::internal_msg("a secret could not be encrypted"))?;
        let mut out = nonce.to_vec();
        out.append(&mut body);
        Ok(format!("{PREFIX}{}", BASE64.encode(&out)))
    }

    /// What [`Seal::close`] was given.
    ///
    /// # Errors
    /// When `stored` was not written under this key.
    pub fn open(&self, stored: &str) -> Result<String> {
        let refused = || Error::new(*fail::UNREADABLE, "a stored secret does not decrypt under the current session key");
        let raw = stored.strip_prefix(PREFIX).and_then(|s| BASE64.decode(s.as_bytes()).ok()).ok_or_else(refused)?;
        let (nonce, body) = raw.split_first_chunk::<NONCE_LEN>().ok_or_else(refused)?;
        let mut body = body.to_vec();
        let plain = self.0.open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::empty(), &mut body).map_err(|_| refused())?;
        String::from_utf8(plain.to_vec()).map_err(|_| refused())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_version_4_uuids() -> Result<()> {
        let id = identifier()?;
        let parts: Vec<&str> = id.split('-').collect();
        assert_eq!(parts.iter().map(|p| p.len()).collect::<Vec<_>>(), [8, 4, 4, 4, 12], "{id}");
        assert!(parts.get(2).is_some_and(|p| p.starts_with('4')), "{id}");
        assert!(parts.get(3).is_some_and(|p| p.starts_with(['8', '9', 'a', 'b'])), "{id}");
        assert_ne!(id, identifier()?);
        Ok(())
    }

    #[test]
    fn a_secret_opens_only_under_its_key() -> Result<()> {
        let (seal, other) = (Seal::new(&[1; 32])?, Seal::new(&[2; 32])?);
        let stored = seal.close("JBSWY3DP")?;
        assert!(!stored.contains("JBSWY3DP"));
        assert_eq!(seal.open(&stored)?, "JBSWY3DP");
        for (seal, stored) in [(&other, stored.as_str()), (&seal, "enc:"), (&seal, "JBSWY3DP"), (&seal, "enc:AAAA")] {
            assert!(seal.open(stored).is_err_and(|e| e.code == *fail::UNREADABLE), "{stored}");
        }
        Ok(())
    }

    #[test]
    fn nobody_has_no_password_and_takes_as_long_to_say_so() -> Result<()> {
        let hashed = hash("Conform-Passw0rd!")?;
        assert!(is_password(Some(&hashed), "Conform-Passw0rd!"));
        assert!(!is_password(Some(&hashed), "conform-Passw0rd!"));
        let time = |hash: Option<&str>| {
            let start = std::time::Instant::now();
            assert!(!is_password(hash, "x"));
            start.elapsed()
        };
        let (known, nobody) = (time(Some(&hashed)), time(None));
        assert!(nobody * 4 > known, "an account that does not exist answers in {nobody:?}, one that does in {known:?}");
        Ok(())
    }

    #[test]
    fn a_recovery_code_is_found_however_it_was_typed() -> Result<()> {
        let hashes = [hash("ABCDEFGHIJKLMNOP")?, hash("QRSTUVWXYZ234567")?];
        let hashes: Vec<&str> = hashes.iter().map(String::as_str).collect();
        assert_eq!(find_recovery_code(&hashes, " qrst-uvwx-yz23 4567"), Some(1));
        assert_eq!(find_recovery_code(&hashes, "QRSTUVWXYZ234566"), None);
        assert_eq!(find_recovery_code(&hashes, ""), None);
        Ok(())
    }
}
