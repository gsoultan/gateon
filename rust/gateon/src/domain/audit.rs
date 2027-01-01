// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How entries of the audit trail are signed, each over the one before it.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::hmac;
use beerus::encoding;
use data_encoding::HEXLOWER;
use kinetio_http::protobuf::json::wkt;

/// The longest text an entry keeps of one thing: some of it is a stranger's.
const MOST: usize = 2_048;

fn digest(key: &str, fields: &[&str]) -> hmac::Tag {
    let mut signed = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes()));
    for field in fields {
        // With its length in front, no text can pass for the end of one
        // field and the beginning of the next.
        signed.update(&(field.len() as u64).to_be_bytes());
        signed.update(field.as_bytes());
    }
    signed.sign()
}

/// The signature of `fields` under `key`.
pub fn sign(key: &str, fields: &[&str]) -> String {
    HEXLOWER.encode(digest(key, fields).as_ref())
}

/// Whether `signature` is that of `fields`, in a time that does not say how
/// much of it is right.
pub fn is_signed(key: &str, fields: &[&str], signature: &str) -> bool {
    super::secret::is_same(&sign(key, fields), signature)
}

/// `text` as it can be stored on either engine: no NUL, and no longer than it
/// has to be.
pub fn storable(text: &str) -> String {
    let end = text.floor_char_boundary(MOST);
    let (kept, left) = text.split_at_checked(end).unwrap_or((text, ""));
    let mut kept = kept.replace('\0', "\u{fffd}");
    if !left.is_empty() {
        kept.push('…');
    }
    kept
}

/// Microseconds since 1970.
pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
}

/// Microseconds as the API writes a time.
pub fn written(micros: i64) -> String {
    encoding::rfc3339(UNIX_EPOCH + Duration::from_micros(u64::try_from(micros).unwrap_or(0)))
}

/// Reads what [`written`] wrote, and every other RFC 3339 time.
pub fn read(text: &str) -> Option<i64> {
    let (seconds, nanos) = wkt::parse_timestamp(text)?;
    seconds.checked_mul(1_000_000)?.checked_add(i64::from(nanos / 1_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_is_of_these_fields_alone() {
        let signature = sign("key", &["ab", "c"]);
        assert!(is_signed("key", &["ab", "c"], &signature));
        for (key, fields) in [("key", ["a", "bc"]), ("key", ["ab", "d"]), ("other", ["ab", "c"])] {
            assert!(!is_signed(key, &fields, &signature), "{key} {fields:?}");
        }
        assert!(!is_signed("key", &["ab", "c"], ""));
    }

    #[test]
    fn hostile_text_is_kept_within_bounds() {
        assert_eq!(storable("a\0b"), "a\u{fffd}b");
        let long = storable(&"é".repeat(MOST));
        assert!(long.len() <= MOST + 3 && long.ends_with("é…"));
    }

    #[test]
    fn times_read_back() {
        assert_eq!(read(&written(1_767_225_600_000_001)), Some(1_767_225_600_000_001));
        assert_eq!(read("2026-01-01T01:00:00+01:00"), Some(1_767_225_600_000_000));
        assert_eq!(read("yesterday"), None);
    }
}
