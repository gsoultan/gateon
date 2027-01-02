// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a new password has to be.

use beerus::Result;

use super::fail::invalid;

const LEAST_CHARACTERS: usize = 12;
/// bcrypt reads no further, and a password it would cut is refused instead.
const MOST_BYTES: usize = 72;

/// Checks a new password for the account called `username`.
///
/// # Errors
/// Which rule it breaks.
pub fn check(password: &str, username: &str) -> Result<()> {
    let broken = if password.is_empty() {
        "a password is required"
    } else if password.chars().count() < LEAST_CHARACTERS {
        "it must be at least 12 characters"
    } else if password.len() > MOST_BYTES {
        "it must be at most 72 bytes"
    } else {
        let (password, username) = (password.to_lowercase(), username.trim().to_lowercase());
        if is_common(&password) {
            "it is a commonly used password"
        } else if username.len() >= 3 && password.contains(&username) {
            "it must not contain the username"
        } else if is_sequence(&password) {
            "it must not be one character repeated or a simple sequence"
        } else {
            return Ok(());
        }
    };
    Err(invalid(format!("password does not meet the password policy: {broken}")))
}

fn is_common(password: &str) -> bool {
    include_str!("common_passwords.txt")
        .lines()
        .map(str::trim)
        .any(|line| !line.is_empty() && !line.starts_with('#') && line.to_lowercase() == password)
}

/// Every step between neighbours is the same: `aaaa`, `1234`, `4321`.
fn is_sequence(password: &str) -> bool {
    let step = |(a, b): (char, char)| i64::from(u32::from(b)) - i64::from(u32::from(a));
    let mut steps = password.chars().zip(password.chars().skip(1)).map(step);
    let Some(first) = steps.next() else { return true };
    (-1..=1).contains(&first) && steps.all(|s| s == first)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_rule_refuses_what_it_names() {
        for (password, rule) in [
            ("", "required"),
            ("Short-Pass1", "12 characters"),
            (&"long".repeat(19), "72 bytes"),
            ("Password1234", "commonly used"),
            ("xx-Gembit-2026", "username"),
            ("aaaaaaaaaaaaa", "repeated"),
            ("abcdefghijklmn", "sequence"),
            ("nmlkjihgfedcba", "sequence"),
        ] {
            let refusal = check(password, "gembit").err().map(|e| e.message).unwrap_or_default();
            assert!(refusal.contains(rule), "{password}: {refusal}");
        }
        for password in ["Conform-Passw0rd!", "короткийпароль", "correct horse battery"] {
            assert!(check(password, "root").is_ok(), "{password}");
        }
    }
}
