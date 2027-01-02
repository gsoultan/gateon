// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which requests try a password.

/// What the address of a page has in it where somebody signs in.
const DOORS: [&str; 11] =
    ["login", "logon", "signin", "sign-in", "sign_in", "auth", "session", "token", "password", "otp", "2fa"];
/// What it has in it where an application gets itself a new token: it may go
/// on for ever with one that has ended, and guesses nothing.
const KEPT: [&str; 2] = ["refresh", "renew"];

fn has(text: &str, part: &str) -> bool {
    text.as_bytes().windows(part.len()).any(|piece| piece.eq_ignore_ascii_case(part.as_bytes()))
}

/// Whether a request that was refused with 401 or 403 tried credentials that
/// somebody can guess. One with a token did not, nor did one whose session
/// has ended: both may come again and again from an application that nobody
/// looks at.
pub fn is_one(method: &str, path: &str, authorization: Option<&str>) -> bool {
    match authorization.map(|shown| shown.split(' ').next().unwrap_or_default()) {
        Some(scheme) => ["basic", "digest"].iter().any(|one| scheme.eq_ignore_ascii_case(one)),
        None => method == "POST" && DOORS.iter().any(|door| has(path, door)) && !KEPT.iter().any(|kept| has(path, kept)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_somebody_can_guess_is_a_guess() {
        for (method, path, shown, is) in [
            ("POST", "/api/Login", None, true),
            ("POST", "/wp-login.php", None, true),
            ("GET", "/", Some("Basic YTpi"), true),
            ("GET", "/", Some("digest username=x"), true),
            ("GET", "/login", None, false),
            ("POST", "/graphql", None, false),
            ("POST", "/login", Some("Bearer x.y.z"), false),
            ("POST", "/auth/refresh", None, false),
            ("POST", "/", Some(""), false),
        ] {
            assert_eq!(is_one(method, path, shown), is, "{method} {path} {shown:?}");
        }
    }
}
