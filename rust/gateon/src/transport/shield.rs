// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What every answer of the management listener tells a browser not to do
//! with it.

use std::borrow::Cow;

/// The same for every answer.
const FIXED: [(&str, &str); 5] = [
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "SAMEORIGIN"),
    // The filter it turns on in old browsers can be made to break a page.
    ("x-xss-protection", "0"),
    ("referrer-policy", "strict-origin-when-cross-origin"),
    ("permissions-policy", "geolocation=(), microphone=(), camera=()"),
];
/// Where the tiles of the diagnostics map come from.
const TILES: &str = "https://*.basemaps.cartocdn.com";

/// The security policy, whose only part that is not fixed is the nonce.
fn policy(nonce: Option<&str>, is_secure: bool) -> String {
    let nonce = nonce.map(|n| format!(" 'nonce-{n}'")).unwrap_or_default();
    let upgrade = if is_secure { " upgrade-insecure-requests;" } else { "" };
    format!(
        "default-src 'self'; script-src 'self'{nonce}; style-src 'self' 'unsafe-inline'; img-src 'self' data: {TILES}; \
         connect-src 'self' wss: https:; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; \
         frame-ancestors 'none';{upgrade}"
    )
}

/// The headers, for a page whose scripts carry `nonce`, if it has any.
pub fn headers(nonce: Option<&str>, is_secure: bool) -> impl Iterator<Item = (&'static str, Cow<'static, str>)> {
    let fixed = FIXED.into_iter().map(|(name, value)| (name, Cow::Borrowed(value)));
    let transport = is_secure.then_some(("strict-transport-security", Cow::Borrowed("max-age=31536000; includeSubDomains")));
    fixed.chain(transport).chain([("content-security-policy", Cow::Owned(policy(nonce, is_secure)))])
}
