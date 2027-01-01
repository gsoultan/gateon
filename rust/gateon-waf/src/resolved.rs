// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the gateway knows of a request and the engine does not.

use std::net::IpAddr;

use gwaf::Resolver;

use crate::builtin::{ADMIN_ACCESS, ORIGIN, REPUTATION};

/// The reputation below which a client is hostile.
const HOSTILE: f64 = 20.0;

/// It.
#[derive(Clone, Debug)]
pub struct Known {
    name: &'static str,
    key: &'static str,
    value: &'static str,
}

impl Resolver for Known {
    fn name(&self) -> &str {
        self.name
    }

    fn resolve(&self, emit: &mut dyn FnMut(&str, &[u8])) {
        emit(self.key, self.value.as_bytes());
    }
}

/// What a client's addresses and doings are worth, 0 to 100. `is_listed` is
/// whether a list of attackers has it.
pub fn reputation(score: f64, is_listed: bool) -> Option<Known> {
    let value = if is_listed {
        "blocked"
    } else if score < HOSTILE {
        "hostile"
    } else {
        return None;
    };
    Some(Known { name: REPUTATION, key: "bucket", value })
}

/// Whether the administration of a WordPress is asked for from where it may
/// not be. `path` is as an application reads it.
pub fn administration(path: &str, client: IpAddr, is_allowed: impl Fn(IpAddr) -> bool) -> Option<Known> {
    let has = |part: &str| path.as_bytes().windows(part.len()).any(|at| at.eq_ignore_ascii_case(part.as_bytes()));
    let value = if has("/wp-admin") {
        "wp-admin"
    } else if has("/wp-login.php") {
        "wp-login"
    } else {
        return None;
    };
    let is_inside = client.to_canonical().is_loopback() || is_allowed(client);
    (!is_inside).then_some(Known { name: ADMIN_ACCESS, key: "surface", value })
}

/// Whether a page of AMP says to be of another site than it is asked of.
/// `said` is its `__amp_source_origin`.
pub fn amp(said: &str, host: &str) -> Option<Known> {
    let of = said.strip_prefix("https://").or_else(|| said.strip_prefix("http://"));
    let is_same = said.is_empty() || host.is_empty() || of.is_some_and(|of| of.eq_ignore_ascii_case(host));
    (!is_same).then_some(Known { name: ORIGIN, key: "amp", value: "amp-mismatch" })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(known: Option<Known>) -> Option<&'static str> {
        known.map(|known| known.value)
    }

    #[test]
    fn what_is_known_is_what_the_rules_ask_for() {
        assert_eq!(value(reputation(100.0, true)), Some("blocked"));
        assert_eq!(value(reputation(19.9, false)), Some("hostile"));
        assert_eq!(value(reputation(20.0, false)), None);
        let (client, friend) = (IpAddr::from([192, 0, 2, 1]), IpAddr::from([192, 0, 2, 2]));
        let from = |path, client| value(administration(path, client, |ip| ip == friend));
        assert_eq!(from("/blog/WP-admin/x", client), Some("wp-admin"));
        assert_eq!(from("/wp-login.php", client), Some("wp-login"));
        assert_eq!(from("/wp-login.php", friend), None);
        assert_eq!(from("/wp-admin", IpAddr::from([127, 0, 0, 1])), None);
        assert_eq!(from("/wp-content", client), None);
        assert_eq!(value(amp("https://Shop.example", "shop.example")), None);
        assert_eq!(value(amp("https://evil.example", "shop.example")), Some("amp-mismatch"));
        assert_eq!(value(amp("", "shop.example")), None);
    }
}
