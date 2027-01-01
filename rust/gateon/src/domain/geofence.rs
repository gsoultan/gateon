// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the lists of countries do, as things are.

use std::collections::BTreeSet;

use gateon_proto::v1::GeoIPConfig;

/// The country of an address no database knows.
pub const NOWHERE: &str = "XX";
const HINT: &str = "upload a MaxMind GeoLite2 City or Country database under Settings > GeoIP, or give its path there";

/// Countries that may come in, and some that may not.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Countries {
    /// Only these, when there are any.
    pub allow: Vec<String>,
    /// Never these.
    pub deny: Vec<String>,
}

impl Countries {
    /// Whether who is in `country` may come in.
    pub fn admits(&self, country: &str) -> bool {
        let is_in = |list: &[String]| list.iter().any(|of| of == country);
        !is_in(&self.deny) && (self.allow.is_empty() || is_in(&self.allow))
    }

    /// The gateway's own lists, when they are in force.
    pub fn of(config: Option<&GeoIPConfig>) -> Option<Self> {
        let config = config.filter(|config| config.enabled)?;
        let codes = |list: &[String]| list.iter().map(|c| c.trim().to_ascii_uppercase()).filter(|c| !c.is_empty()).collect();
        let found = Self { allow: codes(&config.allowed_countries), deny: codes(&config.blocked_countries) };
        (found != Self::default()).then_some(found)
    }
}

/// What they do, and why.
#[derive(Clone, Debug, PartialEq)]
pub struct Fence {
    /// The dashboard's name for it.
    pub state: &'static str,
    /// For a person.
    pub reason: String,
}

/// What the lists do with a database, or without one.
pub fn fence(config: Option<&GeoIPConfig>, has_database: bool) -> Fence {
    let set = |list: &[String]| list.iter().map(|c| c.trim().to_ascii_uppercase()).collect::<BTreeSet<_>>();
    let (blocked, allowed) =
        config.filter(|g| g.enabled).map(|g| (set(&g.blocked_countries), set(&g.allowed_countries))).unwrap_or_default();
    if blocked.is_empty() && allowed.is_empty() {
        return Fence { state: "off", reason: "No country list is in force.".into() };
    }
    if has_database {
        return Fence { state: "active", reason: "Country lists are enforced on every HTTP entrypoint.".into() };
    }
    let refuses_all = blocked.contains(NOWHERE) || (!allowed.is_empty() && !allowed.contains(NOWHERE));
    let (state, what) = if refuses_all {
        ("allow_list_refusing_all", "the country lists refuse every request")
    } else {
        ("block_list_inactive", "the block list refuses no one")
    };
    Fence { state, reason: format!("There is no GeoIP database, so every client is from nowhere and {what}. To fix it, {HINT}.") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_without_a_database_says_what_it_does() {
        let config = |enabled, blocked: &[&str], allowed: &[&str]| GeoIPConfig {
            enabled,
            blocked_countries: blocked.iter().map(|c| (*c).to_owned()).collect(),
            allowed_countries: allowed.iter().map(|c| (*c).to_owned()).collect(),
            ..GeoIPConfig::default()
        };
        for (config, without, with) in [
            (config(true, &[], &[]), "off", "off"),
            (config(false, &["KP"], &[]), "off", "off"),
            (config(true, &["KP"], &[]), "block_list_inactive", "active"),
            (config(true, &["xx"], &[]), "allow_list_refusing_all", "active"),
            (config(true, &[], &["ID"]), "allow_list_refusing_all", "active"),
            (config(true, &["KP"], &["ID", "XX"]), "block_list_inactive", "active"),
        ] {
            assert_eq!((fence(Some(&config), false).state, fence(Some(&config), true).state), (without, with), "{config:?}");
        }
        assert_eq!(fence(None, false).state, "off");
    }
}
