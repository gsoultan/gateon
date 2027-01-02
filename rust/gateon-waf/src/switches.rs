// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a WAF runs, once its tier, the gateway's settings and a route's own
//! are taken together.

use gateon_proto::v1::WafConfig;

/// The switches, by their names in a middleware's settings.
pub const FAMILIES: [&str; 14] = [
    "sqli",
    "xss",
    "lfi",
    "rce",
    "php",
    "java",
    "nodejs",
    "scanner",
    "protocol",
    "wordpress",
    "malware_detection",
    "ransomware_detection",
    "dlp",
    "ip_reputation",
];
/// So many of them are on unless a route says otherwise; the rest are off.
const ON: usize = 10;

/// What one WAF runs.
#[derive(Clone, Debug, PartialEq)]
pub struct Switches {
    /// It writes down what it finds and refuses nothing.
    pub is_audit_only: bool,
    /// Its paranoia level, 1 to 4.
    pub level: u8,
    /// Its audit log has only the requests a rule matched.
    pub is_relevant_only: bool,
    on: [bool; FAMILIES.len()],
}

fn is(text: &str, word: &str) -> bool {
    text.trim().eq_ignore_ascii_case(word)
}

impl Switches {
    /// Each switch and whether it is on.
    pub fn families(&self) -> impl Iterator<Item = (&'static str, bool)> + '_ {
        FAMILIES.into_iter().zip(self.on)
    }

    /// Whether it looks for any attack at all: the switches after those are
    /// for what gets out, and who it is.
    pub fn stops_attacks(&self) -> bool {
        self.on.iter().take(ON).any(|on| *on)
    }

    /// The attacks it does not look for.
    pub fn attacks_left_out(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.families().take(ON).filter_map(|(name, on)| (!on).then_some(name))
    }

    /// These and no others, for somebody who only watches.
    pub fn only(names: &[&str]) -> Self {
        let on = FAMILIES.map(|name| names.contains(&name));
        Self { is_audit_only: true, level: 1, is_relevant_only: true, on }
    }

    fn set(&mut self, name: &str, on: bool) {
        if let Some((_, switch)) = FAMILIES.iter().zip(&mut self.on).find(|(known, _)| **known == name) {
            *switch = on;
        }
    }

    fn set_all(&mut self, names: &[&str], on: bool) {
        names.iter().for_each(|name| self.set(name, on));
    }

    /// What the WAF of the whole gateway runs; `None` when it is off.
    /// `profile` is the gateway's tier, where the WAF has none of its own.
    pub fn of_gateway(waf: &WafConfig, profile: &str) -> Option<Self> {
        if !waf.enabled {
            return None;
        }
        let mut this = Self {
            is_audit_only: waf.audit_only,
            level: u8::try_from(waf.paranoia_level.clamp(1, 4)).unwrap_or(1),
            is_relevant_only: waf.audit_log_relevant_only || !waf.audit_log_all_requests,
            on: [true; FAMILIES.len()],
        };
        this.set("wordpress", waf.wordpress);
        this.set("dlp", waf.dlp);
        this.set("ip_reputation", waf.ip_reputation);
        let tier = if waf.tier.trim().is_empty() { profile } else { &waf.tier };
        if is(tier, "minimal") {
            this.level = 1;
            let left_out = ["lfi", "rce", "php", "java", "nodejs", "scanner", "malware_detection", "ransomware_detection", "dlp"];
            this.set_all(&left_out, false);
        } else if is(tier, "enterprise") {
            this.level = this.level.max(2);
            this.set_all(&["malware_detection", "ransomware_detection", "dlp"], true);
        }
        if let Some(set) = &waf.categories {
            for (name, on) in [
                ("sqli", set.sqli),
                ("xss", set.xss),
                ("lfi", set.lfi),
                ("rce", set.rce),
                ("php", set.php),
                ("java", set.java),
                ("nodejs", set.nodejs),
                ("scanner", set.scanner),
                ("protocol", set.protocol),
                ("ransomware_detection", set.ransomware_detection),
            ] {
                this.set(name, on.unwrap_or_else(|| this.is_on(name)));
            }
        }
        if waf.dlp {
            this.set("dlp", true);
        }
        Some(this)
    }

    /// Whether the switch of this name is on.
    pub fn is_on(&self, name: &str) -> bool {
        self.families().any(|(known, on)| known == name && on)
    }

    /// What a route's own WAF runs. What its settings leave out is as it is
    /// for the whole gateway, where that has a WAF.
    pub fn of_route<'a>(setting: impl Fn(&str) -> Option<&'a str>, gateway: Option<&Self>) -> Self {
        let setting = |name: &str| setting(name).filter(|text| !text.trim().is_empty());
        let mut this = gateway.cloned().unwrap_or(Self {
            is_audit_only: false,
            level: 1,
            is_relevant_only: true,
            on: std::array::from_fn(|i| i < ON),
        });
        for (i, (name, on)) in FAMILIES.iter().zip(&mut this.on).enumerate() {
            if let Some(text) = setting(name) {
                // Nothing but the word turns off what is on by itself, or on
                // what is not.
                *on = if i < ON { !is(text, "false") } else { is(text, "true") };
            }
        }
        if let Some(text) = setting("audit_only") {
            this.is_audit_only = is(text, "true") || is(text, "1");
        }
        if let Some(text) = setting("audit_log_relevant_only") {
            this.is_relevant_only = !is(text, "false");
        }
        if let Some(text) = setting("paranoia_level") {
            this.level = text.trim().parse().ok().filter(|level| (1..=4).contains(level)).unwrap_or(1);
        }
        this
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gateon_proto::v1::WafCategories;

    fn on(switches: &Switches) -> Vec<&str> {
        switches.families().filter_map(|(name, on)| on.then_some(name)).collect()
    }

    #[test]
    fn a_tier_is_where_the_gateways_switches_begin() {
        let waf = WafConfig { enabled: true, ..WafConfig::default() };
        assert_eq!(Switches::of_gateway(&WafConfig::default(), "standard"), None);
        let of =
            |waf: &WafConfig, profile| Switches::of_gateway(waf, profile).unwrap_or_else(|| Switches::of_route(|_| None, None));
        let standard = of(&waf, "standard");
        let attacks = ["sqli", "xss", "lfi", "rce", "php", "java", "nodejs", "scanner", "protocol"];
        assert_eq!(on(&standard), [&attacks[..], &["malware_detection", "ransomware_detection"]].concat());
        assert_eq!((standard.level, standard.is_audit_only, standard.is_relevant_only), (1, false, true));
        let minimal = of(&waf, "minimal");
        assert_eq!((on(&minimal), minimal.level), (vec!["sqli", "xss", "protocol"], 1));
        let enterprise = of(&waf, "enterprise");
        assert!(enterprise.is_on("dlp") && enterprise.level == 2);
        // Its own tier goes before the gateway's, and what is asked for by
        // name before either.
        let own = WafConfig { tier: "minimal".into(), dlp: true, paranoia_level: 3, audit_log_all_requests: true, ..waf.clone() };
        let own = of(&own, "enterprise");
        assert!(own.is_on("dlp") && !own.is_on("rce") && own.level == 1 && !own.is_relevant_only);
        let categories = WafCategories { rce: Some(true), sqli: Some(false), ..WafCategories::default() };
        let named = of(&WafConfig { categories: Some(categories), ..waf }, "minimal");
        assert_eq!(on(&named), ["xss", "rce", "protocol"]);
    }

    #[test]
    fn a_route_has_what_it_says_and_else_what_the_gateway_has() {
        let alone = Switches::of_route(|_| None, None);
        assert_eq!(on(&alone), FAMILIES.iter().take(ON).copied().collect::<Vec<_>>());
        let waf = WafConfig { enabled: true, audit_only: true, paranoia_level: 2, ..WafConfig::default() };
        let gateway = Switches::of_gateway(&waf, "standard");
        assert_eq!(Some(Switches::of_route(|_| None, gateway.as_ref())), gateway);
        let says = |name: &str| match name {
            "sqli" => Some(" FALSE "),
            "dlp" | "audit_log_relevant_only" => Some("true"),
            "malware_detection" => Some("yes"),
            "audit_only" => Some("0"),
            "paranoia_level" => Some("3"),
            "xss" => Some(" "),
            _ => None,
        };
        let route = Switches::of_route(says, gateway.as_ref());
        assert!(!route.is_on("sqli") && route.is_on("dlp") && route.is_on("xss") && !route.is_on("malware_detection"));
        assert!(!route.is_audit_only && route.level == 3 && route.is_relevant_only);
        assert_eq!(Switches::of_route(|n| (n == "paranoia_level").then_some("9"), gateway.as_ref()).level, 1);
    }
}
