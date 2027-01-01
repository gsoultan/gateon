// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who tells browsers from programs that say to be one.

use std::time::Duration;

use aws_lc_rs::hmac;
use beerus::Result;
use gateon_proto::v1::BotManagementConfig;

use super::caller::reveal;
use super::seal::Seal;
use crate::domain::policy::{Bots, Crawlers, Secret};

/// How long a pass is good when nobody says.
const LIFE: Duration = Duration::from_secs(60 * 60);

/// What a route does about programs, with what the gateway's own settings say
/// where it says nothing.
#[derive(Debug)]
pub struct Porter {
    /// Whether anything is done.
    pub is_on: bool,
    /// Whether a browser has to run a script first.
    pub has_script: bool,
    /// Whether what it sends has to look like a browser's.
    pub has_integrity: bool,
    /// What is done about crawlers.
    pub crawlers: Crawlers,
    /// How long a pass is good.
    pub life: Duration,
    /// What passes are made with.
    pub seal: Seal,
    /// What pages that lead nowhere are made with.
    pub maze: hmac::Key,
}

impl Porter {
    /// The one of a route.
    ///
    /// # Errors
    /// When its secret is not to be had.
    pub fn new(bots: &Bots, usual: Option<&BotManagementConfig>, own: &[u8]) -> Result<Self> {
        let nothing = BotManagementConfig::default();
        let usual = usual.unwrap_or(&nothing);
        let usual_secret = || Some(usual.secret_key.clone()).filter(|key| !key.is_empty()).map(Secret::Value);
        let secret = bots.secret.clone().or_else(usual_secret).map(|secret| reveal(&secret)).transpose()?;
        let secret = secret.as_ref().map_or(own, |secret| secret.as_bytes());
        let usual_life = || u64::try_from(usual.challenge_timeout_seconds).ok().filter(|s| *s > 0).map(Duration::from_secs);
        Ok(Self {
            is_on: bots.is_on.unwrap_or(usual.enabled),
            has_script: bots.has_script.unwrap_or(usual.enable_js_challenge),
            has_integrity: bots.has_integrity.unwrap_or(usual.enable_browser_integrity),
            crawlers: bots.crawlers,
            life: bots.life.or_else(usual_life).unwrap_or(LIFE),
            seal: Seal::new(secret, &["bots"], "gateon_bot"),
            maze: hmac::Key::new(hmac::HMAC_SHA256, secret),
        })
    }
}

/// The number that follows a name in what a browser says of itself.
fn version(agent: &str, name: &str) -> Option<u32> {
    let rest = agent.split_once(name)?.1;
    rest.get(..rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len()))?.parse().ok()
}

/// Whether a client says to be a browser that tells every server over TLS
/// what it is asked for, and does not. One that says nothing of itself is no
/// browser at all.
pub fn is_pretending(agent: &str, tells: bool, is_secure: bool) -> bool {
    if agent.is_empty() {
        return true;
    }
    let since = [("Chrome/", 80), ("Firefox/", 90), ("Version/", 17)];
    let is_new = since.iter().any(|(name, first)| version(agent, name).is_some_and(|version| version >= *first));
    // Over plain HTTP no browser does.
    is_secure && is_new && !tells
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_browser_that_would_have_told_is_taken_for_none() {
        let chrome = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
        let phone = "Mozilla/5.0 (iPhone; CPU iPhone OS 15_0 like Mac OS X) Version/15.0 Mobile/15E148 Safari/604.1";
        for (agent, tells, is_secure, expected) in [
            (chrome, false, true, true),
            (chrome, true, true, false),
            (chrome, false, false, false),
            (phone, false, true, false),
            (&phone.replace("Version/15", "Version/17"), false, true, true),
            ("Mozilla/5.0 Chrome/", false, true, false),
            ("curl/8.0", false, true, false),
            ("", true, false, true),
        ] {
            assert_eq!(is_pretending(agent, tells, is_secure), expected, "{agent}");
        }
    }

    #[test]
    fn a_route_says_it_and_else_the_gateway() -> Result<()> {
        let bots = Bots {
            is_on: None,
            has_script: None,
            has_integrity: Some(false),
            crawlers: Crawlers::Ignored,
            life: None,
            secret: None,
        };
        let usual = BotManagementConfig {
            enabled: true,
            enable_js_challenge: true,
            enable_browser_integrity: true,
            challenge_timeout_seconds: 60,
            secret_key: "shared".into(),
            ..BotManagementConfig::default()
        };
        let porter = Porter::new(&bots, Some(&usual), b"own")?;
        assert_eq!((porter.is_on, porter.has_script, porter.has_integrity), (true, true, false));
        assert_eq!(porter.life, Duration::from_secs(60));
        let alone = Porter::new(&bots, None, b"own")?;
        assert_eq!((alone.is_on, alone.life), (false, LIFE));
        assert_ne!(alone.seal.cookie, porter.seal.cookie, "the gateway's secret is used when there is one");
        Ok(())
    }
}
