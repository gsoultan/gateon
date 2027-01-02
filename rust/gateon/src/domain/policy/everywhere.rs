// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the gateway's own settings do to every request, as the middlewares
//! they are.

use std::collections::HashMap;

use beerus::Result;
use gateon_proto::v1::{DeceptionConfig, Middleware, SecurityAdvancedConfig};

use super::fields::Fields;
use super::{Policy, protect};
use crate::domain::fail::invalid;
use crate::domain::trap::Decoys;

fn middleware(kind: &str, settings: &[(&str, String)]) -> Middleware {
    // What is zero is not set.
    let set = settings.iter().filter(|(_, value)| !value.is_empty() && value != "0");
    let config = set.map(|(name, value)| ((*name).to_owned(), value.clone())).collect();
    Middleware { id: kind.into(), r#type: kind.into(), config, ..Middleware::default() }
}

/// The middlewares of the settings that are turned on, in the order they are
/// passed.
pub fn everywhere(settings: Option<&SecurityAdvancedConfig>) -> Vec<Middleware> {
    let Some(settings) = settings else { return Vec::new() };
    let time = |ms: i32, usual: u32| if ms == 0 { format!("{usual}ms") } else { format!("{ms}ms") };
    let score = |score: f64| if score == 0.0 { "20".to_owned() } else { score.to_string() };
    let mut all = Vec::new();
    if let Some(tarpit) = settings.tarpit.as_ref().filter(|tarpit| tarpit.enabled) {
        let settings = [
            ("base_delay", time(tarpit.delay_base_ms, 500)),
            ("max_delay", time(tarpit.delay_max_ms, 10_000)),
            ("threshold", score(tarpit.score_threshold)),
        ];
        all.push(middleware("tarpit", &settings));
    }
    if let Some(pow) = settings.pow.as_ref().filter(|pow| pow.enabled) {
        let settings = [
            ("difficulty", pow.difficulty.to_string()),
            ("threshold", score(pow.score_threshold)),
            ("secret", pow.secret.clone()),
        ];
        all.push(middleware("pow", &settings));
    }
    if let Some(entropy) = settings.entropy.as_ref().filter(|entropy| entropy.enabled) {
        all.push(middleware("entropy", &[("threshold", entropy.threshold.to_string())]));
    }
    all
}

/// Whether all of it can be put in force.
///
/// # Errors
/// What cannot.
pub fn check_everywhere(settings: Option<&SecurityAdvancedConfig>) -> Result<()> {
    for middleware in everywhere(settings) {
        let kind = &middleware.r#type;
        Policy::read(&middleware).map_err(|e| invalid(format!("security_advanced.{kind}: {}", e.message)))?;
    }
    let deception = settings.and_then(|settings| settings.deception.as_ref());
    decoys(deception).map(drop).map_err(|e| invalid(format!("security_advanced.deception: {}", e.message)))
}

/// The decoys there are on every route, and whether the gateway makes up a
/// link to one of its own.
///
/// # Errors
/// Which setting cannot be put in force.
pub fn decoys(settings: Option<&DeceptionConfig>) -> Result<(Decoys, bool)> {
    let Some(set) = settings.filter(|set| set.enabled) else {
        return Ok((Decoys { traps: protect::honeypot(&Fields::new(&HashMap::new()))?, ..Decoys::default() }, false));
    };
    let mut config: HashMap<String, String> = [
        ("honeypot_paths", set.honeypot_paths.join(",")),
        ("invisible_link_paths", set.invisible_link_paths.join(",")),
        ("honey_forms", set.honey_forms.join(",")),
        ("canary_header", set.canary_header.clone()),
        ("canary_token", set.canary_token.clone()),
    ]
    .map(|(name, value)| (name.to_owned(), value))
    .into();
    config.insert("inject_invisible_links".into(), set.inject_invisible_links.to_string());
    config.insert("enable_troll_response".into(), set.enable_troll_response.to_string());
    let fields = Fields::new(&config);
    let mut decoys = protect::decoys(&fields)?;
    if decoys.traps.is_empty() {
        decoys.traps = protect::honeypot(&Fields::new(&HashMap::new()))?;
    }
    let is_luring = set.inject_invisible_links && decoys.links.is_empty();
    Ok((decoys, is_luring))
}

#[cfg(test)]
mod tests {
    use gateon_proto::v1::{EntropyConfig, PowConfig, TarpitConfig};

    use super::*;
    use crate::domain::policy::Work;

    #[test]
    fn what_the_dashboard_turns_on_is_what_a_middleware_does() -> Result<()> {
        let nothing = SecurityAdvancedConfig {
            tarpit: Some(TarpitConfig::default()),
            pow: Some(PowConfig { secret: "s".into(), ..PowConfig::default() }),
            entropy: Some(EntropyConfig::default()),
            ..SecurityAdvancedConfig::default()
        };
        assert_eq!((everywhere(Some(&nothing)).len(), everywhere(None).len()), (0, 0));
        let on = SecurityAdvancedConfig {
            tarpit: Some(TarpitConfig { enabled: true, score_threshold: 7.0, ..TarpitConfig::default() }),
            pow: Some(PowConfig { enabled: true, difficulty: 3, ..PowConfig::default() }),
            entropy: Some(EntropyConfig { enabled: true, threshold: 7.9 }),
            ..SecurityAdvancedConfig::default()
        };
        let all: Vec<Work> = everywhere(Some(&on)).iter().map(|m| Policy::read(m).map(|p| p.work)).collect::<Result<_>>()?;
        assert!(
            matches!(&all[..], [Work::Tarpit(t), Work::Pow(p), Work::Entropy(e)]
                if t.score == 7.0 && t.wait.as_millis() == 500 && p.difficulty == 3 && p.score == 20.0 && *e == 7.9),
            "{all:?}"
        );
        check_everywhere(Some(&on))?;
        let refused = |change: fn(&mut SecurityAdvancedConfig)| {
            let mut all = on.clone();
            change(&mut all);
            check_everywhere(Some(&all)).is_err_and(|e| e.message.starts_with("security_advanced."))
        };
        assert!(refused(|all| all.pow = Some(PowConfig { enabled: true, difficulty: 40, ..PowConfig::default() })));
        assert!(refused(|all| all.entropy = Some(EntropyConfig { enabled: true, threshold: 80.0 })));
        assert!(refused(|all| {
            all.deception = Some(DeceptionConfig { enabled: true, canary_header: "a b".into(), ..DeceptionConfig::default() });
        }));
        Ok(())
    }

    #[test]
    fn there_are_traps_without_anybody_asking() -> Result<()> {
        let usual = decoys(None)?;
        assert!(usual.0.traps.contains(&"/.env".to_owned()) && !usual.1);
        let set = DeceptionConfig { enabled: true, inject_invisible_links: true, ..DeceptionConfig::default() };
        assert_eq!(decoys(Some(&set))?, (usual.0.clone(), true));
        let named = DeceptionConfig {
            honeypot_paths: vec!["secret".into()],
            invisible_link_paths: vec!["/old".into()],
            canary_header: "X-Key".into(),
            canary_token: "k".into(),
            ..set
        };
        let (decoys, is_luring) = decoys(Some(&named))?;
        assert_eq!((decoys.traps, decoys.links, is_luring), (vec!["/secret".to_owned()], vec!["/old".to_owned()], false));
        assert!(decoys.lure.contains("/old") && decoys.canary.is_some());
        Ok(())
    }
}
