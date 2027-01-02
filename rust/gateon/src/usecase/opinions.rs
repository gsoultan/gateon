// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Asking others about a client that has done something here.
//!
//! No request waits for that, and nobody is asked about a client of which
//! nothing was found: it is their address that leaves, and every provider
//! counts the questions.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use beerus::Level;
use gateon_proto::v1::{GlobalConfig, IPReputationIntegration};
use kinetio_http::Method;

use super::conduct::Fault;
use super::control::Control;
use super::feeds::settings;
use crate::data::remote::{Ask, ask};
use crate::domain::audit;
use crate::domain::network::client;
use crate::domain::opinion::{ENOUGH, Provider};
use crate::domain::target::Reach;
use crate::domain::threat::{Finding, Severity, Sighting};

/// How many clients wait at the most to be asked about, and of how many it is
/// known that they were.
const WAITING: usize = 256;
const KNOWN: usize = 4_096;
/// How long an answer is good for.
const GOOD_FOR: Duration = Duration::from_secs(60 * 60);
/// How sure it is of what is bad and not only odd.
const VERY: u32 = 80;
/// How long a provider that did not answer is left alone: at first, and at
/// the most when it goes on.
const PAUSE: (Duration, Duration) = (Duration::from_secs(60), Duration::from_secs(60 * 60));
/// The most that it can ask for itself.
const LONGEST: Duration = Duration::from_secs(24 * 60 * 60);
const MOST: usize = 64 * 1024;
const PATIENCE: Duration = Duration::from_secs(10);

/// A provider, and the key it is asked with.
type Account = (Provider, String);

/// A provider that is left alone, until when, and how long that was.
type Pause = (Instant, Duration);

#[derive(Debug, Default)]
struct State {
    accounts: Vec<Account>,
    waiting: VecDeque<IpAddr>,
    /// By what one client can hold, when it was asked about.
    known: HashMap<IpAddr, Instant>,
    pauses: HashMap<Account, Pause>,
}

/// Who is to be asked about, and who was.
#[derive(Debug, Default)]
pub(super) struct Opinions(Mutex<State>);

/// Who is asked: who they are, and how sure they have to be.
fn asked(config: &GlobalConfig) -> Vec<(Account, u32)> {
    let all = settings(config).into_iter().flat_map(|of| &of.integrations);
    let one = |of: &IPReputationIntegration| {
        let enough = if of.confidence_threshold > 0 { of.confidence_threshold } else { ENOUGH };
        let key = of.api_key.trim();
        let provider = Provider::of(&of.r#type).filter(|_| of.enabled && !key.is_empty())?;
        Some(((provider, key.to_owned()), enough.unsigned_abs()))
    };
    all.filter_map(one).collect()
}

/// How long a provider is left alone that was left alone so long before, and
/// says so itself or does not.
fn pause(before: Option<Duration>, said: Option<u64>) -> Duration {
    let own = before.map_or(PAUSE.0, |before| before.saturating_mul(2)).min(PAUSE.1);
    said.map_or(own, |seconds| Duration::from_secs(seconds).clamp(PAUSE.0, LONGEST))
}

impl Opinions {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Has somebody asked about, unless that was done lately.
    fn want(&self, ip: IpAddr) {
        let (mut state, one) = (self.lock(), client(ip));
        let is_known = state.known.get(&one).is_some_and(|at| at.elapsed() < GOOD_FOR);
        if !is_known && state.waiting.len() < WAITING && !state.waiting.iter().any(|other| client(*other) == one) {
            state.waiting.push_back(ip);
        }
    }

    /// The next to be asked about, and of which accounts; none as long as
    /// nobody waits or nobody answers.
    fn next(&self, all: &[(Account, u32)]) -> Option<(IpAddr, Vec<(Account, u32)>)> {
        let mut state = self.lock();
        if !state.accounts.iter().eq(all.iter().map(|(account, _)| account)) {
            // Somebody new may know more.
            let accounts: Vec<_> = all.iter().map(|(account, _)| account.clone()).collect();
            state.pauses.retain(|account, _| accounts.contains(account));
            state.known.clear();
            state.accounts = accounts;
        }
        if all.is_empty() {
            state.waiting.clear();
            return None;
        }
        let is_open = |account: &Account| state.pauses.get(account).is_none_or(|(until, _)| *until <= Instant::now());
        let open: Vec<_> = all.iter().filter(|(account, _)| is_open(account)).cloned().collect();
        if open.is_empty() {
            return None;
        }
        state.waiting.pop_front().map(|ip| (ip, open))
    }

    /// Writes down that somebody was asked about.
    fn know(&self, ip: IpAddr) {
        let mut state = self.lock();
        if state.known.len() >= KNOWN {
            state.known.retain(|_, at| at.elapsed() < GOOD_FOR);
        }
        if state.known.len() >= KNOWN
            && let Some(oldest) = state.known.iter().min_by_key(|(_, at)| **at).map(|(ip, _)| *ip)
        {
            state.known.remove(&oldest);
        }
        state.known.insert(client(ip), Instant::now());
    }

    /// Leaves somebody alone who did not answer, and says for how long.
    fn leave(&self, account: &Account, said: Option<u64>) -> Duration {
        let mut state = self.lock();
        let long = pause(state.pauses.get(account).map(|(_, before)| *before), said);
        state.pauses.insert(account.clone(), (Instant::now() + long, long));
        long
    }
}

impl Control {
    /// Has others asked about the client of a finding that counts against it.
    pub(super) fn wonder(&self, finding: &Finding, ip: Option<IpAddr>) {
        let Some(ip) = ip.filter(|ip| finding.score > 0.0 && Reach::of(*ip) == Reach::Public) else {
            return;
        };
        if self.why_never_blocked(ip).is_none() && !asked(&self.config()).is_empty() {
            self.opinions.want(ip);
        }
    }

    /// Asks about the next client who waits for it. Of those that are sure
    /// enough, what the surest says counts.
    pub async fn ask_around(&self) {
        let Some((ip, open)) = self.opinions.next(&asked(&self.config())) else { return };
        let (mut surest, mut has_answered) = (None, false);
        for (account, enough) in &open {
            match self.opinion(account, ip).await {
                Ok(sure) => {
                    has_answered = true;
                    self.opinions.lock().pauses.remove(account);
                    if sure > *enough && surest.is_none_or(|(most, _)| sure > most) {
                        surest = Some((sure, account.0));
                    }
                }
                Err((why, said)) => {
                    let (name, long) = (account.0.name(), self.opinions.leave(account, said).as_secs());
                    let about: [(&str, &dyn std::fmt::Display); 3] = [("provider", &name), ("why", &why), ("seconds", &long)];
                    self.log(Level::Warn, "an IP reputation provider did not answer, and is left alone for a while", &about);
                }
            }
        }
        if has_answered {
            self.opinions.know(ip);
        }
        if let Some((sure, provider)) = surest {
            self.fault(ip, Fault::Opinion, f64::from(sure) / 2.0);
            self.report(ip, sure, provider);
        }
    }

    /// How sure a provider is; or why it does not say, and for how many
    /// seconds it wants to be left alone.
    async fn opinion(&self, (provider, key): &Account, ip: IpAddr) -> Result<u32, (String, Option<u64>)> {
        let other = self.services_at.lock().unwrap_or_else(PoisonError::into_inner).opinions.clone();
        let url = format!("{}{}", other.as_deref().unwrap_or(provider.home()), provider.path(ip));
        let headers = [(provider.header(), key.as_str()), ("accept", "application/json")];
        let asked = Ask { url: &url, headers: &headers, method: Method::Get, body: None, most: MOST, patience: PATIENCE };
        let answer = ask(asked).await.map_err(|e| (e.message, None))?;
        match answer.status {
            200 => provider.sure(&answer.body).ok_or_else(|| ("it says something else than it was asked".to_owned(), None)),
            // It has never heard of it.
            404 => Ok(0),
            status => {
                let said = answer.header("retry-after").and_then(|said| said.trim().parse().ok());
                Err((format!("it answered with status {status}"), said))
            }
        }
    }

    fn report(&self, ip: IpAddr, sure: u32, provider: Provider) {
        let finding = Finding {
            kind: "reputation_hit".into(),
            category: "threat_intel".into(),
            severity: if sure >= VERY { Severity::High } else { Severity::Medium },
            score: sure.into(),
            details: format!(
                "{} is {sure}% sure that {ip} does harm. It was asked after something was found here.",
                provider.name()
            ),
            advice: "Look at what else was found of this client, and block it if there is more.".into(),
            ..Finding::default()
        };
        let reputation = 100.0 - self.threat(ip);
        self.witness(finding, (Some(ip), ""), |finding| Sighting {
            finding,
            client: Some(ip),
            print: String::new(),
            route: String::new(),
            method: String::new(),
            uri: String::new(),
            agent: String::new(),
            headers: String::new(),
            reputation,
            at: audit::now(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_does_not_answer_is_left_alone_for_longer_each_time() {
        let minutes = |n: u64| Duration::from_secs(60 * n);
        for (before, said, expected) in [
            (None, None, minutes(1)),
            (Some(minutes(1)), None, minutes(2)),
            (Some(minutes(40)), None, minutes(60)),
            (None, Some(0), minutes(1)),
            (Some(minutes(2)), Some(600), minutes(10)),
            (None, Some(u64::MAX), LONGEST),
        ] {
            assert_eq!(pause(before, said), expected, "{before:?} {said:?}");
        }
    }

    #[test]
    fn a_flood_of_clients_takes_so_much_room_and_no_more() {
        let (opinions, all) = (Opinions::default(), [((Provider::Otx, "key".to_owned()), 20)]);
        let ip = |n: usize| IpAddr::from(std::net::Ipv6Addr::from((0x2a00 << 112) | (n as u128) << 64 | 1));
        assert!(opinions.next(&all).is_none());
        // A client has a whole /64.
        opinions.want(ip(0));
        opinions.want(IpAddr::from(std::net::Ipv6Addr::from((0x2a00 << 112) | 2)));
        assert_eq!(opinions.lock().waiting.len(), 1);
        (1..=WAITING).for_each(|n| opinions.want(ip(n)));
        assert_eq!(opinions.lock().waiting.len(), WAITING);
        assert_eq!(opinions.next(&all).map(|(ip, _)| ip), Some(ip(0)));
        (0..=KNOWN).for_each(|n| opinions.know(ip(n)));
        let state = opinions.lock();
        assert!(state.known.len() == KNOWN && !state.known.contains_key(&client(ip(0))));
    }

    #[test]
    fn a_provider_without_a_key_is_not_asked() {
        let mut config = GlobalConfig::default();
        let of = config.security_advanced.get_or_insert_default().ip_reputation.get_or_insert_default();
        let one = |kind: &str, key: &str, enabled, confidence_threshold| IPReputationIntegration {
            r#type: kind.into(),
            api_key: key.into(),
            enabled,
            confidence_threshold,
            ..IPReputationIntegration::default()
        };
        of.integrations = vec![
            one("abuseipdb", " ", true, 1),
            one("abuseipdb", "a", false, 1),
            one("other", "a", true, 1),
            one("abuseipdb", " a\n", true, 0),
            one("virustotal", "b", true, 90),
        ];
        assert!(asked(&config).is_empty(), "all of it is off");
        config.security_advanced.iter_mut().filter_map(|a| a.ip_reputation.as_mut()).for_each(|of| of.enabled = true);
        let expected = [((Provider::AbuseIpDb, "a".to_owned()), 20), ((Provider::VirusTotal, "b".to_owned()), 90)];
        assert_eq!(asked(&config), expected);
    }
}
