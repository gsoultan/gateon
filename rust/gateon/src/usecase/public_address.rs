// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The address this host has on the Internet, which only others can tell.

use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use kinetio_http::Method;

use super::control::Control;
use crate::data::remote::{Ask, ask};
use crate::domain::target::Reach;

/// They answer with the address and nothing else.
const TELLERS: [&str; 4] = ["https://api.ipify.org", "https://ifconfig.me/ip", "https://ipinfo.io/ip", "https://ident.me"];
const PATIENCE: Duration = Duration::from_secs(3);
/// How long an answer is good, and how long none is.
const GOOD_FOR: Duration = Duration::from_secs(60 * 60);
/// How long after somebody looked it is still asked for.
const WATCHED: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Default)]
struct State {
    address: Option<IpAddr>,
    asked: Option<Instant>,
    looked: Option<Instant>,
}

/// What is known of it.
#[derive(Debug, Default)]
pub(super) struct Seen(Mutex<State>);

impl Seen {
    fn with<T>(&self, of: impl FnOnce(&mut State) -> T) -> T {
        of(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Whether to ask now: nobody is told of this host while nobody here
    /// wants to know.
    fn is_due(&self) -> bool {
        self.with(|state| {
            let is_watched = state.looked.is_some_and(|at| at.elapsed() < WATCHED);
            let is_due = is_watched && state.asked.is_none_or(|at| at.elapsed() >= GOOD_FOR);
            if is_due {
                state.asked = Some(Instant::now());
            }
            is_due
        })
    }
}

fn address(answer: &[u8]) -> Option<IpAddr> {
    let ip = std::str::from_utf8(answer).ok()?.trim().parse().ok()?;
    (Reach::of(ip) == Reach::Public).then_some(ip)
}

async fn told(by: &[&str]) -> Option<IpAddr> {
    for url in by {
        let answer = ask(Ask { url, headers: &[], method: Method::Get, body: None, most: 128, patience: PATIENCE }).await;
        if let Some(ip) = answer.ok().filter(|a| a.status == 200).and_then(|a| address(&a.body)) {
            return Some(ip);
        }
    }
    None
}

impl Control {
    /// It, once it is known. Asking for it is what has it found out.
    pub(super) fn public_address(&self) -> Option<IpAddr> {
        self.seen_from.with(|state| {
            state.looked = Some(Instant::now());
            state.address
        })
    }

    /// Finds it out, when somebody looked and it is not known.
    pub async fn look_from_outside(&self) {
        if self.seen_from.is_due() {
            let found = told(&TELLERS).await;
            self.seen_from.with(|state| state.address = found.or(state.address));
        }
    }
}

#[cfg(test)]
mod tests {
    use beerus::Result;

    use super::*;
    use crate::usecase::probe_tests::{page, server};

    #[test]
    fn it_is_asked_for_once_and_only_when_somebody_looks() {
        let seen = Seen::default();
        assert!(!seen.is_due());
        seen.with(|state| state.looked = Some(Instant::now()));
        assert!(seen.is_due() && !seen.is_due());
    }

    #[test]
    fn the_first_who_tells_an_address_is_believed() -> Result<()> {
        let refusing = page("", "8.8.4.4").replace("200 OK", "500 No");
        let (addr, _) = server(&[refusing, page("", "<html>"), page("", "10.0.0.1"), page("", "8.8.8.8\n")])?;
        let url = format!("http://{addr}");
        let by = [url.as_str(); 4];
        assert_eq!(kinetio::block_on(told(by.get(..3).unwrap_or_default())), None);
        assert_eq!(kinetio::block_on(told(&by)), Some(IpAddr::from([8, 8, 8, 8])));
        Ok(())
    }
}
