// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The addresses vendors publish for their crawlers, fetched again twice a
//! day.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use super::control::Control;
use crate::data::remote::fetch;
use crate::domain::crawler::Ranges;

/// How often a list is fetched.
const EVERY: Duration = Duration::from_secs(12 * 60 * 60);
/// How soon one that could not be is tried again.
const AGAIN: Duration = Duration::from_secs(10 * 60);
const PATIENCE: Duration = Duration::from_secs(30);
/// The largest list that is taken.
const LARGEST: usize = 1 << 20;

/// A crawler, and where its list is.
type List = (String, String);

#[derive(Debug, Default)]
struct State {
    lists: Vec<List>,
    due: Option<Instant>,
    /// Each list as it was last had.
    had: HashMap<List, Ranges>,
}

/// What is known of the crawlers.
#[derive(Debug, Default)]
pub(super) struct Crawlers {
    state: Mutex<State>,
    known: RwLock<Arc<HashMap<String, Ranges>>>,
}

impl Crawlers {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The lists, when they are to be fetched now.
    fn due(&self, lists: Vec<List>) -> Option<Vec<List>> {
        let mut state = self.state();
        let is_due = state.lists != lists || state.due.is_some_and(|due| due <= Instant::now());
        if !is_due {
            return None;
        }
        state.lists.clone_from(&lists);
        state.due = (!lists.is_empty()).then(|| Instant::now() + EVERY);
        Some(lists)
    }

    /// Puts in force what came of them. A crawler one of whose lists is not
    /// to be had is not judged: it might have an address of that one.
    fn take(&self, lists: &[List], mut new: HashMap<List, Ranges>, most: usize) {
        let mut state = self.state();
        if lists.iter().any(|list| !new.contains_key(list)) {
            state.due = Some(Instant::now() + AGAIN);
        }
        let (mut known, mut left) = (HashMap::<String, Ranges>::new(), most);
        let mut missing = Vec::new();
        for list in lists {
            let ranges = new.remove(list).or_else(|| state.had.remove(list)).filter(|ranges| ranges.len() <= left);
            let Some(ranges) = ranges else {
                missing.push(&list.0);
                continue;
            };
            left -= ranges.len();
            let all = known.remove(&list.0).unwrap_or_default();
            known.insert(list.0.clone(), all.and(&ranges));
            new.insert(list.clone(), ranges);
        }
        known.retain(|name, _| !missing.contains(&name));
        state.had = new;
        *self.known.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(known);
    }
}

impl Control {
    fn most_ranges(&self) -> usize {
        self.env().traffic.most_ranges.unwrap_or_else(|| match self.tier().as_str() {
            "minimal" => 4096,
            "enterprise" => 65_536,
            _ => 16_384,
        })
    }

    /// Whether the crawler of a name has this address. Nobody knows as long
    /// as there is no list for it.
    pub fn is_crawler(&self, name: &str, ip: IpAddr) -> Option<bool> {
        let known = self.crawlers.known.read().unwrap_or_else(PoisonError::into_inner).clone();
        known.get(name).map(|ranges| ranges.contains(ip))
    }

    /// Fetches the lists that are due, and says which could not be had.
    pub async fn renew_crawlers(&self) -> Vec<String> {
        let config = self.config();
        let lists = config.waf.as_ref().and_then(|waf| waf.bot_management.as_ref()).map(|bots| &bots.ai_agent_ranges);
        let lists = lists.into_iter().flatten().map(|list| (list.agent.trim().to_owned(), list.url.trim().to_owned()));
        let Some(lists) = self.crawlers.due(lists.collect()) else { return Vec::new() };
        let (mut new, mut failed, most) = (HashMap::new(), Vec::new(), self.most_ranges());
        for list in &lists {
            let text = fetch(&list.1, LARGEST, PATIENCE).await.map_err(|e| e.message.to_string());
            match text.and_then(|text| Ranges::read(&text, most)) {
                Ok(ranges) => drop(new.insert(list.clone(), ranges)),
                Err(why) => failed.push(format!("the addresses of {} at {}: {why}", list.0, list.1)),
            }
        }
        self.crawlers.take(&lists, new, most);
        failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(name: &str, url: &str) -> List {
        (name.into(), url.into())
    }

    #[test]
    fn a_crawler_is_judged_by_all_of_its_lists_or_by_none() -> Result<(), String> {
        let (crawlers, lists) = (Crawlers::default(), vec![list("a", "1"), list("a", "2"), list("b", "3")]);
        assert_eq!(crawlers.due(lists.clone()), Some(lists.clone()));
        assert_eq!(crawlers.due(lists.clone()), None, "once is enough");
        let one = Ranges::read(b"192.0.2.1", 9)?;
        let names = || {
            let known = crawlers.known.read().unwrap_or_else(PoisonError::into_inner).clone();
            let mut names: Vec<_> = known.keys().cloned().collect();
            names.sort();
            names
        };
        let had = |which: &[usize]| which.iter().filter_map(|i| Some((lists.get(*i)?.clone(), one.clone()))).collect();
        crawlers.take(&lists, had(&[0, 2]), 9);
        assert_eq!(names(), ["b"]);
        crawlers.take(&lists, had(&[1]), 9);
        assert_eq!(names(), ["a", "b"], "what was had before is still good");
        crawlers.take(&lists, HashMap::new(), 2);
        assert_eq!(names(), ["a"], "there is room for so many");
        Ok(())
    }
}
