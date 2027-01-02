// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whom the lists name that the operator chose, fetched again every day or as
//! often as they say.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use beerus::Result;
use gateon_proto::v1::{GlobalConfig, IPReputationConfig};

use super::control::Control;
use crate::data::remote::fetch;
use crate::domain::fail::invalid;
use crate::domain::feed::{Index, Left, List, Room};
use crate::domain::settings::is_feed;

const HOUR: Duration = Duration::from_secs(60 * 60);
/// How often a list is fetched, in hours, when nobody says; and the most
/// that can be said.
const EVERY: (i32, i32) = (24, 24 * 365);
/// How soon one that could not be is tried again.
const AGAIN: Duration = Duration::from_secs(10 * 60);
const PATIENCE: Duration = Duration::from_secs(30);
/// How sure a list is of whom it names, and how sure somebody has to be when
/// nobody says.
const SURE: f64 = 100.0;
const ENOUGH: f64 = 80.0;

/// What is known of the lists.
#[derive(Debug, Default)]
struct State {
    /// The lists this is about.
    urls: Vec<String>,
    /// When they were all fetched last, and whether one could not be.
    fetched: Option<(Instant, bool)>,
    /// Each as it was last had.
    had: HashMap<String, Arc<List>>,
}

/// Who is on the lists.
#[derive(Debug, Default)]
pub(super) struct Feeds {
    state: Mutex<State>,
    index: RwLock<Index>,
    /// Entries not put in force since the start: too wide, too many, too
    /// much of the Internet.
    left: [AtomicU64; 3],
    /// What the lists take of memory.
    bytes: AtomicU64,
}

/// The numbers of the lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeedNumbers {
    /// How many entries are in force.
    pub entries: usize,
    /// What they take of memory.
    pub bytes: u64,
    /// How many are not, and why.
    pub left: [(&'static str, u64); 3],
}

pub(super) fn settings(config: &GlobalConfig) -> Option<&IPReputationConfig> {
    config.security_advanced.as_ref()?.ip_reputation.as_ref().filter(|of| of.enabled)
}

/// Whether who is on a list is turned away: the operator can have them fetched
/// and not believe them.
pub(super) fn is_believed(config: &GlobalConfig) -> bool {
    settings(config).is_some_and(|of| {
        let enough = if of.block_threshold > 0.0 { of.block_threshold } else { ENOUGH };
        !of.feed_urls.is_empty() && SURE >= enough
    })
}

/// The lists, each once, and how often they are fetched.
fn wanted(config: &GlobalConfig) -> (Vec<String>, Duration) {
    let mut urls = Vec::new();
    let of = settings(config);
    for url in of.into_iter().flat_map(|of| &of.feed_urls).map(|url| url.trim().to_owned()) {
        if !url.is_empty() && !urls.contains(&url) {
            urls.push(url);
        }
    }
    let hours = of.map_or(0, |of| of.update_interval_hours);
    let hours = if hours > 0 { hours.min(EVERY.1) } else { EVERY.0 };
    (urls, HOUR.saturating_mul(hours.unsigned_abs()))
}

fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether what was fetched so long ago is fetched again.
fn is_over(since: Duration, has_failed: bool, every: Duration) -> bool {
    since >= if has_failed { AGAIN.min(every) } else { every }
}

/// What is not in force of a list, for a person; none when all of it is.
fn told(url: &str, left: &Left) -> Option<String> {
    let Left { unread, wide: (wide, first), many, broad } = left;
    let mut parts = Vec::new();
    if *unread > 0 {
        parts.push(format!("{unread} lines name no address"));
    }
    if let Some(first) = first {
        parts.push(format!("{wide} networks are larger than a /8, or a /32 of IPv6, such as {first}"));
    }
    if *many > 0 {
        parts.push(format!("there is no room for {many} entries (GATEON_IP_FEED_MAX_ENTRIES, GATEON_IP_FEED_MAX_MB)"));
    }
    if *broad > 0 {
        let names = "GATEON_IP_FEED_COVERAGE_V4, GATEON_IP_FEED_COVERAGE_V6";
        parts.push(format!("with {broad} entries the lists would have too much of the Internet ({names})"));
    }
    (!parts.is_empty()).then(|| format!("{url}: {}", parts.join("; ")))
}

impl Feeds {
    /// Whether anything is to be fetched now. Lists that are no longer wanted
    /// are out of force at once.
    fn is_due(&self, urls: &[String], every: Duration) -> bool {
        let mut state = lock(&self.state);
        if state.urls != urls {
            state.urls = urls.to_vec();
            state.fetched = None;
            self.settle(&mut state);
        }
        !urls.is_empty() && state.fetched.is_none_or(|(at, has_failed)| is_over(at.elapsed(), has_failed, every))
    }

    /// Takes what came of the lists, and says what of them is not in force.
    /// One that could not be had stays as it was.
    fn take(&self, urls: &[String], mut new: HashMap<String, (List, Left)>, mut room: Room) -> Vec<String> {
        let mut state = lock(&self.state);
        if state.urls != urls {
            // Somebody has chosen others meanwhile, and those are fetched next.
            return Vec::new();
        }
        state.fetched = Some((Instant::now(), new.len() < urls.len()));
        let mut all = Vec::new();
        for url in urls {
            let old = || state.had.get(url).map(|list| (List::clone(list), Left::default()));
            let Some((mut list, mut left)) = new.remove(url).or_else(old) else { continue };
            list.fit(&mut room, &mut left);
            let counts = [left.wide.0, left.many, left.broad];
            for (sum, count) in self.left.iter().zip(counts) {
                sum.fetch_add(count, Relaxed);
            }
            all.extend(told(url, &left));
            state.had.insert(url.clone(), Arc::new(list));
        }
        self.settle(&mut state);
        all
    }

    /// Puts in force what there is of the lists that are wanted.
    fn settle(&self, state: &mut State) {
        let State { urls, had, .. } = state;
        had.retain(|url, _| urls.contains(url));
        let lists: Vec<_> = urls.iter().filter_map(|url| had.get(url).cloned()).collect();
        let index = Index::of(&lists);
        // The index of one list is that list.
        let kept = if lists.len() > 1 { lists.iter().map(|list| list.bytes()).sum() } else { 0 };
        self.bytes.store(index.bytes() + kept, Relaxed);
        let old = std::mem::replace(&mut *self.index.write().unwrap_or_else(PoisonError::into_inner), index);
        drop(old);
    }
}

impl Control {
    /// Whether an address is on one of the lists, and may be turned away.
    pub fn is_listed(&self, ip: IpAddr) -> bool {
        self.feeds.index.read().unwrap_or_else(PoisonError::into_inner).contains(ip) && self.why_never_blocked(ip).is_none()
    }

    /// The numbers of the lists.
    pub fn feed_numbers(&self) -> FeedNumbers {
        let [wide, many, broad] = self.feeds.left.each_ref().map(|count| count.load(Relaxed));
        FeedNumbers {
            entries: self.feeds.index.read().unwrap_or_else(PoisonError::into_inner).len(),
            bytes: self.feeds.bytes.load(Relaxed),
            left: [("too_wide", wide), ("over_limit", many), ("coverage", broad)],
        }
    }

    /// Fetches the lists when they are due. Answers how many entries are in
    /// force then, and what is not.
    pub async fn renew_feeds(self: &Arc<Self>) -> Option<(usize, Vec<String>)> {
        let (urls, every) = wanted(&self.config());
        if !self.feeds.is_due(&urls, every) {
            return None;
        }
        let (mut new, mut told, room) = (HashMap::new(), Vec::new(), self.room_for_feeds());
        for url in &urls {
            match had(url, room).await {
                Ok(read) => drop(new.insert(url.clone(), read)),
                Err(e) => told.push(format!("{url} could not be had, and what it said before stays in force: {}", e.message)),
            }
        }
        // A million of them take a while, in which the cores serve requests.
        let control = self.clone();
        let taken = kinetio::spawn_blocking(move || control.feeds.take(&urls, new, room)).await;
        told.extend(taken);
        Some((self.feed_numbers().entries, told))
    }
}

async fn had(url: &str, room: Room) -> Result<(List, Left)> {
    // It was looked at when it was saved, but a file may say anything.
    is_feed(url)?;
    let most = usize::try_from(room.bytes).unwrap_or(usize::MAX);
    let text = fetch(url, most, PATIENCE).await?;
    kinetio::spawn_blocking(move || List::read(&text)).await.map_err(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOM: Room = Room { entries: 9, bytes: 999, v4: 1 << 28, v6: 1 << 32 };

    fn config(urls: &[&str], threshold: f64, hours: i32) -> GlobalConfig {
        let mut config = GlobalConfig::default();
        let of = config.security_advanced.get_or_insert_default().ip_reputation.get_or_insert_default();
        (of.enabled, of.block_threshold, of.update_interval_hours) = (true, threshold, hours);
        of.feed_urls = urls.iter().map(|url| (*url).to_owned()).collect();
        config
    }

    #[test]
    fn the_settings_say_what_is_fetched_and_whether_it_is_believed() {
        let (urls, every) = wanted(&config(&["a", " b ", "a", ""], 0.0, 0));
        assert_eq!((urls, every), (vec!["a".to_owned(), "b".to_owned()], HOUR * 24));
        for (hours, expected) in [(6, 6), (-1, 24), (i32::MAX, 24 * 365)] {
            assert_eq!(wanted(&config(&["a"], 0.0, hours)).1, HOUR * expected);
        }
        for (threshold, is_enough) in [(0.0, true), (100.0, true), (100.5, false)] {
            assert_eq!(is_believed(&config(&["a"], threshold, 0)), is_enough, "{threshold}");
        }
        assert!(!is_believed(&config(&[], 0.0, 0)) && !is_believed(&GlobalConfig::default()));
        let mut off = config(&["a"], 0.0, 0);
        off.security_advanced.iter_mut().filter_map(|a| a.ip_reputation.as_mut()).for_each(|of| of.enabled = false);
        assert!(!is_believed(&off) && wanted(&off).0.is_empty());
    }

    #[test]
    fn what_could_not_be_had_is_tried_again_soon() {
        for (since, has_failed, expected) in
            [(HOUR, false, false), (HOUR * 2, false, true), (AGAIN, true, true), (HOUR / 7, true, false)]
        {
            assert_eq!(is_over(since, has_failed, HOUR * 2), expected, "{since:?} {has_failed}");
        }
    }

    #[test]
    fn a_list_that_is_not_to_be_had_stays_and_one_that_is_not_wanted_goes() -> std::result::Result<(), String> {
        let feeds = Feeds::default();
        let urls = ["a".to_owned(), "b".to_owned()];
        let of = |url: &str, text: &str| Ok::<_, String>((url.to_owned(), List::read(text.as_bytes())?));
        let has = |last: u8| feeds.index.read().unwrap_or_else(PoisonError::into_inner).contains([203, 0, 113, last].into());
        let who = || [has(1), has(2), has(3)];
        assert!(feeds.is_due(&urls, HOUR) && feeds.is_due(&urls, HOUR), "until it is done");
        let new = HashMap::from([of("a", "203.0.113.1\n0.0.0.0/0")?, of("b", "203.0.113.2")?]);
        let told = feeds.take(&urls, new, ROOM);
        assert!(matches!(&told[..], [one] if one.starts_with("a: 1 networks are larger")), "{told:?}");
        assert_eq!((who(), feeds.is_due(&urls, HOUR), feeds.is_due(&urls, Duration::ZERO)), ([true, true, false], false, true));
        assert!(feeds.take(&urls, HashMap::from([of("a", "203.0.113.3")?]), ROOM).is_empty());
        assert_eq!(who(), [false, true, true]);
        // One that stays still takes its room.
        let few = Room { entries: 1, ..ROOM };
        let told = feeds.take(&urls, HashMap::from([of("b", "203.0.113.2")?]), few);
        assert!(told.len() == 1 && who() == [false, false, true], "{told:?}");
        // What comes for lists that nobody wants any more is let go.
        let (one, none) = (&urls[..1], [].as_slice());
        assert!(feeds.is_due(one, HOUR));
        assert_eq!(who(), [false, false, true]);
        assert!(feeds.take(&urls, HashMap::from([of("b", "203.0.113.2")?]), ROOM).is_empty());
        assert!(feeds.is_due(one, HOUR), "nobody has fetched it alone");
        assert_eq!(who(), [false, false, true]);
        assert!(!feeds.is_due(none, HOUR) && lock(&feeds.state).had.is_empty());
        assert_eq!(
            (who(), feeds.bytes.load(Relaxed), feeds.left.each_ref().map(|n| n.load(Relaxed))),
            ([false; 3], 0, [1, 1, 0])
        );
        Ok(())
    }
}
