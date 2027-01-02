// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Answers that are kept for the next who asks.
//!
//! What is kept is what the backend said, and it is given in the backend's
//! place: whatever guards a route or changes its answers does so for these as
//! well, wherever the cache stands among them.

use std::rc::Rc;
use std::time::Duration;

use kinetio_http::{HeaderList, Request, StatusCode};

use super::draft::Draft;
use super::outlet::{Head, Outlet};
use crate::usecase::{Cache, CachedAnswer, Sink, Store, add};

/// What a request is kept under: nothing when its answer is for one client,
/// or for a part.
pub fn key(req: &Request<'_>, draft: &Draft<'_>) -> Option<String> {
    let is_plain = matches!(draft.method(), "GET" | "HEAD")
        && !req.headers().iter().any(|header| {
            ["authorization", "proxy-authorization", "cookie", "range", "upgrade"]
                .iter()
                .any(|n| n.eq_ignore_ascii_case(header.name))
        });
    let host = req.header("host").unwrap_or_default();
    // Neither has a line break in it.
    is_plain.then(|| [host, "\n", &draft.path.sent, "\n", draft.query().unwrap_or_default()].concat())
}

/// How long an answer may be kept; nothing when it may not. One that only
/// those get who have shown who they are has to say that it is for everybody.
fn life(headers: &HeaderList, most: Duration, is_guarded: bool) -> Option<Duration> {
    let all = |name: &'static str| headers.iter().filter(move |(of, _)| of.eq_ignore_ascii_case(name)).map(|(_, value)| value);
    let (mut shared, mut own, mut is_public) = (None, None, false);
    for directive in all("cache-control").flat_map(|value| value.split(',')) {
        let (name, value) = directive.trim().split_once('=').unwrap_or((directive.trim(), ""));
        let seconds = || value.trim_matches('"').parse().ok().or(Some(0));
        match name.to_ascii_lowercase().as_str() {
            "no-store" | "no-cache" | "private" => return None,
            "s-maxage" => (shared, is_public) = (seconds(), true),
            "max-age" => own = seconds(),
            "public" => is_public = true,
            _ => {}
        }
    }
    // The backend is asked for one that is not compressed.
    let varies = all("vary")
        .flat_map(|v| v.split(','))
        .any(|by| !by.trim().is_empty() && !by.trim().eq_ignore_ascii_case("accept-encoding"));
    let is_one_clients = ["set-cookie", "content-encoding", "content-range"].iter().any(|name| all(name).next().is_some());
    let life = shared.or(own).map_or(most, |seconds| most.min(Duration::from_secs(seconds)));
    (!varies && !is_one_clients && (is_public || !is_guarded) && !life.is_zero()).then_some(life)
}

/// Keeps an answer that goes by.
pub struct Keeper<'a> {
    cache: &'a Cache,
    store: &'a Rc<Store>,
    key: String,
    is_guarded: bool,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    life: Duration,
    length: Option<u64>,
}

impl<'a> Keeper<'a> {
    /// Keeps it in `cache`. The route may be one that is guarded.
    pub fn new((cache, store): (&'a Cache, &'a Rc<Store>), key: String, is_guarded: bool) -> Self {
        Self { cache, store, key, is_guarded, headers: Vec::new(), body: Vec::new(), life: Duration::ZERO, length: None }
    }

    /// The answer begins. It may be one that is not kept.
    pub fn begin(mut self, head: &Head) -> Option<Self> {
        let is_small = head.length.is_none_or(|length| length <= self.cache.largest);
        self.life =
            life(&head.headers, self.cache.life, self.is_guarded).filter(|_| is_small && head.status == StatusCode::OK)?;
        self.headers = head.headers.iter().map(|(name, value)| (name.to_owned(), value.to_owned())).collect();
        self.length = head.length;
        Some(self)
    }

    /// More of it.
    pub fn piece(&mut self, piece: &[u8]) {
        // One that turns out too large is forgotten at the end.
        if self.body.len() as u64 <= self.cache.largest {
            self.body.extend_from_slice(piece);
        }
    }

    /// That was all. What has something after its body is not kept.
    pub fn finish(self, has_trailers: bool) {
        let length = self.body.len() as u64;
        if !has_trailers && length <= self.cache.largest && self.length.is_none_or(|all| all == length) {
            match &self.cache.shared {
                Some(name) => self.store.keep(name, &self.key, (&self.headers, &self.body), self.life),
                None => self.cache.put(&self.key, self.headers, self.body, self.life),
            }
        }
    }
}

/// Gives an answer that was kept.
pub async fn give(stored: &CachedAnswer, mut outlet: Outlet<'_>, is_head: bool) {
    let mut headers = HeaderList::new();
    stored.headers.iter().for_each(|(name, value)| add(&mut headers, name, value));
    let _ = headers.insert_fmt("Age", format_args!("{}", stored.since.elapsed().as_secs()));
    outlet.begin(StatusCode::OK, headers, Some(stored.body.len() as u64));
    if is_head || stored.body.is_empty() || outlet.write(&mut stored.body.clone()).await.is_ok() {
        outlet.finish(None).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_is_kept_as_long_as_its_backend_lets_it() {
        let most = Duration::from_secs(60);
        for (headers, open, guarded) in [
            (&[][..], Some(60), None),
            (&[("Cache-Control", "max-age=5")], Some(5), None),
            (&[("Cache-Control", "public, max-age=500")], Some(60), Some(60)),
            (&[("cache-control", "max-age=500"), ("Cache-Control", "S-Maxage=\"7\"")], Some(7), Some(7)),
            (&[("Cache-Control", "max-age=0")], None, None),
            (&[("Cache-Control", "max-age=soon")], None, None),
            (&[("Cache-Control", "public, Private")], None, None),
            (&[("Set-Cookie", "a=1")], None, None),
            (&[("Vary", "accept-encoding, Origin")], None, None),
            (&[("Vary", "Accept-Encoding"), ("Cache-Control", "public")], Some(60), Some(60)),
        ] {
            let mut list = HeaderList::new();
            headers.iter().for_each(|(name, value)| add(&mut list, name, value));
            let found = [false, true].map(|is_guarded| life(&list, most, is_guarded).map(|life| life.as_secs()));
            assert_eq!(found, [open, guarded], "{headers:?}");
        }
    }
}
