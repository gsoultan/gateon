// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The crawlers of AI vendors: who says to be one, whether it is, and a
//! place for those that are not.

use std::fmt::Write as _;
use std::net::IpAddr;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac;
use kinetio_http::json::{Value, from_slice};

use super::network::Network;
use super::settings::AI_AGENTS;

/// The crawler a client says to be.
pub fn claimed(agent: &str) -> Option<&'static str> {
    AI_AGENTS.iter().copied().find(|name| agent.contains(name))
}

/// The addresses a vendor says its crawlers have, in order and apart from
/// each other.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ranges(Vec<(u128, u128)>);

/// What a vendor publishes that no crawler needs: a /16, or a /32 of version
/// 6. Who got hold of the list would let everybody in with more.
fn is_too_wide(network: &Network) -> bool {
    let (open, is_v4) = network.open_bits();
    open > if is_v4 { 16 } else { 96 }
}

impl Ranges {
    /// Reads a list: JSON as the vendors publish it, or a line for each. At
    /// most so many are taken.
    ///
    /// # Errors
    /// Why it is none.
    pub fn read(text: &[u8], most: usize) -> Result<Self, String> {
        let text = std::str::from_utf8(text).map_err(|_| "it is no text")?.trim();
        let mut found = Vec::new();
        if text.starts_with('{') {
            let all: Value = from_slice(text.as_bytes()).map_err(|_| "it is no JSON")?;
            let all = all.get("prefixes").and_then(Value::as_array).ok_or("it has no prefixes")?;
            for one in all {
                let of = |name| one.get(name).and_then(Value::as_str);
                found.extend(of("ipv4Prefix").or_else(|| of("ipv6Prefix")).and_then(Network::parse));
            }
        } else {
            found.extend(text.lines().filter_map(|line| Network::parse(line.split('#').next()?)));
        }
        found.retain(|network| !is_too_wide(network));
        if found.is_empty() {
            return Err("it names no addresses".into());
        }
        if found.len() > most {
            return Err(format!("it has {} networks, and there is room for {most}", found.len()));
        }
        Ok(Self(found.iter().map(Network::span).collect()).in_order())
    }

    fn in_order(mut self) -> Self {
        self.0.sort_unstable();
        self.0.dedup_by(|next, last| {
            let is_within = next.0 <= last.1;
            if is_within {
                last.1 = last.1.max(next.1);
            }
            is_within
        });
        self
    }

    /// These and those of another list.
    #[must_use]
    pub fn and(mut self, other: &Self) -> Self {
        self.0.extend_from_slice(&other.0);
        self.in_order()
    }

    /// How many there are.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether an address is one of them.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip.to_canonical() {
            IpAddr::V4(ip) => ip.to_ipv6_mapped().to_bits(),
            IpAddr::V6(ip) => ip.to_bits(),
        };
        let after = self.0.partition_point(|(first, _)| *first <= ip);
        after.checked_sub(1).and_then(|i| self.0.get(i)).is_some_and(|(_, last)| ip <= *last)
    }
}

const WORDS: [&str; 51] = [
    "archive",
    "summary",
    "context",
    "method",
    "result",
    "process",
    "record",
    "review",
    "structure",
    "practice",
    "measure",
    "detail",
    "outline",
    "section",
    "pattern",
    "approach",
    "sequence",
    "reference",
    "overview",
    "example",
    "general",
    "standard",
    "related",
    "further",
    "several",
    "common",
    "earlier",
    "later",
    "simple",
    "complete",
    "regular",
    "typical",
    "describes",
    "follows",
    "includes",
    "considers",
    "compares",
    "presents",
    "covers",
    "notes",
    "the",
    "a",
    "each",
    "this",
    "that",
    "of",
    "in",
    "with",
    "for",
    "and",
    "on",
];

/// Numbers that only the secret and the path say beforehand.
struct Numbers {
    seed: Vec<u8>,
    count: u64,
    rest: Vec<u8>,
}

impl Numbers {
    fn next(&mut self) -> u64 {
        if self.rest.len() < 8 {
            self.count += 1;
            let block = [&self.seed[..], &self.count.to_be_bytes()].concat();
            self.rest.extend_from_slice(digest(&SHA256, &block).as_ref());
        }
        let eight = self.rest.drain(..8);
        eight.fold(0, |all, byte| all << 8 | u64::from(byte))
    }

    fn words(&mut self, page: &mut String, count: usize) {
        for i in 0..count {
            let word = usize::try_from(self.next() % WORDS.len() as u64).ok().and_then(|i| WORDS.get(i));
            page.push_str(if i > 0 { " " } else { "" });
            page.push_str(word.copied().unwrap_or_default());
        }
    }
}

/// A page with nothing in it but links to more of them. The same path always
/// has the same one, so nothing tells it from a page that is kept.
pub fn maze(key: &hmac::Key, path: &str) -> String {
    let mut numbers = Numbers { seed: hmac::sign(key, path.as_bytes()).as_ref().to_vec(), count: 0, rest: Vec::new() };
    let mut page = String::with_capacity(4096);
    page.push_str("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    page.push_str("<meta name=\"robots\" content=\"noindex, nofollow, noarchive\"><title>");
    numbers.words(&mut page, 4);
    page.push_str("</title></head><body><main><h1>");
    numbers.words(&mut page, 4);
    page.push_str("</h1>\n");
    for _ in 0..3 {
        page.push_str("<p>");
        for _ in 0..4 {
            numbers.words(&mut page, 12);
            page.push_str(". ");
        }
        page.push_str("</p>\n");
    }
    page.push_str("<ul>\n");
    for _ in 0..6 {
        let _ = write!(page, "<li><a rel=\"nofollow\" href=\"/notes/{:016x}\">", numbers.next());
        numbers.words(&mut page, 3);
        page.push_str("</a></li>\n");
    }
    page.push_str("</ul></main></body></html>\n");
    page
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has(ranges: &Ranges, ip: &str) -> bool {
        ip.parse().is_ok_and(|ip| ranges.contains(ip))
    }

    #[test]
    fn a_list_is_read_as_vendors_write_it() -> Result<(), String> {
        let json = br#"{"prefixes":[{"ipv4Prefix":"192.0.2.0/28"},{"ipv6Prefix":"2001:db8::/48"},{"ipv4Prefix":"0.0.0.0/0"}]}"#;
        let lines = b"192.0.2.0/28 # ours\n\nnonsense\n2001:db8::/48\n10.0.0.0/8\n";
        for text in [&json[..], lines] {
            let ranges = Ranges::read(text, 2)?;
            assert!(has(&ranges, "192.0.2.15") && has(&ranges, "::ffff:192.0.2.1") && has(&ranges, "2001:db8::9"));
            assert!(!has(&ranges, "192.0.2.16") && !has(&ranges, "192.0.1.255") && !has(&ranges, "10.0.0.1"));
        }
        for text in [&b""[..], b"{}", b"{\"prefixes\":[]}", b"{", b"\xff", b"0.0.0.0/0"] {
            assert!(Ranges::read(text, 9).is_err());
        }
        assert!(Ranges::read(b"192.0.2.1\n192.0.2.3", 1).is_err());
        Ok(())
    }

    #[test]
    fn ranges_that_overlap_are_one() -> Result<(), String> {
        let (one, two) = (Ranges::read(b"10.1.0.0/16\n10.1.2.0/24", 9)?, Ranges::read(b"10.1.255.0/24\n10.3.0.0/16", 9)?);
        let both = one.and(&two);
        assert_eq!(both.len(), 2);
        assert!(has(&both, "10.1.255.255") && has(&both, "10.3.0.0") && !has(&both, "10.2.0.0"));
        Ok(())
    }

    #[test]
    fn a_page_of_the_maze_stays_as_it_is_and_leads_on() {
        let page = |key: &[u8], path| maze(&hmac::Key::new(hmac::HMAC_SHA256, key), path);
        assert_eq!(page(b"a", "/x"), page(b"a", "/x"));
        assert!(page(b"a", "/x") != page(b"b", "/x") && page(b"a", "/x") != page(b"a", "/y"));
        assert_eq!(page(b"a", "/x").matches("href=\"/notes/").count(), 6);
        assert_eq!(claimed("Mozilla/5.0 (compatible; GPTBot/1.1)"), Some("GPTBot"));
        assert_eq!(claimed("Mozilla/5.0"), None);
    }
}
