// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a browser is given to show again: a question it has to work on, and
//! a pass once it has. Nothing of it is remembered here. Each says itself when
//! it was made, and is good for the browser and the address it was made for.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac;
use data_encoding::HEXLOWER;

use super::Who;

/// How long a question may be worked on.
pub const QUESTION: Duration = Duration::from_secs(5 * 60);
/// How far the clocks of two gateways may be apart.
const SKEW: u64 = 5_000;

/// What is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stamp {
    /// Something to work on.
    Question,
    /// Leave to come in.
    Pass,
}

/// Makes them, and knows its own.
#[derive(Debug)]
pub struct Seal {
    key: hmac::Key,
    /// The cookie a pass is in. Those of two routes of one host do not
    /// overwrite each other, unless they are good for both.
    pub cookie: String,
}

/// A tag of several texts that no others have.
fn tag(key: &hmac::Key, of: &[&[u8]]) -> hmac::Tag {
    let mut context = hmac::Context::with_key(key);
    for text in of {
        context.update(&(text.len() as u64).to_be_bytes());
        context.update(text);
    }
    context.sign()
}

fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
}

/// How many bits of a text's hash are zero before the first that is not.
fn zeros(hash: &[u8]) -> u32 {
    let first = hash.iter().position(|byte| *byte != 0).unwrap_or(hash.len());
    u32::try_from(first * 8).unwrap_or(0) + hash.get(first).map_or(0, |byte| byte.leading_zeros())
}

impl Seal {
    /// One for what is `of` these, with a secret of the operator's or of this
    /// process. Its cookies are called after `name`.
    pub fn new(secret: &[u8], of: &[&str], name: &str) -> Self {
        let of: Vec<&[u8]> = of.iter().map(|text| text.as_bytes()).collect();
        let root = hmac::Key::new(hmac::HMAC_SHA256, secret);
        let key = hmac::Key::new(hmac::HMAC_SHA256, tag(&root, &[&[&b"gateon-seal"[..]][..], &of].concat()).as_ref());
        let own = HEXLOWER.encode(tag(&key, &[b"cookie"]).as_ref().get(..6).unwrap_or_default());
        Self { key, cookie: format!("{name}_{own}") }
    }

    fn stamp_at(&self, what: Stamp, agent: &str, client: Who, at: u64) -> String {
        let at = at.to_string();
        format!("{at}.{}", HEXLOWER.encode(self.tag(what, &at, agent, client).as_ref()))
    }

    fn tag(&self, what: Stamp, at: &str, agent: &str, client: Who) -> hmac::Tag {
        let what: &[u8] = if what == Stamp::Pass { b"pass" } else { b"question" };
        tag(&self.key, &[what, at.as_bytes(), agent.as_bytes(), &client.0.to_be_bytes()])
    }

    /// Makes one.
    pub fn stamp(&self, what: Stamp, agent: &str, client: Who) -> String {
        self.stamp_at(what, agent, client, now())
    }

    fn age_at(&self, what: Stamp, shown: &str, (agent, client): (&str, Who), now: u64) -> Option<Duration> {
        let (at, tag) = shown.split_once('.')?;
        let tag = HEXLOWER.decode(tag.as_bytes()).ok()?;
        let ours = self.tag(what, at, agent, client);
        aws_lc_rs::constant_time::verify_slices_are_equal(ours.as_ref(), &tag).ok()?;
        let at: u64 = at.parse().ok()?;
        (at <= now.saturating_add(SKEW)).then(|| Duration::from_millis(now.saturating_sub(at)))
    }

    /// How old one is, if it is one of these and was made for this browser.
    pub fn age(&self, what: Stamp, shown: &str, agent: &str, client: Who) -> Option<Duration> {
        self.age_at(what, shown, (agent, client), now())
    }
}

/// Whether a text's hash begins with so many bits of zero, which takes work
/// to come by, and the hash as it is written.
pub fn is_worked(text: &str, bits: u32) -> (bool, String) {
    let hash = digest(&SHA256, text.as_bytes());
    (zeros(hash.as_ref()) >= bits, HEXLOWER.encode(hash.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stamp_is_good_for_who_it_was_made_for() {
        let seal = Seal::new(b"secret", &["a", "b"], "x");
        let (one, two) = (Who::address([192, 0, 2, 1].into()), Who::address([192, 0, 2, 2].into()));
        let pass = seal.stamp_at(Stamp::Pass, "me", one, 10_000);
        let age = |seal: &Seal, what, shown: &str, who, now| seal.age_at(what, shown, who, now);
        assert_eq!(age(&seal, Stamp::Pass, &pass, ("me", one), 12_000), Some(Duration::from_secs(2)));
        assert_eq!(age(&seal, Stamp::Pass, &pass, ("me", one), 5_000), Some(Duration::ZERO));
        assert_eq!(age(&seal, Stamp::Pass, &pass, ("me", one), 4_999), None, "it is not made yet");
        for (what, shown, who) in [
            (Stamp::Question, pass.clone(), ("me", one)),
            (Stamp::Pass, pass.clone(), ("you", one)),
            (Stamp::Pass, pass.clone(), ("me", two)),
            (Stamp::Pass, pass.replacen("10000", "11000", 1), ("me", one)),
            (Stamp::Pass, pass.to_uppercase(), ("me", one)),
            (Stamp::Pass, String::new(), ("me", one)),
        ] {
            assert_eq!(age(&seal, what, &shown, who, 12_000), None, "{shown}");
        }
        for other in [Seal::new(b"secret", &["ab"], "x"), Seal::new(b"other", &["a", "b"], "x")] {
            assert_eq!(age(&other, Stamp::Pass, &pass, ("me", one), 12_000), None);
            assert_ne!(other.cookie, seal.cookie);
        }
    }

    #[test]
    fn work_is_counted_in_bits() {
        assert_eq!((zeros(&[0, 0x1f, 0]), zeros(&[0x80]), zeros(&[0, 0])), (11, 0, 16));
        let (_, hash) = is_worked("abc", 1);
        assert_eq!(hash, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert!(!is_worked("abc", 1).0 && is_worked("abc", 0).0);
    }
}
