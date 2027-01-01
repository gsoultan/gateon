// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Limits on what a client may send and a backend has to take.

use std::time::Duration;

use beerus::Result;

use super::super::fail::invalid;
use super::Needs;
use super::fields::Fields;

const REDIS: &str = "storage";

/// Whose requests are counted together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counted {
    /// Those of an address.
    Address,
    /// Those of a tenant, who is known once signed in.
    Tenant,
    /// Those with the same shape of headers.
    Headers,
    /// Those with the same shape of everything the client sends.
    Fingerprint,
}

/// `ratelimit`.
#[derive(Clone, Debug)]
pub struct Rate {
    /// Requests in a minute.
    pub per_minute: u32,
    /// How many of them at once.
    pub burst: u32,
    /// Whose.
    pub of: Counted,
    /// Whether every node of the gateway counts in one place.
    pub is_shared: bool,
}

pub fn rate(f: &Fields<'_>, needs: &mut Needs) -> Result<Rate> {
    let words = [
        ("ip", Counted::Address),
        ("tenant", Counted::Tenant),
        ("ja4h", Counted::Headers),
        ("fingerprint", Counted::Fingerprint),
    ];
    let of = f.one_of("strategy", &words)?.unwrap_or(Counted::Address);
    needs.cloudflare(f)?;
    // The presets say so; that there is no other way is not kept quiet.
    if !f.flag("per_ip", true)? {
        return Err(invalid("per_ip: requests are always counted for each client; choose how by strategy"));
    }
    Ok(Rate {
        per_minute: f.number("requests_per_minute", 1..=100_000_000)?.unwrap_or(60),
        burst: f.number("burst", 1..=100_000_000)?.unwrap_or(5),
        // An older spelling of the strategy.
        of: if f.flag("per_tenant", false)? { Counted::Tenant } else { of },
        is_shared: shared(f, needs, &["local", "memory"])?,
    })
}

fn shared(f: &Fields<'_>, needs: &mut Needs, local: &[&'static str]) -> Result<bool> {
    let mut words: Vec<(&str, bool)> = local.iter().map(|word| (*word, false)).collect();
    words.push(("redis", true));
    let is_shared = f.one_of(REDIS, &words)?.unwrap_or(false);
    if is_shared {
        needs.redis = Some(REDIS);
    }
    Ok(is_shared)
}

/// `inflightreq`.
#[derive(Clone, Debug)]
pub struct InFlight {
    /// How many requests may be open at once.
    pub most: u32,
    /// Of one client, or in all.
    pub is_per_client: bool,
}

pub fn in_flight(f: &Fields<'_>) -> Result<InFlight> {
    let most = f.number("amount", 1..=10_000_000)?.ok_or_else(|| invalid("amount: how many requests may be open at once"))?;
    Ok(InFlight { most, is_per_client: f.flag("per_ip", true)? })
}

/// `buffering`: the largest body, in bytes.
pub fn body(f: &Fields<'_>) -> Result<u64> {
    let name = "max_request_body_bytes";
    f.number(name, 1..)?.ok_or_else(|| invalid(format!("{name}: the largest body a request may have")))
}

/// `circuit_breaker`.
#[derive(Clone, Debug)]
pub struct Breaker {
    /// The share of requests that may fail, above 0 and up to 1.
    pub threshold: f64,
    /// How many requests it takes to judge.
    pub least: u32,
    /// How long failures count.
    pub window: Duration,
    /// How long the backend is left alone.
    pub rest: Duration,
}

pub fn breaker(f: &Fields<'_>) -> Result<Breaker> {
    let threshold = f.number("error_threshold", 0.0..=1.0)?.unwrap_or(0.5);
    if threshold <= 0.0 {
        return Err(f.refuse("error_threshold", "would leave a backend alone that never failed; it is above 0 and at most 1"));
    }
    Ok(Breaker {
        threshold,
        least: f.number("min_requests", 1..)?.unwrap_or(20),
        window: f.time("window_size")?.unwrap_or(Duration::from_secs(10)),
        rest: f.time("sleep_window")?.unwrap_or(Duration::from_secs(30)),
    })
}

/// `cache`.
#[derive(Clone, Debug)]
pub struct Cache {
    /// How long an answer is given again.
    pub life: Duration,
    /// How many are kept.
    pub entries: u32,
    /// The largest that is, in bytes.
    pub largest: u64,
    /// Whether every node of the gateway has the same.
    pub is_shared: bool,
}

pub fn cache(f: &Fields<'_>, needs: &mut Needs) -> Result<Cache> {
    Ok(Cache {
        life: Duration::from_secs(f.number("ttl_seconds", 1..=31_536_000)?.unwrap_or(60)),
        entries: f.number("max_entries", 1..=10_000_000)?.unwrap_or(1024),
        largest: f.number("max_body_kb", 1..=1_048_576_u64)?.unwrap_or(256) * 1024,
        is_shared: shared(f, needs, &["memory", "local"])?,
    })
}

/// How an answer is compressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coding {
    /// As the client prefers.
    Any,
    /// gzip only.
    Gzip,
    /// Brotli only.
    Brotli,
}

/// `compress`.
#[derive(Clone, Debug)]
pub struct Compress {
    /// With what.
    pub coding: Coding,
    /// The smallest answer worth it, in bytes.
    pub least: usize,
    /// The largest held back for it, in bytes.
    pub most: usize,
    /// Only these types, when there are any.
    pub only: Vec<String>,
    /// Never these.
    pub never: Vec<String>,
}

pub fn compress(f: &Fields<'_>) -> Result<Compress> {
    let words = [("auto", Coding::Any), ("gzip", Coding::Gzip), ("br", Coding::Brotli), ("brotli", Coding::Brotli)];
    let types = |name: &str| f.list(name).iter().map(|t| t.to_ascii_lowercase()).collect();
    Ok(Compress {
        coding: f.one_of("algorithm", &words)?.unwrap_or(Coding::Any),
        least: f.number("min_response_body_bytes", 1..)?.unwrap_or(1024),
        most: f.number("max_buffer_bytes", 1..=1 << 30)?.unwrap_or(10 << 20),
        only: types("included_content_types"),
        never: types("excluded_content_types"),
    })
}

/// `retry`: how often a request is sent at most.
pub fn retry(f: &Fields<'_>) -> Result<u32> {
    // Sent once, nothing is retried.
    f.number("attempts", 2..=100)?.ok_or_else(|| invalid("attempts: how often to send a request at most, from 2"))
}
