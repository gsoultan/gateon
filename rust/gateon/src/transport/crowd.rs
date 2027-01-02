// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The busiest paths, hosts, clients and countries, as the dashboard draws
//! them.

use std::net::IpAddr;

use kinetio_http::json::ToJson;

use crate::domain::ranked::Sums;

/// Seconds.
#[expect(clippy::cast_precision_loss, reason = "shown with three digits")]
fn seconds(micros: u64) -> f64 {
    micros as f64 / 1e6
}

/// How long one request took, in seconds.
fn average(sums: &Sums) -> f64 {
    seconds(sums.micros.checked_div(sums.requests).unwrap_or(0))
}

/// What came from a client since the start.
#[derive(ToJson)]
pub struct OfClient {
    ip: String,
    requests: u64,
    #[json(rename = "bytesIn")]
    taken: u64,
    #[json(rename = "bytesOut")]
    sent: u64,
}

impl From<&(IpAddr, Sums)> for OfClient {
    fn from((ip, sums): &(IpAddr, Sums)) -> Self {
        Self { ip: ip.to_string(), requests: sums.requests, taken: sums.taken, sent: sums.sent }
    }
}

/// What came from a country since the start.
#[derive(ToJson)]
pub struct OfCountry {
    country: String,
    #[json(rename = "countryName")]
    name: String,
    requests: u64,
    #[json(rename = "bytesIn")]
    taken: u64,
    #[json(rename = "bytesOut")]
    sent: u64,
}

impl From<&(String, String, Sums)> for OfCountry {
    fn from((country, name, sums): &(String, String, Sums)) -> Self {
        let (country, name) = (country.clone(), name.clone());
        Self { country, name, requests: sums.requests, taken: sums.taken, sent: sums.sent }
    }
}

/// What came for a host since the start.
#[derive(ToJson)]
pub struct OfHost {
    domain: String,
    requests: u64,
    #[json(rename = "bytesIn")]
    taken: u64,
    #[json(rename = "bytesOut")]
    sent: u64,
}

impl From<&(String, Sums)> for OfHost {
    fn from((host, sums): &(String, Sums)) -> Self {
        Self { domain: host.clone(), requests: sums.requests, taken: sums.taken, sent: sums.sent }
    }
}

/// What came for a host in the last 24 hours.
#[derive(ToJson)]
pub struct HostLately {
    domain: String,
    #[json(rename = "requestCount")]
    requests: u64,
    #[json(rename = "bytesTotal")]
    bytes: u64,
    #[json(rename = "latencySumSeconds")]
    took: f64,
    #[json(rename = "avgLatencySeconds")]
    average: f64,
}

impl From<&(String, Sums)> for HostLately {
    fn from((host, sums): &(String, Sums)) -> Self {
        let (took, average) = (seconds(sums.micros), average(sums));
        Self { domain: host.clone(), requests: sums.requests, bytes: sums.bytes(), took, average }
    }
}

/// What came for a path.
#[derive(ToJson)]
pub struct OfPath {
    host: String,
    path: String,
    #[json(rename = "requestCount")]
    requests: u64,
    #[json(rename = "bytesTotal")]
    bytes: u64,
    #[json(rename = "latencySumSeconds")]
    took: f64,
    #[json(rename = "avgLatencySeconds")]
    average: f64,
}

impl From<&((String, String), Sums)> for OfPath {
    fn from(((host, path), sums): &((String, String), Sums)) -> Self {
        let (took, average) = (seconds(sums.micros), average(sums));
        Self { host: host.clone(), path: path.clone(), requests: sums.requests, bytes: sums.bytes(), took, average }
    }
}
