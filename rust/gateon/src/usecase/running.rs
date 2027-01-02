// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Asking a gateway that runs, for who sits at a terminal.

use std::time::Duration;

use beerus::{Code, Error, Result};
use kinetio_http::Method;
use kinetio_http::json::{Value, from_slice};

use crate::data::remote::{Ask, ask};

/// The largest sample of requests, and the largest list of routes.
const MOST: (usize, usize) = (64 * 1024 * 1024, 16 * 1024 * 1024);

/// A gateway, and what one is known to it by.
#[derive(Clone)]
pub struct Running {
    /// Where its management API is.
    pub url: String,
    /// A token of a session or of the API; empty for none.
    pub token: String,
}

/// The traffic of a route.
#[derive(Clone, Debug, PartialEq)]
pub struct Traffic {
    /// Which route.
    pub route: String,
    /// Its requests.
    pub requests: u64,
    /// Those that failed.
    pub errors: u64,
    /// How long they took, in milliseconds.
    pub millis: f64,
    /// Those that are not over.
    pub open: u64,
}

fn failed(why: impl Into<String>) -> Error {
    Error::new(Code::UNAVAILABLE, why)
}

/// What the targets of each route have done, together, the busiest first.
fn summed(body: &[u8]) -> Result<Vec<Traffic>> {
    let Ok(Value::Object(routes)) = from_slice(body) else {
        return Err(failed("what answers is not the management API of a gateway"));
    };
    let mut summed: Vec<Traffic> = Vec::new();
    for (route, targets) in &routes {
        let of = |name: &'static str| {
            let each = targets.as_array().into_iter().flatten().map(move |target| target.get(name));
            each.map(|number| number.and_then(Value::as_number).and_then(|n| n.as_u64()).unwrap_or(0))
        };
        let requests: u64 = of("requestCount").sum();
        let micros: f64 = of("avgLatencyUs").zip(of("requestCount")).map(|(each, count)| each as f64 * count as f64).sum();
        summed.push(Traffic {
            route: route.to_string(),
            requests,
            errors: of("errorCount").sum(),
            millis: if requests == 0 { 0.0 } else { micros / requests as f64 / 1_000.0 },
            open: of("activeConn").sum(),
        });
    }
    summed.sort_by(|a, b| b.requests.cmp(&a.requests).then_with(|| a.route.cmp(&b.route)));
    Ok(summed)
}

impl Running {
    async fn get(&self, path: &str, most: usize, patience: Duration) -> Result<Vec<u8>> {
        let bearer = format!("Bearer {}", self.token);
        let headers = [("authorization", bearer.as_str())];
        let headers = if self.token.is_empty() { &[][..] } else { &headers };
        let url = format!("{}{path}", self.url.trim_end_matches('/'));
        let answer = ask(Ask { url: &url, headers, method: Method::Get, body: None, most, patience }).await?;
        match answer.status {
            200 => Ok(answer.body),
            401 => Err(Error::new(
                Code::UNAUTHORIZED,
                "the gateway wants to know who asks: give --token, or set GATEON_TOKEN, to an API token",
            )),
            403 => Err(Error::new(Code::FORBIDDEN, "this account may not see that, or not from here")),
            status => Err(failed(format!("the gateway answered with status {status}"))),
        }
    }

    /// The requests its firewall has kept to be tuned with, one on a line.
    ///
    /// # Errors
    /// When they cannot be had, and when there are none: nothing can be tuned
    /// with an empty file.
    pub async fn sample(&self) -> Result<Vec<u8>> {
        let sample = self.get("/v1/waf/corpus", MOST.0, Duration::from_secs(60)).await?;
        if sample.is_empty() {
            return Err(Error::new(
                Code::NOT_FOUND,
                "the gateway has kept no requests: set a sample rate on a route's firewall (or \
                 GATEON_WAF_CORPUS_SAMPLE_RATE), let it take traffic, and ask again",
            ));
        }
        Ok(sample)
    }

    /// The traffic of its routes, the busiest first.
    ///
    /// # Errors
    /// When it cannot be had.
    pub async fn traffic(&self) -> Result<Vec<Traffic>> {
        summed(&self.get("/v1/routes/stats", MOST.1, Duration::from_secs(5)).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_route_has_what_its_targets_have_together() -> Result<()> {
        let body = br#"{"a":[],"quiet":[{"requestCount":1,"avgLatencyUs":500}],"busy":[
            {"requestCount":30,"errorCount":2,"avgLatencyUs":1000,"activeConn":1},
            {"requestCount":10,"errorCount":1,"avgLatencyUs":5000,"activeConn":2}]}"#;
        let of = |route: &str, requests, errors, millis, open| Traffic { route: route.into(), requests, errors, millis, open };
        assert_eq!(summed(body)?, [of("busy", 40, 3, 2.0, 3), of("quiet", 1, 0, 0.5, 0), of("a", 0, 0, 0.0, 0)]);
        assert!(summed(b"<html>").is_err() && summed(b"[]").is_err());
        Ok(())
    }
}
