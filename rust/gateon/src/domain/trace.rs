// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The record of a request, as it is asked for and as it is kept.

use beerus::Result;
use gateon_proto::v1;

use super::audit;
use super::fail::invalid;

/// 400 days: the longest period one question may be about.
const LONGEST: i64 = 400 * 24 * 3600 * 1_000_000;
/// 2200-01-01, after which a time in nanoseconds soon has no room.
const LATEST: i64 = 7_258_118_400_000_000;
const LONGEST_FILTER: usize = 256;
const LONGEST_NODE: usize = 63;

/// What is wrong with a time.
fn time(name: &str, text: &str) -> Result<i64> {
    audit::read(text).ok_or_else(|| invalid(format!("{name} must be an RFC 3339 time")))
}

/// A time that may be left out.
///
/// # Errors
/// [`Code::INVALID`](beerus::Code::INVALID) when it is none.
pub fn bound(name: &str, text: &str) -> Result<Option<i64>> {
    (!text.is_empty()).then(|| time(name, text)).transpose()
}

/// Whether one trace can be looked for.
///
/// # Errors
/// [`Code::INVALID`](beerus::Code::INVALID).
pub fn check_one(asked: &v1::GetTraceRequest) -> Result<()> {
    if asked.id.is_empty() || asked.timestamp.is_empty() {
        return Err(invalid("both the id and the timestamp of the trace are required"));
    }
    time("timestamp", &asked.timestamp).map(drop)
}

/// Whether a period can be looked through.
///
/// # Errors
/// [`Code::INVALID`](beerus::Code::INVALID).
pub fn check(asked: &v1::QueryTracesRequest) -> Result<()> {
    let (from, to) = (time("from", &asked.from)?, time("to", &asked.to)?);
    if from >= to {
        return Err(invalid("the period needs a start before its end"));
    }
    if from < 0 || to > LATEST {
        return Err(invalid("the period must fall between 1970 and 2200"));
    }
    if to - from > LONGEST {
        return Err(invalid("a period may span at most 400 days"));
    }
    if !["", "2xx", "3xx", "4xx", "5xx", "errors"].contains(&asked.status.as_str()) {
        return Err(invalid("status must be 2xx, 3xx, 4xx, 5xx or errors"));
    }
    if asked.method.len().max(asked.text.len()) > LONGEST_FILTER {
        return Err(invalid(format!("a filter may be at most {LONGEST_FILTER} bytes")));
    }
    Ok(())
}

fn is_node(name: &str) -> bool {
    let is_plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-');
    !name.is_empty() && name.len() <= LONGEST_NODE && !name.starts_with('.') && name.bytes().all(is_plain)
}

/// What a machine is called in the archive, where its name is a directory.
pub fn node(host: &str) -> String {
    let plain = host
        .to_ascii_lowercase()
        .bytes()
        .map(|b| if is_node(&char::from(b).to_string()) || b == b'.' { char::from(b) } else { '-' })
        .collect::<String>();
    let name: String = plain.trim_start_matches(['.', '-']).chars().take(LONGEST_NODE).collect();
    if name.is_empty() { "node".into() } else { name }
}

/// Whether this is the name of an archived hour, such as
/// `traces-2026-09-26T14Z.gw-1.ndjson.zst`. One that is leads nowhere else:
/// it has no separator, and does not begin with a dot.
pub fn is_archive(name: &str) -> bool {
    hour_of(name).is_some()
}

/// An hour, in microseconds.
pub const HOUR: i64 = 3_600_000_000;

/// The hour that a file of this name is for, as the time it begins, and the
/// node whose it is.
pub fn hour_of(name: &str) -> Option<(i64, &str)> {
    let inner = name.strip_prefix("traces-")?.strip_suffix(".ndjson.zst")?;
    let (hour, node) = inner.split_once("Z.").filter(|(_, node)| is_node(node))?;
    Some((audit::read(&format!("{hour}:00:00Z"))?, node))
}

/// The name of the file for the hour that begins then, and the directories
/// it is in in the archive.
pub fn file(hour: i64, node: &str) -> (String, String) {
    let time = audit::written(hour);
    let (day, clock) = time.split_once('T').unwrap_or_default();
    (
        format!("traces-{day}T{}Z.{node}.ndjson.zst", clock.get(..2).unwrap_or_default()),
        format!("{node}/{}", day.replace('-', "/")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn period(from: &str, to: &str) -> v1::QueryTracesRequest {
        v1::QueryTracesRequest { from: from.into(), to: to.into(), ..v1::QueryTracesRequest::default() }
    }

    #[test]
    fn a_period_has_a_beginning_and_an_end_that_are_not_too_far_apart() {
        let (day, next) = ("2026-09-26T00:00:00Z", "2026-09-27T00:00:00Z");
        assert!(check(&period(day, next)).is_ok());
        for (from, to) in [
            (next, day),
            (day, day),
            ("", day),
            (day, "tomorrow"),
            ("1969-01-01T00:00:00Z", "1970-01-02T00:00:00Z"),
            ("2199-12-01T00:00:00Z", "2200-01-02T00:00:00Z"),
            ("2025-01-01T00:00:00Z", "2026-09-26T00:00:00Z"),
        ] {
            assert!(check(&period(from, to)).is_err(), "{from} {to}");
        }
        assert!(check(&v1::QueryTracesRequest { status: "errors".into(), ..period(day, next) }).is_ok());
        assert!(check(&v1::QueryTracesRequest { status: "404".into(), ..period(day, next) }).is_err());
        assert!(check(&v1::QueryTracesRequest { text: "x".repeat(257), ..period(day, next) }).is_err());
    }

    #[test]
    fn only_the_name_of_an_archived_hour_is_one() {
        assert!(is_archive("traces-2026-09-26T14Z.gw-1.ndjson.zst"));
        for name in [
            "",
            "traces-2026-09-26T14Z.ndjson.zst",
            "traces-2026-09-26T24Z.gw.ndjson.zst",
            "traces-2026-13-26T14Z.gw.ndjson.zst",
            "traces-2026-09-26T14:30Z.gw.ndjson.zst",
            "traces-2026-09-26T14Z.../gateon.db.ndjson.zst",
            "traces-2026-09-26T14Z..hidden.ndjson.zst",
            "traces-2026-09-26T14Z.GW.ndjson.zst",
            "../traces-2026-09-26T14Z.gw.ndjson.zst",
            "traces-2026-09-26T14Z.gw.ndjson",
        ] {
            assert!(!is_archive(name), "{name}");
        }
    }

    #[test]
    fn an_hour_has_a_name_that_says_which_it_is() {
        let hour = 1_790_431_200_000_000;
        let (name, dir) = file(hour, "gw-1");
        assert_eq!((name.as_str(), dir.as_str()), ("traces-2026-09-26T14Z.gw-1.ndjson.zst", "gw-1/2026/09/26"));
        assert_eq!(hour_of(&name), Some((hour, "gw-1")));
    }

    #[test]
    fn a_machine_has_a_name_a_directory_can_have() {
        for (host, name) in [("GW 1.Example", "gw-1.example"), ("", "node"), ("..", "node"), ("é", "node"), ("-a", "a")] {
            assert_eq!(node(host), name, "{host}");
            assert!(is_node(&node(host)));
        }
        assert_eq!(node(&"a".repeat(100)).len(), LONGEST_NODE);
    }
}
