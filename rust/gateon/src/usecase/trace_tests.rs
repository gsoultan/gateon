// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is kept of requests, for how long, and how it is found again.

use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use beerus::{Code, Result};
use gateon_proto::v1;

use super::Control;
use super::object_tests::started_in;
use super::settings_tests::note;
use crate::config::Env;
use crate::domain::audit::{now, written};
use crate::domain::jot::Notes;
use crate::domain::trace::HOUR;
use crate::domain::traced::{Delays, Traced};
use crate::scratch;

const SECOND: i64 = 1_000_000;

fn opened(dir: &scratch::Dir, change: impl FnOnce(&mut Env)) -> Result<Arc<Control>> {
    started_in(dir, |env| {
        env.traces.node = Some("gw-1".to_owned());
        change(env);
    })
}

/// Writes down a request that came then.
pub(super) fn trace(control: &Control, at: i64, id: &str, status: u16, path: &str) -> Result<()> {
    let mut notes = Notes::again(control.hear_traces(Vec::new(), 0));
    let traced = Traced {
        at,
        took: 1500,
        delays: Delays::default(),
        status,
        reputation: 100.0,
        id: &id,
        client: &"192.0.2.1",
        service: ["shop", "web"],
        method: if status == 201 { "POST" } else { "GET" },
        path,
        host: "a.example",
        target: path,
        agent: "",
        referer: "",
        print: "",
        bodies: None,
    };
    traced.note(&mut notes, [("Accept", b"*/*".as_slice())].into_iter(), &[]);
    control.hear_traces(notes.take(), 1);
    control.tend_traces()
}

fn hour(ago: i64) -> i64 {
    let now = now();
    now - now.rem_euclid(HOUR) - ago * HOUR
}

fn ids(traces: &[v1::Trace]) -> Vec<&str> {
    traces.iter().map(|trace| trace.id.as_str()).collect()
}

fn period(from: i64, to: i64) -> v1::QueryTracesRequest {
    v1::QueryTracesRequest { from: written(from), to: written(to), ..<_>::default() }
}

/// Goes through a period in such steps.
fn walk(control: &Control, asked: &v1::QueryTracesRequest) -> Result<Vec<String>> {
    let (mut all, mut asked) = (Vec::new(), asked.clone());
    for _ in 0..20 {
        let found = control.traces_of(&asked)?;
        assert!(!found.partial && found.traces.len() <= usize::try_from(asked.limit).unwrap_or(0));
        all.extend(found.traces.into_iter().map(|trace| trace.id));
        if found.next_cursor.is_empty() {
            return Ok(all);
        }
        asked.cursor = found.next_cursor;
    }
    Ok(Vec::new())
}

#[test]
fn a_period_is_gone_through_in_steps_from_either_end() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = opened(&dir, |_| ())?;
    let at = hour(2);
    // Two at once, and some in another hour.
    for (n, id) in ["a", "b", "c", "d", "e"].into_iter().enumerate() {
        let n = i64::try_from(n).unwrap_or(0);
        trace(&control, at + HOUR * (n / 3) + SECOND * ((n % 3) / 2), id, 200, "/x")?;
    }
    let steps = |limit, oldest_first| v1::QueryTracesRequest { limit, oldest_first, ..period(at, at + 2 * HOUR) };
    for limit in 1..6 {
        assert_eq!(walk(&control, &steps(limit, true))?, ["a", "b", "c", "d", "e"], "{limit}");
        assert_eq!(walk(&control, &steps(limit, false))?, ["e", "d", "c", "b", "a"], "{limit}");
    }
    assert_eq!(ids(&control.traces_of(&period(at, at + SECOND))?.traces), ["b", "a"], "the end is not in it");
    Ok(())
}

#[test]
fn what_is_looked_for_is_found_and_nothing_else() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = opened(&dir, |_| ())?;
    let at = hour(1);
    for (id, status, path) in [("a", 200, "/Cart"), ("b", 404, "/x"), ("c", 503, "/y"), ("d", 201, "/cart/1")] {
        trace(&control, at, id, status, path)?;
    }
    let found = |change: fn(&mut v1::QueryTracesRequest)| {
        let mut asked = period(at, at + HOUR);
        asked.oldest_first = true;
        change(&mut asked);
        control.traces_of(&asked).map(|found| ids(&found.traces).join(" "))
    };
    assert_eq!(found(|asked| asked.status = "errors".into())?, "b c");
    assert_eq!(found(|asked| asked.status = "2xx".into())?, "a d");
    assert_eq!(found(|asked| asked.method = "post".into())?, "d");
    assert_eq!(found(|asked| asked.text = "CART".into())?, "a d");
    assert_eq!(found(|asked| asked.text = "192.0.2".into())?, "a b c d");
    assert_eq!(found(|asked| (asked.text, asked.status) = ("cart".into(), "5xx".into()))?, "");
    Ok(())
}

#[test]
fn a_list_is_brief_and_one_trace_is_whole() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = opened(&dir, |_| ())?;
    trace(&control, hour(1), "a", 200, "/x")?;
    trace(&control, hour(0), "b", 200, "/x")?;
    let listed = |limit, summary| control.last_traces(&v1::ListTracesRequest { limit, summary });
    assert_eq!(ids(&listed(0, true)?.traces), ["b", "a"]);
    assert_eq!(ids(&listed(1, true)?.traces), ["b"]);
    let has_headers = |traces: &[v1::Trace]| traces.iter().any(|trace| !trace.request_headers.is_empty());
    assert!(!has_headers(&listed(0, true)?.traces) && has_headers(&listed(0, false)?.traces));
    assert!(!has_headers(&control.traces_of(&period(hour(1), hour(0)))?.traces));
    let one = |id: &str, at| control.trace(&v1::GetTraceRequest { id: id.into(), timestamp: written(at) });
    let trace = one("a", hour(1))?.trace.unwrap_or_default();
    assert_eq!((trace.node.as_str(), trace.request_headers.get("Accept").map(String::as_str)), ("gw-1", Some("*/*")));
    for (id, at) in [("a", hour(0)), ("b", hour(1))] {
        assert_eq!(one(id, at).err().map(|e| e.code), Some(Code::NOT_FOUND), "{id} came at another time");
    }
    Ok(())
}

#[test]
fn an_hour_that_is_over_is_archived_and_found_there_when_it_is_gone() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = opened(&dir, |env| env.traces.is_archived.0 = Some(true))?;
    let keep = control.keep_traces();
    for (ago, id) in [(0, "new"), (30, "late"), (24 * 8, "old")] {
        trace(&control, hour(ago), id, 200, "/x")?;
    }
    control.tend_trace_files()?;
    let listed = control.trace_archives(&<_>::default())?;
    let periods: Vec<_> = listed.segments.iter().map(|one| (one.period_start.clone(), one.trace_count)).collect();
    assert_eq!(periods, [(written(hour(30)), 1), (written(hour(24 * 8)), 1)], "what is not over is not archived");
    let is_live = |ago| keep.paths(hour(ago)).0.exists();
    assert_eq!((is_live(0), is_live(30), is_live(24 * 8)), (true, true, false), "after seven days only the archive has it");
    let all = control.traces_of(&period(hour(24 * 9), hour(-1)))?;
    assert_eq!(ids(&all.traces), ["new", "late", "old"], "what is in both is there once");
    let old = v1::GetTraceRequest { id: "old".into(), timestamp: written(hour(24 * 8)) };
    assert!(control.trace(&old)?.trace.is_some_and(|trace| !trace.request_headers.is_empty()));
    // What comes for an hour that is in the archive alone cannot be added.
    trace(&control, hour(24 * 8), "later", 200, "/x")?;
    assert!(!is_live(24 * 8));
    let mut log = control.config().log.clone().unwrap_or_default();
    log.trace_archive_retention_days = 5;
    control.save_settings(v1::GlobalConfig { log: Some(log), ..v1::GlobalConfig::default() }, true, note())?;
    control.tend_trace_files()?;
    assert_eq!(control.archived_hours(&keep)?.len(), 1, "nor does that have it for longer than it is told to");
    Ok(())
}

#[test]
fn what_came_after_an_hour_was_archived_is_there_too_before_it_goes() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = opened(&dir, |env| env.traces.is_archived.0 = Some(true))?;
    trace(&control, hour(30), "a", 200, "/x")?;
    control.tend_trace_files()?;
    trace(&control, hour(30), "b", 200, "/x")?;
    let mut log = control.config().log.clone().unwrap_or_default();
    log.access_log_retention_days = 1;
    control.save_settings(v1::GlobalConfig { log: Some(log), ..v1::GlobalConfig::default() }, true, note())?;
    control.tend_trace_files()?;
    assert!(!control.keep_traces().paths(hour(30)).0.exists(), "it is older than a day");
    assert_eq!(ids(&control.traces_of(&period(hour(30), hour(29)))?.traces), ["b", "a"]);
    Ok(())
}

#[test]
fn what_takes_too_much_room_goes_from_the_oldest() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let small = |env: &mut Env| (env.traces.megabytes, env.traces.is_archived.0) = (Some(0), Some(true));
    let control = opened(&dir, small)?;
    for (ago, id) in [(0, "a"), (1, "b"), (2, "c")] {
        trace(&control, hour(ago), id, 200, "/x")?;
    }
    control.tend_trace_files()?;
    let keep = control.keep_traces();
    assert_eq!(keep.hours()?.iter().map(|(at, _)| *at).collect::<Vec<_>>(), [hour(0)], "the newest stays");
    let size = control.archived_hours(&keep)?.iter().map(|hour| hour.size).max().unwrap_or(0);
    assert_eq!(control.archived_hours(&keep)?.len(), 2, "they are archived first");
    control.thin_archive(&super::tracing::Keep { archive_most: size, ..keep.clone() }, now())?;
    assert_eq!(control.archived_hours(&keep)?.iter().map(|hour| hour.at).collect::<Vec<_>>(), [hour(1)]);
    Ok(())
}

#[test]
fn what_cannot_be_written_in_time_is_left_out_and_said() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = opened(&dir, |_| ())?;
    let full = vec![0; 16 << 20];
    assert!(control.hear_traces(full, 1).is_empty());
    assert_eq!(control.hear_traces(vec![1; 9], 5), [1; 9], "there is no room for them");
    assert_eq!(control.tracing.lost.load(Relaxed), 5);
    Ok(())
}

#[test]
fn the_archive_is_listed_in_pages_and_given_away_a_few_at_a_time() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = opened(&dir, |env| env.traces.is_archived.0 = Some(true))?;
    for ago in 1..4 {
        trace(&control, hour(ago) + SECOND, "a", 200, "/x")?;
    }
    let keep = control.keep_traces();
    assert!((1..4).all(|ago| control.archive_hour(&keep, hour(ago), false)));
    let page = |token: &str| {
        control.trace_archives(&v1::ListTraceArchivesRequest { page_size: 2, page_token: token.into(), ..<_>::default() })
    };
    let first = page("")?;
    let second = page(&first.next_page_token)?;
    assert_eq!((first.segments.len(), second.segments.len(), second.next_page_token.as_str()), (2, 1, ""));
    let status = second.status.unwrap_or_default();
    assert_eq!((status.segment_count, status.newest_period), (3, written(hour(1))));
    assert!(!status.last_archived_at.is_empty() && status.enabled && status.total_size_bytes > 0);
    let name = second.segments.first().map(|one| one.name.clone()).unwrap_or_default();
    let taken: Vec<_> = (0..4).filter_map(|_| control.trace_archive(&name).ok()).collect();
    assert_eq!((taken.len(), control.trace_archive(&name).err().map(|e| e.code)), (4, Some(Code::UNAVAILABLE)));
    drop(taken);
    let (parcel, _place) = control.trace_archive(&name)?;
    let lines = parcel.lines(0)?.unwrap_or_default();
    assert!(lines.starts_with(br#"{"id":"a""#) && lines.ends_with(b"}\n") && parcel.lines(1)?.is_none());
    Ok(())
}
