// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is known of the requests that were answered one by one.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError};

use beerus::{Code, Error, Result};
use gateon_proto::v1;
use kinetio_http::protobuf::Message;

use super::control::Control;
use super::tracing::{Archived, Keep};
use crate::data::traces::{self, Parcel, Scan, Spot, Window};
use crate::domain::audit::{self, written};
use crate::domain::fail::invalid;
use crate::domain::trace::{HOUR, bound, check, check_one, hour_of, is_archive};

/// How much one question may look through: what is left is for the next.
const MOST_LOOKED: usize = 200_000;
const MOST_READ: usize = 256 << 20;

/// How many wait for each other to look: each has a thread that others need.
const MOST_WAITING: usize = 8;
/// How many archives are taken away at once: each has a file open.
const MOST_TAKEN_AWAY: usize = 4;

/// How many there are in an answer: as many as were asked for, or the usual
/// number, and no more than the most.
fn room(asked: i32, usual: usize, most: usize) -> usize {
    usize::try_from(asked).ok().filter(|n| *n > 0).unwrap_or(usual).min(most)
}

/// What is looked for.
#[derive(Debug, Default)]
struct Wanted {
    /// The first digits of the status.
    status: &'static [u8],
    method: String,
    text: String,
}

impl Wanted {
    fn of(asked: &v1::QueryTracesRequest) -> Self {
        let status: &[u8] = match asked.status.as_str() {
            "2xx" => b"2",
            "3xx" => b"3",
            "4xx" => b"4",
            "5xx" => b"5",
            "errors" => b"45",
            _ => b"",
        };
        Self { status, method: asked.method.clone(), text: asked.text.to_ascii_lowercase() }
    }

    fn is(&self, trace: &v1::Trace) -> bool {
        let has = |text: &String| text.to_ascii_lowercase().contains(&self.text);
        (self.status.is_empty() || trace.status.bytes().next().is_some_and(|first| self.status.contains(&first)))
            && (self.method.is_empty() || trace.method.eq_ignore_ascii_case(&self.method))
            && (self.text.is_empty() || [&trace.path, &trace.id, &trace.source_ip, &trace.service_name].into_iter().any(has))
    }
}

/// What a look through the traces found.
#[derive(Debug, Default)]
struct Found {
    traces: Vec<v1::Trace>,
    /// Where it ended, if it did not come to the end.
    until: Option<Spot>,
    /// Whether that was because it had looked through enough.
    is_partial: bool,
}

/// The files with the traces of each hour that a window meets, and whose
/// each is.
fn hours(keep: &Keep, archived: &[Archived], window: &Window) -> Result<BTreeMap<i64, Vec<(PathBuf, String)>>> {
    let is_met = |hour: i64| window.meets(hour, hour.saturating_add(HOUR - 1));
    let mut all = BTreeMap::<i64, Vec<_>>::new();
    for (hour, _) in keep.hours()?.into_iter().filter(|(hour, _)| is_met(*hour)) {
        all.entry(hour).or_default().push((keep.paths(hour).0, keep.node.clone()));
    }
    for hour in archived.iter().filter(|hour| is_met(hour.at)) {
        let files = all.entry(hour.at).or_default();
        // What is not only in the archive is whole where it was written.
        if hour.node != keep.node || files.is_empty() {
            files.push((hour.path.clone(), hour.node.clone()));
        }
    }
    Ok(all)
}

/// Goes through the traces in a window until there are `most`.
fn look(
    all: BTreeMap<i64, Vec<(PathBuf, String)>>,
    window: &Window,
    most: usize,
    is_wanted: impl Fn(&v1::Trace) -> bool,
) -> Result<Found> {
    let mut hours: Vec<_> = all.into_values().collect();
    if !window.is_forward {
        hours.reverse();
    }
    let (mut found, mut looked, mut read) = (Found::default(), 0, 0);
    for files in hours {
        let (paths, nodes): (Vec<_>, Vec<_>) = files.into_iter().unzip();
        let mut scan = Scan::new(&paths, window)?;
        while let Some(((at, line), source)) = scan.step()? {
            looked += 1;
            let trace = v1::Trace::decode_json(&line).unwrap_or_default();
            let spot = || Some((at, traces::id(&line)));
            if !trace.id.is_empty() && is_wanted(&trace) {
                found.traces.push(v1::Trace { node: nodes.get(source).cloned().unwrap_or_default(), ..trace });
            }
            found.is_partial = looked >= MOST_LOOKED || read + scan.read >= MOST_READ;
            if found.traces.len() >= most || found.is_partial {
                found.is_partial &= found.traces.len() < most;
                found.until = spot();
                return Ok(found);
            }
        }
        read += scan.read;
    }
    Ok(found)
}

/// What a list says of a trace.
fn brief(trace: v1::Trace) -> v1::Trace {
    v1::Trace {
        request_headers: <_>::default(),
        response_headers: <_>::default(),
        request_body: String::new(),
        response_body: String::new(),
        ..trace
    }
}

fn of_mine<T>(read: Option<T>, what: &str) -> Result<T> {
    read.ok_or_else(|| invalid(format!("the {what} is not one this server issued")))
}

fn no_such_hour() -> Error {
    Error::new(Code::NOT_FOUND, "there is no archive of that hour")
}

impl Control {
    fn looked_up(&self, window: &Window, most: usize, is_wanted: impl Fn(&v1::Trace) -> bool) -> Result<Found> {
        let keep = self.keep_traces();
        let looking = self.tracing.looking.clone();
        if Arc::strong_count(&looking) > MOST_WAITING + 1 {
            return Err(Error::new(Code::UNAVAILABLE, "others are searching the traces; try again when they are done"));
        }
        let _one = looking.lock().unwrap_or_else(PoisonError::into_inner);
        look(hours(&keep, &self.archived_hours(&keep)?, window)?, window, most, is_wanted)
    }

    /// The last requests.
    ///
    /// # Errors
    /// When they cannot be read.
    pub fn last_traces(&self, asked: &v1::ListTracesRequest) -> Result<v1::ListTracesResponse> {
        let window = Window { is_forward: false, ..traces::ALL };
        let keep = self.keep_traces();
        let found = look(hours(&keep, &[], &window)?, &window, room(asked.limit, 100, 1000), |_| true)?.traces;
        Ok(v1::ListTracesResponse { traces: if asked.summary { found.into_iter().map(brief).collect() } else { found } })
    }

    /// One trace in full.
    ///
    /// # Errors
    /// [`Code::INVALID`], and [`Code::NOT_FOUND`].
    pub fn trace(&self, asked: &v1::GetTraceRequest) -> Result<v1::GetTraceResponse> {
        check_one(asked)?;
        let at = audit::read(&asked.timestamp).unwrap_or_default();
        let window = Window { from: at, to: at.saturating_add(1), ..traces::ALL };
        let found = self.looked_up(&window, 1, |trace| trace.id == asked.id)?.traces.pop();
        let trace = found.ok_or_else(|| Error::new(Code::NOT_FOUND, "there is no record of that request"))?;
        Ok(v1::GetTraceResponse { trace: Some(trace) })
    }

    /// The traces of a period.
    ///
    /// # Errors
    /// [`Code::INVALID`], or when they cannot be read.
    pub fn traces_of(&self, asked: &v1::QueryTracesRequest) -> Result<v1::QueryTracesResponse> {
        check(asked)?;
        let time = |text: &str| audit::read(text).unwrap_or_default();
        let (from, to) = (time(&asked.from), time(&asked.to));
        let after = (!asked.cursor.is_empty()).then(|| {
            let spot = asked.cursor.split_once('.').and_then(|(at, id)| Some((at.parse().ok()?, id.to_owned())));
            of_mine(spot, "cursor")
        });
        let window = Window { from, to, after: after.transpose()?, is_forward: asked.oldest_first };
        let wanted = Wanted::of(asked);
        let found = self.looked_up(&window, room(asked.limit, 100, 500), |trace| wanted.is(trace))?;
        let end = if asked.oldest_first { to } else { from };
        Ok(v1::QueryTracesResponse {
            traces: found.traces.into_iter().map(brief).collect(),
            partial: found.is_partial,
            scanned_to: written(found.until.as_ref().map_or(end, |(at, _)| *at)),
            next_cursor: found.until.map(|(at, id)| format!("{at}.{id}")).unwrap_or_default(),
        })
    }

    /// The hours of traces that are archived.
    ///
    /// # Errors
    /// [`Code::INVALID`], or when the archive cannot be read.
    pub fn trace_archives(&self, asked: &v1::ListTraceArchivesRequest) -> Result<v1::ListTraceArchivesResponse> {
        let from = bound("from", &asked.from)?.unwrap_or(i64::MIN);
        let to = bound("to", &asked.to)?.unwrap_or(i64::MAX);
        let token = &asked.page_token;
        let after = (!token.is_empty()).then(|| of_mine(hour_of(token), "page token")).transpose()?;
        let keep = self.keep_traces();
        let all = self.archived_hours(&keep)?;
        let is_listed = |hour: &&Archived| {
            hour.at < to && hour.at + HOUR > from && after.is_none_or(|after| (hour.at, hour.node.as_str()) < after)
        };
        let most = room(asked.page_size, 48, 200);
        let mut segments: Vec<_> = all.iter().filter(is_listed).take(most + 1).collect();
        let has_more = segments.len() > most;
        segments.truncate(most);
        Ok(v1::ListTraceArchivesResponse {
            next_page_token: segments.last().filter(|_| has_more).map(|hour| hour.name.clone()).unwrap_or_default(),
            segments: segments.into_iter().map(told).collect(),
            status: Some(self.archive_status(&keep, &all)),
        })
    }

    fn archive_status(&self, keep: &Keep, all: &[Archived]) -> v1::TraceArchiveStatus {
        let time = |at: i64| if at > 0 { written(at) } else { String::new() };
        let hour = |hour: Option<&Archived>| hour.map(|hour| written(hour.at)).unwrap_or_default();
        let whole = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
        let went = self.traces_went();
        let mut nodes: Vec<_> = all.iter().map(|hour| hour.node.clone()).collect();
        nodes.sort_unstable();
        nodes.dedup();
        v1::TraceArchiveStatus {
            enabled: keep.is_archived,
            trace_store_active: self.traces_one_in().is_some(),
            retention_days: i32::try_from(keep.archive_days).unwrap_or(i32::MAX),
            max_size_bytes: whole(keep.archive_most),
            segment_count: whole(all.len() as u64),
            total_size_bytes: whole(all.iter().map(|hour| hour.size).sum()),
            oldest_period: hour(all.last()),
            newest_period: hour(all.first()),
            last_archived_at: time(went.archived_at),
            last_error: went.trouble.0,
            last_error_at: time(went.trouble.1),
            node: keep.node.clone(),
            nodes,
        }
    }

    /// An archived hour, to take away, and a place among those who do that.
    ///
    /// # Errors
    /// [`Code::INVALID`] for what is no name of one, [`Code::NOT_FOUND`],
    /// and [`Code::UNAVAILABLE`] when too many are at it.
    pub fn trace_archive(&self, name: &str) -> Result<(Parcel, Arc<()>)> {
        if !is_archive(name) {
            return Err(invalid("that is not the name of a trace archive"));
        }
        let all = self.archived_hours(&self.keep_traces())?;
        let hour = all.into_iter().find(|hour| hour.name == name).ok_or_else(no_such_hour)?;
        let place = self.tracing.taken_away.clone();
        if Arc::strong_count(&place) > MOST_TAKEN_AWAY + 1 {
            let why = "other archives are being downloaded; try again when they are done";
            return Err(Error::new(Code::UNAVAILABLE, why));
        }
        Ok((Parcel::open(&hour.path).map_err(|_| no_such_hour())?, place))
    }
}

/// An hour as the API tells of it.
fn told(hour: &Archived) -> v1::TraceArchiveSegment {
    let packed = traces::packed(&hour.path).ok().flatten().unwrap_or_default();
    v1::TraceArchiveSegment {
        name: hour.name.clone(),
        period_start: written(hour.at),
        period_end: written(hour.at + HOUR),
        size_bytes: i64::try_from(hour.size).unwrap_or(i64::MAX),
        trace_count: packed.count,
        archived_at: written(packed.at),
        node: hour.node.clone(),
    }
}
