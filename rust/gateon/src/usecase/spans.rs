// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Sending the traces of requests to a collector, with the OpenTelemetry
//! protocol over HTTP.
//!
//! What is traced is what the gateway keeps itself, or every request where it
//! keeps none. No request waits for the collector: what it does not take in
//! time waits in memory that has an end, and is let go of then.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use beerus::{Level, Result};
use gateon_proto::v1;
use kinetio::time::timeout;
use kinetio_http::Method;
use kinetio_http::protobuf::Message;

use super::alerts::is_elsewhere;
use super::control::Control;
use crate::config::VERSION;
use crate::data::remote::{Ask, Asker};
use crate::domain::span;

/// How many go in one letter at the most, and how many bytes.
const LETTER: (usize, usize) = (512, 4 << 20);
/// How long a collector may take for one.
const PATIENCE: Duration = Duration::from_secs(10);
/// How long the gateway waits for the last ones when it ends.
const LAST: Duration = Duration::from_secs(5);
/// The longest answer that is read.
const ANSWER: usize = 64 * 1024;
/// How often it is said that a collector takes none.
const TOLD: Duration = Duration::from_secs(60);

/// What waits to be sent, each as it is on the wire.
#[derive(Debug, Default)]
struct Waiting {
    all: VecDeque<Vec<u8>>,
    bytes: usize,
}

/// The traces on their way to a collector.
#[derive(Debug, Default)]
pub(super) struct Spans {
    waiting: Mutex<Waiting>,
    /// How many no collector gets, since that was said.
    lost: AtomicU64,
}

impl Spans {
    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One more, as long as all of them take no more than `most` bytes.
    pub(super) fn add(&self, trace: &v1::Trace, most: usize) {
        let span = span::of(trace).encode_to_vec();
        let mut waiting = self.lock();
        if waiting.bytes + span.len() > most {
            self.lost.fetch_add(1, Relaxed);
            return;
        }
        waiting.bytes += span.len();
        waiting.all.push_back(span);
    }

    /// As many as go in one letter.
    fn take(&self) -> Vec<Vec<u8>> {
        let (mut waiting, mut taken, mut bytes) = (self.lock(), Vec::new(), 0);
        while taken.len() < LETTER.0 && (bytes < LETTER.1 || taken.is_empty()) {
            let Some(span) = waiting.all.pop_front() else { break };
            bytes += span.len();
            taken.push(span);
        }
        waiting.bytes -= bytes;
        taken
    }

    /// These were not taken, and are tried again.
    fn put_back(&self, taken: Vec<Vec<u8>>) {
        let mut waiting = self.lock();
        for span in taken.into_iter().rev() {
            waiting.bytes += span.len();
            waiting.all.push_front(span);
        }
    }

    fn is_empty(&self) -> bool {
        self.lock().all.is_empty()
    }
}

/// The way to a collector, which one job has.
#[derive(Debug, Default)]
pub struct SpanWay {
    web: Option<Asker>,
    /// When it was last said that it takes none.
    told: Option<Instant>,
}

/// Why a letter was not taken, and whether another try may help.
type Refused = (String, bool);

impl Control {
    /// Where traces are sent, if they are. The environment goes first: every
    /// program with OpenTelemetry on a host can be told at once by it.
    fn span_collector(&self) -> Option<String> {
        let config = self.config();
        let stored = config.otel.as_ref().filter(|otel| otel.enabled && !otel.endpoint.is_empty());
        self.env.traces.spans.to.as_deref().or(stored.map(|otel| otel.endpoint.as_str())).map(span::place)
    }

    /// Whether somebody else gets the traces.
    pub(super) fn sends_spans(&self) -> bool {
        self.span_collector().is_some()
    }

    fn span_letter(&self, spans: &[Vec<u8>]) -> Vec<u8> {
        let config = self.config();
        let stored = config.otel.as_ref().map(|otel| otel.service_name.trim()).filter(|name| !name.is_empty());
        let service = self.env.traces.spans.service.as_deref().or(stored).unwrap_or(span::SERVICE);
        span::letter(service, &self.keep_traces().node, VERSION, spans.to_vec()).encode_to_vec()
    }

    async fn send_span_letter(&self, web: &Asker, to: &str, body: Vec<u8>) -> Result<(), Refused> {
        is_elsewhere(to, self.env.link_local_targets).await.map_err(|e| (e.message, true))?;
        let mut headers = vec![("content-type", "application/x-protobuf")];
        headers.extend(self.env.traces.spans.headers.iter().map(|(name, value)| (name.as_str(), value.as_str())));
        let (method, body) = (Method::Post, Some(body));
        let ask = Ask { url: to, headers: &headers, method, body, most: ANSWER, patience: PATIENCE };
        match web.ask(&ask).await.map_err(|e| (e.message, true))?.status {
            200..300 => Ok(()),
            // These are what the protocol has for "later".
            status @ (429 | 502..=504) => Err((format!("it answered with status {status}"), true)),
            status => Err((format!("it answered with status {status}"), false)),
        }
    }

    /// Sends one letter of what waits. Whether there may be more.
    async fn send_some_spans(&self, way: &mut SpanWay, to: &str) -> bool {
        let spans = self.tracing.spans.take();
        if spans.is_empty() {
            return false;
        }
        let sent = match &way.web {
            Some(web) => self.send_span_letter(web, to, self.span_letter(&spans)).await,
            None => match Asker::new(ANSWER, PATIENCE).await {
                Ok(web) => self.send_span_letter(way.web.insert(web), to, self.span_letter(&spans)).await,
                Err(e) => Err((e.message, true)),
            },
        };
        let Err((why, may_help)) = sent else { return true };
        if may_help {
            self.tracing.spans.put_back(spans);
        } else {
            self.tracing.spans.lost.fetch_add(spans.len() as u64, Relaxed);
        }
        if way.told.is_none_or(|told| told.elapsed() >= TOLD) {
            way.told = Some(Instant::now());
            self.log(Level::Error, "the collector of traces does not take them", &[("err", &why)]);
        }
        false
    }

    /// Sends what waits, until the collector fails to take it.
    pub async fn send_spans(&self, way: &mut SpanWay) {
        let Some(to) = self.span_collector() else {
            // It was switched off.
            *self.tracing.spans.lock() = Waiting::default();
            return;
        };
        let lost = self.tracing.spans.lost.swap(0, Relaxed);
        if lost > 0 {
            self.log(Level::Warn, "some traces did not get to their collector", &[("left_out", &lost)]);
        }
        while self.send_some_spans(way, &to).await {}
    }

    /// Sends what waits before the gateway ends.
    pub fn send_last_spans(&self) {
        if self.tracing.spans.is_empty() {
            return;
        }
        if kinetio::block_on(timeout(LAST, self.send_spans(&mut SpanWay::default()))).is_err() || !self.tracing.spans.is_empty() {
            self.log(Level::Warn, "not every trace got to its collector", &[]);
        }
    }
}
