// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A copy of the audit trail on another host, entry by entry.
//!
//! Who takes this host has the trail and the key it is signed with. What had
//! left before is out of their reach.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use beerus::{Level, Result};
use gateon_proto::v1::TlsClientConfig;
use kinetio::time::timeout;
use kinetio_http::json::to_vec;
use kinetio_http::tls::ClientConfig;

use super::backend_tls;
use super::control::Control;
use super::files::Files;
use super::trail::Entry;
use crate::config::Env;
use crate::data::{host, syslog::Line};
use crate::domain::fail::invalid;
use crate::domain::syslog::{self, Receiver, Way};

/// What waits while the receiver is gone, of each kind.
const MOST: usize = 1_024;
/// How long until it is tried again, at first and at the most.
const PAUSE: (Duration, Duration) = (Duration::from_millis(500), Duration::from_secs(30));

/// How long the gateway waits for the last ones to be sent when it ends.
const PATIENCE: Duration = Duration::from_secs(5);

/// What an entry is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Something that somebody did.
    Deed,
    /// A sign-in that was refused, which anybody can cause.
    Refusal,
}

/// How the copying goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopyNumbers {
    /// Entries that were sent.
    pub sent: u64,
    /// Entries that were left out: deeds, and refused sign-ins.
    pub left_out: (u64, u64),
    /// Whether the receiver is there.
    pub is_connected: bool,
}

/// What somebody did, and the refused sign-ins.
type Waiting = (VecDeque<Arc<Entry>>, VecDeque<Arc<Entry>>);

/// The entries on their way.
#[derive(Debug)]
pub struct Copies {
    to: Receiver,
    tls: ClientConfig,
    host: String,
    waiting: Mutex<Waiting>,
    sent: AtomicU64,
    left_out: (AtomicU64, AtomicU64),
    is_connected: AtomicBool,
}

/// The connection, which one job has.
#[derive(Debug)]
pub struct Link {
    line: Option<Line>,
    again: Option<Instant>,
    pause: Duration,
}

impl Default for Link {
    fn default() -> Self {
        Self { line: None, again: None, pause: PAUSE.0 }
    }
}

impl Copies {
    /// What `env` asks for, if it asks for copies.
    ///
    /// # Errors
    /// When they cannot be sent so. Running on without them would be the
    /// silence they are there to prevent.
    pub fn of(env: &Env) -> Result<Option<Self>> {
        let (ca, about) = (env.copies.authority.as_deref(), "GATEON_AUDIT_SYSLOG_CA");
        let Some(to) = env.copies.to.clone() else {
            return if ca.is_some() {
                Err(invalid(format!("{about} is set and GATEON_AUDIT_SYSLOG_ADDR is not")))
            } else {
                Ok(None)
            };
        };
        if ca.is_some() && to.way != Way::Tls {
            return Err(invalid(format!("{about} is for a receiver at tls://, and GATEON_AUDIT_SYSLOG_ADDR names another")));
        }
        let trusted = TlsClientConfig { enabled: true, ca_file: ca.unwrap_or_default().to_owned(), ..<_>::default() };
        let tls = backend_tls::config(Some(&trusted), &Files::of(env))
            .map_err(|e| invalid(if ca.is_some() { format!("{about}: {}", e.message) } else { e.message }))?;
        let host = syslog::host(&env.traces.node.clone().unwrap_or_else(host::name));
        let (sent, left_out, is_connected) = <_>::default();
        Ok(Some(Self { to, tls, host, waiting: Mutex::default(), sent, left_out, is_connected }))
    }

    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Has an entry sent. When too many wait it is left out, and counted:
    /// the receiver sees from the next one's `previousHash` that it is.
    pub(super) fn add(&self, entry: Arc<Entry>, kind: Kind) {
        let mut waiting = self.waiting();
        let (queue, left_out) = match kind {
            Kind::Deed => (&mut waiting.0, &self.left_out.0),
            Kind::Refusal => (&mut waiting.1, &self.left_out.1),
        };
        if queue.len() < MOST {
            queue.push_back(entry);
        } else {
            left_out.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The next to send: what somebody did before what anybody can cause.
    fn next(&self) -> Option<(Arc<Entry>, Kind)> {
        let waiting = self.waiting();
        let first = waiting.0.front().map(|entry| (entry.clone(), Kind::Deed));
        first.or_else(|| waiting.1.front().map(|entry| (entry.clone(), Kind::Refusal)))
    }

    fn done(&self, kind: Kind) {
        let mut waiting = self.waiting();
        drop(if kind == Kind::Deed { waiting.0.pop_front() } else { waiting.1.pop_front() });
        self.sent.fetch_add(1, Ordering::Relaxed);
    }

    /// Sends what waits, and sees to it that there is a connection when
    /// nothing does: that is how it is known that the next entry will go. An
    /// entry is let go once it is sent, so one that was on its way when the
    /// connection broke may arrive twice.
    async fn send(&self, link: &mut Link) -> io::Result<()> {
        loop {
            let line = match link.line.take() {
                Some(line) if line.is_open().await => line,
                Some(_) if self.next().is_none() => return Err(io::Error::other("it hung up")),
                _ => Line::open(&self.to, &self.tls).await?,
            };
            self.is_connected.store(true, Ordering::Relaxed);
            let Some((entry, kind)) = self.next() else {
                link.line = Some(line);
                return Ok(());
            };
            let text = String::from_utf8(to_vec(&*entry)).map_err(io::Error::other)?;
            line.send(&(syslog::heading(&self.host, entry.timestamp()) + &text)).await?;
            self.done(kind);
            (link.line, link.pause) = (Some(line), PAUSE.0);
        }
    }
}

impl Control {
    /// Sends the entries that wait for it to the other host.
    pub async fn send_copies(&self, link: &mut Link) {
        let Some(copies) = self.trail().copies() else { return };
        if link.again.is_some_and(|again| Instant::now() < again) {
            return;
        }
        if let Err(e) = copies.send(link).await {
            copies.is_connected.store(false, Ordering::Relaxed);
            self.log(Level::Warn, "the copy of the audit trail cannot be sent", &[("to", &copies.to.host), ("err", &e)]);
            link.again = Some(Instant::now() + link.pause);
            link.pause = (link.pause * 2).min(PAUSE.1);
        }
    }

    /// Sends the entries that wait before the gateway ends: whoever ends it
    /// may be the one who should not have been here.
    pub fn send_last_copies(&self) {
        if self.trail().copies().is_some_and(|copies| copies.next().is_some()) {
            let mut link = Link::default();
            let sent = kinetio::block_on(timeout(PATIENCE, self.send_copies(&mut link)));
            if sent.is_err() {
                self.log(Level::Warn, "not every entry of the audit trail was sent to the other host", &[]);
            }
        }
    }

    /// How the copying goes, when there is any.
    pub fn copy_numbers(&self) -> Option<CopyNumbers> {
        self.trail().copies().map(|of| CopyNumbers {
            sent: of.sent.load(Ordering::Relaxed),
            left_out: (of.left_out.0.load(Ordering::Relaxed), of.left_out.1.load(Ordering::Relaxed)),
            is_connected: of.is_connected.load(Ordering::Relaxed),
        })
    }
}
