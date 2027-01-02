// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is counted of a request, from when it came until it is over, however
//! it ends.

use std::cell::{Cell, RefCell};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::IpAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

use kinetio_http::{HeaderList, Request, Version};

use super::crowd::{Crowd, Ill, Line};
use crate::domain::cause::{Cause, Stage};
use crate::domain::guess;
use crate::domain::jot::Notes;
use crate::domain::ranked::Sums;
use crate::domain::sample::Sample;
use crate::domain::tally::{Done, Fate, METHODS, Tally, place};
use crate::domain::traced::headers;
use crate::usecase::Served;

/// From here on an answer says that it did not go well.
const FAILED: u16 = 400;
/// What a client is said to have been answered that went before it was.
const GONE: u16 = 499;
/// What is answered where a body does not come, if anybody still reads it.
const NO_BODY: u16 = 400;
/// What one is answered that goes on in another protocol.
const SWITCHED: u16 = 101;

/// What has happened to a request so far.
#[derive(Debug)]
pub struct Tab {
    /// When it came.
    pub came: Instant,
    /// What it was answered; 0 as long as it was not.
    pub status: Cell<u16>,
    /// How long until that.
    began: Cell<Option<Duration>>,
    /// Whether it went on to the backend.
    pub is_forwarded: Cell<bool>,
    /// Why it did not get what it asked for.
    pub cause: Cell<Option<Cause>>,
    /// The bytes of its body.
    pub taken: Cell<u64>,
    /// Those of its answer.
    pub sent: Cell<u64>,
    /// Whether the answer was kept, where answers are.
    pub kept: Cell<Option<bool>>,
    /// How long the answer was before it was compressed, and after.
    pub packed: Cell<(u64, u64)>,
    /// Whether it got an answer after it was sent again.
    pub again: Cell<Option<bool>>,
    /// Whether it showed that a person sent it.
    pub is_vouched: Cell<bool>,
    /// When it came to each [`Stop`], in microseconds after it came.
    pub stops: [Cell<Option<u64>>; 4],
    /// Whether it is traced however it ends, and the headers of its answer;
    /// none where no request is.
    traced: RefCell<Option<(bool, Notes)>>,
    /// What its body and that of its answer begin with, where a trace is to
    /// have that.
    pub samples: Option<Rc<RefCell<[Sample; 2]>>>,
}

/// Where a request comes past on its way.
#[derive(Clone, Copy, Debug)]
pub enum Stop {
    /// It is known which route takes it.
    Chosen,
    /// The first of its middlewares has it.
    Entered,
    /// The backend is asked.
    Passed,
    /// The backend is done with it.
    Answered,
}

impl Tab {
    fn new() -> Self {
        Self {
            came: Instant::now(),
            status: Cell::new(0),
            began: Cell::new(None),
            is_forwarded: Cell::new(false),
            cause: Cell::new(None),
            taken: Cell::new(0),
            sent: Cell::new(0),
            kept: Cell::new(None),
            packed: Cell::new((0, 0)),
            again: Cell::new(None),
            is_vouched: Cell::new(false),
            stops: Default::default(),
            traced: RefCell::new(None),
            samples: None,
        }
    }

    /// How long ago it came, in microseconds.
    pub fn micros(&self) -> u64 {
        u64::try_from(self.came.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    /// It has come to here. Nobody asks when where nothing is traced.
    pub fn reach(&self, stop: Stop) {
        if self.traced.borrow().is_some() {
            self.stops.iter().skip(stop as usize).take(1).for_each(|at| at.set(Some(self.micros())));
        }
    }

    /// It may be traced, and is if it `is_wanted` however it ends.
    pub fn trace(&self, is_wanted: bool, answer: Notes) {
        *self.traced.borrow_mut() = Some((is_wanted, answer));
    }

    /// The client gets these headers.
    pub fn show(&self, status: u16, all: &HeaderList) {
        if let Some((_, answer)) = self.traced.borrow_mut().as_mut().filter(|(is_wanted, _)| *is_wanted || status >= FAILED) {
            headers(answer, all.iter().map(|(name, value)| (name, value.as_bytes())));
        }
    }

    /// Whether it is traced, now that it is over, and the headers of its
    /// answer.
    pub fn traced(&self) -> Option<(bool, Notes)> {
        let (is_wanted, answer) = self.traced.borrow_mut().take()?;
        Some((is_wanted || self.told() >= FAILED, answer))
    }

    /// The client gets the beginning of an answer.
    pub fn begin(&self, status: u16) {
        self.status.set(status);
        // One may be told to go on before it has its answer.
        self.began.set(self.began.get().or_else(|| Some(self.came.elapsed())));
    }

    /// The client gets so much more of it.
    pub fn send(&self, bytes: usize) {
        self.sent.set(self.sent.get().saturating_add(bytes as u64));
    }

    /// It gets this next, before it is compressed.
    pub fn sample(&self, piece: &[u8]) {
        if let Some(samples) = &self.samples {
            samples.borrow_mut().iter_mut().skip(1).for_each(|sample| sample.add(piece));
        }
    }

    /// So much of it was compressed to that.
    pub fn pack(&self, from: usize, to: usize) {
        let (before, after) = self.packed.get();
        self.packed.set((before.saturating_add(from as u64), after.saturating_add(to as u64)));
    }

    /// What it is said to have been answered.
    pub fn told(&self) -> u16 {
        let is_gone = self.status.get() == 0 || (self.cause.get() == Some(Cause::Left) && self.status.get() == NO_BODY);
        if is_gone { GONE } else { self.status.get() }
    }

    fn done(&self, method: usize, protocol: usize) -> Done {
        let status = self.told();
        let is_gone = status == GONE;
        let cause = self.cause.get().or_else(|| is_gone.then_some(Cause::Left));
        let fate = match status {
            _ if self.is_forwarded.get() => Fate::Forwarded,
            400.. if !is_gone => Fate::Refused,
            _ => Fate::Answered,
        };
        // A connection that is open for hours is no slow answer.
        let took = self.began.get().filter(|_| status == SWITCHED).unwrap_or_else(|| self.came.elapsed());
        Done {
            method,
            protocol,
            status,
            fate,
            // A page that has a browser wait is no failure.
            cause: cause.filter(|_| status >= 400 || self.is_forwarded.get()),
            took,
            began: self.began.get(),
            taken: self.taken.get(),
            sent: self.sent.get(),
            kept: self.kept.get(),
            packed: self.packed.get(),
            again: self.again.get(),
            is_vouched: self.is_vouched.get(),
        }
    }
}

/// A request while it is counted among those that are not over.
pub struct Counted<'a> {
    /// What has happened to it.
    pub tab: Tab,
    method: usize,
    protocol: usize,
    entry: Option<&'a Served>,
    route: Cell<Option<&'a Tally>>,
    crowd: &'a Crowd,
    place: Cell<Option<Rc<Line>>>,
    client: Cell<Option<Rc<Line>>>,
    req: &'a Request<'a>,
}

/// How a request that is over got its client nowhere, if it did.
fn ill(req: &Request<'_>, done: &Done) -> Option<Ill> {
    match (done.cause.map(Cause::stage), done.cause, done.status) {
        (Some(Stage::Firewall | Stage::Deception), ..) => Some(Ill::Attack),
        (_, None | Some(Cause::Basic | Cause::Forward), 401 | 403) => {
            let shown = req.header("authorization").map(AsRef::as_ref);
            guess::is_one(req.method().as_str(), req.path(), shown).then_some(Ill::Refused)
        }
        (_, None | Some(Cause::Unrouted), 404) => Some(Ill::Lost),
        _ => None,
    }
}

/// The same on every core.
fn hash(path: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    path.hash(&mut hasher);
    hasher.finish()
}

impl<'a> Counted<'a> {
    /// One that has just come to `entry`.
    pub fn new(req: &'a Request<'a>, entry: Option<&'a Served>, crowd: &'a Crowd) -> Self {
        entry.into_iter().for_each(|entry| entry.all.open());
        let protocol = match req.version() {
            Version::Http2 => 1,
            Version::Http3 => 2,
            _ => 0,
        };
        Self {
            tab: Tab::new(),
            method: place(&METHODS, req.method().as_str()),
            protocol,
            entry,
            route: Cell::new(None),
            crowd,
            place: Cell::new(None),
            client: Cell::new(None),
            req,
        }
    }

    /// It is this client's.
    pub fn from(&self, client: IpAddr) {
        self.client.set(Some(self.crowd.client(client)));
    }

    /// This route takes it, and it is for this path.
    pub fn take(&self, route: &'a Tally, place: Rc<Line>) {
        self.place.set(Some(place));
        route.open();
        self.route.set(Some(route));
    }
}

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        let done = self.tab.done(self.method, self.protocol);
        let micros = u64::try_from(done.took.as_micros()).unwrap_or(u64::MAX);
        let sums = Sums { requests: 1, taken: done.taken, sent: done.sent, micros };
        self.place.take().unwrap_or_else(|| self.crowd.astray()).add(sums);
        if let Some(client) = self.client.take() {
            client.add(sums);
            if let Some(how) = ill(self.req, &done) {
                client.fail(how, hash(self.req.path()));
            }
        }
        self.entry.into_iter().for_each(|entry| entry.all.close(&done));
        match (self.route.get(), self.entry) {
            (Some(route), _) => route.close(&done),
            (None, Some(entry)) => {
                entry.astray.open();
                entry.astray.close(&done);
            }
            (None, None) => {}
        }
    }
}
