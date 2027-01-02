// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What follows a request for another protocol: both sides say what they
//! want, for as long as they do.

use std::cell::Cell;
use std::future::{Future, pending, poll_fn};
use std::pin::{Pin, pin};
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use kinetio::time::sleep;

use super::{Sink, Trouble};
use crate::data::upstream::Wire;
use crate::usecase::incoming::Incoming;

/// Hears what a client says before the backend does.
pub trait Listener {
    /// Writes into `on` what the backend may have of what was `said`, and of
    /// what was held back before.
    ///
    /// The error is the code the client is told when it goes no further.
    fn hear<'a>(&'a self, said: &'a [u8], on: &'a mut Vec<u8>) -> Pin<Box<dyn Future<Output = Result<(), u16>> + 'a>>;
}

/// Both directions, and how long they have.
pub(super) struct Tunnel {
    quiet: Option<Duration>,
    longest: Option<Duration>,
    is_open: Cell<bool>,
    waiting: Cell<Option<Waker>>,
    /// When either side last said something.
    last: Cell<Instant>,
}

impl Tunnel {
    /// One that may be `quiet` and last for so long, once it is open.
    pub(super) fn new(quiet: Option<Duration>, longest: Option<Duration>) -> Self {
        let last = Cell::new(Instant::now());
        Self { quiet, longest, is_open: Cell::new(false), waiting: Cell::new(None), last }
    }

    /// Passes on what the client says, once the backend agreed.
    pub(super) async fn send(&self, wire: &Wire, body: &mut Incoming, listener: Option<&dyn Listener>) -> Result<(), Trouble> {
        self.opened().await;
        let (mut piece, mut heard) = (Vec::new(), Vec::new());
        loop {
            piece.clear();
            if !matches!(body.read_on(&mut piece).await, Ok(1..)) {
                wire.end();
                return Ok(());
            }
            self.last.set(Instant::now());
            let verdict = match listener {
                Some(listener) => {
                    let verdict = listener.hear(&piece, &mut heard).await;
                    std::mem::swap(&mut piece, &mut heard);
                    heard.clear();
                    verdict
                }
                None => Ok(()),
            };
            if !piece.is_empty() && wire.send(&mut piece).await.is_err() {
                return Ok(());
            }
            verdict.map_err(Trouble::Ended)?;
        }
    }

    async fn opened(&self) {
        poll_fn(|cx| {
            if self.is_open.get() {
                return Poll::Ready(());
            }
            self.waiting.set(Some(cx.waker().clone()));
            Poll::Pending
        })
        .await;
    }

    /// Passes on what the backend says, until it is over or has lasted too
    /// long.
    pub(super) async fn receive(&self, wire: &Wire, answer: &mut impl Sink, got: &mut Vec<u8>) {
        self.last.set(Instant::now());
        self.is_open.set(true);
        if let Some(waker) = self.waiting.take() {
            waker.wake();
        }
        let back = async {
            loop {
                if !got.is_empty() && answer.write(got).await.is_err() {
                    return;
                }
                if !matches!(wire.receive(got).await, Ok(true)) {
                    return;
                }
                self.last.set(Instant::now());
            }
        };
        let (mut back, mut end) = (pin!(back), pin!(self.end()));
        poll_fn(|cx| if end.as_mut().poll(cx).is_ready() { Poll::Ready(()) } else { back.as_mut().poll(cx) }).await;
    }

    /// Waits until nobody has said anything for too long, or both have for
    /// long enough.
    async fn end(&self) {
        let longest = self.longest.map(|longest| Instant::now() + longest);
        loop {
            let quiet = self.quiet.map(|quiet| self.last.get() + quiet);
            let Some(end) = quiet.into_iter().chain(longest).min() else { return pending().await };
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            sleep(left).await;
        }
    }
}
