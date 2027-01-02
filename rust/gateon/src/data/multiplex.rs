// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! HTTP/2 to a backend: one connection that carries many requests at once.
//!
//! What HTTP/2 says is kinetio's. Here it runs over a connection that was
//! opened to an address the gateway judged first, which a client that looks
//! names up by itself would not do.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::pin::pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use kinetio::JoinHandle;
use kinetio_http::codec::h2::{ClientConfig, ClientConnection, ClientEvent, OpenError, RequestHead};
use kinetio_http::{HeaderList, StatusCode};

use super::upstream::Wire;
use crate::domain::fields::Fields;

/// What of a request's body may wait to be sent.
const WAITING: usize = 64 * 1024;

/// One request and its answer, as far as it has come.
#[derive(Default)]
struct Running {
    head: Option<(StatusCode, HeaderList)>,
    trailers: Option<HeaderList>,
    has_ended: bool,
    /// Why it was cut off.
    reset: Option<io::ErrorKind>,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl Running {
    fn wake(&mut self) {
        self.reader.take().into_iter().chain(self.writer.take()).for_each(Waker::wake);
    }
}

struct Shared {
    http: ClientConnection,
    all: HashMap<u32, Running>,
    /// The connection's own task.
    task: Option<Waker>,
    /// Requests the backend has no room for yet.
    waiting: Vec<Waker>,
    is_lost: bool,
}

impl Shared {
    /// The connection's task has something to send.
    fn nudge(&self) {
        if let Some(task) = &self.task {
            task.wake_by_ref();
        }
    }

    /// Hands out what has come.
    fn hand_out(&mut self) {
        while let Some(event) = self.http.poll_event() {
            let (ClientEvent::Head(id, ..)
            | ClientEvent::Data(id)
            | ClientEvent::Trailers(id, _)
            | ClientEvent::End(id)
            | ClientEvent::Reset(id, _)) = &event;
            let Some(one) = self.all.get_mut(id) else { continue };
            match event {
                ClientEvent::Head(_, status, headers) => one.head = Some((status, headers)),
                ClientEvent::Data(_) => {}
                ClientEvent::Trailers(_, trailers) => one.trailers = Some(trailers),
                ClientEvent::End(_) => one.has_ended = true,
                ClientEvent::Reset(..) => one.reset = Some(io::ErrorKind::ConnectionReset),
            }
            one.wake();
        }
        self.waiting.drain(..).for_each(Waker::wake);
    }

    fn lose(&mut self) {
        self.is_lost = true;
        self.hand_out();
        self.http.lost();
        self.hand_out();
        for one in self.all.values_mut().filter(|one| !one.has_ended) {
            one.reset.get_or_insert(io::ErrorKind::ConnectionReset);
        }
        self.all.values_mut().for_each(Running::wake);
    }
}

/// A connection that carries many requests. Clones are the same one.
#[derive(Clone)]
pub struct Multiplex(Rc<Inner>);

struct Inner {
    shared: Rc<RefCell<Shared>>,
    task: JoinHandle<()>,
    scheme: &'static str,
    used: Cell<Instant>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl std::fmt::Debug for Multiplex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Multiplex").field("running", &self.running()).finish_non_exhaustive()
    }
}

impl Multiplex {
    /// Speaks HTTP/2 over a new connection.
    pub fn over(wire: Wire, is_secure: bool) -> Self {
        let http = ClientConnection::new(ClientConfig::default());
        let shared = Shared { http, all: HashMap::new(), task: None, waiting: Vec::new(), is_lost: false };
        let shared = Rc::new(RefCell::new(shared));
        let task = kinetio::spawn(carry(wire, shared.clone()));
        let scheme = if is_secure { "https" } else { "http" };
        Self(Rc::new(Inner { shared, task, scheme, used: Cell::new(Instant::now()) }))
    }

    /// Whether it takes more requests.
    pub fn is_open(&self) -> bool {
        let shared = self.0.shared.borrow();
        !shared.is_lost && shared.http.is_open()
    }

    /// How many requests it carries.
    pub fn running(&self) -> usize {
        self.0.shared.borrow().all.len()
    }

    /// Since when it has carried none.
    pub fn idle_since(&self) -> Option<Instant> {
        (self.running() == 0).then(|| self.0.used.get())
    }

    /// Begins a request. Waits while the backend takes no more at once.
    ///
    /// # Errors
    /// When the connection is closed: then nothing was sent.
    pub async fn ask(
        &self,
        (method, authority, path): (&str, &str, &str),
        headers: &Fields,
        has_body: bool,
    ) -> io::Result<Exchange> {
        let head = RequestHead { method, scheme: self.0.scheme, authority, path };
        let id = poll_fn(|cx| {
            let mut shared = self.0.shared.borrow_mut();
            if shared.is_lost {
                return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
            }
            match shared.http.open(&head, headers.iter(), !has_body) {
                Ok(id) => {
                    shared.all.insert(id, Running::default());
                    shared.nudge();
                    Poll::Ready(Ok(id))
                }
                Err(OpenError::Busy) => {
                    shared.waiting.push(cx.waker().clone());
                    Poll::Pending
                }
                Err(OpenError::Closed) => Poll::Ready(Err(io::Error::from(io::ErrorKind::NotConnected))),
            }
        })
        .await?;
        Ok(Exchange { on: self.clone(), id })
    }
}

/// A request and its answer. One that is let go before it is over is
/// cancelled.
#[derive(Debug)]
pub struct Exchange {
    on: Multiplex,
    id: u32,
}

impl Drop for Exchange {
    fn drop(&mut self) {
        self.on.0.used.set(Instant::now());
        let mut shared = self.on.0.shared.borrow_mut();
        shared.http.close(self.id);
        shared.all.remove(&self.id);
        shared.nudge();
        shared.waiting.drain(..).for_each(Waker::wake);
    }
}

impl Exchange {
    /// Waits for what `look` finds.
    async fn wait<T>(&self, mut look: impl FnMut(&mut Shared, u32, &mut Context<'_>) -> Option<io::Result<T>>) -> io::Result<T> {
        poll_fn(|cx| look(&mut self.on.0.shared.borrow_mut(), self.id, cx).map_or(Poll::Pending, Poll::Ready)).await
    }

    /// Sends `data`, which is left empty, once the backend has taken most of
    /// what came before.
    ///
    /// # Errors
    /// When the request was cut off.
    pub async fn write(&self, data: &mut Vec<u8>) -> io::Result<()> {
        self.wait(|shared, id, cx| {
            let Some(waiting) = shared.http.buffered(id) else {
                // The backend wants no more of it, and answers all the same.
                data.clear();
                return Some(Ok(()));
            };
            let one = shared.all.get_mut(&id)?;
            if let Some(why) = one.reset {
                return Some(Err(why.into()));
            }
            if waiting >= WAITING {
                one.writer = Some(cx.waker().clone());
                return None;
            }
            shared.http.send_data(id, data);
            data.clear();
            shared.nudge();
            Some(Ok(()))
        })
        .await
    }

    /// The request is whole.
    pub fn finish(&self) {
        let mut shared = self.on.0.shared.borrow_mut();
        shared.http.finish(self.id);
        shared.nudge();
    }

    /// The head of the answer.
    ///
    /// # Errors
    /// When there is none.
    pub async fn head(&self) -> io::Result<(StatusCode, HeaderList)> {
        self.wait(|shared, id, cx| {
            let one = shared.all.get_mut(&id)?;
            if let Some(head) = one.head.take() {
                return Some(Ok(head));
            }
            if let Some(why) = one.reset {
                return Some(Err(why.into()));
            }
            if one.has_ended {
                return Some(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            one.reader = Some(cx.waker().clone());
            None
        })
        .await
    }

    /// Whether all of the answer has come. Some of it may not be read yet.
    pub fn is_over(&self) -> bool {
        self.on.0.shared.borrow().all.get(&self.id).is_some_and(|one| one.has_ended)
    }

    /// Adds more of the answer to `to`. False once it is whole.
    ///
    /// # Errors
    /// When the answer was cut off.
    pub async fn read(&self, to: &mut Vec<u8>) -> io::Result<bool> {
        self.wait(|shared, id, cx| {
            let before = to.len();
            shared.http.read(id, to);
            let read = to.len() - before;
            if read > 0 {
                shared.http.release(id, read);
                shared.nudge();
                return Some(Ok(true));
            }
            let one = shared.all.get_mut(&id)?;
            if let Some(why) = one.reset {
                return Some(Err(why.into()));
            }
            if one.has_ended {
                return Some(Ok(false));
            }
            one.reader = Some(cx.waker().clone());
            None
        })
        .await
    }

    /// What the backend said after the body.
    pub fn trailers(&self) -> Option<HeaderList> {
        self.on.0.shared.borrow_mut().all.get_mut(&self.id)?.trailers.take()
    }
}

/// The connection's task: reads and writes until it is over.
async fn carry(wire: Wire, shared: Rc<RefCell<Shared>>) {
    {
        let (mut reading, mut writing) = (pin!(listen(&wire, &shared)), pin!(speak(&wire, &shared)));
        poll_fn(|cx| {
            if let Ok(mut shared) = shared.try_borrow_mut()
                && !shared.task.as_ref().is_some_and(|task| task.will_wake(cx.waker()))
            {
                shared.task = Some(cx.waker().clone());
            }
            if reading.as_mut().poll(cx).is_ready() || writing.as_mut().poll(cx).is_ready() {
                return Poll::Ready(());
            }
            Poll::Pending
        })
        .await;
    }
    shared.borrow_mut().lose();
}

async fn listen(wire: &Wire, shared: &RefCell<Shared>) {
    let mut got = Vec::new();
    while matches!(wire.receive(&mut got).await, Ok(true)) {
        let mut shared = shared.borrow_mut();
        let used = shared.http.receive(&got);
        got.drain(..used.min(got.len()));
        shared.hand_out();
        shared.nudge();
    }
}

async fn speak(wire: &Wire, shared: &RefCell<Shared>) {
    let mut out = Vec::new();
    loop {
        // Ends after it has said why, when the backend broke the rules.
        let has_failed = {
            let mut shared = shared.borrow_mut();
            shared.http.transmit(&mut out);
            shared.all.values_mut().filter_map(|one| one.writer.take()).for_each(Waker::wake);
            shared.http.error().is_some()
        };
        let is_sent = out.is_empty() || wire.send(&mut out).await.is_ok();
        if has_failed || !is_sent {
            return;
        }
        // Whoever adds something wakes the task.
        let has_more = |shared: &Shared| shared.http.wants_write() || shared.http.error().is_some();
        poll_fn(|_| if has_more(&shared.borrow()) { Poll::Ready(()) } else { Poll::Pending }).await;
    }
}
