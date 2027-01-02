// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Passing a request on to a backend, and its answer back.

mod multiplexed;
mod tunnel;

use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use beerus::Logger;
use kinetio::time::timeout;
use kinetio_http::codec::h1::{
    ChunkDecoder, ResponseFraming, ResponseHead, encode_chunk, encode_last_chunk, parse_response_head,
};
use kinetio_http::{HeaderList, StatusCode};

use super::incoming::Incoming;
use super::plan::Pool;
use crate::data::upstream::{Aim, Hail, Limits, Upstream, Wire};
use crate::domain::balance::{Backend, Open};
use crate::domain::fields::Fields;
use crate::domain::forward::{self, Streams};
use crate::domain::queue::Place;
use crate::domain::target::Scheme;

pub use tunnel::Listener;
use tunnel::Tunnel;

/// The longest head of an answer.
const MOST_HEAD: usize = 64 * 1024;
/// How much of an answer is held before it is passed on.
const PIECE: usize = 32 * 1024;

/// Why there is no answer from a backend.
#[derive(Debug)]
pub enum Trouble {
    /// The service has no backend that is in rotation.
    NoBackend,
    /// The backend cannot be reached, or does not speak HTTP.
    Lost(io::Error),
    /// No connection could be made, so it has not been asked anything.
    Unreached,
    /// It did not begin to answer in time.
    Silent,
    /// It works on as many requests as it may, and none was done in time.
    Full,
    /// The answer began, and was not out in time.
    Late,
    /// The client has gone.
    Left,
    /// The client took too long over the request's body.
    Slow,
    /// The request's body is none that it says to be.
    Garbled,
    /// The request's body is larger than it may be.
    TooLarge,
    /// The client said something in another protocol that the backend does not
    /// get. It is told this code.
    Ended(u16),
}

/// How a request's body is delimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body {
    /// There is none.
    None,
    /// As long as its head says.
    Sized,
    /// Until its end.
    Chunked,
}

/// The time an answer has.
#[derive(Clone, Copy, Debug)]
pub struct Bounds {
    /// How long the backend may take to begin it, and how long it may then
    /// take until it is out, if it is no stream.
    pub answering: Duration,
    /// Which answers are streams.
    pub streams: Streams,
}

/// A request on its way.
pub struct Passing<'a> {
    /// Its method.
    pub method: &'a str,
    /// How its body is delimited.
    pub body: Body,
    /// Whether the client asks for another protocol.
    pub is_upgrade: bool,
    /// Its head.
    pub head: &'a dyn Heading,
    /// The time its answer has.
    pub bounds: Bounds,
    /// Who the gateway is to the backend, if not who it usually is.
    pub identity: Option<usize>,
    /// Who sent it; none when it is the gateway's own.
    pub client: Option<SocketAddr>,
    /// What hears first what the client says in the other protocol.
    pub listener: Option<&'a dyn Listener>,
}

/// The head of a request, as each backend gets it.
pub trait Heading {
    /// Writes it for one that speaks HTTP/1.1.
    fn write(&self, out: &mut Vec<u8>, backend: &Backend);
    /// The path with the query, and the headers, for one that speaks HTTP/2.
    fn fields(&self, backend: &Backend) -> (String, Fields);
}

/// What takes an answer on to the client.
pub trait Sink {
    /// The answer begins. It has this length, if the backend said so.
    fn begin(&mut self, status: StatusCode, headers: HeaderList, length: Option<u64>);
    /// More of its body, which is left empty. The error is that the client
    /// has gone.
    fn write(&mut self, piece: &mut Vec<u8>) -> impl Future<Output = Result<(), Gone>>;
}

/// The client has gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gone;

/// Passes requests on, for one core.
#[derive(Debug)]
pub struct Forwarder {
    upstream: Upstream,
    quiet: Option<Duration>,
    longest: Option<Duration>,
}

/// An exchange while it runs, and what is known of it.
struct Exchange<'a> {
    passing: &'a Passing<'a>,
    backend: &'a Backend,
    /// Its place among those the backend works on.
    place: Cell<Option<Place<'a>>>,
    /// When the answer began.
    began: Cell<Option<Instant>>,
    /// Whether the whole request was sent.
    is_sent: Cell<bool>,
    /// The answer's status.
    status: Cell<u16>,
    /// Whether the answer is a stream.
    is_stream: Cell<bool>,
}

impl<'a> Exchange<'a> {
    fn of(passing: &'a Passing<'a>, backend: &'a Backend, place: Option<Place<'a>>) -> Self {
        let place = Cell::new(place);
        let (began, is_sent, status) = (Cell::new(None), Cell::new(false), Cell::new(0));
        Self { passing, backend, place, began, is_sent, status, is_stream: Cell::new(false) }
    }

    /// The answer begins.
    fn begin(&self, status: StatusCode, headers: &HeaderList, length: Option<u64>) {
        self.began.set(Some(Instant::now()));
        self.status.set(status.as_u16());
        self.is_stream.set(self.passing.bounds.streams.has(status.as_u16(), headers.get("content-type"), length));
    }

    /// Passes the rest of the answer on, in the time it has. Whoever is slow
    /// may be the client, so that is not held against the backend.
    async fn within(&self, body: impl Future<Output = Result<(), Trouble>>) -> Result<(), Trouble> {
        if self.is_stream.get() {
            return body.await;
        }
        timeout(self.passing.bounds.answering, body).await.unwrap_or(Err(Trouble::Late))
    }
}

impl Forwarder {
    /// Keeps connections within `limits`. An answer may be `quiet` and last
    /// for so long, if there is a bound.
    pub fn new(limits: Limits, log: Logger, quiet: Option<Duration>, longest: Option<Duration>) -> Self {
        Self { upstream: Upstream::new(limits, log), quiet, longest }
    }

    /// Changes the limits on what is kept.
    pub fn set_limits(&self, limits: Limits) {
        self.upstream.set_limits(limits);
    }

    /// The connections to the backends.
    pub fn upstream(&self) -> &Upstream {
        &self.upstream
    }

    /// Closes what has waited too long.
    pub fn sweep(&self) {
        self.upstream.sweep();
    }

    /// Passes a request on and its answer back. Answers with what the backend
    /// said after the body.
    ///
    /// # Errors
    /// Why there is no whole answer. `answer` knows whether it has begun.
    pub async fn pass(
        &self,
        pool: &Pool,
        passing: &Passing<'_>,
        body: &mut Incoming,
        answer: &mut impl Sink,
    ) -> Result<Option<HeaderList>, Trouble> {
        // Those that cannot be reached stay counted as busy meanwhile, so
        // that another one is tried.
        let mut tried = Vec::new();
        loop {
            let Some(backend) = pool.choose() else { return Err(Trouble::NoBackend) };
            let open = Open::at(backend);
            // A backend that is busy has done nothing wrong, so this is not
            // held against it.
            let place = self.place(backend).await?;
            let (begun, one) = (Instant::now(), Exchange::of(passing, backend, place));
            let done = self.exchange(pool, &one, body, answer).await;
            let began = one.began.get();
            let is_failed = one.status.get() >= 500
                || (done.is_err()
                    && !matches!(
                        done,
                        Err(Trouble::Left
                            | Trouble::Late
                            | Trouble::Slow
                            | Trouble::Garbled
                            | Trouble::TooLarge
                            | Trouble::Ended(_))
                    ));
            backend.record(is_failed, began.unwrap_or_else(Instant::now) - begun, begun.elapsed());
            match &done {
                Ok(_) => self.upstream.tell(backend, Ok(())),
                Err(Trouble::Lost(e)) => self.upstream.tell(backend, Err(e)),
                Err(Trouble::Unreached) if tried.len() + 1 < pool.backends.len() => {
                    tried.push(open);
                    continue;
                }
                Err(_) => {}
            }
            return done;
        }
    }

    /// Waits for one of the places at a backend, if they are limited.
    async fn place<'a>(&self, backend: &'a Backend) -> Result<Option<Place<'a>>, Trouble> {
        let limits = self.upstream.limits();
        let Some(most) = limits.at_once else { return Ok(None) };
        // Most of the time there is one, and no timer is needed.
        if let Some(place) = backend.queue.enter_now(most) {
            return Ok(Some(place));
        }
        timeout(limits.patience, backend.queue.enter(most)).await.map(Some).map_err(|_| Trouble::Full)
    }

    async fn exchange(
        &self,
        pool: &Pool,
        one: &Exchange<'_>,
        body: &mut Incoming,
        answer: &mut impl Sink,
    ) -> Result<Option<HeaderList>, Trouble> {
        let (passing, backend) = (one.passing, one.backend);
        if matches!(backend.target.scheme, Scheme::H2 | Scheme::H2c) {
            return self.exchange_multiplexed(pool, one, body, answer).await;
        }
        let key = (backend.serial, pool.terms(passing.identity).2);
        loop {
            let wire = match self.upstream.take(key) {
                Some(wire) => wire,
                None => self.open(pool, one).await.map_err(|_| Trouble::Unreached)?,
            };
            let mut got = Vec::new();
            let done = self.over(&wire, one, body, answer, &mut got).await;
            // A backend may close a connection just as it is asked. Nothing
            // came of it, so it is asked again, where asking twice is asking
            // once.
            let is_stale = wire.is_used && one.began.get().is_none() && got.is_empty();
            match done {
                Err(Trouble::Lost(_)) if is_stale && passing.body == Body::None && forward::is_repeatable(passing.method) => {}
                Ok(is_reusable) => {
                    // One that began with who the client is, is that client's.
                    if is_reusable && one.is_sent.get() && got.is_empty() && backend.hail.is_none() {
                        self.upstream.keep(key, wire);
                    }
                    return Ok(None);
                }
                Err(trouble) => return Err(trouble),
            }
        }
    }

    async fn open(&self, pool: &Pool, one: &Exchange<'_>) -> io::Result<Wire> {
        let backend = one.backend;
        let target = &backend.target;
        let tls = match (target.scheme, pool.terms(one.passing.identity).0) {
            (Scheme::Http, _) => None,
            (Scheme::Https, Some(Ok(tls))) => Some((tls, pool.name.as_deref().unwrap_or(&target.host))),
            (Scheme::Https, Some(Err(why))) => return Err(io::Error::other(why.clone())),
            (scheme, _) => return Err(io::Error::other(format!("{scheme:?} is not spoken to backends yet"))),
        };
        let hail = backend.hail.map(|version| Hail { version, client: one.passing.client, at: None });
        self.upstream.open(&Aim { backend, tls, hail }).await
    }

    /// One exchange over one connection. Answers whether it can carry
    /// another.
    async fn over(
        &self,
        wire: &Wire,
        one: &Exchange<'_>,
        body: &mut Incoming,
        answer: &mut impl Sink,
        got: &mut Vec<u8>,
    ) -> Result<bool, Trouble> {
        let (passing, mut out) = (one.passing, Vec::with_capacity(1024));
        passing.head.write(&mut out, one.backend);
        wire.send(&mut out).await.map_err(Trouble::Lost)?;
        let tunnel = Tunnel::new(self.quiet, self.longest);
        let sending = async {
            if passing.body != Body::None {
                send_body(wire, body, one, &mut out).await?;
            }
            one.is_sent.set(true);
            if passing.is_upgrade {
                tunnel.send(wire, body, passing.listener).await?;
            }
            Ok(())
        };
        let answering = async {
            let head = self.head(wire, one, answer, got).await?;
            if head.status == StatusCode::SWITCHING_PROTOCOLS {
                // It may last for days, and is no request that is worked on.
                drop(one.place.take());
                tunnel.receive(wire, answer, got).await;
                return Ok(false);
            }
            one.within(self.body(wire, &head, answer, one, got)).await.map(|()| head.keep_alive)
        };
        both(sending, answering).await
    }

    /// Reads the head of the answer and passes it on.
    async fn head(
        &self,
        wire: &Wire,
        one: &Exchange<'_>,
        answer: &mut impl Sink,
        got: &mut Vec<u8>,
    ) -> Result<ResponseHead, Trouble> {
        let passing = one.passing;
        let wait = async {
            loop {
                match read_head(got, passing.method == "HEAD")? {
                    Some(read) => {
                        got.drain(..read.0.head_len.min(got.len()));
                        if read.0.status.as_u16() >= 200 || read.0.status == StatusCode::SWITCHING_PROTOCOLS {
                            return Ok(read);
                        }
                    }
                    None if wire.receive(got).await? => {}
                    None => return Err(io::ErrorKind::UnexpectedEof.into()),
                }
            }
        };
        let (head, headers, length) = match timeout(passing.bounds.answering, wait).await {
            Ok(Ok(read)) => read,
            Ok(Err(e)) => return Err(Trouble::Lost(e)),
            Err(_) => return Err(Trouble::Silent),
        };
        if head.status == StatusCode::SWITCHING_PROTOCOLS && !passing.is_upgrade {
            return Err(Trouble::Lost(io::Error::other("the backend changed the protocol unasked")));
        }
        one.begin(head.status, &headers, length);
        let is_sized = !head.status.is_bodyless() && (passing.method == "HEAD" || head.framing != ResponseFraming::Chunked);
        answer.begin(head.status, headers, length.filter(|_| is_sized));
        Ok(head)
    }

    /// Waits for more of an answer, for as long as it may be quiet.
    async fn more(&self, wire: &Wire, got: &mut Vec<u8>) -> Result<bool, Trouble> {
        let more = match self.quiet {
            Some(quiet) => timeout(quiet, wire.receive(got)).await.map_err(|_| Trouble::Silent)?,
            None => wire.receive(got).await,
        };
        more.map_err(Trouble::Lost)
    }

    async fn body(
        &self,
        wire: &Wire,
        head: &ResponseHead,
        answer: &mut impl Sink,
        one: &Exchange<'_>,
        got: &mut Vec<u8>,
    ) -> Result<(), Trouble> {
        let gone = |_| Trouble::Left;
        let end = self.longest.zip(one.began.get()).map(|(longest, began)| began + longest);
        let is_over = || end.is_some_and(|end| Instant::now() >= end);
        let mut left = match head.framing {
            ResponseFraming::None => return Ok(()),
            ResponseFraming::Length(length) => length,
            ResponseFraming::UntilClose => usize::MAX,
            ResponseFraming::Chunked => return self.chunks(wire, answer, got, &is_over).await,
        };
        while left > 0 {
            if is_over() {
                return Err(Trouble::Silent);
            }
            if got.is_empty() && !self.more(wire, got).await? {
                let is_whole = head.framing == ResponseFraming::UntilClose;
                return if is_whole { Ok(()) } else { Err(Trouble::Lost(io::ErrorKind::UnexpectedEof.into())) };
            }
            if got.len() > left {
                let rest = got.split_off(left);
                answer.write(got).await.map_err(gone)?;
                *got = rest;
                return Ok(());
            }
            left -= got.len();
            answer.write(got).await.map_err(gone)?;
        }
        Ok(())
    }

    async fn chunks(
        &self,
        wire: &Wire,
        answer: &mut impl Sink,
        got: &mut Vec<u8>,
        is_over: &dyn Fn() -> bool,
    ) -> Result<(), Trouble> {
        let (mut decoder, mut piece) = (ChunkDecoder::new(), Vec::new());
        loop {
            let used = decoder.decode(got, &mut piece, PIECE).map_err(|e| Trouble::Lost(no_http(e)))?;
            got.drain(..used.min(got.len()));
            if !piece.is_empty() {
                answer.write(&mut piece).await.map_err(|_| Trouble::Left)?;
            } else if decoder.is_done() {
                return Ok(());
            } else if is_over() {
                return Err(Trouble::Silent);
            } else if used == 0 && !self.more(wire, got).await? {
                return Err(Trouble::Lost(io::ErrorKind::UnexpectedEof.into()));
            }
        }
    }
}

/// The head of an answer, its headers and its length, once all of the head
/// has come.
fn read_head(got: &[u8], is_head: bool) -> io::Result<Option<(ResponseHead, HeaderList, Option<u64>)>> {
    let (mut headers, mut length) = (HeaderList::new(), None);
    // `Connection` can name others, and may come after them.
    let mut named = None;
    let look = |name: &str, value: &str| {
        if name.eq_ignore_ascii_case("connection") && forward::names_more(value) {
            named = Some(value.to_owned());
        } else if name.eq_ignore_ascii_case("content-length") {
            length = value.parse::<u64>().ok();
        } else if !forward::is_hop(name, None) {
            add(&mut headers, name, value);
        }
    };
    let mut read = parse_response_head(got, MOST_HEAD, is_head, look).map_err(no_http)?;
    if named.is_some() {
        headers = HeaderList::new();
        let look = |name: &str, value: &str| {
            let is_ours = forward::is_hop(name, named.as_deref()) || name.eq_ignore_ascii_case("content-length");
            if !is_ours {
                add(&mut headers, name, value);
            }
        };
        read = parse_response_head(got, MOST_HEAD, is_head, look).map_err(no_http)?;
    }
    Ok(read.map(|head| (head, headers, length)))
}

/// Adds a header that was read, so it can be written as well. Nothing is
/// allocated for a name that is seen all the time.
pub fn add(headers: &mut HeaderList, name: &str, value: &str) {
    let _ = match forward::usual_name(name) {
        Some(name) => headers.insert_fmt(name, format_args!("{value}")),
        None => headers.insert(name.to_owned(), value.to_owned()),
    };
}

fn no_http(e: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("it does not answer in HTTP/1.1: {e:?}"))
}

/// What comes next of a request's body. Once the backend answers, the two may
/// talk for as long as the answer may last.
async fn next_of(body: &mut Incoming, piece: &mut Vec<u8>, one: &Exchange<'_>) -> Result<usize, Trouble> {
    loop {
        match body.read(piece).await {
            Err(Trouble::Slow) if one.began.get().is_some() => body.relax(),
            read => return read,
        }
    }
}

/// Sends a request's body as it comes.
async fn send_body(wire: &Wire, body: &mut Incoming, one: &Exchange<'_>, out: &mut Vec<u8>) -> Result<(), Trouble> {
    let mut piece = Vec::new();
    loop {
        piece.clear();
        let is_end = next_of(body, &mut piece, one).await? == 0;
        if one.passing.body == Body::Sized {
            wire.send(&mut piece).await.map_err(Trouble::Lost)?;
        } else {
            if is_end {
                encode_last_chunk(out, None);
            } else {
                encode_chunk(out, &piece);
            }
            wire.send(out).await.map_err(Trouble::Lost)?;
        }
        if is_end {
            return Ok(());
        }
    }
}

/// Runs the two directions of an exchange until the answer is over. A
/// backend may answer before it has the whole request, and that is an answer
/// like any other. Only when the client has gone, or sends more than it may, is
/// there nothing to wait for.
async fn both(
    sending: impl Future<Output = Result<(), Trouble>>,
    answering: impl Future<Output = Result<bool, Trouble>>,
) -> Result<bool, Trouble> {
    let (mut sending, mut answering) = (pin!(sending), pin!(answering));
    let mut is_sending = true;
    poll_fn(|cx| {
        if is_sending && let Poll::Ready(sent) = sending.as_mut().poll(cx) {
            is_sending = false;
            if let Err(trouble @ (Trouble::Left | Trouble::Slow | Trouble::Garbled | Trouble::TooLarge | Trouble::Ended(_))) =
                sent
            {
                return Poll::Ready(Err(trouble));
            }
        }
        answering.as_mut().poll(cx)
    })
    .await
}
