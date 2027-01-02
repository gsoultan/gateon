// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The connections to the backends.
//!
//! Each core has its own, so nothing here waits for another core. One whose
//! answer has been read to its end is kept for the next request.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::rc::Rc;
use std::time::{Duration, Instant};

use beerus::Logger;
use kinetio::net::TcpStream;
use kinetio::time::timeout;
use kinetio_http::tls::ClientConfig;
use kinetio_http_tls::Connection;
use nix::errno::Errno;
use nix::sys::socket::{MsgFlags, recv};

use super::multiplex::Multiplex;
use crate::domain::balance::Backend;
use crate::domain::hail::Version;
use crate::domain::target;

/// What is read at once.
const PIECE: usize = 16 * 1024;
/// How long a name keeps leading where it led.
const FRESH: Duration = Duration::from_secs(10);
/// How long a connection may take to open, TLS included.
const OPENING: Duration = Duration::from_secs(10);

/// How often somebody who is only told something may say something before
/// that is too much.
const MOST_UNASKED: usize = 16;

/// How many requests one connection carries before another is opened.
const MANY: usize = 100;
/// The most such connections to one backend, on each core.
const MOST_MULTIPLEXED: usize = 16;

/// Where a connection leads and how it is made.
pub struct Aim<'a> {
    /// To whom.
    pub backend: &'a Backend,
    /// What TLS is made with, and the name its certificate has to be for.
    pub tls: Option<(&'a ClientConfig, &'a str)>,
    /// What the backend is told first, if it is told anything.
    pub hail: Option<Hail>,
}

/// Who is on whose behalf at a backend.
#[derive(Clone, Copy, Debug)]
pub struct Hail {
    /// How that is said.
    pub version: Version,
    /// The client; none when it is the gateway itself.
    pub client: Option<SocketAddr>,
    /// Where the client connected to, when that is known. Else it is where
    /// the backend is.
    pub at: Option<SocketAddr>,
}

/// A backend, and the settings its connections are made with.
pub type Key = (u64, u64);
type Names = HashMap<String, (Instant, Rc<[IpAddr]>)>;
type Kept = HashMap<Key, Vec<(Wire, Instant)>>;

/// The limits on what is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most connections kept for one backend, on each core.
    pub most: usize,
    /// The most for all backends together, on each core, if there is a limit.
    pub in_all: Option<usize>,
    /// How long one is kept without a request.
    pub idle: Duration,
    /// The most requests one backend works on at once, if there is a limit.
    pub at_once: Option<u32>,
    /// How long a request waits for a place among them.
    pub patience: Duration,
    /// Whether the operator lets backends have link-local addresses.
    pub may_be_link_local: bool,
}

/// One core's connections that wait for a request.
#[derive(Debug)]
pub struct Upstream {
    limits: Cell<Limits>,
    log: Logger,
    idle: RefCell<Kept>,
    multiplexed: RefCell<HashMap<Key, Vec<Multiplex>>>,
    names: RefCell<Names>,
}

fn other(why: impl Into<String>) -> io::Error {
    io::Error::other(why.into())
}

/// Closes the connection that has waited longest.
fn forget_oldest(idle: &mut Kept) {
    let since = |kept: &Vec<(Wire, Instant)>| kept.first().map(|(_, since)| *since);
    let oldest = idle.values_mut().filter(|kept| !kept.is_empty()).min_by_key(|kept| since(kept));
    if let Some(kept) = oldest {
        drop(kept.remove(0));
    }
}

impl Upstream {
    /// None yet.
    pub fn new(limits: Limits, log: Logger) -> Self {
        Self {
            limits: Cell::new(limits),
            log,
            idle: RefCell::default(),
            multiplexed: RefCell::default(),
            names: RefCell::default(),
        }
    }

    /// Changes the limits for what is kept from now on.
    pub fn set_limits(&self, limits: Limits) {
        self.limits.set(limits);
    }

    /// The limits in force.
    pub fn limits(&self) -> Limits {
        self.limits.get()
    }

    /// A connection that is kept and still open, the one used last first:
    /// those that are not needed grow old, and are closed.
    pub fn take(&self, key: Key) -> Option<Wire> {
        let mut idle = self.idle.borrow_mut();
        let kept = idle.get_mut(&key)?;
        while let Some((wire, since)) = kept.pop() {
            if since.elapsed() < self.limits.get().idle && wire.is_quiet() {
                return Some(wire);
            }
        }
        None
    }

    /// Keeps a connection for the next request.
    pub fn keep(&self, key: Key, mut wire: Wire) {
        wire.is_used = true;
        let mut idle = self.idle.borrow_mut();
        let limits = self.limits.get();
        if idle.get(&key).is_some_and(|kept| kept.len() >= limits.most) || limits.in_all == Some(0) {
            return;
        }
        if limits.in_all.is_some_and(|most| idle.values().map(Vec::len).sum::<usize>() >= most) {
            forget_oldest(&mut idle);
        }
        idle.entry(key).or_default().push((wire, Instant::now()));
    }

    /// Closes what has waited too long, and forgets the names that led
    /// there.
    pub fn sweep(&self) {
        let idle = self.limits.get().idle;
        self.idle.borrow_mut().retain(|_, kept| {
            kept.retain(|(wire, since)| since.elapsed() < idle && wire.is_quiet());
            !kept.is_empty()
        });
        self.multiplexed.borrow_mut().retain(|_, kept| {
            kept.retain(|one| one.is_open() && one.idle_since().is_none_or(|since| since.elapsed() < idle));
            !kept.is_empty()
        });
        self.names.borrow_mut().retain(|_, (since, _)| since.elapsed() < FRESH);
    }

    /// Opens a new connection.
    ///
    /// # Errors
    /// Why there is none. It says where it was going, so it is for the log
    /// and not for the client.
    pub async fn open(&self, aim: &Aim<'_>) -> io::Result<Wire> {
        let opened = self.dial(aim).await;
        if let Err(e) = &opened {
            self.tell(aim.backend, Err(e));
        }
        opened
    }

    /// A connection that carries many requests and has room for one more.
    ///
    /// # Errors
    /// As for [`Self::open`].
    pub async fn multiplexed(&self, key: Key, aim: &Aim<'_>) -> io::Result<Multiplex> {
        if let Some(all) = self.multiplexed.borrow_mut().get_mut(&key) {
            all.retain(Multiplex::is_open);
            let least = all.iter().min_by_key(|one| one.running());
            // With as many as there may be, the requests wait their turn.
            if let Some(one) = least.filter(|one| one.running() < MANY || all.len() >= MOST_MULTIPLEXED) {
                return Ok(one.clone());
            }
        }
        let one = Multiplex::over(self.open(aim).await?, aim.tls.is_some());
        self.multiplexed.borrow_mut().entry(key).or_default().push(one.clone());
        Ok(one)
    }

    /// Opens a new connection, and logs nothing.
    ///
    /// # Errors
    /// As for [`Self::open`].
    pub async fn dial(&self, aim: &Aim<'_>) -> io::Result<Wire> {
        timeout(OPENING, self.connect(aim)).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
    }

    /// Logs how a backend did, when it did otherwise before: once, and not
    /// for each request that fails.
    pub fn tell(&self, backend: &Backend, did: Result<(), &io::Error>) {
        if !backend.is_news(did.is_err()) {
            return;
        }
        match did {
            Ok(()) => self.log.info("a backend answers again", &[("target", &backend.url)]),
            Err(e) => self.log.warn("a backend does not answer", &[("target", &backend.url), ("err", e)]),
        }
    }

    /// Where a name leads, for what is no connection.
    ///
    /// # Errors
    /// When it leads nowhere, or where no backend may be.
    pub async fn address(&self, host: &str, port: u16) -> io::Result<SocketAddr> {
        let all = self.allowed(host).await?;
        let first = all.first().ok_or_else(|| other(format!("{host} has no address")))?;
        Ok(SocketAddr::new(*first, port))
    }

    async fn allowed(&self, host: &str) -> io::Result<Rc<[IpAddr]>> {
        let all = self.addresses(host).await?;
        // The name was judged when it was saved, and may lead elsewhere now.
        let may_be = self.limits.get().may_be_link_local;
        if all.iter().any(|ip| target::is_metadata(*ip, may_be)) {
            return Err(other(format!("{host} leads to the metadata service of this machine's cloud")));
        }
        Ok(all)
    }

    async fn connect(&self, aim: &Aim<'_>) -> io::Result<Wire> {
        let (host, port) = (aim.backend.target.host.as_str(), aim.backend.target.port);
        let all = self.allowed(host).await?;
        let mut last = other(format!("{host} has no address"));
        for ip in all.iter() {
            let to = SocketAddr::new(*ip, port);
            match TcpStream::connect(to).await {
                Ok(tcp) => {
                    if let Some(hail) = aim.hail {
                        let ends = hail.client.map(|client| (client, hail.at.unwrap_or(to)));
                        tcp.write_all(hail.version.header(ends)).await.0?;
                    }
                    return Wire::secured(tcp, aim.tls).await;
                }
                Err(e) => last = e,
            }
        }
        // It may have moved.
        self.names.borrow_mut().remove(host);
        Err(last)
    }

    async fn addresses(&self, host: &str) -> io::Result<Rc<[IpAddr]>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(Rc::new([ip]));
        }
        if let Some((_, known)) = self.names.borrow().get(host).filter(|(since, _)| since.elapsed() < FRESH) {
            return Ok(known.clone());
        }
        let name = host.to_owned();
        let found = kinetio::spawn_blocking(move || {
            (name.as_str(), 0).to_socket_addrs().map(|all| all.map(|at| at.ip()).collect::<Vec<_>>())
        });
        let found: Rc<[IpAddr]> = found.await?.into();
        self.names.borrow_mut().insert(host.to_owned(), (Instant::now(), found.clone()));
        Ok(found)
    }
}

/// A connection to a backend. It can be written and read at once; neither
/// can be done twice at once.
#[derive(Debug)]
pub struct Wire {
    tcp: TcpStream,
    tls: Option<RefCell<Connection>>,
    /// What came over TLS and has not been opened.
    sealed: RefCell<Vec<u8>>,
    /// Whether it has carried an exchange: then it may have been closed
    /// since.
    pub is_used: bool,
}

impl Wire {
    /// A connection on which TLS is made first, when it is given.
    ///
    /// # Errors
    /// When TLS cannot be.
    pub(super) async fn secured(tcp: TcpStream, tls: Option<(&ClientConfig, &str)>) -> io::Result<Self> {
        // What is sent is sent in one piece.
        tcp.set_nodelay(true)?;
        let Some((config, name)) = tls else {
            return Ok(Self { tcp, tls: None, sealed: RefCell::default(), is_used: false });
        };
        let tls = Connection::client(config, name).map_err(other_tls)?;
        let wire = Self { tcp, tls: Some(RefCell::new(tls)), sealed: RefCell::default(), is_used: false };
        while wire.tls.as_ref().is_some_and(|tls| tls.borrow().is_handshaking()) {
            wire.flush().await?;
            if !wire.advance(&mut Vec::new()).await? {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        wire.flush().await?;
        Ok(wire)
    }

    /// The connection itself, when it was made without TLS.
    pub fn into_plain(self) -> TcpStream {
        self.tcp
    }

    /// Whether nothing has come, not even the end: a backend that says
    /// something unasked, or has hung up, is not asked anything more.
    fn is_quiet(&self) -> bool {
        let peek = MsgFlags::MSG_PEEK | MsgFlags::MSG_DONTWAIT;
        recv(self.tcp.as_raw_fd(), &mut [0], peek) == Err(Errno::EAGAIN)
    }

    /// Whether the other end is still there. What it says is not for
    /// anybody: TLS has things to say of its own.
    pub(super) async fn is_open(&self) -> bool {
        let peek = MsgFlags::MSG_PEEK | MsgFlags::MSG_DONTWAIT;
        let mut said = Vec::new();
        for _ in 0..MOST_UNASKED {
            match recv(self.tcp.as_raw_fd(), &mut [0], peek) {
                Err(Errno::EAGAIN) => return self.tls.as_ref().is_none_or(|tls| !tls.borrow().peer_closed()),
                Ok(1..) if self.advance(&mut said).await.unwrap_or(false) => said.clear(),
                _ => return false,
            }
        }
        false
    }

    /// Sends what TLS has to send.
    async fn flush(&self) -> io::Result<()> {
        let Some(tls) = &self.tls else { return Ok(()) };
        let out = std::mem::take(tls.borrow_mut().outgoing());
        if out.is_empty() {
            return Ok(());
        }
        let (sent, mut out) = self.tcp.write_all(out).await;
        // Its memory serves the next piece, unless there is one already.
        let mut tls = tls.borrow_mut();
        if tls.outgoing().is_empty() {
            out.clear();
            *tls.outgoing() = out;
        }
        sent
    }

    /// Sends `data`, and leaves it empty with its memory.
    ///
    /// # Errors
    /// When the connection is lost.
    pub async fn send(&self, data: &mut Vec<u8>) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if let Some(tls) = &self.tls {
            let is_taken = tls.borrow_mut().write(data);
            data.clear();
            return if is_taken { self.flush().await } else { Err(io::ErrorKind::BrokenPipe.into()) };
        }
        let (sent, mut back) = self.tcp.write_all(std::mem::take(data)).await;
        back.clear();
        *data = back;
        sent
    }

    /// Adds what comes next to `to`. False once nothing more will.
    ///
    /// # Errors
    /// When the connection is lost.
    pub async fn receive(&self, to: &mut Vec<u8>) -> io::Result<bool> {
        let before = to.len();
        // A piece of TLS can hold nothing for anybody but TLS.
        while self.advance(to).await? {
            if to.len() > before {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn advance(&self, to: &mut Vec<u8>) -> io::Result<bool> {
        let Some(tls) = &self.tls else {
            to.reserve(PIECE);
            let (read, filled) = self.tcp.read(std::mem::take(to)).await;
            *to = filled;
            return read.map(|n| n > 0);
        };
        if tls.borrow().peer_closed() {
            return Ok(false);
        }
        let mut sealed = self.sealed.take();
        sealed.clear();
        sealed.reserve(PIECE);
        let (read, sealed) = self.tcp.read(sealed).await;
        if read? == 0 {
            // An end that TLS did not announce may be somebody else's cut.
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut tls = tls.borrow_mut();
        tls.read_tls(&sealed).map_err(other_tls)?;
        to.append(tls.plaintext());
        self.sealed.replace(sealed);
        Ok(true)
    }

    /// Says that nothing more is sent.
    pub fn end(&self) {
        // A connection that is gone needs no goodbye.
        let _ = self.tcp.shutdown(std::net::Shutdown::Write);
    }
}

fn other_tls(e: impl std::fmt::Display) -> io::Error {
    other(format!("TLS failed: {e}"))
}
