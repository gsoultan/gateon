// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Passing bytes and datagrams on that are no HTTP.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::time::{Duration, Instant};

use kinetio::future::select;
use kinetio::net::{TcpStream, UdpSocket};
use kinetio::time::sleep;

use super::plan::{Pool, Way};
use crate::data::upstream::{Aim, Upstream};
use crate::domain::balance::Open;
use crate::domain::policy::Work;

/// How much of a stream is held on its way, in each direction.
const PIECE: usize = 16 * 1024;
/// The most a datagram can hold.
const DATAGRAM: usize = 64 * 1024;
/// How long a client of a UDP service is remembered when nobody says.
const REMEMBERED: Duration = Duration::from_secs(60);

impl Way {
    /// Whether a client may use a route that carries no requests: only
    /// where it comes from can be judged.
    pub fn admits(&self, client: IpAddr) -> bool {
        let is_admitted = |work: &Work| match work {
            Work::Addresses(addresses) => addresses.admits(client),
            _ => false,
        };
        self.broken.is_none() && self.chain.iter().all(|link| is_admitted(&link.policy.work))
    }
}

/// Connects a client to one of the backends and carries what both say, until
/// both are done or neither has said anything for `idle`.
///
/// # Errors
/// Why there is no backend, or which connection was lost.
pub async fn relay(upstream: &Upstream, pool: &Pool, client: &TcpStream, idle: Option<Duration>) -> io::Result<()> {
    client.set_nodelay(true)?;
    // Those that did not answer stay counted as busy meanwhile, so that
    // another one is tried.
    let mut tried = Vec::new();
    let (backend, opened) = loop {
        let Some(backend) = pool.choose() else { return Err(io::Error::other("no backend is in rotation")) };
        let open = Open::at(backend);
        match upstream.open(&Aim { backend, tls: None }).await {
            Ok(wire) => {
                upstream.tell(backend, Ok(()));
                break (open, wire.into_plain());
            }
            Err(e) if tried.len() + 1 >= pool.backends.len() => return Err(e),
            Err(_) => tried.push(open),
        }
    };
    tried.clear();
    if pool.has_proxy_header {
        opened.write_all(proxy_header(client.peer_addr()?, client.local_addr()?).into_bytes()).await.0?;
    }
    let last = Cell::new(Instant::now());
    let carried = kinetio::future::select(both(client, &opened, &last), silence(&last, idle)).await;
    drop(backend);
    match carried {
        kinetio::future::Either::Left(carried) => carried,
        kinetio::future::Either::Right(()) => Err(io::ErrorKind::TimedOut.into()),
    }
}

/// Both directions, each until its end. One that fails ends the other.
async fn both(client: &TcpStream, backend: &TcpStream, last: &Cell<Instant>) -> io::Result<()> {
    let (mut up, mut down) = (Box::pin(carry(client, backend, last)), Box::pin(carry(backend, client, last)));
    match select(&mut up, &mut down).await {
        kinetio::future::Either::Left(done) => done.map(|()| down)?.await,
        kinetio::future::Either::Right(done) => done.map(|()| up)?.await,
    }
}

async fn carry(from: &TcpStream, to: &TcpStream, last: &Cell<Instant>) -> io::Result<()> {
    let mut piece = Vec::with_capacity(PIECE);
    loop {
        piece.clear();
        let (read, filled) = from.read(piece).await;
        if read? == 0 {
            // One that has gone already needs no goodbye.
            let _ = to.shutdown(std::net::Shutdown::Write);
            return Ok(());
        }
        last.set(Instant::now());
        let (sent, back) = to.write_all(filled).await;
        sent?;
        piece = back;
    }
}

/// Ends once nothing has moved for `idle`; never when there is no bound. A
/// peer that vanished without a word would hold its connection for ever.
async fn silence(last: &Cell<Instant>, idle: Option<Duration>) {
    let Some(idle) = idle else { return std::future::pending().await };
    while let Some(left) = idle.checked_sub(last.get().elapsed()).filter(|left| !left.is_zero()) {
        sleep(left).await;
    }
}

/// Says who the client is, as version 1 of the PROXY protocol has it.
fn proxy_header(client: SocketAddr, here: SocketAddr) -> String {
    let (from, to) = (client.ip().to_canonical(), here.ip().to_canonical());
    let family = if from.is_ipv4() && to.is_ipv4() { "TCP4" } else { "TCP6" };
    format!("PROXY {family} {from} {to} {} {}\r\n", client.port(), here.port())
}

/// A client of a UDP service, and the socket its backend answers at.
struct Session {
    socket: UdpSocket,
    last: Cell<Instant>,
    way: u64,
}

/// The clients of one UDP entrypoint, on one core.
pub struct Datagrams {
    here: Rc<UdpSocket>,
    /// The most clients at once. Where a datagram says it comes from is
    /// whatever its sender wrote there.
    most: usize,
    sessions: RefCell<HashMap<SocketAddr, Rc<Session>>>,
}

impl Datagrams {
    /// Nobody yet.
    pub fn at(here: UdpSocket, most: usize) -> Rc<Self> {
        Rc::new(Self { here: Rc::new(here), most, sessions: RefCell::default() })
    }

    /// Waits for the next datagram.
    ///
    /// # Errors
    /// When the socket cannot be read.
    pub async fn next(&self, buffer: Vec<u8>) -> (io::Result<SocketAddr>, Vec<u8>) {
        let (read, filled) = self.here.recv_from(buffer).await;
        (read.map(|(_, from)| from), filled)
    }

    /// A buffer that any datagram fits in.
    pub fn buffer() -> Vec<u8> {
        Vec::with_capacity(DATAGRAM)
    }

    /// Passes a datagram on to the backend its sender has been given.
    ///
    /// # Errors
    /// Why it was not passed on.
    pub async fn pass(
        self: &Rc<Self>,
        upstream: &Upstream,
        way: &Way,
        from: SocketAddr,
        data: Vec<u8>,
    ) -> (io::Result<()>, Vec<u8>) {
        let pool = match &way.pool {
            Some(pool) => pool,
            None => return (Err(io::Error::other("there is no such service")), data),
        };
        let known = self.sessions.borrow().get(&from).filter(|s| s.way == pool.settings).cloned();
        let session = match known {
            Some(session) => session,
            None => match self.open(upstream, pool, from).await {
                Ok(session) => session,
                Err(e) => return (Err(e), data),
            },
        };
        session.last.set(Instant::now());
        let (sent, data) = session.socket.send(data).await;
        (sent.map(|_| ()), data)
    }

    async fn open(self: &Rc<Self>, upstream: &Upstream, pool: &Pool, from: SocketAddr) -> io::Result<Rc<Session>> {
        if self.sessions.borrow().len() >= self.most {
            return Err(io::Error::other("there are as many clients as there may be"));
        }
        let Some(backend) = pool.choose() else { return Err(io::Error::other("no backend is in rotation")) };
        let to = upstream.address(&backend.target.host, backend.target.port).await?;
        let any: IpAddr = if to.is_ipv4() { [0u8; 4].into() } else { [0u16; 8].into() };
        let socket = UdpSocket::bind(SocketAddr::new(any, 0))?;
        socket.connect(to)?;
        let session = Rc::new(Session { socket, last: Cell::new(Instant::now()), way: pool.settings });
        self.sessions.borrow_mut().insert(from, session.clone());
        let (all, mine, open, idle) = (self.clone(), session.clone(), Open::at(backend), pool.remembered.unwrap_or(REMEMBERED));
        drop(kinetio::spawn(async move {
            let _open = open;
            all.answer(&mine, from, idle).await;
            let mut sessions = all.sessions.borrow_mut();
            if sessions.get(&from).is_some_and(|now| Rc::ptr_eq(now, &mine)) {
                sessions.remove(&from);
            }
        }));
        Ok(session)
    }

    /// Carries what the backend says to one client, until neither has said
    /// anything for `idle`.
    async fn answer(&self, session: &Session, to: SocketAddr, idle: Duration) {
        let answers = async {
            let mut data = Self::buffer();
            loop {
                data.clear();
                let (read, filled) = session.socket.recv(data).await;
                if read.is_err() {
                    return;
                }
                session.last.set(Instant::now());
                data = self.here.send_to(filled, to).await.1;
            }
        };
        let answers = std::pin::pin!(answers);
        select(answers, std::pin::pin!(silence(&session.last, Some(idle)))).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_backend_is_told_who_the_client_is() {
        let header = |from: &str, to: &str| Some(proxy_header(from.parse().ok()?, to.parse().ok()?));
        let four = header("[::ffff:192.0.2.1]:4000", "[::ffff:10.0.0.1]:25");
        assert_eq!(four.as_deref(), Some("PROXY TCP4 192.0.2.1 10.0.0.1 4000 25\r\n"));
        let six = header("[2001:db8::1]:4000", "[2001:db8::2]:25");
        assert_eq!(six.as_deref(), Some("PROXY TCP6 2001:db8::1 2001:db8::2 4000 25\r\n"));
    }
}
