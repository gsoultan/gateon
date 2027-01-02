// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Listening at one entrypoint, on one core.

use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use beerus::app::Lifecycle;
use beerus::{BoxFuture, Ctx, Logger, Result, Server};
use kinetio::future::select;
use kinetio::net::TcpListener;
use kinetio::time::sleep;
use kinetio_http::{ConnectionLimit, Service, Shutdown};

use self::claim::Claim;
use crate::transport::Traffic;
use crate::usecase::{Door, Kind, Places, Sockets, Spot};

mod claim;
mod http;
mod tcp;
mod udp;

/// How long until an address that is taken is tried again.
const AGAIN: Duration = Duration::from_secs(5);
/// How often the connections to the backends are looked through, and how soon
/// the dashboard has what came.
const SWEEP: Duration = Duration::from_secs(5);

/// What all cores count together at one entrypoint.
#[derive(Clone, Debug)]
pub struct Limit {
    requests: ConnectionLimit,
    streams: Arc<Places>,
    most: usize,
    claim: Claim,
    sockets: Arc<Sockets>,
    /// Whether a core has taken it on itself to speak HTTP/3: its datagrams
    /// cannot be shared out.
    has_quic: Arc<AtomicBool>,
}

impl Limit {
    /// So many clients at once, and so many connections of one.
    pub fn new(most: usize, each: usize) -> Self {
        Self {
            requests: ConnectionLimit::new(most).per_address(each).except_loopback(),
            streams: Places::new(most, each),
            most,
            claim: Claim::default(),
            sockets: Arc::default(),
            has_quic: Arc::default(),
        }
    }

    /// With the sockets that stay open from one gateway to the next.
    pub fn keeping(self, sockets: &Arc<Sockets>) -> Self {
        Self { sockets: sockets.clone(), ..self }
    }

    /// Whether this core is the one to speak HTTP/3.
    fn take_quic(&self) -> bool {
        !self.has_quic.swap(true, Ordering::Relaxed)
    }
}

/// The sockets that so many cores have at `door`. One without an address has
/// none yet.
pub fn spots(door: &Door, cores: usize) -> Vec<(Spot, usize)> {
    let Ok(at) = door.socket() else { return Vec::new() };
    let over_tcp = (Spot::tcp(at), cores);
    match door.kind {
        Kind::Http => {
            let over_quic = (door.is_tls && door.quic.is_some()).then(|| (Spot::udp(at, false), 1));
            door.has_tcp.then_some(over_tcp).into_iter().chain(over_quic).collect()
        }
        Kind::Stream => vec![over_tcp],
        Kind::Datagrams => vec![(Spot::udp(at, true), cores)],
    }
}

/// One entrypoint's listener.
pub struct Listening<S> {
    door: Door,
    limit: Limit,
    traffic: Rc<Traffic>,
    gate: Rc<S>,
    log: Logger,
    requests: Shutdown,
    life: Lifecycle,
}

impl<S: Service + 'static> Listening<S> {
    /// Listens at `door` once it is served.
    pub fn at(door: Door, limit: Limit, traffic: &Rc<Traffic>, gate: &Rc<S>, log: &Logger) -> Self {
        let (traffic, gate, log) = (traffic.clone(), gate.clone(), log.clone());
        Self { door, limit, traffic, gate, log, requests: Shutdown::default(), life: Lifecycle::new() }
    }

    /// What `open` opens, as soon as it can. What keeps one entrypoint from
    /// being listened at is no reason to stop the others.
    async fn ready<T>(&self, open: impl Fn() -> Result<T>) -> Option<T> {
        let mut is_told = false;
        while !self.life.is_stopped() {
            match open() {
                Ok(listener) => return Some(listener),
                Err(e) if !is_told => {
                    is_told = true;
                    self.traffic.control().set_listening(&self.door.id, false);
                    let about: [(&str, &dyn std::fmt::Display); 3] =
                        [("entrypoint", &self.door.id), ("addr", &self.door.address), ("err", &e)];
                    self.log.error("an entrypoint cannot be listened at, and is tried again", &about);
                }
                Err(_) => {}
            }
            select(std::pin::pin!(sleep(AGAIN)), std::pin::pin!(self.life.stopped())).await;
        }
        None
    }

    /// A listener for connections, where nobody but this gateway has one.
    fn bind(&self) -> Result<TcpListener> {
        let at = self.door.socket()?;
        let (claim, sockets) = (&self.limit.claim, &self.limit.sockets);
        let open = || sockets.open(&self.log, Spot::tcp(at), TcpListener::bind_reuseport);
        claim.open(|| sockets.tcp(at), || Ok(std::net::TcpListener::bind(at)?), open)
    }

    async fn run(&self) -> Result<()> {
        match self.door.kind {
            Kind::Http => self.requests().await,
            Kind::Stream => self.streams().await,
            Kind::Datagrams => self.datagrams().await,
        }
    }

    fn begin(&self) -> Listened<'_> {
        self.traffic.control().set_listening(&self.door.id, true);
        Listened { traffic: &self.traffic, id: &self.door.id }
    }
}

/// An entrypoint is listened at for as long as this lives.
struct Listened<'a> {
    traffic: &'a Traffic,
    id: &'a str,
}

impl Drop for Listened<'_> {
    fn drop(&mut self) {
        self.traffic.control().set_listening(self.id, false);
    }
}

impl<S: Service + 'static> Server for Listening<S> {
    fn serve(&self, _: Ctx) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let _running = self.life.start();
            self.run().await
        })
    }

    fn shutdown(&self, ctx: Ctx) -> BoxFuture<'_, Result<()>> {
        self.door.quic.iter().for_each(|quic| quic.set_open(false));
        self.requests.shutdown();
        Box::pin(async move { self.life.stop_and_wait(&ctx).await })
    }

    fn name(&self) -> String {
        format!("entrypoint {}", self.door.id)
    }
}

/// Closes the connections to backends that nobody needs, and hands over what
/// was counted, from time to time.
pub struct Sweeper(pub Rc<Traffic>);

impl Server for Sweeper {
    fn serve(&self, ctx: Ctx) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            while ctx.run(sleep(SWEEP)).await.is_ok() {
                self.0.sweep();
            }
            Ok(())
        })
    }

    fn shutdown(&self, _: Ctx) -> BoxFuture<'_, Result<()>> {
        // What came last is written before the gateway ends.
        self.0.sweep();
        Box::pin(async { Ok(()) })
    }

    fn name(&self) -> String {
        "backend connections".into()
    }
}
