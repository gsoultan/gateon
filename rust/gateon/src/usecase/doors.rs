// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The entrypoints, as places to listen at.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use beerus::{Error, Result};
use gateon_proto::v1::entry_point::{Protocol, Type};
use gateon_proto::v1::{self, EntryPoint};

use super::control::Control;
use crate::domain::{entrypoint, onward, routing};

/// The usual time a client has to send its request.
const READING: Duration = Duration::from_secs(15);

/// What is spoken at an entrypoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Requests.
    Http,
    /// Bytes that are passed on as they come.
    Stream,
    /// Datagrams.
    Datagrams,
}

/// HTTP/3 at an entrypoint, which has a socket of its own.
#[derive(Debug)]
pub struct Quic {
    /// What tells the clients that came over TCP of it.
    pub advert: String,
    is_open: AtomicBool,
}

impl Quic {
    /// At this port.
    fn at(port: u16) -> Self {
        // A browser that finds nothing there any more goes back to TCP.
        Self { advert: format!("h3=\":{port}\"; ma=2592000"), is_open: AtomicBool::new(false) }
    }

    /// Says whether anybody is listening.
    pub fn set_open(&self, is_so: bool) {
        self.is_open.store(is_so, Ordering::Relaxed);
    }

    /// Whether anybody is listening. Nobody is told of it before.
    pub fn is_open(&self) -> bool {
        self.is_open.load(Ordering::Relaxed)
    }
}

/// An entrypoint to listen at.
#[derive(Clone, Debug)]
pub struct Door {
    /// The entrypoint's id.
    pub id: String,
    /// Where, as it was written.
    pub address: String,
    /// What is spoken there.
    pub kind: Kind,
    /// The most clients at once, unless there is no bound.
    pub most: Option<usize>,
    /// Whether it takes connections over TCP. One for requests may be there
    /// for HTTP/3 alone.
    pub has_tcp: bool,
    /// HTTP/3, if it is spoken there. All cores have the same.
    pub quic: Option<Arc<Quic>>,
    /// Whether it speaks TLS.
    pub is_tls: bool,
    /// The port its clients are sent on to when they should use TLS and do
    /// not, if there is one.
    pub onward: Option<u16>,
    /// How long a client may take to send its request.
    pub reading: Duration,
}

impl Door {
    /// The address to bind. A name is looked up now.
    ///
    /// # Errors
    /// When it has none.
    pub fn socket(&self) -> Result<SocketAddr> {
        socket(&self.address)
    }
}

/// Where that is. Without a host it is everywhere.
///
/// # Errors
/// When it is no address, or the host has none.
pub fn socket(address: &str) -> Result<SocketAddr> {
    let (host, port) = entrypoint::place(address)?;
    if host.is_empty() {
        return Ok(SocketAddr::new(everywhere(), port));
    }
    let mut found = (host, port).to_socket_addrs()?;
    found.next().ok_or_else(|| Error::internal_msg(format!("{host} has no address")))
}

/// Every address of both families, as `:443` is read everywhere. A machine
/// without IPv6, as many containers are, has those of one.
fn everywhere() -> IpAddr {
    let both = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    if UdpSocket::bind((both, 0)).is_ok() { both } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) }
}

/// The entrypoints that are being listened at, by id, and the addresses that
/// this gateway shares with others.
#[derive(Debug, Default)]
pub struct Listened(Mutex<BTreeMap<String, bool>>, pub(super) super::shared_address::Shared);

impl Control {
    /// The entrypoints, as they are now. A change to one is in
    /// force when the gateway starts again.
    pub fn doors(&self) -> Vec<Door> {
        let (all, routes) = (self.objects.all::<v1::EntryPoint>(), self.objects.all::<v1::Route>());
        let has_tcp = |e: &EntryPoint| e.protocols.contains(&Protocol::TcpProto);
        // One of the kind TCP is on a port that says nothing of what is
        // spoken there; its routes do.
        let is_stream = |e: &EntryPoint| {
            e.r#type == Type::Tcp
                && routes.values().any(|r| !r.disabled && routing::protocol(r) == "tcp" && routing::is_on(r, &e.id))
        };
        let kind = |e: &EntryPoint| match e.r#type {
            Type::Udp => Some(Kind::Datagrams),
            _ if is_stream(e) => Some(Kind::Stream),
            Type::Http3 => Some(Kind::Http),
            _ => has_tcp(e).then_some(Kind::Http),
        };
        let quic = |e: &EntryPoint| {
            let port = entrypoint::place(&e.address).ok().filter(|_| e.r#type == Type::Http3)?.1;
            Some(Arc::new(Quic::at(port)))
        };
        let is_tls = |e: &EntryPoint| e.tls.as_ref().is_some_and(|tls| tls.enabled);
        let secure = all.values().filter(|e| is_tls(e) && has_tcp(e) && kind(e) == Some(Kind::Http));
        let onward = onward::port(secure.filter_map(|e| entrypoint::place(&e.address).ok()).map(|(_, port)| port));
        let doors = all.values().filter_map(|e| Some((e, kind(e)?)));
        doors
            .map(|(e, kind)| Door {
                kind,
                most: usize::try_from(e.max_connections).ok().filter(|most| *most > 0),
                id: e.id.clone(),
                address: e.address.clone(),
                has_tcp: has_tcp(e),
                quic: quic(e),
                is_tls: is_tls(e),
                onward: onward.filter(|_| !is_tls(e)),
                reading: u64::try_from(e.read_timeout_ms).ok().filter(|ms| *ms > 0).map_or(READING, Duration::from_millis),
            })
            .collect()
    }

    /// Says whether an entrypoint is listened at, or why not has been told.
    pub fn set_listening(&self, id: &str, is_so: bool) {
        self.listened.0.lock().unwrap_or_else(PoisonError::into_inner).insert(id.to_owned(), is_so);
    }

    fn listening(&self, id: &str) -> Option<bool> {
        self.listened.0.lock().unwrap_or_else(PoisonError::into_inner).get(id).copied()
    }

    /// Whether an entrypoint is listened at.
    pub fn is_listening(&self, id: &str) -> bool {
        self.listening(id) == Some(true)
    }

    /// Whether it is known if it can be.
    pub fn is_settled(&self, id: &str) -> bool {
        self.listening(id).is_some()
    }
}
