// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The entrypoints, as places to listen at.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Mutex, PoisonError};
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
        let (host, port) = entrypoint::place(&self.address)?;
        // Every address of both families, as `:443` is read everywhere.
        let all = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        if host.is_empty() {
            return Ok(SocketAddr::new(all, port));
        }
        let mut found = (host, port).to_socket_addrs()?;
        found.next().ok_or_else(|| Error::internal_msg(format!("{host} has no address")))
    }
}

/// The entrypoints that are being listened at, by id.
#[derive(Debug, Default)]
pub struct Listened(Mutex<BTreeSet<String>>);

impl Control {
    /// The entrypoints for HTTP, as they are now. A change to one is in
    /// force when the gateway starts again.
    pub fn doors(&self) -> Vec<Door> {
        let (all, routes) = (self.objects.all::<v1::EntryPoint>(), self.objects.all::<v1::Route>());
        // One of the kind TCP is on a port that says nothing of what is
        // spoken there; its routes do.
        let is_stream = |e: &EntryPoint| {
            e.r#type == Type::Tcp
                && routes.values().any(|r| !r.disabled && routing::protocol(r) == "tcp" && routing::is_on(r, &e.id))
        };
        let kind = |e: &EntryPoint| match e.r#type {
            Type::Udp => Some(Kind::Datagrams),
            _ if is_stream(e) => Some(Kind::Stream),
            _ => e.protocols.contains(&Protocol::TcpProto).then_some(Kind::Http),
        };
        let is_tls = |e: &EntryPoint| e.tls.as_ref().is_some_and(|tls| tls.enabled);
        let secure = all.values().filter(|e| is_tls(e) && kind(e) == Some(Kind::Http));
        let onward = onward::port(secure.filter_map(|e| entrypoint::place(&e.address).ok()).map(|(_, port)| port));
        let doors = all.values().filter_map(|e| Some((e, kind(e)?)));
        doors
            .map(|(e, kind)| Door {
                kind,
                most: usize::try_from(e.max_connections).ok().filter(|most| *most > 0),
                id: e.id.clone(),
                address: e.address.clone(),
                is_tls: is_tls(e),
                onward: onward.filter(|_| !is_tls(e)),
                reading: u64::try_from(e.read_timeout_ms).ok().filter(|ms| *ms > 0).map_or(READING, Duration::from_millis),
            })
            .collect()
    }

    /// Says whether an entrypoint is listened at.
    pub fn set_listening(&self, id: &str, is_so: bool) {
        let mut listened = self.listened.0.lock().unwrap_or_else(PoisonError::into_inner);
        if is_so {
            listened.insert(id.to_owned());
        } else {
            listened.remove(id);
        }
    }

    /// Whether an entrypoint is listened at.
    pub fn is_listening(&self, id: &str) -> bool {
        self.listened.0.lock().unwrap_or_else(PoisonError::into_inner).contains(id)
    }
}
