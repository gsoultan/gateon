// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Another host's log, and the connection to it.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

use kinetio::net::{TcpStream, UdpSocket};
use kinetio::time::timeout;
use kinetio_http::tls::ClientConfig;

use super::upstream::Wire;
use crate::domain::syslog::{Receiver, Way, framed};

/// How long it may take to open a connection, and to take a message.
const PATIENCE: Duration = Duration::from_secs(5);

/// A connection to it.
#[derive(Debug)]
pub enum Line {
    /// Messages one by one.
    Loose(UdpSocket),
    /// One after the other.
    Stream(Box<Wire>, Way),
}

async fn within<T>(work: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    timeout(PATIENCE, work).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

async fn addresses(to: &Receiver) -> io::Result<Vec<SocketAddr>> {
    let (host, port) = (to.host.clone(), to.port);
    kinetio::spawn_blocking(move || (host.as_str(), port).to_socket_addrs().map(Iterator::collect)).await
}

async fn open(to: &Receiver, tls: &ClientConfig) -> io::Result<Line> {
    let mut last = io::Error::other("its name has no address");
    for addr in addresses(to).await? {
        let opened = match to.way {
            Way::Udp => {
                let any = if addr.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
                let socket = UdpSocket::bind(SocketAddr::new(any, 0));
                socket.and_then(|socket| socket.connect(addr).map(|()| Line::Loose(socket)))
            }
            Way::Tcp | Way::Tls => match TcpStream::connect(addr).await {
                Ok(tcp) => {
                    let tls = (to.way == Way::Tls).then_some((tls, to.host.as_str()));
                    return Ok(Line::Stream(Box::new(Wire::secured(tcp, tls).await?), to.way));
                }
                Err(e) => Err(e),
            },
        };
        match opened {
            Ok(line) => return Ok(line),
            Err(e) => last = e,
        }
    }
    Err(last)
}

impl Line {
    /// Opens one.
    ///
    /// # Errors
    /// Why there is none.
    pub async fn open(to: &Receiver, tls: &ClientConfig) -> io::Result<Self> {
        within(open(to, tls)).await
    }

    /// Whether the other end is still there, as far as it can be known.
    pub async fn is_open(&self) -> bool {
        match self {
            Self::Loose(_) => true,
            Self::Stream(wire, _) => wire.is_open().await,
        }
    }

    /// Sends a message.
    ///
    /// # Errors
    /// When it is not sent, or maybe not.
    pub async fn send(&self, message: &str) -> io::Result<()> {
        let way = if let Self::Stream(_, way) = self { *way } else { Way::Udp };
        self.write(framed(way, message)).await
    }

    /// Sends these bytes as they are.
    ///
    /// # Errors
    /// As [`Self::send`].
    pub async fn write(&self, mut bytes: Vec<u8>) -> io::Result<()> {
        let sent = async {
            match self {
                Self::Loose(socket) => socket.send(bytes).await.0.map(drop),
                Self::Stream(wire, _) => wire.send(&mut bytes).await,
            }
        };
        within(sent).await
    }
}
