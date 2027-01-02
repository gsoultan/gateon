// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Sockets that stay open from one gateway to the next.

use std::net::SocketAddr;
use std::os::fd::AsRawFd;

use beerus::{Logger, Result};
use kinetio::net::{TcpListener, UdpSocket};

use super::control::Control;
use crate::data::handed::Handed;
pub use crate::data::handed::{Spot, Wire};

impl Spot {
    /// Where every core has a socket of its own for connections.
    pub fn tcp(addr: SocketAddr) -> Self {
        Self { wire: Wire::Tcp, addr, is_shared: true }
    }

    /// The same for datagrams, unless one core has them all.
    pub fn udp(addr: SocketAddr, is_shared: bool) -> Self {
        Self { wire: Wire::Udp, addr, is_shared }
    }
}

/// The sockets of this gateway that outlive it. That one cannot be kept is no
/// reason not to listen on it: it is told, and is opened anew the next time.
#[derive(Debug, Default)]
pub struct Sockets(Handed);

impl Sockets {
    /// Takes those of the gateway before this one, and lets go of what is at
    /// none of the addresses that are `wanted`, with how many sockets each
    /// has. Goes before there is any other thread.
    pub fn take(control: &Control, log: &Logger, wanted: &[(Spot, usize)]) -> Self {
        let start = &control.env().start;
        let mut handed = Handed::take(start.notify.as_deref());
        let gone = handed.expect(wanted);
        let left = if start.keeps_sockets { Ok(()) } else { handed.leave() };
        match gone.and_then(|gone| left.map(|()| gone)) {
            Ok(gone) if gone.is_empty() => {}
            Ok(gone) => log.info("sockets that nobody listens on any more are closed", &[("sockets", &gone.join(", "))]),
            Err(e) => log.warn("the service manager still holds sockets that it should not", &[("err", &e)]),
        }
        let kept = handed.len();
        if kept > 0 {
            log.info("sockets of the gateway before this one stayed open, and are listened on", &[("sockets", &kept)]);
        }
        Self(handed)
    }

    /// Whether one of the gateway before this one is there.
    pub fn has(&self, spot: Spot) -> bool {
        self.0.has(spot)
    }

    /// The one for connections that was there before.
    pub fn tcp(&self, addr: SocketAddr) -> Option<TcpListener> {
        self.0.tcp(Spot::tcp(addr)).map(Into::into)
    }

    /// The one for datagrams that was there before.
    pub fn udp(&self, spot: Spot) -> Option<UdpSocket> {
        self.0.udp(spot).map(Into::into)
    }

    /// Opens one that stays open from now on.
    ///
    /// # Errors
    /// Those of `open`.
    pub fn open<T: AsRawFd>(&self, log: &Logger, spot: Spot, open: impl FnOnce(SocketAddr) -> std::io::Result<T>) -> Result<T> {
        let opened = open(spot.addr)?;
        if let Err(e) = self.0.keep(spot, opened.as_raw_fd()) {
            log.warn("a listening socket does not stay open when the gateway restarts", &[("addr", &spot.addr), ("err", &e)]);
        }
        Ok(opened)
    }
}
