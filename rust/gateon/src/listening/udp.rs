// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! An entrypoint for datagrams.

use std::time::Duration;

use beerus::Result;
use kinetio::future::{Either, select};
use kinetio::net::UdpSocket;
use kinetio::time::sleep;
use kinetio_http::Service;

use super::Listening;
use crate::usecase::{Datagrams, Spot};

/// The most clients of one entrypoint at once, whatever the limit on
/// connections is: each has a socket of its own.
const MOST: usize = 4096;
/// How long until it is tried to read again after that failed.
const BREATH: Duration = Duration::from_millis(50);

impl<S: Service + 'static> Listening<S> {
    pub(super) async fn datagrams(&self) -> Result<()> {
        let open = || {
            let spot = Spot::udp(self.door.socket()?, true);
            let (claim, sockets) = (&self.limit.claim, &self.limit.sockets);
            let open = || sockets.open(&self.log, spot, UdpSocket::bind_reuseport);
            claim.open(|| sockets.udp(spot), || Ok(std::net::UdpSocket::bind(spot.addr)?), open)
        };
        let Some(socket) = self.ready(open).await else { return Ok(()) };
        let _listened = self.begin();
        let workers = self.traffic.control().env().workers.max(1);
        let all = Datagrams::at(socket, self.limit.most.min(MOST).div_ceil(workers));
        let stopped = self.life.stopped();
        let mut stopped = std::pin::pin!(stopped);
        let mut data = Datagrams::buffer();
        loop {
            data.clear();
            let next = Box::pin(all.next(data));
            let Either::Left((from, filled)) = select(next, &mut stopped).await else { return Ok(()) };
            data = filled;
            let Ok(from) = from else {
                sleep(BREATH).await;
                continue;
            };
            let way = self.traffic.stream(&self.door, from.ip());
            if let Some(way) = way {
                // One that cannot be passed on is lost, as datagrams may be.
                data = all.pass(self.traffic.upstream(), &way, from, data).await.1;
            }
        }
    }
}
