// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! An entrypoint for bytes that are no HTTP.

use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

use beerus::Result;
use kinetio::future::{Either, select};
use kinetio::net::{TcpListener, TcpStream};
use kinetio::time::sleep;
use kinetio_http::Service;

use super::Listening;
use crate::domain::fail::invalid;
use crate::transport::Traffic;
use crate::usecase::{Door, relay};

/// How long those who are connected have when the gateway stops.
const GRACE: Duration = Duration::from_secs(5);
/// How long until it is tried to accept again after that failed, such as
/// when there are too many files open.
const BREATH: Duration = Duration::from_millis(50);

impl<S: Service + 'static> Listening<S> {
    fn stream_listener(&self) -> Result<TcpListener> {
        if self.door.is_tls {
            return Err(invalid("a TCP route is on it, and its clients' TLS is for the service to answer: turn TLS off here"));
        }
        Ok(TcpListener::bind_reuseport(self.door.socket()?)?)
    }

    pub(super) async fn streams(&self) -> Result<()> {
        let Some(listener) = self.ready(|| self.stream_listener()).await else { return Ok(()) };
        let _listened = self.begin();
        let open = Rc::new(());
        let mut accepting = Box::pin(listener.accept());
        let stopped = self.life.stopped();
        let mut stopped = std::pin::pin!(stopped);
        while let Either::Left(accepted) = select(&mut accepting, &mut stopped).await {
            accepting = Box::pin(listener.accept());
            match accepted {
                Ok((client, from)) => self.carry(&open, client, from),
                Err(_) => sleep(BREATH).await,
            }
        }
        let end = Instant::now() + GRACE;
        while Rc::strong_count(&open) > 1 && Instant::now() < end {
            sleep(BREATH).await;
        }
        Ok(())
    }

    fn carry(&self, open: &Rc<()>, client: TcpStream, from: SocketAddr) {
        // Whoever gets no place is closed, and that is all that is told.
        let Some(place) = self.limit.streams.take(from.ip()) else { return };
        let (traffic, door, open) = (self.traffic.clone(), self.door.clone(), open.clone());
        drop(kinetio::spawn(async move {
            let _here = (place, open);
            carry(&traffic, &door, client, from).await;
        }));
    }
}

async fn carry(traffic: &Rc<Traffic>, door: &Door, client: TcpStream, from: SocketAddr) {
    let Some(way) = traffic.stream(door).filter(|way| way.admits(from.ip().to_canonical())) else { return };
    let Some(pool) = &way.pool else { return };
    let idle = traffic.control().env().traffic.quiet_relay;
    // That a backend cannot be reached has been told where it was tried; any
    // other end is one of the two having gone.
    let _ = relay(traffic.upstream(), pool, &client, idle).await;
}
