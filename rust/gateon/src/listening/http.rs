// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! An entrypoint for requests.

use std::sync::Arc;
use std::time::Duration;

use beerus::{Error, Result};
use kinetio::future::join;
use kinetio::net::{TcpListener, UdpSocket};
use kinetio_http::tls::ServerConfig;
use kinetio_http::{Config, CoreServer, Service};

use super::Listening;
use crate::config::TrafficEnv;
use crate::domain::fail::invalid;
use crate::usecase::{Quic, Spot};

/// The most a request's body may hold: what a middleware reads whole has to
/// fit in memory many times over.
const MOST_BODY: usize = 10 * 1024 * 1024;
/// The longest head of a request.
const MOST_HEAD: usize = 64 * 1024;
/// How long an idle client is kept.
const IDLE: Duration = Duration::from_secs(60);

/// What a client may send: a request within `reading`, with a head and with
/// others beside it as the environment says, if it does. A large machine has
/// room for more of them.
fn limits(reading: Duration, env: &TrafficEnv, (is_large, is_quic): (bool, bool)) -> Config {
    let (head, streams) = env.heads;
    let streams = if is_quic { env.quic_streams } else { streams };
    let mut config = Config::default();
    (config.max_body_size, config.max_head_size) = (MOST_BODY, head.unwrap_or(MOST_HEAD));
    (config.request_timeout, config.keep_alive_timeout) = (reading, IDLE);
    config.handshake_timeout = env.handshake;
    let usual = if is_large { 250 } else { 100 };
    config.max_concurrent_streams = streams.and_then(|most| u32::try_from(most).ok()).unwrap_or(usual);
    config
}

impl<S: Service + 'static> Listening<S> {
    fn listener(&self) -> Result<(TcpListener, Option<Arc<ServerConfig>>)> {
        let tls = if self.door.is_tls { Some(self.traffic.control().server_tls()?) } else { None };
        let listener = self.bind()?;
        Ok((listener, tls.map(Arc::new)))
    }

    /// Serves what comes over TCP and what comes over QUIC beside each other:
    /// neither waits for the other's socket.
    pub(super) async fn requests(&self) -> Result<()> {
        let (over_tcp, over_quic) = join(self.over_tcp(), self.over_quic()).await;
        over_tcp.and(over_quic)
    }

    /// What both have alike, the limit on clients included.
    fn server(&self, is_quic: bool) -> CoreServer<impl Service + use<S>> {
        let control = self.traffic.control();
        let config = limits(self.door.reading, &control.env().traffic, (control.tier() == "enterprise", is_quic));
        let service = self.traffic.serve(self.door.clone(), self.gate.clone());
        CoreServer::new(service, config).with_shutdown(self.requests.clone()).limit_connections(&self.limit.requests)
    }

    async fn over_tcp(&self) -> Result<()> {
        if !self.door.has_tcp {
            return Ok(());
        }
        let Some((listener, tls)) = self.ready(|| self.listener()).await else { return Ok(()) };
        let _listened = self.begin();
        let server = match tls {
            Some(tls) => self.server(false).listen_tls(listener, tls),
            None => self.server(false).listen(listener),
        };
        server.serve().await.map_err(Error::from)
    }

    async fn over_quic(&self) -> Result<()> {
        let Some(quic) = self.door.quic.as_deref().filter(|_| self.limit.take_quic()) else { return Ok(()) };
        if !self.door.is_tls {
            let e = invalid("HTTP/3 is always encrypted, and TLS is off here");
            self.log.warn("an entrypoint does not speak HTTP/3", &[("entrypoint", &self.door.id), ("err", &e)]);
            return Ok(());
        }
        let open = || {
            let tls = Arc::new(self.traffic.control().server_tls()?);
            let (spot, sockets) = (Spot::udp(self.door.socket()?, false), &self.limit.sockets);
            Ok((sockets.udp(spot).map_or_else(|| sockets.open(&self.log, spot, UdpSocket::bind), Ok)?, tls))
        };
        let Some((socket, tls)) = self.ready(open).await else { return Ok(()) };
        let _listened = (!self.door.has_tcp).then(|| self.begin());
        quic.set_open(true);
        let _open = Open(quic);
        self.server(true).listen_h3(socket, tls).serve().await.map_err(Error::from)
    }
}

/// HTTP/3 is spoken for as long as this lives.
struct Open<'a>(&'a Quic);

impl Drop for Open<'_> {
    fn drop(&mut self) {
        self.0.set_open(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch;
    use crate::usecase::object_tests::started;

    #[test]
    fn the_environment_says_how_much_a_client_may_send() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let traffic = started(&dir)?.env().traffic;
        let of = |heads| {
            let config = limits(Duration::from_secs(7), &TrafficEnv { heads, ..traffic }, (false, false));
            assert_eq!(config.handshake_timeout, Duration::from_secs(5));
            (config.request_timeout.as_secs(), config.max_head_size, config.max_concurrent_streams)
        };
        assert_eq!(of((None, None)), (7, 64 * 1024, 100));
        assert_eq!(of((Some(4_096), Some(20))), (7, 4_096, 20));
        let of = |quic_streams, is| {
            let env = TrafficEnv { heads: (None, Some(20)), quic_streams, ..traffic };
            limits(Duration::from_secs(7), &env, is).max_concurrent_streams
        };
        assert_eq!((of(None, (false, true)), of(None, (true, true)), of(Some(30), (true, true))), (100, 250, 30));
        assert_eq!(of(Some(30), (true, false)), 20);
        Ok(())
    }
}
