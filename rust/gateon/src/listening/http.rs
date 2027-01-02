// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! An entrypoint for requests.

use std::sync::Arc;
use std::time::Duration;

use beerus::{Error, Result};
use kinetio::net::TcpListener;
use kinetio_http::tls::ServerConfig;
use kinetio_http::{Config, CoreServer, Service};

use super::Listening;
use crate::config::TrafficEnv;

/// The most a request's body may hold: what a middleware reads whole has to
/// fit in memory many times over.
const MOST_BODY: usize = 10 * 1024 * 1024;
/// The longest head of a request.
const MOST_HEAD: usize = 64 * 1024;
/// How long an idle client is kept.
const IDLE: Duration = Duration::from_secs(60);

/// What a client may send: a request within `reading`, with a head and with
/// others beside it as the environment says, if it does.
fn limits(reading: Duration, env: &TrafficEnv) -> Config {
    let (head, streams) = env.heads;
    let mut config = Config::default();
    (config.max_body_size, config.max_head_size) = (MOST_BODY, head.unwrap_or(MOST_HEAD));
    (config.request_timeout, config.keep_alive_timeout) = (reading, IDLE);
    config.handshake_timeout = env.handshake;
    if let Some(streams) = streams.and_then(|most| u32::try_from(most).ok()) {
        config.max_concurrent_streams = streams;
    }
    config
}

impl<S: Service + 'static> Listening<S> {
    fn listener(&self) -> Result<(TcpListener, Option<Arc<ServerConfig>>)> {
        let tls = if self.door.is_tls { Some(self.traffic.control().server_tls()?) } else { None };
        let listener = self.bind()?;
        Ok((listener, tls.map(Arc::new)))
    }

    pub(super) async fn requests(&self) -> Result<()> {
        let Some((listener, tls)) = self.ready(|| self.listener()).await else { return Ok(()) };
        let _listened = self.begin();
        let config = limits(self.door.reading, &self.traffic.control().env().traffic);
        let service = self.traffic.serve(self.door.clone(), self.gate.clone());
        let server =
            CoreServer::new(service, config).with_shutdown(self.requests.clone()).limit_connections(&self.limit.requests);
        let server = match tls {
            Some(tls) => server.listen_tls(listener, tls),
            None => server.listen(listener),
        };
        server.serve().await.map_err(Error::from)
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
            let config = limits(Duration::from_secs(7), &TrafficEnv { heads, ..traffic });
            assert_eq!(config.handshake_timeout, Duration::from_secs(5));
            (config.request_timeout.as_secs(), config.max_head_size, config.max_concurrent_streams)
        };
        assert_eq!(of((None, None)), (7, 64 * 1024, 100));
        assert_eq!(of((Some(4_096), Some(20))), (7, 4_096, 20));
        Ok(())
    }
}
