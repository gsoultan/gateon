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

/// The most a request's body may hold: what a middleware reads whole has to
/// fit in memory many times over.
const MOST_BODY: usize = 10 * 1024 * 1024;
/// The longest head of a request.
const MOST_HEAD: usize = 64 * 1024;
/// How long an idle client is kept.
const IDLE: Duration = Duration::from_secs(60);

impl<S: Service + 'static> Listening<S> {
    fn listener(&self) -> Result<(TcpListener, Option<Arc<ServerConfig>>)> {
        let tls = if self.door.is_tls { Some(self.traffic.control().server_tls()?) } else { None };
        let listener = TcpListener::bind_reuseport(self.door.socket()?)?;
        Ok((listener, tls.map(|tls| Arc::new(ServerConfig::from_rustls(tls)))))
    }

    pub(super) async fn requests(&self) -> Result<()> {
        let Some((listener, tls)) = self.ready(|| self.listener()).await else { return Ok(()) };
        let _listened = self.begin();
        let mut config = Config::default();
        (config.max_body_size, config.max_head_size) = (MOST_BODY, MOST_HEAD);
        (config.request_timeout, config.keep_alive_timeout) = (self.door.reading, IDLE);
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
