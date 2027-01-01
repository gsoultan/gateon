// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Starting the gateway.

use std::rc::Rc;

use beerus::{App, Ctx, Error, Logger, Result, Server, grpcx};
use kinetio::net::TcpListener;
use kinetio_http::Config;

use crate::config::{Env, Management};
use crate::transport;
use crate::usecase::Control;

/// A body that no operation streams is read by the gate, under a limit of its
/// own; what arrives here has none.
const LEAST_BODY: usize = 16 * 1024;

/// Runs the gateway until it is told to stop.
///
/// # Errors
/// When the environment or the configuration cannot be used, or the
/// management address is taken.
pub fn run() -> Result<()> {
    let log = Logger::default();
    let env = Env::read()?;
    let workers = env.workers;
    let control = Control::open(env)?;
    let management = Management::of(control.env(), control.config().management.as_ref())?;
    transport::register();
    if management.is_open_to_all() {
        log.warn(
            "anybody who can reach this host can reach the management API: set management.allowed_ips",
            &[("addr", &management.addr)],
        );
    }
    if let Some(why) = control.why_degraded() {
        log.error("nobody can sign in until the database answers", &[("err", &why)]);
    }
    if let Some(token) = control.setup_token() {
        log.info("open the dashboard to set this gateway up; it asks for the setup token", &[("setup_token", &token)]);
    }
    // Tried once here, for one clear message instead of one from each core.
    TcpListener::bind_reuseport(management.addr).map_err(|e| {
        Error::internal_msg(format!(
            "the management listener cannot use {}: {e} (set GATEON_MANAGEMENT_PORT or management.port to a free port)",
            management.addr
        ))
    })?;
    log.info("the management API is listening", &[("addr", &management.addr)]);
    beerus::serve(workers, |_| {
        let log = Logger::default();
        let app = App::new("gateon").logger(log.clone());
        match listener(&control, &management, &log) {
            Ok(server) => app.server(server),
            Err(e) => app.server(Failed(e)),
        }
    })
}

fn listener(control: &std::sync::Arc<Control>, management: &Management, log: &Logger) -> Result<impl Server + use<>> {
    let service = transport::service(control, &Rc::new(management.clone()), log)?;
    let mut config = Config::default();
    config.max_body_size = LEAST_BODY;
    Ok(grpcx::Server::bind(management.addr, service)?.config(config))
}

/// Stops every core with the error one of them met while starting.
struct Failed(Error);

impl Server for Failed {
    fn serve(&self, _: Ctx) -> beerus::BoxFuture<'_, Result<()>> {
        Box::pin(async { Err(self.0.clone()) })
    }

    fn shutdown(&self, _: Ctx) -> beerus::BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}
