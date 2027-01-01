// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whether the process is alive, and whether it should get traffic.

use std::sync::Arc;

use beerus::Ctx;
use kinetio_http::{Request, Response};

use super::api::Api;
use crate::usecase::Control;

/// Binds the probes.
pub fn bind(api: &mut Api, control: &Arc<Control>) {
    api.rest.handle_fn("GET /healthz", async |_: Ctx, _: &Request<'_>| Response::text("ok"));
    let control = control.clone();
    api.rest.handle_fn("GET /readyz", async move |_: Ctx, _: &Request<'_>| match control.why_degraded() {
        // The traffic is carried all the same: a 503 would turn a gateway
        // nobody can sign in to into one that is down.
        // Why is for the log: anybody may ask here.
        Some(_) => Response::text("ready, degraded: the accounts database cannot be used"),
        None => Response::text("ready"),
    });
    api.open.extend(["/healthz".to_owned(), "/readyz".to_owned(), "/grpc.health.v1.Health/Check".to_owned()]);
}
