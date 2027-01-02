// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The management API over HTTP: REST, and the same operations over
//! Connect, gRPC and gRPC-Web.
//!
//! [`Gate`] decides which requests get in at all, [`Api`] binds each
//! operation once for every protocol, [`dashboard`] is the pages, and the
//! other modules are the operations.

mod accounts;
mod advice;
mod answer;
mod antivirus;
mod api;
mod caller;
mod certificates;
mod crowd;
mod dashboard;
mod diagnose;
mod exposition;
mod findings;
mod flow;
mod form;
mod gate;
mod geoip;
mod health;
mod logs;
mod measures;
mod objects;
mod outward;
mod parcel;
mod publish;
mod rules;
mod settings;
mod shield;
mod sign_in;
mod system;
mod traffic;
mod trail;
mod transfer;
mod trust;
mod watch;

use std::rc::Rc;
use std::sync::Arc;

use beerus::{Result, log::Logger};

use crate::config::Management;
use crate::usecase::Control;
pub use advice::Advice;
pub use answer::register;
use api::Api;
use gate::Gate;
pub use traffic::{Traffic, limits};

/// The management plane of one core.
///
/// # Errors
/// When two operations claim one path.
pub fn service(control: &Arc<Control>, management: &Rc<Management>, log: &Logger) -> Result<impl kinetio_http::Service + use<>> {
    let mut api = Api::new(control.clone(), log.clone());
    sign_in::bind(&mut api);
    accounts::bind(&mut api);
    objects::bind(&mut api);
    settings::bind(&mut api);
    transfer::bind(&mut api);
    trail::bind(&mut api);
    certificates::bind(&mut api);
    trust::bind(&mut api);
    system::bind(&mut api);
    rules::bind(&mut api);
    findings::bind(&mut api);
    diagnose::bind(&mut api);
    measures::bind(&mut api);
    logs::bind(&mut api);
    geoip::bind(&mut api);
    outward::bind(&mut api);
    antivirus::bind(&mut api);
    publish::bind(&mut api);
    health::bind(&mut api, control);
    Gate::new(api, control.clone(), management.clone())
}

#[cfg(test)]
mod finding_tests;
#[cfg(test)]
mod tests;
