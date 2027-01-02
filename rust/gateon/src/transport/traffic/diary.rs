// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The line of a request in the access log.

use std::cell::Cell;
use std::fmt::Display;

use beerus::Level;
use kinetio_http::Request;

use super::reply::Id;
use super::tab::Tab;
use super::{Traffic, caller};
use crate::domain::policy::Work;
use crate::usecase::{Served, Way};

/// A request that may be written down when it is over, however it ends.
pub struct Diary<'a, 'b> {
    traffic: &'a Traffic,
    req: &'a Request<'b>,
    id: Id<'b>,
    tab: &'a Tab,
    entry: Option<&'a Served>,
    way: Cell<Option<&'a Way>>,
}

impl<'a, 'b> Diary<'a, 'b> {
    /// One for a request that has just come to `entry`.
    pub fn new(traffic: &'a Traffic, (req, id): (&'a Request<'b>, Id<'b>), tab: &'a Tab, entry: Option<&'a Served>) -> Self {
        Self { traffic, req, id, tab, entry, way: Cell::new(None) }
    }

    /// This route takes it.
    pub fn take(&self, way: &'a Way) {
        self.way.set(Some(way));
    }

    /// Under which name it is written down, if it is: the entrypoint's
    /// setting is for all that comes to it, and a route's middleware for all
    /// that the route takes, whatever stands before it.
    fn name(&self) -> Option<&'a str> {
        let way = self.way.get();
        let named = way.and_then(|way| {
            way.chain.iter().find_map(|link| if let Work::Log(name) = &link.policy.work { Some(name.as_deref()) } else { None })
        });
        if named.is_none() && !self.entry.is_some_and(|entry| entry.is_logged) {
            return None;
        }
        named.flatten().or_else(|| way.map(|way| way.id.as_str())).or(Some(""))
    }
}

impl Drop for Diary<'_, '_> {
    fn drop(&mut self) {
        self.traffic.trace((self.req, self.id), self.tab, self.entry, self.way.get());
        let Some(name) = self.name().filter(|_| self.traffic.is_sampled()) else { return };
        let (req, control) = (self.req, &self.traffic.control);
        #[expect(clippy::cast_precision_loss, reason = "shown with three digits")]
        let took = self.tab.came.elapsed().as_micros() as f64 / 1000.0;
        let peer = req.peer().map_or_else(String::new, |peer| peer.to_string());
        let about: [(&str, &dyn Display); 11] = [
            ("entrypoint", &self.entry.map_or("", |entry| &entry.name)),
            ("route", &name),
            ("host", &req.header("host").unwrap_or_default()),
            ("method", &req.method()),
            ("path", &req.path()),
            ("status", &self.tab.told()),
            ("ms", &took),
            ("client", &caller::address(req, control)),
            ("remote_addr", &peer),
            ("bytes", &self.tab.sent.get()),
            ("request_id", &self.id),
        ];
        control.log_of_request(Level::Info, "request", &about);
    }
}
