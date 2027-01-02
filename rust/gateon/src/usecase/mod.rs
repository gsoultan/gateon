// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the management API does, whatever transport asked for it.
//!
//! These calls block on the database and on password hashes: the server's
//! cores run them through [`Control::run`].

mod accounts;
mod acme;
mod advisor;
#[cfg(test)]
mod alert_tests;
mod alerts;
mod antivirus;
mod arrival;
mod asked;
mod assistant;
mod backend_tls;
mod barred;
mod bindings;
mod blocks;
mod canary;
mod certificates;
mod cloudflare;
mod cluster;
#[cfg(test)]
mod cluster_tests;
mod conduct;
mod control;
mod copies;
#[cfg(test)]
mod copies_tests;
mod crawlers;
mod cross;
mod diagnose;
mod discovery;
mod doors;
mod factor;
mod fair;
mod feeds;
mod files;
mod fixes;
mod forward;
mod geoip_update;
mod gossip;
#[cfg(test)]
mod gossip_tests;
mod greeted;
mod guard;
mod health;
mod holding;
mod hub_blocks;
mod hub_needs;
#[cfg(test)]
mod incident_tests;
mod incidents;
mod incoming;
mod installs;
mod journal;
mod judge;
mod kernel;
#[cfg(test)]
mod kernel_tests;
mod learned;
mod ledgers;
mod lessons;
mod limits;
mod link;
mod manage;
mod managed;
mod marks;
mod measure;
mod objects;
mod on_demand;
mod opinions;
mod places;
mod plan;
mod posture;
mod probe;
mod public_address;
mod publish;
mod quota;
mod recover;
mod relay;
mod replace;
mod reprisals;
mod route_certificate;
mod rows;
mod rules;
mod running;
mod searches;
mod secure;
mod service;
mod settings;
mod setup;
mod shared_address;
mod sockets;
mod spans;
mod store;
mod strict;
mod study;
mod system;
mod terms;
mod threat_archive;
mod threats;
mod throng;
#[cfg(test)]
mod throng_tests;
mod tokens;
mod trace_route;
mod traces;
mod tracing;
mod trail;
mod transfer;
mod travels;
mod trust;
mod unlisted;
mod unusual;
#[cfg(test)]
mod unusual_tests;
mod updates;
mod wardeon;
#[cfg(test)]
mod wardeon_tests;
mod watched;
mod zone;

pub use crate::config::VERSION;
pub use crate::data::package::MACHINE;
pub use crate::data::systemd::Systemd;
pub use advisor::{Advised, Noticed};
pub use alerts::Post;
pub use antivirus::Told;
pub use arrival::restore;
pub use asked::Asked;
pub use backend_tls::Identity;
pub use certificates::Stored;
pub use cluster::Followed;
pub use conduct::Fault;
pub use control::Control;
pub use copies::{CopyNumbers, Link as CopyLink};
pub use doors::{Door, Kind, Quic, socket};
pub use fair::Over;
pub use feeds::FeedNumbers;
pub use fixes::Fixer;
pub use forward::{Body, Bounds, Forwarder, Gone, Heading, Listener, Passing, Sink, Trouble, add};
pub use geoip_update::Arriving;
pub use gossip::Talking;
pub use health::Health;
pub use holding::Share;
pub use hub_blocks::{HubInlet, Taking};
pub use incidents::{Outlet, Sent};
pub use incoming::{Held, Incoming};
pub use installs::Release;
pub use judge::Judge;
pub use kernel::Filtering;
pub use learned::Model;
pub use ledgers::{About, Book, Entry as Noted};
pub use lessons::{Draft as Learned, Lesson, ROUTES as LEARNED, Taken};
pub use link::{
    Atlas, Busy, Cache, CachedAnswer, Caller, Head, Inspector, Judgment, Link, Login, Match, Memory, Porter, QUESTION, Rate,
    Read, Rule, Runner, Seal, Settings, Stamp, Ticket, Turn, Wall, Who, is_pretending, is_repeated, is_worked,
};
pub use managed::By;
pub use marks::Mark;
pub use measure::{Aim, Expiry, Measures};
pub use objects::Kept;
pub use places::Places;
pub use plan::{Plan, Pool, Served, Way};
pub use posture::Report;
pub use recover::{Recovered, database_files};
pub use relay::{Datagrams, relay};
pub use replace::{Site, Wish};
pub use rows::Export;
pub use rules::Wanted;
pub use running::{Running, Traffic as RouteTraffic};
pub use service::Service;
pub use sockets::{Sockets, Spot};
pub use spans::SpanWay;
pub use store::Store;
pub use strict::Strict;
pub use terms::Met;
pub use threats::Threat;
pub use throng::Counts;
pub use tokens::is_api_token;
pub use trail::{Entry, Note};
pub use transfer::{Bundle, Imported};
pub use travels::described as leapt;
pub use updates::{newest, release_source};
pub use wardeon::{Course, HubCounts, HubOutlet, Telling};
pub use watched::Drift;

#[cfg(test)]
mod assistant_tests;
#[cfg(test)]
mod block_tests;
#[cfg(test)]
pub(crate) mod certificate_tests;
#[cfg(test)]
mod diagnose_tests;
#[cfg(test)]
mod discovery_tests;
#[cfg(test)]
pub mod first_run_tests;
#[cfg(test)]
mod forward_tests;
#[cfg(test)]
pub(crate) mod host_fake;
#[cfg(test)]
pub(crate) mod object_tests;
#[cfg(test)]
mod plan_tests;
#[cfg(test)]
mod probe_tests;
#[cfg(test)]
mod publish_fake;
#[cfg(test)]
mod publish_tests;
#[cfg(test)]
mod reprisal_tests;
#[cfg(test)]
mod rule_tests;
#[cfg(test)]
pub(crate) mod settings_tests;
#[cfg(test)]
pub(crate) mod span_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod threat_archive_tests;
#[cfg(test)]
pub(crate) mod threat_tests;
#[cfg(test)]
mod trace_tests;
#[cfg(test)]
mod trail_tests;
#[cfg(test)]
mod trust_tests;
