// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the gateway keeps in its database, SQLite or PostgreSQL.
//!
//! Every call blocks, so the server's cores reach this through
//! [`kinetio::spawn_blocking`].

mod archive;
mod audit;
mod blocks;
pub mod clamav;
pub mod cluster;
pub mod copy;
mod db;
mod exceptions;
pub mod folder;
pub mod geoip;
pub mod handed;
pub mod host;
pub mod hub;
pub mod kernel;
pub mod ledger;
pub mod line;
mod managed;
pub mod multiplex;
pub mod names;
mod objects;
pub mod package;
mod place;
pub mod places;
pub mod program;
pub mod redis;
pub mod remote;
mod rules;
pub mod shared_address;
pub mod syslog;
pub mod systemd;
pub mod threats;
mod tokens;
pub mod traces;
pub mod traffic;
mod trust;
pub mod upstream;
mod users;
mod watched;
pub mod zookeeper;

pub use archive::{Archive, Filed};
pub use audit::{Before, Line, Lines, Start};
pub use blocks::{Block, Blocks, Kind, NEVER, Terms};
pub use db::{Care, Db};
pub use exceptions::{Exceptions, MOST_EXCEPTIONS, WafException};
pub use objects::{Marked, Records};
pub use place::Place;
pub use rules::{Added, MOST_RULES, Rules, WafRule};
pub use tokens::{ApiToken, Tokens};
pub use trust::{InstanceCertificate, MOST_LISTED, ManagedCertificate, ServiceCa, Trust, ZONES};
pub use users::{User, Users};
pub use watched::{Content, Files, look};
