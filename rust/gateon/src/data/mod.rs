// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the gateway keeps in its database, SQLite or PostgreSQL.
//!
//! Every call blocks, so the server's cores reach this through
//! [`kinetio::spawn_blocking`].

mod db;
pub mod geoip;
mod objects;
mod place;
mod users;

pub use db::Db;
pub use objects::Records;
pub use place::Place;
pub use users::{User, Users};
