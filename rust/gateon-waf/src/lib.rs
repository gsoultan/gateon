// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the gateway makes of its firewall, gwaf: which rules run, which the
//! operator wrote, and what a setting turns on and off.

pub mod api;
pub mod applications;
pub mod builtin;
pub mod definition;
pub mod leaks;
mod operator;
pub mod policy;
pub mod resolved;
pub mod switches;

/// The engine itself.
pub use gwaf;
