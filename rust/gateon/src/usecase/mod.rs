// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the management API does, whatever transport asked for it.
//!
//! These calls block on the database and on password hashes: the server's
//! cores run them through [`Control::run`].

mod accounts;
mod bindings;
mod control;
mod factor;
mod guard;
mod manage;
mod objects;
mod setup;

pub use control::Control;
pub use objects::Kept;

#[cfg(test)]
pub mod first_run_tests;
#[cfg(test)]
mod object_tests;
#[cfg(test)]
mod tests;
