// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the management API does, whatever transport asked for it.
//!
//! These calls block on the database and on password hashes: the server's
//! cores run them through [`Control::run`].

mod accounts;
mod bindings;
mod blocks;
mod certificates;
mod control;
mod cross;
mod diagnose;
mod factor;
mod files;
mod fixes;
mod guard;
mod manage;
mod measure;
mod objects;
mod posture;
mod rules;
mod settings;
mod setup;
mod study;
mod system;
mod tokens;
mod traces;
mod trail;
mod transfer;
mod trust;
mod unlisted;

pub use certificates::Stored;
pub use control::Control;
pub use fixes::Fixer;
pub use measure::{Aim, Expiry, Measures};
pub use objects::Kept;
pub use posture::Report;
pub use rules::Wanted;
pub use system::{GEOIP, VERSION};
pub use tokens::is_api_token;
pub use trail::{Entry, Note};
pub use transfer::{Bundle, Imported};

#[cfg(test)]
mod block_tests;
#[cfg(test)]
mod certificate_tests;
#[cfg(test)]
mod diagnose_tests;
#[cfg(test)]
pub mod first_run_tests;
#[cfg(test)]
mod object_tests;
#[cfg(test)]
mod rule_tests;
#[cfg(test)]
mod settings_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod trail_tests;
#[cfg(test)]
mod trust_tests;
