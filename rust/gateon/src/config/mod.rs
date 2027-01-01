// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the operator configures: the environment and `global.json`.

mod env;
mod global;
mod management;
mod sealed;
mod updates;

pub use env::Env;
#[cfg(test)]
pub use env::Files;
pub use global::Globals;
pub use management::{Management, is_public};
pub use sealed::seal;
