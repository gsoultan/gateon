// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the operator configures: the environment and `global.json`.

mod env;
mod events;
mod given;
mod global;
mod management;
mod retired;
mod sealed;
mod spans;
mod threats;
mod updates;

#[cfg(test)]
pub use env::Files;
pub use env::{ClusterEnv, Env, RedisEnv, Registries, TrafficEnv, WafEnv};
pub use events::{Collector, EventEnv};
pub use global::Globals;
pub use management::{Management, PORT, is_public};
pub use retired::why;
pub use sealed::seal;
pub use updates::{UpdatesEnv, VERSION};
