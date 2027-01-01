// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the gateway makes of its firewall, gwaf: which rules run, which the
//! operator wrote, and what a setting turns on and off.

pub mod builtin;
pub mod definition;
mod operator;
pub mod switches;
