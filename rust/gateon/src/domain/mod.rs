// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The rules of the gateway's accounts and its bounds on sign-in, free of
//! storage and transport.

pub mod audit;
pub mod boundary;
pub mod bounded;
pub mod budget;
pub mod certificate;
pub mod entrypoint;
pub mod fail;
pub mod gate;
pub mod geofence;
pub mod lockout;
pub mod network;
pub mod objects;
pub mod password;
// The data plane works from what is read here.
#[expect(dead_code, reason = "the data plane comes next")]
pub mod policy;
pub mod role;
#[cfg_attr(not(test), expect(dead_code, reason = "the router is the next to use it"))]
pub mod rule;
pub mod secret;
pub mod service;
pub mod settings;
pub mod target;
pub mod token;
pub mod totp;
pub mod trust;
pub mod withheld;
