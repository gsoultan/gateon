// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The rules of the gateway's accounts and its bounds on sign-in, free of
//! storage and transport.

pub mod bounded;
pub mod budget;
pub mod fail;
pub mod gate;
pub mod lockout;
pub mod network;
pub mod objects;
pub mod password;
pub mod role;
pub mod secret;
pub mod token;
pub mod totp;
