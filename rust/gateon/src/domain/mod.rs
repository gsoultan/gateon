// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The rules of the gateway's accounts and its bounds on sign-in, free of
//! storage and transport.

pub mod advice;
pub mod antivirus;
pub mod audit;
pub mod balance;
pub mod boundary;
pub mod bounded;
pub mod budget;
pub mod canary;
pub mod cause;
pub mod certificate;
pub mod claims;
pub mod crawler;
pub mod cron;
pub mod discovery;
pub mod entrypoint;
pub mod expression;
pub mod fail;
pub mod feed;
pub mod fields;
pub mod fingerprint;
pub mod form;
pub mod forward;
pub mod gate;
pub mod geofence;
pub mod graphql;
pub mod hail;
pub mod json;
pub mod jwt;
pub mod lockout;
pub mod log_lines;
pub mod managed;
pub mod multipart;
pub mod network;
pub mod objects;
pub mod on_demand;
pub mod onward;
pub mod password;
pub mod path;
pub mod plugin;
// The data plane works from what is read here.
#[expect(dead_code, reason = "the data plane comes next")]
pub mod policy;
pub mod posture;
pub mod publish;
pub mod publish_plan;
pub mod queue;
pub mod ranked;
pub mod record;
pub mod redact;
pub mod release;
pub mod reroute;
pub mod role;
pub mod routing;
pub mod rule;
pub mod schema;
pub mod secret;
pub mod service;
pub mod settings;
pub mod socket;
pub mod source;
pub mod suspicion;
pub mod tally;
pub mod target;
pub mod threat;
pub mod times;
pub mod token;
pub mod totp;
pub mod trace;
pub mod trap;
pub mod trust;
pub mod upload;
pub mod withheld;
