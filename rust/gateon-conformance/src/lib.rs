// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Gateon's behaviour, written down as a program.
//!
//! The suite starts a gateon binary as an operator would, with configuration
//! files and a database in an empty directory, and talks to it over the
//! network. It never looks inside, so it judges the Go gateway and the Rust
//! one that replaces it by the same rules.
//!
//! Two kinds of check live here. A *claim* is written by hand and says what
//! must be true: this attack is refused, that header is removed. A *record* is
//! what the Go gateway answered, kept in `golden/`, and covers the breadth no
//! one would write by hand: every route and call, for every role. `--bless`
//! rewrites the records, and the difference is for a person to review.
//!
//! Nothing skips. A check that cannot run fails.

pub mod encoding;
pub mod gateway;
pub mod golden;
pub mod http;
pub mod origin;
pub mod session;
pub mod suites;
pub mod traffic;

/// Any failure, with the text that explains it.
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
