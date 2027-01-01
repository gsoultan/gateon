// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The suites, and what they share.

use std::path::Path;

use crate::Result;
use crate::golden::Records;

pub mod configuration;
pub mod management;
pub mod middlewares;
pub mod proxy;
pub mod sign_in;
pub mod waf;
pub mod wire;

/// What a suite is given and what it leaves behind.
pub struct Run<'a> {
    /// The gateon binary under test.
    pub binary: &'a Path,
    /// The suite's records.
    pub records: Records,
    /// Claims that did not hold.
    pub failures: Vec<String>,
    /// Claims that were checked.
    pub claims: usize,
}

impl<'a> Run<'a> {
    /// An empty run of a binary.
    pub fn new(binary: &'a Path) -> Self {
        Self { binary, records: Records::default(), failures: Vec::new(), claims: 0 }
    }

    /// States a claim. A false one is kept and the suite goes on, so one run
    /// reports everything that is wrong.
    pub fn claim(&mut self, holds: bool, what: impl FnOnce() -> String) {
        self.claims += 1;
        if !holds {
            self.failures.push(what());
        }
    }
}

/// A suite: a name, which is also its record file, and a body.
pub struct Suite {
    /// Its name.
    pub name: &'static str,
    /// What it does. An error means the suite could not finish, which fails it.
    pub body: fn(&mut Run<'_>) -> Result<()>,
}

/// Every suite, in the order they run.
pub const ALL: &[Suite] = &[
    Suite { name: "management", body: management::run },
    Suite { name: "sign-in", body: sign_in::run },
    Suite { name: "configuration", body: configuration::run },
    Suite { name: "middlewares", body: middlewares::run },
    Suite { name: "proxy", body: proxy::run },
    Suite { name: "wire", body: wire::run },
    Suite { name: "waf", body: waf::run },
];
