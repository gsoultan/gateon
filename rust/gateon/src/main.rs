// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Gateon: an API gateway and web application firewall.

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod app;
mod command;
mod config;
mod data;
mod domain;
mod listening;
#[cfg(test)]
mod scratch;
mod transport;
mod usecase;

use std::process::ExitCode;

fn main() -> ExitCode {
    let told: Vec<String> = std::env::args_os().skip(1).map(|word| word.to_string_lossy().into_owned()).collect();
    if !told.is_empty() {
        return command::run(&told);
    }
    match app::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            beerus::Logger::default().error("the gateway cannot run", &[("err", &e)]);
            ExitCode::FAILURE
        }
    }
}
