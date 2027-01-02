// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Commands that ask a gateway that runs.

use std::fmt::Write as _;
use std::io::{Write as _, stdout};
use std::time::Duration;

use beerus::{Code, Result};

use super::Words;
use crate::config::{Env, PORT};
use crate::usecase::{RouteTraffic, Running};

/// How often the table is drawn.
const AGAIN: Duration = Duration::from_secs(2);
/// How wide the name of a route is in it.
const WIDE: usize = 20;

/// Which gateway is asked, and as whom.
fn running(words: &[String]) -> Result<Running> {
    let words = Words::read(words, &[], &["--token"])?;
    let given = words.option("--token").map(str::to_owned);
    let token = given.or_else(|| std::env::var("GATEON_TOKEN").ok()).unwrap_or_default();
    let url = match words.only()? {
        Some(url) => url.to_owned(),
        None => {
            let env = Env::read()?;
            format!("http://localhost:{}", env.management.port.or(env.port).unwrap_or(PORT))
        }
    };
    Ok(Running { url, token: token.trim().to_owned() })
}

/// Writes the requests the firewall has kept.
pub fn sample(words: &[String]) -> Result<()> {
    let running = running(words)?;
    let sample = kinetio::block_on(running.sample())?;
    Ok(stdout().lock().write_all(&sample)?)
}

/// Draws the traffic of each route until it is interrupted.
pub fn top(words: &[String]) -> Result<()> {
    let running = running(words)?;
    kinetio::block_on(async {
        loop {
            match running.traffic().await {
                Ok(all) => stdout().lock().write_all(table(&running.url, &all).as_bytes())?,
                // It may be starting again.
                Err(e) if e.code == Code::UNAVAILABLE => eprintln!("{}", e.message),
                Err(e) => return Err(e),
            }
            kinetio::time::sleep(AGAIN).await;
        }
    })
}

/// A name as a terminal may have it: whoever may write a route does not get
/// to write anywhere else on the screen.
fn short(name: &str) -> String {
    let plain = || name.chars().map(|c| if c.is_control() { '?' } else { c });
    if plain().count() <= WIDE { plain().collect() } else { plain().take(WIDE - 3).chain("...".chars()).collect() }
}

fn table(url: &str, all: &[RouteTraffic]) -> String {
    let line = "-".repeat(64);
    // A cleared screen, and the first line of it.
    let mut drawn = format!("\x1b[H\x1b[2JGateon, {url}\n{line}\n");
    let _ = writeln!(drawn, "{:<WIDE$} {:>10} {:>10} {:>10} {:>10}", "ROUTE", "REQUESTS", "ERRORS", "MS", "OPEN");
    let _ = writeln!(drawn, "{line}");
    for one in all {
        let _ = writeln!(
            drawn,
            "{:<WIDE$} {:>10} {:>10} {:>10.2} {:>10}",
            short(&one.route),
            one.requests,
            one.errors,
            one.millis,
            one.open
        );
    }
    drawn
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_route_cannot_write_on_the_rest_of_the_screen() {
        let of = |route: &str| RouteTraffic { route: route.into(), requests: 40, errors: 3, millis: 2.0, open: 1 };
        let drawn = table("http://localhost:8080", &[of("shop\x1b[2J"), of(&"long".repeat(9))]);
        assert!(drawn.contains("shop?[2J                     40          3       2.00          1\n"), "{drawn}");
        assert!(drawn.contains("\nlonglonglonglongl... "), "{drawn}");
    }
}
