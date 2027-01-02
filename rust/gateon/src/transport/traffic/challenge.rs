// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Browsers that have some work to do before they get through, and programs
//! that do not.

use std::time::Duration;

use data_encoding::HEXLOWER;
use kinetio_http::StatusCode;

use super::chain::Passage;
use super::guards::cookies;
use super::notes::refused;
use super::reply::Said;
use crate::domain::cause::Cause;
use crate::domain::crawler::{claimed, maze};
use crate::domain::policy::{Crawlers, Effort};
use crate::domain::secret::random;
use crate::domain::threat::Severity;
use crate::usecase::{Fault, Porter, QUESTION, Seal, Stamp, Who, is_pretending, is_worked};

/// What a browser is shown while it works.
const PAGE: &str = include_str!("challenge.html");
/// How much work a browser has before it is taken for one: a second of it.
const BITS: u32 = 18;
/// How long who did the work of a `pow` is let through.
const WORKED: Duration = Duration::from_secs(10 * 60);
/// What it counts for to say to be somebody's crawler.
const SPOOFED: f64 = 30.0;

/// How the page hands in what it found.
#[derive(Clone, Copy)]
enum Mode {
    /// In answer to a question, which is answered with a pass.
    Answer,
    /// With the request it was asked for.
    Pow,
}

impl Passage<'_> {
    fn says(&self, name: &str) -> &str {
        super::first(self.req, name).unwrap_or_default()
    }

    /// Whether the browser has a pass that is still good.
    fn has_pass(&self, seal: &Seal, life: Duration) -> bool {
        let (agent, who) = (self.says("user-agent"), Who::address(self.draft.client));
        let mut shown = cookies(super::first(self.req, "cookie"), &seal.cookie);
        shown.any(|pass| seal.age(Stamp::Pass, pass, agent, who).is_some_and(|age| age <= life))
    }

    fn pass_for(&self, said: Said, seal: &Seal, life: Duration) -> Said {
        let pass = seal.stamp(Stamp::Pass, self.says("user-agent"), Who::address(self.draft.client));
        self.cookie(said, &seal.cookie, &pass, i64::try_from(life.as_secs()).unwrap_or(i64::MAX))
    }

    /// The page that has the browser work. Nothing in it is a client's word.
    fn page(&self, status: StatusCode, question: &str, bits: u32, mode: Mode) -> Said {
        let Ok(nonce) = random::<16>().map(|nonce| HEXLOWER.encode(&nonce)) else {
            return Said::nothing(StatusCode::SERVICE_UNAVAILABLE);
        };
        let method = ["POST", "PUT", "PATCH", "DELETE"].into_iter().find(|m| *m == self.draft.method()).unwrap_or("GET");
        let mode = if matches!(mode, Mode::Pow) { "pow" } else { "answer" };
        let page = PAGE
            .replace("{{.Nonce}}", &nonce)
            .replace("{{.ID}}", &format!("\"{question}\""))
            .replace("{{.Bits}}", &bits.to_string())
            .replace("{{.Method}}", &format!("\"{method}\""))
            .replace("{{.Mode}}", &format!("\"{mode}\""));
        let policy = format!(
            "default-src 'none'; connect-src 'self'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; base-uri 'none'; \
             form-action 'none'; frame-ancestors 'none'"
        );
        Said { body: page.into_bytes().into(), ..Said::nothing(status) }
            .because(Cause::Challenge)
            .with("Content-Type", "text/html; charset=utf-8")
            .with("Cache-Control", "no-store")
            .with("Content-Security-Policy", policy)
    }

    /// What a crawler is answered, if it is not let through or if nothing
    /// else has to be looked at.
    fn crawled(&mut self, porter: &Porter) -> Option<Result<(), Said>> {
        let name = claimed(self.says("user-agent")).filter(|_| porter.crawlers != Crawlers::Ignored)?;
        let forbidden = || Said::text(StatusCode::FORBIDDEN, "Forbidden\n");
        if porter.crawlers == Crawlers::Refused {
            self.told.find(refused(
                "bot_detected",
                "bot",
                Severity::Low,
                format!("It is the crawler {name}, and crawlers are not let in."),
            ));
            return Some(Err(forbidden()));
        }
        let client = self.draft.client;
        if self.traffic.control.is_crawler(name, client)? {
            return Some(Ok(()));
        }
        self.traffic.control.fault(client, Fault::Impostor, SPOOFED);
        self.told.push(("somebody says to be a crawler, and has no address of its vendor", format!("{client} says {name}")));
        let why = format!("It says to be the crawler {name}, and has no address of its vendor.");
        self.told.find(refused("bot_detected", "bot", Severity::High, why));
        if porter.crawlers != Crawlers::Misled {
            return Some(Err(forbidden()));
        }
        let page = maze(&porter.maze, &self.draft.path.routed).into_bytes();
        let said = Said { body: page.into(), ..Said::nothing(StatusCode::OK) };
        let said = said.with("Content-Type", "text/html; charset=utf-8").with("Cache-Control", "no-store");
        Some(Err(said.with("X-Robots-Tag", "noindex, nofollow, noarchive")))
    }

    /// What the page's own requests are answered, if this is one.
    fn answered(&self, porter: &Porter) -> Option<Said> {
        let said = match self.says("x-gateon-challenge") {
            "check" if self.has_pass(&porter.seal, porter.life) => Said::nothing(StatusCode::NO_CONTENT),
            "check" => Said::nothing(StatusCode::FORBIDDEN),
            "answer" => {
                let (question, found) = (self.says("x-gateon-challenge-id"), self.says("x-gateon-challenge-nonce"));
                let who = Who::address(self.draft.client);
                let age = porter.seal.age(Stamp::Question, question, self.says("user-agent"), who);
                let is_number = (1..=16).contains(&found.len()) && found.bytes().all(|b| b.is_ascii_digit());
                match age {
                    Some(age) if age > QUESTION => Said::nothing(StatusCode::from_u16(410).unwrap_or(StatusCode::FORBIDDEN)),
                    Some(_) if is_number && is_worked(&format!("{question}:{found}"), BITS).0 => {
                        self.pass_for(Said::nothing(StatusCode::NO_CONTENT), &porter.seal, porter.life)
                    }
                    _ => Said::nothing(StatusCode::FORBIDDEN),
                }
            }
            _ => return None,
        };
        Some(said.with("Cache-Control", "no-store"))
    }

    /// Passes `bot_management`.
    pub(super) fn vetted(&mut self, porter: &Porter) -> Result<(), Said> {
        if !porter.is_on {
            return Ok(());
        }
        if let Some(done) = self.crawled(porter) {
            return done;
        }
        let tells = ["sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"].iter().any(|name| !self.says(name).is_empty());
        if porter.has_integrity && is_pretending(self.says("user-agent"), tells, self.draft.is_secure) {
            let why = "It says to be a browser, and does not send what every browser sends.";
            self.told.find(refused("bot_detected", "bot", Severity::Medium, why));
            return Err(Said::text(StatusCode::FORBIDDEN, "Forbidden\n"));
        }
        if !porter.has_script {
            return Ok(());
        }
        if let Some(said) = self.answered(porter) {
            return Err(said);
        }
        if self.has_pass(&porter.seal, porter.life) {
            return Ok(());
        }
        let question = porter.seal.stamp(Stamp::Question, self.says("user-agent"), Who::address(self.draft.client));
        let page = self.page(StatusCode::FORBIDDEN, &question, BITS, Mode::Answer);
        // A browser's question whether it may ask runs no script.
        self.refuse(page)
    }

    /// Whether the request has the work with it that was asked for.
    fn has_worked(&self, effort: &Effort, seal: &Seal) -> bool {
        let question = self.says("x-gateon-pow-id");
        let age = seal.age(Stamp::Question, question, self.says("user-agent"), Who::address(self.draft.client));
        let (is_worked, hash) =
            is_worked(&format!("{question}{}", self.says("x-gateon-pow-nonce")), u32::from(effort.difficulty) * 4);
        age.is_some_and(|age| age <= QUESTION) && is_worked && hash == self.says("x-gateon-pow-solution")
    }

    /// Passes `pow`.
    pub(super) fn worked(&mut self, effort: &Effort, seal: &Seal) -> Result<(), Said> {
        if self.traffic.control.threat(self.draft.client) <= effort.score || self.has_pass(seal, WORKED) {
            return Ok(());
        }
        if self.has_worked(effort, seal) {
            let cookie = self.pass_for(Said::nothing(StatusCode::OK), seal, WORKED);
            let cookie = cookie.headers.get("set-cookie").unwrap_or_default().to_owned();
            self.after.push(super::outlet::After::Cookie(cookie));
            return Ok(());
        }
        let question = seal.stamp(Stamp::Question, self.says("user-agent"), Who::address(self.draft.client));
        let salt = question.split('.').next().unwrap_or_default().to_owned();
        let is_program = self.says("x-requested-with") == "XMLHttpRequest" || self.says("accept").contains("application/json");
        let status = StatusCode::TOO_MANY_REQUESTS;
        let said = if is_program {
            let text = format!(
                "{{\"error\":\"proof_of_work_required\",\"challenge_id\":\"{question}\",\"salt\":\"{salt}\",\"difficulty\":{}}}",
                effort.difficulty
            );
            let said = Said { body: text.into_bytes().into(), ..Said::nothing(status) };
            said.with("Content-Type", "application/json").with("Cache-Control", "no-store")
        } else {
            self.page(status, &question, u32::from(effort.difficulty) * 4, Mode::Pow)
        };
        let said = said.with("X-Gateon-Pow-ID", question).with("X-Gateon-Pow-Challenge", salt);
        self.refuse(said.with("X-Gateon-Pow-Difficulty", effort.difficulty.to_string()))
    }
}
