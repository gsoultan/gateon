// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The operator's own modules on the way of a request.

use beerus::Level;
use kinetio_http::StatusCode;

use super::chain::Passage;
use super::notes::named;
use super::reply::Said;
use crate::domain::plugin::Seen;
use crate::domain::policy::Change;
use crate::domain::threat::{Finding, Severity};
use crate::usecase::Runner;

/// How bad something is that counts for so much.
fn graded(score: f64) -> Severity {
    match score {
        90.0.. => Severity::Critical,
        70.0.. => Severity::High,
        40.0.. => Severity::Medium,
        _ => Severity::Low,
    }
}

impl Passage<'_> {
    /// Passes `wasm`.
    pub(super) async fn extended(&mut self, runner: &Runner) -> Result<(), Said> {
        let query = self.draft.query().map(|query| format!("?{query}")).unwrap_or_default();
        let url = format!("{}{query}", self.draft.path.sent);
        let seen = Seen { method: self.draft.method().to_owned(), url, headers: self.draft.for_others() };
        let wish = runner.run(seen, self.traffic.control.long_runs()).await.map_err(|why| {
            // A header that only the module sets could be the client's own
            // where it did not run, so nothing goes on without it.
            self.told.push(("a module of a route did not do its work", why));
            Said::text(StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable\n")
        })?;
        for (name, value) in wish.headers {
            self.draft.set_named(name, Change::Set(value));
        }
        for note in &wish.notes {
            let about: [(&str, &dyn std::fmt::Display); 2] = [("path", &self.req.path()), ("text", note)];
            self.traffic.control.log_of_request(Level::Info, "a module of a route says", &about);
        }
        let found = |one: &crate::domain::plugin::Finding| format!("{} ({}): {}", one.kind, one.score, one.details);
        for one in &wish.findings {
            self.told.push(("a module of a route found something", found(one)));
            self.told.find(Finding {
                kind: named(&one.kind, "module_finding"),
                category: "module".into(),
                severity: graded(one.score),
                score: if one.score.is_nan() { 0.0 } else { one.score.clamp(0.0, 100.0) },
                details: one.details.clone(),
                ..Finding::default()
            });
        }
        Ok(())
    }
}
