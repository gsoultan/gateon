// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Bodies that have to be as a schema says.

use kinetio_http::StatusCode;
use kinetio_http::json::{Value, to_vec};

use super::chain::Passage;
use super::reply::Said;
use crate::domain::schema::Fault;
use crate::usecase::{Body, Held, Match, Rule};

/// What is wrong, for whoever wrote the client. It names places and not what
/// is there.
fn mismatch(fault: &Fault) -> Said {
    let text = |text: &str| Value::String(text.to_owned());
    let about = [("keyword", text(fault.keyword)), ("path", text(&fault.place())), ("message", text(&fault.message))];
    let about = Value::Object(about.map(|(name, value)| (name.to_owned(), value)).into());
    let details = Value::Object(vec![(fault.keyword.to_owned(), about)]);
    let all = Value::Object(vec![("details".into(), details), ("error".into(), text("Schema validation failed"))]);
    Said { body: to_vec(&all).into(), ..Said::nothing(StatusCode::BAD_REQUEST) }.with("Content-Type", "application/json")
}

impl Passage<'_> {
    /// Passes `schema_validation`.
    pub(super) async fn validated(&mut self, rule: &Rule) -> Result<(), Said> {
        let kind = self.draft.header("content-type").unwrap_or_default();
        let kind = kind.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
        let is_read = ["POST", "PUT", "PATCH"].contains(&self.draft.method());
        if !is_read || !["", "application/json", "text/json"].contains(&kind.as_str()) {
            return Ok(());
        }
        let refused = |status: StatusCode, why: &'static str| Err(Said::text(status, why));
        let busy = || Said::text(StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable\n").with("Retry-After", "2");
        let room = self.traffic.control.room_for_schemas();
        if self.draft.body != Body::None {
            match self.whole(rule.largest.unwrap_or(room.largest)).await? {
                Held::Whole => {}
                Held::TooLarge => return refused(StatusCode::PAYLOAD_TOO_LARGE, "Request body too large to validate\n"),
                Held::NoRoom => return Err(busy()),
            }
        }
        let (body, found) = rule.check(self.body.take(), room.at_once).await;
        if self.draft.body != Body::None {
            self.body.put(body);
        }
        match found {
            Match::Yes => Ok(()),
            Match::Busy => Err(busy()),
            Match::Broken => refused(StatusCode::BAD_REQUEST, "Invalid JSON\n"),
            Match::Ambiguous => refused(StatusCode::BAD_REQUEST, "Invalid JSON: ambiguous duplicate keys\n"),
            Match::No(fault) => Err(mismatch(&fault)),
        }
    }
}
