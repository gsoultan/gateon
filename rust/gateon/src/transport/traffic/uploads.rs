// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Files that somebody uploads.

use kinetio_http::StatusCode;

use super::chain::Passage;
use super::notes::refused;
use super::reply::Said;
use crate::domain::cause::Cause;
use crate::domain::multipart::is_form;
use crate::domain::policy::Uploads;
use crate::domain::threat::Severity;
use crate::domain::upload::Refusal;
use crate::usecase::{Body, Fault, Held, Inspector, Judgment};

/// What malware counts for, and a file that is not allowed.
const MALWARE: f64 = 45.0;
const MISTAKE: f64 = 5.0;

/// What those are on the dashboard.
const HARMFUL: (&str, &str, Severity) = ("file_security_block", "malware", Severity::High);
const POLICY: (&str, &str, Severity) = ("file_upload_refused", "filesecurity", Severity::Low);

fn said(status: StatusCode, why: &str) -> Said {
    Said::text(status, format!("{why}\n"))
}

fn busy() -> Said {
    said(StatusCode::SERVICE_UNAVAILABLE, "Security scan unavailable").with("Retry-After", "2").because(Cause::Busy)
}

impl Passage<'_> {
    /// Passes `file_security`.
    pub(super) async fn inspected(&mut self, how: &Uploads, inspector: &Inspector) -> Result<(), Said> {
        let kind = self.draft.header("content-type").unwrap_or_default().to_owned();
        if self.draft.body == Body::None || !is_form(&kind) {
            return Ok(());
        }
        if self.draft.header("content-encoding").is_some_and(|coding| !coding.trim().eq_ignore_ascii_case("identity")) {
            return Err(said(StatusCode::BAD_REQUEST, "Unsupported multipart encoding"));
        }
        let (room, scan) = (self.traffic.control.room_for_uploads(), how.scan.as_ref());
        let largest = scan.and_then(|scan| scan.most).map_or(room.largest, |most| most.min(room.largest));
        match self.whole(largest).await? {
            Held::Whole => {}
            Held::TooLarge => return Err(said(StatusCode::PAYLOAD_TOO_LARGE, "Request body too large").because(Cause::Large)),
            Held::NoRoom if how.is_open => return Ok(()),
            Held::NoRoom => return Err(busy()),
        }
        let at_once = scan.and_then(|scan| scan.at_once).map_or(room.at_once, |most| most as usize);
        let (body, judgment) = inspector.inspect(&kind, self.body.take(), at_once).await;
        self.body.put(body);
        self.judged(judgment, how.is_open)
    }

    fn judged(&mut self, judgment: Judgment, is_open: bool) -> Result<(), Said> {
        let (status, why, points, kind) = match judgment {
            Judgment::Clean => return Ok(()),
            Judgment::Unknown(why) => {
                self.told.push(("an upload could not be looked through", why));
                return if is_open { Ok(()) } else { Err(busy()) };
            }
            Judgment::Refused(Refusal::Malformed(_)) if is_open => return Ok(()),
            Judgment::Refused(Refusal::Malformed(why)) => return Err(said(StatusCode::BAD_REQUEST, why)),
            Judgment::Refused(Refusal::TooLarge) => return Err(said(StatusCode::PAYLOAD_TOO_LARGE, "File too large")),
            Judgment::Refused(Refusal::Policy(why)) => (StatusCode::FORBIDDEN, why.to_owned(), MISTAKE, POLICY),
            Judgment::Refused(Refusal::Malware(why)) => (StatusCode::FORBIDDEN, why, MALWARE, HARMFUL),
            Judgment::Infected(name) => (StatusCode::FORBIDDEN, format!("Malware detected: {name}"), MALWARE, HARMFUL),
        };
        self.traffic.control.fault(self.draft.client, Fault::Upload, points);
        let (kind, category, severity) = kind;
        self.told.find(refused(kind, category, severity, format!("It sent a file: {why}.")));
        let answer = said(status, &why);
        self.told.push(("an upload was refused", format!("{} sent it: {why}", self.draft.client)));
        Err(answer)
    }
}
