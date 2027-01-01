// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is known of the requests that were answered one by one.
//!
//! The data plane writes the records; until it does there are none, and a
//! question about them is checked and answered so.

use beerus::{Code, Error, Result};
use gateon_proto::v1;

use super::control::Control;
use crate::data::host::name;
use crate::domain::audit::written;
use crate::domain::fail::invalid;
use crate::domain::trace::{bound, check, check_one, is_archive, node};

/// How long archived hours are kept, in days, and in how many bytes, where
/// the settings do not say.
fn usual(tier: &str) -> (i32, i64) {
    match tier {
        "minimal" => (7, 256 << 20),
        "enterprise" => (365, 20 << 30),
        _ => (90, 2 << 30),
    }
}

fn of_mine(token: &str, is_mine: bool, what: &str) -> Result<()> {
    if token.is_empty() || is_mine { Ok(()) } else { Err(invalid(format!("the {what} is not one this server issued"))) }
}

impl Control {
    /// One trace in full.
    ///
    /// # Errors
    /// [`Code::INVALID`], and [`Code::NOT_FOUND`].
    pub fn trace(&self, asked: &v1::GetTraceRequest) -> Result<v1::GetTraceResponse> {
        check_one(asked)?;
        Err(Error::new(Code::NOT_FOUND, "there is no record of that request"))
    }

    /// The traces of a period.
    ///
    /// # Errors
    /// [`Code::INVALID`].
    pub fn traces_of(&self, asked: &v1::QueryTracesRequest) -> Result<v1::QueryTracesResponse> {
        check(asked)?;
        of_mine(&asked.cursor, false, "cursor")?;
        let end = if asked.oldest_first { &asked.to } else { &asked.from };
        let scanned_to = crate::domain::audit::read(end).map_or_else(String::new, written);
        Ok(v1::QueryTracesResponse { scanned_to, ..v1::QueryTracesResponse::default() })
    }

    /// The hours of traces that are archived.
    ///
    /// # Errors
    /// [`Code::INVALID`].
    pub fn trace_archives(&self, asked: &v1::ListTraceArchivesRequest) -> Result<v1::ListTraceArchivesResponse> {
        bound("from", &asked.from)?;
        bound("to", &asked.to)?;
        of_mine(&asked.page_token, is_archive(&asked.page_token), "page token")?;
        let config = self.config();
        let log = config.log.clone().unwrap_or_default();
        let (days, bytes) = usual(&self.tier());
        let size = i64::from(log.trace_archive_max_size_mb) << 20;
        let status = v1::TraceArchiveStatus {
            enabled: log.trace_archive_enabled || log.archive_on_retention,
            retention_days: if log.trace_archive_retention_days > 0 { log.trace_archive_retention_days } else { days },
            max_size_bytes: if size > 0 { size } else { bytes },
            node: node(&name()),
            ..v1::TraceArchiveStatus::default()
        };
        Ok(v1::ListTraceArchivesResponse { status: Some(status), ..v1::ListTraceArchivesResponse::default() })
    }

    /// An archived hour, to take away.
    ///
    /// # Errors
    /// [`Code::INVALID`] for what is no name of one, and
    /// [`Code::NOT_FOUND`].
    pub fn trace_archive(&self, name: &str) -> Result<Vec<u8>> {
        if !is_archive(name) {
            return Err(invalid("that is not the name of a trace archive"));
        }
        Err(Error::new(Code::NOT_FOUND, "there is no archive of that hour"))
    }
}
