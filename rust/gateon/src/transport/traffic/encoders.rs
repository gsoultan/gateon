// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which answers are compressed, how, and what with.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::filter::{Filter, Gzip, Place};
use super::outlet::Head;
use crate::domain::policy::{Coding, Compress};

/// What a client reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reads {
    gzip: bool,
    brotli: bool,
}

impl Reads {
    /// What its `Accept-Encoding` says.
    pub fn of(accepted: &str) -> Self {
        let weight = |name: &str| {
            let mut all = accepted.split(',').filter_map(|one| {
                let mut parts = one.split(';').map(str::trim);
                let of = parts.next()?;
                let weight = parts.find_map(|p| p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")));
                of.eq_ignore_ascii_case(name).then(|| weight.map_or(1.0, |w| w.parse::<f32>().unwrap_or(0.0)))
            });
            all.next()
        };
        let any = weight("*").unwrap_or(0.0);
        let (gzip, brotli) = (weight("gzip").or(weight("x-gzip")).unwrap_or(any), weight("br").unwrap_or(any));
        // One that likes gzip better gets that.
        Self { gzip: gzip > 0.0, brotli: brotli > 0.0 && brotli >= gzip }
    }

    /// Whether gzip is among it.
    pub fn has_gzip(self) -> bool {
        self.gzip
    }
}

/// How many compressors a core keeps for the next answers.
const KEPT: usize = 16;

/// The compressors of one core.
pub struct Encoders {
    kept: RefCell<Vec<Gzip>>,
    /// How many answers may use Brotli at once, which takes two megabytes for
    /// each.
    most: usize,
    busy: Rc<Cell<usize>>,
}

/// What is compressed already, and only gets larger.
fn is_dense(kind: &str) -> bool {
    const ENDINGS: [&str; 10] =
        ["zip", "gzip", "x-7z-compressed", "x-rar-compressed", "x-bzip2", "x-xz", "zstd", "pdf", "woff", "woff2"];
    let (of, name) = kind.split_once('/').unwrap_or((kind, ""));
    match of {
        "image" => !["svg+xml", "bmp", "x-icon", "vnd.microsoft.icon", "x-ms-bmp"].contains(&name),
        "video" | "audio" => true,
        _ => ENDINGS.contains(&name),
    }
}

impl Encoders {
    /// None yet. At most so many use Brotli.
    pub fn new(most: usize) -> Self {
        Self { kept: RefCell::default(), most, busy: Rc::default() }
    }

    /// Takes back what compressed an answer.
    pub fn put_back(&self, gzip: Option<Gzip>) {
        let mut kept = self.kept.borrow_mut();
        if kept.len() < KEPT {
            kept.extend(gzip);
        }
    }

    /// Compresses an answer, if it is worth it, and says so in its head.
    pub fn choose(&self, how: &Compress, reads: Reads, head: &mut Head) -> Option<Filter> {
        if !is_worth_it(how, head) {
            return None;
        }
        // Whoever keeps it for others has to know that it is not the same
        // for all of them.
        let _ = head.headers.insert("Vary", "Accept-Encoding");
        let is_live = head.length.is_none();
        let (may_brotli, may_gzip) = (how.coding != Coding::Gzip, how.coding != Coding::Brotli);
        let place = || Place::of(&self.busy, self.most);
        let filter = if let Some(place) = (may_brotli && reads.brotli).then(place).flatten() {
            Filter::brotli(is_live, place)
        } else if (may_gzip || reads.brotli) && reads.gzip {
            Filter::Gzip(Box::new(self.kept.borrow_mut().pop().unwrap_or_default()), is_live)
        } else {
            return None;
        };
        head.set("Content-Encoding", if matches!(filter, Filter::Brotli(..)) { "br" } else { "gzip" });
        if let Some(tag) = head.headers.get("etag").filter(|tag| !tag.starts_with("W/")).map(|tag| format!("W/{tag}")) {
            head.set("ETag", tag);
        }
        head.leave_out(|name| name.eq_ignore_ascii_case("accept-ranges"));
        Some(filter)
    }
}

fn is_worth_it(how: &Compress, head: &Head) -> bool {
    let (status, kind) = (head.status.as_u16(), head.kind());
    let has = |name: &str| head.headers.get(name).is_some();
    let is_kept = head.headers.get("cache-control").is_some_and(|c| c.to_ascii_lowercase().contains("no-transform"));
    let is_right_size = head.length.is_none_or(|length| (how.least as u64..=how.most as u64).contains(&length));
    let is_listed = |list: &[String]| list.contains(&kind);
    (200..300).contains(&status)
        // Nothing, and a part of something.
        && !matches!(status, 204..=206)
        && !has("content-encoding")
        && !is_kept
        && is_right_size
        && !kind.starts_with("application/grpc")
        && kind != "text/event-stream"
        && !is_listed(&how.never)
        && if how.only.is_empty() { !is_dense(&kind) } else { is_listed(&how.only) }
}

#[cfg(test)]
mod tests {
    use kinetio_http::{HeaderList, StatusCode};

    use super::*;

    #[test]
    fn a_client_gets_what_it_reads_and_likes_best() {
        for (accepted, gzip, brotli) in [
            ("", false, false),
            ("gzip, deflate, br, zstd", true, true),
            ("gzip;q=0", false, false),
            ("br;q=0.5, gzip;q=1.0", true, false),
            ("*", true, true),
            ("*;q=0, gzip", true, false),
            ("identity, GZIP ; q=0.1", true, false),
        ] {
            assert_eq!(Reads::of(accepted), Reads { gzip, brotli }, "{accepted}");
        }
    }

    #[test]
    fn what_gains_nothing_is_left_alone() {
        let how = Compress { coding: Coding::Any, least: 100, most: 1000, only: Vec::new(), never: vec!["text/csv".into()] };
        let chosen = |status: StatusCode, length, headers: &[(&'static str, &'static str)]| {
            let mut head = Head { status, headers: HeaderList::new(), length };
            headers.iter().for_each(|(name, value)| head.set(name, *value));
            let encoders = Encoders::new(1);
            encoders.busy.set(1);
            let filter = encoders.choose(&how, Reads { gzip: true, brotli: true }, &mut head);
            filter.map(|filter| (matches!(filter, Filter::Gzip(..)), head.headers.get("etag").map(str::to_owned)))
        };
        let (ok, html) = (StatusCode::OK, ("Content-Type", "text/html; charset=utf-8"));
        // The one place for Brotli is taken, so it is gzip.
        assert_eq!(chosen(ok, Some(100), &[html, ("ETag", "\"1\"")]), Some((true, Some("W/\"1\"".into()))));
        assert_eq!(chosen(ok, None, &[html]), Some((true, None)));
        for (status, length, headers) in [
            (ok, Some(99), &[html][..]),
            (ok, Some(1001), &[html]),
            (StatusCode::NOT_FOUND, None, &[html]),
            (StatusCode::PARTIAL_CONTENT, None, &[html]),
            (ok, None, &[html, ("Content-Encoding", "br")]),
            (ok, None, &[html, ("Cache-Control", "public, no-transform")]),
            (ok, None, &[("Content-Type", "text/csv")]),
            (ok, None, &[("Content-Type", "image/png")]),
            (ok, None, &[("Content-Type", "application/grpc+proto")]),
            (ok, None, &[("Content-Type", "text/event-stream")]),
        ] {
            assert_eq!(chosen(status, length, headers), None, "{status:?} {length:?} {headers:?}");
        }
    }
}
