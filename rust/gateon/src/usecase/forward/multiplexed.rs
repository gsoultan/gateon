// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A request to a backend that speaks HTTP/2, and its answer.

use std::io;
use std::time::Instant;

use kinetio::time::timeout;
use kinetio_http::HeaderList;
use kinetio_http::stream::BodyReader;

use super::{Body, Exchange, Forwarder, Sink, Trouble, add, both};
use crate::data::multiplex;
use crate::data::upstream::Aim;
use crate::domain::forward;
use crate::domain::target::Scheme;
use crate::usecase::plan::Pool;

/// What a gRPC answer says of how the call went.
const OUTCOME: [&str; 3] = ["grpc-status", "grpc-message", "grpc-status-details-bin"];

impl Forwarder {
    /// As [`Self::exchange`], over a connection that is shared with others.
    pub(super) async fn exchange_multiplexed(
        &self,
        pool: &Pool,
        one: &Exchange<'_>,
        body: &mut BodyReader,
        answer: &mut impl Sink,
    ) -> Result<Option<HeaderList>, Trouble> {
        let passing = one.passing;
        let is_repeatable = passing.body == Body::None && forward::is_repeatable(passing.method);
        let asked = self.ask(pool, one).await?;
        let (done, trailers) = self.over_multiplexed(&asked, one, body, answer).await;
        drop(asked);
        // A backend may close a connection just as it is asked.
        if !matches!(done, Err(Trouble::Lost(_))) || !is_repeatable || one.began.get().is_some() {
            return done.map(|_| trailers);
        }
        let asked = self.ask(pool, one).await?;
        let (done, trailers) = self.over_multiplexed(&asked, one, body, answer).await;
        done.map(|_| trailers)
    }

    /// Begins the request. A connection that closes before it took it is
    /// replaced.
    async fn ask(&self, pool: &Pool, one: &Exchange<'_>) -> Result<multiplex::Exchange, Trouble> {
        let (passing, backend) = (one.passing, one.backend);
        let tls = match (backend.target.scheme, &pool.multiplexed) {
            (Scheme::H2, Some(Ok(tls))) => Some((tls, pool.name.as_deref().unwrap_or(&backend.target.host))),
            (Scheme::H2, _) => return Err(Trouble::Unreached),
            _ => None,
        };
        let (path, fields) = passing.head.fields(backend);
        let head = (passing.method, backend.authority.as_str(), path.as_str());
        let (aim, key) = (Aim { backend, tls }, (backend.serial, pool.settings));
        let mut is_again = false;
        loop {
            let on = self.upstream.multiplexed(key, &aim);
            let on = on.await.map_err(|_| Trouble::Unreached)?;
            match timeout(passing.answering, on.ask(head, &fields, passing.body != Body::None)).await {
                Ok(Ok(asked)) => return Ok(asked),
                Ok(Err(_)) if !std::mem::replace(&mut is_again, true) => {}
                Ok(Err(e)) => return Err(Trouble::Lost(e)),
                Err(_) => return Err(Trouble::Silent),
            }
        }
    }

    async fn over_multiplexed(
        &self,
        asked: &multiplex::Exchange,
        one: &Exchange<'_>,
        body: &mut BodyReader,
        answer: &mut impl Sink,
    ) -> (Result<bool, Trouble>, Option<HeaderList>) {
        let passing = one.passing;
        let mut trailers = None;
        let sending = async {
            let (mut piece, mut seen) = (Vec::new(), 0u64);
            if passing.body == Body::None {
                return Ok(());
            }
            while body.read(&mut piece).await.map_err(|_| Trouble::Left)? > 0 {
                seen = seen.saturating_add(piece.len() as u64);
                if seen > passing.most {
                    return Err(Trouble::TooLarge);
                }
                asked.write(&mut piece).await.map_err(Trouble::Lost)?;
            }
            asked.finish();
            Ok(())
        };
        let answering = async {
            trailers = self.answer(asked, one, answer).await?;
            Ok(true)
        };
        let done = both(sending, answering).await;
        (done, trailers)
    }

    /// Passes the answer on, and gives back what comes after its body.
    async fn answer(
        &self,
        asked: &multiplex::Exchange,
        one: &Exchange<'_>,
        answer: &mut impl Sink,
    ) -> Result<Option<HeaderList>, Trouble> {
        let (status, all) = match timeout(one.passing.answering, asked.head()).await {
            Ok(head) => head.map_err(Trouble::Lost)?,
            Err(_) => return Err(Trouble::Silent),
        };
        let mut got = Vec::new();
        // An answer that is a head and nothing else says in it how the call
        // went. A client gets it with a body, if an empty one, and looks for
        // that after the body.
        let is_all = asked.is_over() && !asked.read(&mut got).await.map_err(Trouble::Lost)?;
        let (headers, late, length) = sorted(&all, is_all, answer);
        one.began.set(Some(Instant::now()));
        one.status.set(status.as_u16());
        let is_empty = status.is_bodyless() || one.passing.method == "HEAD";
        answer.begin(status, headers, length.filter(|_| !status.is_bodyless()));
        if is_empty {
            return Ok(None);
        }
        self.pieces(asked, one, answer, got, length).await?;
        Ok(asked.trailers().map(|trailers| sorted(&trailers, false, answer).0).or(late))
    }

    async fn pieces(
        &self,
        asked: &multiplex::Exchange,
        one: &Exchange<'_>,
        answer: &mut impl Sink,
        mut got: Vec<u8>,
        length: Option<u64>,
    ) -> Result<(), Trouble> {
        let end = self.longest.zip(one.began.get()).map(|(longest, began)| began + longest);
        let (mut left, is_wrong) = (length, |why: io::ErrorKind| Err(Trouble::Lost(why.into())));
        loop {
            if !got.is_empty() {
                // More than it said would be read as the next answer.
                match left.as_mut().map(|left| (left.checked_sub(got.len() as u64), left)) {
                    Some((Some(rest), left)) => *left = rest,
                    Some((None, _)) => return is_wrong(io::ErrorKind::InvalidData),
                    None => {}
                }
                answer.write(&mut got).await.map_err(|_| Trouble::Left)?;
                got.clear();
            }
            if end.is_some_and(|end| Instant::now() >= end) {
                return Err(Trouble::Silent);
            }
            let more = match self.quiet {
                Some(quiet) => timeout(quiet, asked.read(&mut got)).await.map_err(|_| Trouble::Silent)?,
                None => asked.read(&mut got).await,
            };
            if !more.map_err(Trouble::Lost)? {
                let is_whole = left.is_none_or(|left| left == 0);
                return if is_whole { Ok(()) } else { is_wrong(io::ErrorKind::UnexpectedEof) };
            }
        }
    }
}

/// The headers that are passed on, those that follow the body, and the
/// length the backend gives.
fn sorted(all: &HeaderList, is_all: bool, answer: &impl Sink) -> (HeaderList, Option<HeaderList>, Option<u64>) {
    let (mut headers, mut late, mut length) = (HeaderList::new(), None, None);
    for (name, value) in all.iter() {
        if name == "content-length" {
            length = value.parse().ok();
        } else if is_all && OUTCOME.contains(&name) {
            add(late.get_or_insert_with(HeaderList::new), name, value);
        } else if !forward::is_hop(name, None) && answer.keeps(name) {
            add(&mut headers, name, value);
        }
    }
    (headers, late, length)
}
