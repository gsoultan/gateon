// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Where an answer leaves for the client, changed by what the request passed
//! on its way in: the last one it passed is the first its answer meets.

use std::time::Duration;

use aws_lc_rs::hmac;
use kinetio::time::sleep;
use kinetio::yield_now;
use kinetio_http::stream::ResponseWriter;
use kinetio_http::{HeaderList, StatusCode};

use super::encoders::Encoders;
use super::filter::Filter;
use super::keep::Keeper;
use super::reply::{Id, REQUEST_ID, Said};
use super::tab::Tab;
use crate::domain::bound;
use crate::domain::policy::{Change, Changes, Compress, Ruling, Transform};
use crate::domain::socket::close;
use crate::usecase::{Gone, Sink, Ticket, add};

/// How much of an answer is held to learn how long it is, where the backend
/// said so of what it sent.
const HELD: usize = 64 * 1024;

/// How often a client gets a little more of what has no end, and how many
/// times: four minutes in all.
const DRIP: Duration = Duration::from_secs(1);
const DRIPS: u8 = 240;

/// What a middleware still has to do with the answer.
pub enum After<'a> {
    /// Changes its headers.
    Change(&'a Changes),
    /// Sets these.
    Set(Vec<(&'static str, String)>),
    /// Says to browsers who may read it. What the backend says of that does
    /// not count.
    Cors(Vec<(&'static str, String)>),
    /// Says it where the route does not, unless the backend does: to a page
    /// of another site, if it was one that asked.
    Anybody(Option<Ruling>),
    /// Sets one of the operator's.
    Named(&'a str, &'a str),
    /// Sets a cookie, beside the backend's.
    Cookie(String),
    /// Binds the session of this cookie, if it sets one, to the certificate
    /// that the client showed.
    Bound {
        /// What the cookie is called.
        cookie: &'a str,
        /// What the proof is made with.
        key: &'a hmac::Key,
        /// The certificate.
        shown: &'a [u8],
    },
    /// Puts something in a page that nobody sees.
    Lure(String),
    /// Has pages for errors.
    Pages(&'a [(u16, Option<String>)]),
    /// Replaces a text in it.
    Replace(&'a Transform),
    /// Compresses it, for a client that reads this much.
    Compress(&'a Compress, super::encoders::Reads),
    /// Makes it one for gRPC-Web, perhaps as text.
    GrpcWeb(bool),
    /// Learns how the service does.
    Breaker(Ticket<'a>),
}

/// The head of an answer on its way.
pub struct Head {
    /// Its status.
    pub status: StatusCode,
    /// Its headers.
    pub headers: HeaderList,
    /// How long its body is, if that is known.
    pub length: Option<u64>,
}

impl Head {
    /// Leaves out the headers that `is_gone`.
    pub fn leave_out(&mut self, is_gone: impl Fn(&str) -> bool) {
        if !self.headers.iter().any(|(name, _)| is_gone(name)) {
            return;
        }
        let before = std::mem::take(&mut self.headers);
        before.iter().filter(|(name, _)| !is_gone(name)).for_each(|(name, value)| add(&mut self.headers, name, value));
    }

    /// Sets a header.
    pub fn set(&mut self, name: &'static str, value: impl Into<std::borrow::Cow<'static, str>>) {
        self.leave_out(|of| of.eq_ignore_ascii_case(name));
        // What cannot be sent was refused when it was saved.
        let _ = self.headers.insert(name, value.into());
    }

    /// What kind of body it has, in lower case and without its parameters.
    pub fn kind(&self) -> String {
        let kind = self.headers.get("content-type").unwrap_or_default();
        kind.split(';').next().unwrap_or_default().trim().to_ascii_lowercase()
    }

    /// Binds the session it begins, if it does, to a certificate.
    fn bind(&mut self, (cookie, key): (&str, &hmac::Key), shown: &[u8]) {
        let set = self.headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"));
        let beside: Vec<_> = set.filter_map(|(_, line)| bound::beside(line, key, cookie, shown)).collect();
        for cookie in beside {
            let _ = self.headers.insert("Set-Cookie", cookie);
        }
    }

    fn change(&mut self, changes: &Changes) {
        self.leave_out(|name| changes.iter().any(|(of, c)| of.eq_ignore_ascii_case(name) && !matches!(c, Change::Add(_))));
        for (name, change) in changes {
            if let Change::Add(value) | Change::Set(value) = change {
                let _ = self.headers.insert(name.clone(), value.clone());
            }
        }
    }
}

/// An answer on its way to the client.
pub struct Outlet<'a> {
    id: Id<'a>,
    is_head: bool,
    writer: ResponseWriter,
    after: Vec<After<'a>>,
    encoders: &'a Encoders,
    filters: Vec<Filter>,
    keeper: Option<Keeper<'a>>,
    /// The head, as long as it waits for the length of the body, and what
    /// there is of that.
    held: Option<(Head, Vec<u8>)>,
    has_begun: bool,
    /// Whether only the head was asked for, and nobody knows how long the
    /// body would be.
    is_unsized_head: bool,
    /// Where it is counted.
    tab: &'a Tab,
}

impl<'a> Outlet<'a> {
    /// Answers a request. What is `after` happens from the last to the first.
    pub fn new(
        (id, is_head): (Id<'a>, bool),
        writer: ResponseWriter,
        encoders: &'a Encoders,
        tab: &'a Tab,
        after: Vec<After<'a>>,
    ) -> Self {
        Self {
            id,
            is_head,
            writer,
            after,
            encoders,
            filters: Vec::new(),
            keeper: None,
            held: None,
            has_begun: false,
            is_unsized_head: false,
            tab,
        }
    }

    /// Keeps the answer as the backend gives it.
    pub fn keep_in(&mut self, keeper: Keeper<'a>) {
        self.keeper = Some(keeper);
    }

    /// Whether only the head was asked for.
    pub fn is_head(&self) -> bool {
        self.is_head
    }

    /// Whether the client has the beginning of it.
    pub fn has_begun(&self) -> bool {
        self.has_begun
    }

    /// What is answered says nothing of how the service does.
    pub fn without_service(mut self) -> Self {
        self.after.retain(|after| !matches!(after, After::Breaker(_)));
        self
    }

    /// Answers this.
    pub async fn say(mut self, said: Said) {
        self.tab.cause.set(said.cause.or(self.tab.cause.get()));
        self.keeper = None;
        if let Some(_place) = said.drip {
            self.begin(said.status, said.headers, None);
            return self.drip().await;
        }
        self.begin(said.status, said.headers, Some(said.body.len() as u64));
        let mut body = if self.is_head { Vec::new() } else { said.body.into_owned() };
        if body.is_empty() || self.write(&mut body).await.is_ok() {
            self.finish(None).await;
        }
    }

    /// Keeps a client busy with very little, for a while.
    async fn drip(mut self) {
        for turn in 0..DRIPS {
            let mut piece: Vec<u8> = (0..=u8::MAX).map(|n| n.wrapping_mul(167).wrapping_add(turn)).collect();
            if self.write(&mut piece).await.is_err() {
                return;
            }
            sleep(DRIP).await;
        }
        self.finish(None).await;
    }

    /// The answer is whole.
    pub async fn finish(mut self, mut trailers: Option<HeaderList>) {
        self.keeper.take().into_iter().for_each(|keeper| keeper.finish(trailers.is_some()));
        let mut last = Vec::new();
        for filter in std::mem::take(&mut self.filters) {
            let (is_packing, before) = (filter.is_packing(), last.len());
            self.encoders.put_back(filter.end(&mut last, &mut trailers));
            if is_packing {
                self.tab.pack(before, last.len());
            }
        }
        if let Some((mut head, mut body)) = self.held.take() {
            body.append(&mut last);
            head.length = (!self.is_head).then_some(body.len() as u64);
            self.send(head);
            last = body;
        }
        self.tab.send(if self.is_head { 0 } else { last.len() });
        if self.is_unsized_head {
            // An answer that is over before its head has left is taken for
            // an empty one, and said to be.
            yield_now().await;
        }
        if last.is_empty() || self.is_head || self.writer.write_vec(&mut last).await.is_ok() {
            self.writer.finish(trailers);
        }
    }

    /// Ends a `WebSocket` with this code.
    pub async fn hang_up(mut self, code: u16) {
        // If it cannot be told, it has gone.
        let _ = self.write(&mut close(code)).await;
        self.finish(None).await;
    }

    /// There will be no more. A client that has the beginning is told that
    /// it is not all.
    pub fn abort(self) {
        self.writer.abort();
    }

    fn send(&mut self, head: Head) {
        self.tab.show(head.status.as_u16(), &head.headers);
        self.is_unsized_head = self.is_head && head.length.is_none();
        match head.length {
            Some(length) => self.writer.send_sized_head(head.status, head.headers, length),
            None => self.writer.send_head(head.status, head.headers),
        }
    }

    /// Does to the head what is to be done, and sees to the body.
    fn leave(&mut self, after: After<'a>, head: &mut Head) {
        match after {
            After::Change(changes) => head.change(changes),
            After::Set(all) => all.into_iter().for_each(|(name, value)| head.set(name, value)),
            After::Named(name, value) => {
                head.leave_out(|of| of.eq_ignore_ascii_case(name));
                let _ = head.headers.insert(name.to_owned(), value.to_owned());
            }
            After::Cookie(cookie) => drop(head.headers.insert("Set-Cookie", cookie)),
            After::Bound { cookie, key, shown } => head.bind((cookie, key), shown),
            After::Lure(lure) => {
                let is_plain = head.headers.get("content-encoding").is_none();
                if head.status == StatusCode::OK && is_plain && head.kind() == "text/html" {
                    head.leave_out(is_of_one_body);
                    self.filter(Filter::Lure { lure, last: Vec::new(), is_page: false }, head);
                }
            }
            After::Cors(said) => {
                head.leave_out(|name| name.get(..15).is_some_and(|start| start.eq_ignore_ascii_case("access-control-")));
                for (name, value) in said {
                    let _ = head.headers.insert(name, value);
                }
            }
            After::Anybody(ruling) => self.for_anybody(ruling, head),
            After::Pages(pages) => {
                let page = pages.iter().find(|(status, _)| *status == head.status.as_u16());
                if let Some(page) = page.and_then(|(_, page)| page.as_ref()) {
                    head.leave_out(is_about_body);
                    head.set("Content-Type", "text/html; charset=utf-8");
                    head.length = Some(page.len() as u64);
                    self.filters.push(Filter::Page(page.clone()));
                }
            }
            After::Replace(transform) => {
                let is_this =
                    transform.of_type.as_ref().is_none_or(|of| head.kind().contains(of.as_str())) && head.status.as_u16() >= 200;
                let is_plain = head.headers.get("content-encoding").is_none();
                if let Some((search, with)) = transform.response.as_ref().filter(|_| is_this && is_plain) {
                    head.leave_out(|name| is_of_one_body(name) || name.eq_ignore_ascii_case("content-encoding"));
                    self.filter(Filter::replace(search, with), head);
                }
            }
            After::Compress(how, reads) => {
                if let Some(filter) = self.encoders.choose(how, reads, head) {
                    self.filter(filter, head);
                }
            }
            After::GrpcWeb(is_text) => self.for_web(is_text, head),
            After::Breaker(ticket) => ticket.tell(head.status.as_u16() >= 500),
        }
    }

    fn for_anybody(&mut self, ruling: Option<Ruling>, head: &mut Head) {
        let Some(ruling) = ruling else {
            // A page of another site would get something else.
            let _ = head.headers.insert("Vary", "Origin");
            return;
        };
        if head.headers.get("access-control-allow-origin").is_some() || head.status.as_u16() < 200 {
            return;
        }
        if ruling.is_preflight {
            // Whatever the backend said of it, it is no answer to that.
            head.leave_out(|name| is_about_body(name) || name.eq_ignore_ascii_case("content-type"));
            (head.status, head.length) = (StatusCode::NO_CONTENT, None);
            self.filters.push(Filter::Page(String::new()));
        }
        for (name, value) in ruling.headers {
            let _ = head.headers.insert(name, value);
        }
    }

    fn for_web(&mut self, is_text: bool, head: &mut Head) {
        let kind = head.kind();
        if let Some(format) = kind.strip_prefix("application/grpc").filter(|_| !kind.contains("-web")) {
            let web = if is_text { "application/grpc-web-text" } else { "application/grpc-web" };
            head.set("Content-Type", format!("{web}{format}"));
            self.filters.push(Filter::Messages { is_text });
            head.length = None;
        }
    }

    /// Has the body changed on its way, so that it is as long as it turns
    /// out to be.
    fn filter(&mut self, filter: Filter, head: &mut Head) {
        self.filters.push(filter);
        if head.length.take().is_some() && !self.is_head {
            let nothing = Head { status: head.status, headers: HeaderList::new(), length: None };
            self.held = Some((nothing, Vec::new()));
        }
    }
}

/// Whether a header says something of the bytes of a body, which does not
/// hold for another.
pub fn is_of_one_body(name: &str) -> bool {
    ["etag", "content-md5", "digest", "content-digest", "repr-digest", "accept-ranges", "content-range"]
        .iter()
        .any(|of| of.eq_ignore_ascii_case(name))
}

fn is_about_body(name: &str) -> bool {
    is_of_one_body(name)
        || ["content-encoding", "content-language", "content-disposition", "last-modified"]
            .iter()
            .any(|of| of.eq_ignore_ascii_case(name))
}

impl Sink for Outlet<'_> {
    fn begin(&mut self, status: StatusCode, headers: HeaderList, length: Option<u64>) {
        self.has_begun = true;
        let mut head = Head { status, headers, length };
        self.keeper = self.keeper.take().and_then(|keeper| keeper.begin(&head));
        while let Some(after) = self.after.pop() {
            self.leave(after, &mut head);
        }
        head.leave_out(|name| name.eq_ignore_ascii_case(REQUEST_ID));
        self.id.put(&mut head.headers);
        self.tab.begin(head.status.as_u16());
        match &mut self.held {
            // A filter after it may know again how long it is.
            Some((held, _)) if head.length.is_none() => *held = head,
            _ => {
                self.held = None;
                self.send(head);
            }
        }
    }

    async fn write(&mut self, piece: &mut Vec<u8>) -> Result<(), Gone> {
        if let Some(keeper) = &mut self.keeper {
            keeper.piece(piece);
        }
        self.tab.sample(piece);
        for filter in &mut self.filters {
            let before = piece.len();
            filter.piece(piece);
            if filter.is_packing() {
                self.tab.pack(before, piece.len());
            }
        }
        if let Some((_, body)) = &mut self.held {
            body.append(piece);
            if body.len() < HELD {
                return Ok(());
            }
            if let Some((head, mut body)) = self.held.take() {
                std::mem::swap(piece, &mut body);
                self.send(head);
            }
        }
        if piece.is_empty() {
            return Ok(());
        }
        self.tab.send(piece.len());
        let written = self.writer.write_vec(piece).await.map_err(|_| Gone);
        piece.clear();
        written
    }
}
