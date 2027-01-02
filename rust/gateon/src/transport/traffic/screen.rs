// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The firewall on the way of an answer: it is held until it is known that
//! nothing leaves with it that must not.

use std::borrow::Cow;
use std::io::Read as _;

use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use gateon_waf::gwaf::{Decision, Transaction};
use gateon_waf::leaks::{has_any, is_of_leak, redacted};
use kinetio::spawn_blocking;
use kinetio_http::{HeaderList, StatusCode};

use super::notes::{Notes, refused as blocked};
use super::outlet::{Head, Outlet, is_of_one_body};
use super::reply::Said;
use super::walls::{finding, is_observed, refusal, threat};
use crate::domain::policy::Leak;
use crate::domain::threat::{Finding, Outcome, Severity};
use crate::usecase::{Book, Gone, Noted, Sink, Turn, Wall};

/// What the log of the firewall has of an event that leaks.
const EVENT: (&str, &str) = ("data_exposure", "an event of an answer leaks");
/// A body that is looked through at once.
const SMALL: usize = 64 * 1024;

/// A firewall that has seen the request, and is to see its answer.
pub struct Eye<'a> {
    how: How,
    book: Book,
    seen: Box<Transaction>,
    _turn: Option<Turn<'a>>,
}

/// What it does about a leak.
#[derive(Clone, Copy)]
struct How {
    leak: Leak,
    level: u8,
    most: usize,
}

impl<'a> Eye<'a> {
    /// One that is set up so.
    pub fn new(wall: &Wall, seen: Box<Transaction>, turn: Option<Turn<'a>>) -> Self {
        let how = &wall.how;
        let most = how.response_body.unwrap_or(0);
        let leak = if how.is_watching() { Leak::Record } else { how.leak };
        Self { how: How { leak, level: how.level(), most }, book: wall.book.clone(), seen, _turn: turn }
    }
}

/// What an answer held that must not leave.
fn leaked(decision: &Decision, seen: &Transaction, outcome: Outcome) -> Finding {
    let Finding { category, severity, score, details, rules, .. } = threat(decision, seen, false);
    Finding { category, severity, score, rules, outcome, ..leak(format!("{details}.")) }
}

fn leak(details: String) -> Finding {
    Finding {
        advice: "The backend sent this. Have it send something else; whoever got the answer did nothing wrong.".into(),
        is_of_backend: true,
        ..blocked("data_exposure", "dlp", Severity::High, details)
    }
}

/// How an answer fares.
#[derive(Default)]
enum State {
    /// It has not begun.
    #[default]
    Waiting,
    /// It waits to be looked through.
    Held(Head, Vec<u8>),
    /// It waits event by event.
    Live(Vec<u8>),
    /// It goes on as it comes.
    Passing,
    /// It does not leave.
    Refused(u16),
}

/// What an answer passes before anything else is done to it.
#[derive(Default)]
pub struct Screen<'a> {
    eyes: Vec<Eye<'a>>,
    state: State,
    /// What is to be known of it.
    pub told: Notes,
}

/// How a body is packed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Packing {
    None,
    Gzip,
    Deflate,
    Brotli,
}

impl Packing {
    fn of(headers: &HeaderList) -> Option<Self> {
        let coding = headers.get("content-encoding").unwrap_or_default();
        Some(match coding.trim().to_ascii_lowercase().as_str() {
            "" | "identity" => Self::None,
            "gzip" | "x-gzip" => Self::Gzip,
            "deflate" => Self::Deflate,
            "br" => Self::Brotli,
            _ => return None,
        })
    }

    /// What is in `body`, as far as it may be read, and whether that is all.
    fn open(self, body: &[u8], most: usize) -> (Cow<'_, [u8]>, bool) {
        let (mut out, limit) = (Vec::new(), most as u64 + 1);
        let read = match self {
            Self::None => return (Cow::Borrowed(body), true),
            Self::Gzip => MultiGzDecoder::new(body).take(limit).read_to_end(&mut out),
            // Half of the world sends it with the head it should have, and
            // half without.
            Self::Deflate if ZlibDecoder::new(body).read(&mut [0]).is_ok() => {
                ZlibDecoder::new(body).take(limit).read_to_end(&mut out)
            }
            Self::Deflate => DeflateDecoder::new(body).take(limit).read_to_end(&mut out),
            Self::Brotli => brotli::Decompressor::new(body, 4096).take(limit).read_to_end(&mut out),
        };
        let is_all = read.is_ok() && out.len() <= most;
        out.truncate(most);
        (Cow::Owned(out), is_all)
    }
}

/// Whether anything in a body of this kind could be found: what is a picture
/// or packed holds nothing that could be read.
fn is_readable(kind: &str) -> bool {
    let (of, what) = kind.split_once('/').unwrap_or((kind, ""));
    match of {
        "image" => what == "svg+xml",
        "audio" | "video" | "font" => false,
        "application" => match what.rsplit_once('+') {
            Some((_, "json" | "xml" | "yaml" | "text")) => true,
            Some((_, "zip" | "gzip")) => false,
            _ => ![
                "octet-stream",
                "pdf",
                "zip",
                "gzip",
                "x-gzip",
                "x-tar",
                "x-bzip2",
                "x-7z-compressed",
                "x-rar-compressed",
                "wasm",
                "java-archive",
                "vnd.ms-fontobject",
                "x-protobuf",
                "protobuf",
                "grpc",
                "grpc+proto",
            ]
            .contains(&what),
        },
        _ => true,
    }
}

/// What came of a body: another one in its place, or the status it is
/// refused with.
type Looked = (Result<Option<Vec<u8>>, u16>, Notes);

/// Looks through a body, or the beginning of one.
fn look(eyes: Vec<(How, Book, Box<Transaction>)>, packing: Option<Packing>, body: &[u8], is_whole: bool) -> Looked {
    let (mut told, mut other) = (Notes::default(), None);
    for (how, book, mut seen) in eyes {
        let (text, is_all) = match (&other, packing) {
            (Some(other), _) => (Cow::Borrowed(Vec::as_slice(other)), true),
            (None, Some(packing)) => packing.open(body.get(..body.len().min(how.most)).unwrap_or_default(), how.most),
            (None, None) => (Cow::Borrowed(&b""[..]), false),
        };
        if !is_all || !is_whole {
            told.push(("the firewall could not read all of an answer", "the rest of it was not looked through".to_owned()));
        }
        seen.write_response_body(&text);
        let decision = seen.process_response_body();
        if is_observed(&decision) {
            tell(&mut told, &book, (&decision, Outcome::Detected), &seen);
            told.push(("the firewall would have refused an answer", finding(&decision)));
        }
        if !decision.is_blocked() {
            continue;
        }
        let is_leak = decision.finding().is_some_and(|found| is_of_leak(found.rule().id));
        match how.leak {
            Leak::Record if is_leak => {
                tell(&mut told, &book, (&decision, Outcome::Detected), &seen);
                told.push(("an answer leaks, and was sent", finding(&decision)));
            }
            Leak::Redact if is_leak && is_all && is_whole => match redacted(&text, how.level) {
                Some(clean) => {
                    tell(&mut told, &book, (&decision, Outcome::Redacted), &seen);
                    told.push(("a leak was taken out of an answer", finding(&decision)));
                    other = Some(clean);
                }
                None => return (Err(refused(&decision, (&seen, &book), &mut told)), told),
            },
            _ => return (Err(refused(&decision, (&seen, &book), &mut told)), told),
        }
    }
    (Ok(other), told)
}

/// Notes what an answer held, and what was done about it.
fn tell(told: &mut Notes, book: &Book, (decision, outcome): (&Decision, Outcome), seen: &Transaction) {
    told.find(leaked(decision, seen, outcome));
    told.note(Noted::of(book, (decision, outcome), seen, |_, _| None));
}

fn refused(decision: &Decision, (seen, book): (&Transaction, &Book), told: &mut Notes) -> u16 {
    tell(told, book, (decision, Outcome::Blocked), seen);
    told.push(("the firewall refused an answer", finding(decision)));
    decision.status()
}

impl<'a> Screen<'a> {
    /// What these look at; nothing is held when there are none.
    pub fn new(eyes: Vec<Eye<'a>>) -> Self {
        let state = if eyes.is_empty() { State::Passing } else { State::Waiting };
        Self { eyes, state, told: Notes::default() }
    }

    /// How much of an answer is held.
    fn most(&self) -> usize {
        self.eyes.iter().map(|eye| eye.how.most).max().unwrap_or(0)
    }

    /// The answer begins.
    pub fn begin(&mut self, head: Head, outlet: &mut Outlet<'_>) {
        if matches!(self.state, State::Passing) {
            return outlet.begin(head.status, head.headers, head.length);
        }
        if head.status.as_u16() < 200 {
            // It is another protocol from here on.
            self.state = State::Passing;
            return outlet.begin(head.status, head.headers, head.length);
        }
        for eye in &mut self.eyes {
            eye.seen.set_response_status(head.status.as_u16());
            head.headers.iter().for_each(|(name, value)| eye.seen.add_response_header(name, value));
            let decision = eye.seen.process_response_headers();
            if is_observed(&decision) {
                tell(&mut self.told, &eye.book, (&decision, Outcome::Detected), &eye.seen);
                self.told.push(("the firewall would have refused an answer", finding(&decision)));
            }
            if decision.is_blocked() {
                self.state = State::Refused(refused(&decision, (&eye.seen, &eye.book), &mut self.told));
                return;
            }
        }
        let is_packed = Packing::of(&head.headers) != Some(Packing::None);
        let has_body = head.length != Some(0) && !outlet.is_head() && !matches!(head.status.as_u16(), 204 | 304);
        let kind = head.kind();
        if !has_body || !is_readable(&kind) {
            self.state = State::Passing;
            outlet.begin(head.status, head.headers, head.length);
        } else if kind == "text/event-stream" && !is_packed {
            // A reader of events would wait for ever for the end.
            self.state = State::Live(Vec::new());
            let mut head = head;
            head.leave_out(is_of_one_body);
            // It is shorter if something is taken out of it.
            outlet.begin(head.status, head.headers, None);
        } else {
            self.state = State::Held(head, Vec::new());
        }
    }

    /// More of its body.
    ///
    /// # Errors
    /// When nothing more of it is wanted.
    pub async fn write(&mut self, piece: &mut Vec<u8>, outlet: &mut Outlet<'_>) -> Result<(), Gone> {
        let most = self.most();
        match &mut self.state {
            State::Held(_, body) => {
                body.append(piece);
                // What is longer is judged by its beginning.
                if body.len() > most { self.judge(false, outlet).await } else { Ok(()) }
            }
            State::Live(rest) => {
                rest.append(piece);
                let end = last_event(rest).or((rest.len() > most).then_some(rest.len()));
                let Some(end) = end else { return Ok(()) };
                let later = rest.split_off(end);
                let mut events = std::mem::replace(rest, later);
                self.live(&mut events)?;
                outlet.write(&mut events).await
            }
            State::Refused(_) => Err(Gone),
            State::Waiting | State::Passing => outlet.write(piece).await,
        }
    }

    /// Looks through what is held, and lets it go.
    async fn judge(&mut self, is_whole: bool, outlet: &mut Outlet<'_>) -> Result<(), Gone> {
        let State::Held(mut head, body) = std::mem::replace(&mut self.state, State::Passing) else { return Ok(()) };
        let eyes: Vec<_> = self.eyes.drain(..).map(|eye| (eye.how, eye.book, eye.seen)).collect();
        let packing = Packing::of(&head.headers);
        let is_short = body.len() <= SMALL;
        let look = move || {
            let found = look(eyes, packing, &body, is_whole);
            (body, found)
        };
        let (mut body, (outcome, told)) = if is_short { look() } else { spawn_blocking(look).await };
        self.told.append(told);
        match outcome {
            Err(status) => {
                self.state = State::Refused(status);
                return Err(Gone);
            }
            Ok(Some(other)) => {
                head.leave_out(|name| is_of_one_body(name) || name.eq_ignore_ascii_case("content-encoding"));
                head.length = Some(other.len() as u64);
                body = other;
            }
            Ok(None) => {}
        }
        outlet.begin(head.status, head.headers, head.length);
        if body.is_empty() { Ok(()) } else { outlet.write(&mut body).await }
    }

    /// Looks through events that are about to leave. It is too late to refuse
    /// the answer, but not them.
    fn live(&mut self, events: &mut Vec<u8>) -> Result<(), Gone> {
        for (how, book) in self.eyes.iter().map(|eye| (eye.how, &eye.book)) {
            if !has_any(events, how.level) {
                continue;
            }
            let leak = |outcome| Finding { outcome, ..leak("It leaks something in an event.".into()) };
            match (how.leak, how.leak.eq(&Leak::Redact).then(|| redacted(events, how.level)).flatten()) {
                (Leak::Record, _) => {
                    self.told.find(leak(Outcome::Detected));
                    self.told.note(Some(Noted::odd(book, None, EVENT)));
                    self.told.push(("an answer leaks, and was sent", "in an event".to_owned()));
                }
                (_, Some(clean)) => {
                    self.told.find(leak(Outcome::Redacted));
                    self.told.note(Some(Noted::odd(book, None, EVENT)));
                    self.told.push(("a leak was taken out of an answer", "in an event".to_owned()));
                    *events = clean;
                }
                (_, None) => {
                    self.told.find(leak(Outcome::Blocked));
                    self.told.note(Some(Noted::odd(book, Some(StatusCode::FORBIDDEN.as_u16()), EVENT)));
                    self.told.push(("the firewall ended an answer", "an event leaks".to_owned()));
                    self.state = State::Refused(StatusCode::FORBIDDEN.as_u16());
                    return Err(Gone);
                }
            }
        }
        Ok(())
    }

    /// The answer is whole.
    ///
    /// # Errors
    /// As [`Self::write`].
    pub async fn finish(&mut self, outlet: &mut Outlet<'_>) -> Result<(), Gone> {
        match &mut self.state {
            State::Held(..) => self.judge(true, outlet).await,
            State::Live(rest) if !rest.is_empty() => {
                let mut rest = std::mem::take(rest);
                self.live(&mut rest)?;
                outlet.write(&mut rest).await
            }
            State::Refused(_) => Err(Gone),
            _ => Ok(()),
        }
    }

    /// What is answered instead, when it was refused.
    pub fn refusal(&self) -> Option<Said> {
        if let State::Refused(status) = self.state { Some(refusal(status)) } else { None }
    }
}

/// Where the last whole event ends.
fn last_event(text: &[u8]) -> Option<usize> {
    let end = |mark: &[u8]| text.windows(mark.len()).rposition(|part| part == mark).map(|at| at + mark.len());
    end(b"\n\n").max(end(b"\r\n\r\n")).max(end(b"\r\r"))
}
