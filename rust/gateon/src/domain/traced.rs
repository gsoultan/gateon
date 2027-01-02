// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is known of one request that was answered: how it is noted while
//! there are others to serve, and what is made of that later.

use std::fmt::Display;

use gateon_proto::v1;

use super::audit;
use super::fingerprint::apart;
use super::jot::{Notes, Reader};
use super::redact;
use super::sample::{Sample, told as told_body};

/// The most that is kept of one text.
const LONGEST: usize = 8 * 1024;

/// How long a request was on each part of its way, in microseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Delays {
    /// Until it was known which route takes it.
    pub entrypoint: u64,
    /// Until the first of its middlewares had it.
    pub route: u64,
    /// In the middlewares, before the backend had it and after.
    pub middlewares: u64,
    /// With the backend, until the last of its answer.
    pub service: u64,
}

/// A request that is over.
pub struct Traced<'a> {
    /// When it came, in microseconds.
    pub at: i64,
    /// How long it took, in microseconds.
    pub took: u64,
    /// Where it was meanwhile.
    pub delays: Delays,
    /// What it was answered.
    pub status: u16,
    /// What is thought of its client.
    pub reputation: f64,
    /// Its name.
    pub id: &'a dyn Display,
    /// Who sent it.
    pub client: &'a dyn Display,
    /// The route that took it, or the entrypoint where none did.
    pub service: [&'a str; 2],
    /// How it was sent.
    pub method: &'a str,
    /// What for.
    pub path: &'a str,
    /// To which host.
    pub host: &'a str,
    /// With the query.
    pub target: &'a str,
    /// What the client says it is.
    pub agent: &'a str,
    /// Where it says it comes from.
    pub referer: &'a str,
    /// What it is known by.
    pub print: &'a str,
    /// Its body and that of its answer, where somebody wants to see them.
    pub bodies: Option<&'a [Sample; 2]>,
}

fn short(text: &str) -> &[u8] {
    text.as_bytes().get(..text.len().min(LONGEST)).unwrap_or_default()
}

/// Notes the headers of an answer, for [`Traced::note`].
pub fn headers<'a>(notes: &mut Notes, all: impl Iterator<Item = (&'a str, &'a [u8])>) {
    let mut room = 4 * LONGEST;
    notes.pairs(all.map(|(name, value)| (name, value.get(..value.len().min(LONGEST)).unwrap_or_default())).take_while(
        |(name, value)| {
            room = room.saturating_sub(name.len() + value.len() + 1);
            room > 0
        },
    ));
}

impl Traced<'_> {
    /// Notes it with its headers and those of its answer, which were noted
    /// when that left.
    pub fn note<'a>(&self, notes: &mut Notes, asked: impl Iterator<Item = (&'a str, &'a [u8])>, answered: &[u8]) {
        let Delays { entrypoint, route, middlewares, service } = self.delays;
        let times = [self.at.unsigned_abs(), self.took, entrypoint, route, middlewares, service];
        times.into_iter().chain([u64::from(self.status), self.reputation.to_bits()]).for_each(|n| notes.number(n));
        notes.shown(self.id);
        notes.shown(self.client);
        let [service, entry] = self.service;
        for text in [service, entry, self.method, self.path, self.host, self.target, self.agent, self.referer, self.print] {
            notes.text(short(text));
        }
        notes.text(answered);
        // How long they are is known when they are there.
        notes.framed(|notes| headers(notes, asked));
        for body in self.bodies.unwrap_or(&<_>::default()) {
            notes.number(body.size);
            notes.text(&body.text);
        }
    }
}

fn millis(micros: u64) -> f64 {
    #[expect(clippy::cast_precision_loss, reason = "shown with three digits")]
    let millis = micros as f64 / 1000.0;
    millis
}

/// Headers as the API has them, where none shows what signs somebody in.
fn told(noted: &[u8]) -> std::collections::HashMap<String, String> {
    let mut all = std::collections::HashMap::<String, String>::new();
    for (name, value) in Reader(noted).pairs() {
        let (name, value) = (String::from_utf8_lossy(name), String::from_utf8_lossy(value));
        let value = redact::header(&name, &value).into_owned();
        all.entry(name.into_owned()).and_modify(|all| all.extend([", ", &value])).or_insert(value);
    }
    all
}

/// The next request that was noted, without what may be a credential.
pub fn read(notes: &mut Reader<'_>) -> Option<v1::Trace> {
    let mut number = || notes.number();
    let (at, took, entrypoint, route) = (number()?, number()?, number()?, number()?);
    let (middlewares, service, status, reputation) = (number()?, number()?, number()?, number()?);
    let mut text = || notes.text().map(|text| String::from_utf8_lossy(text).into_owned());
    let (id, client) = (text()?, text()?);
    let (of, entry, method, path) = (text()?, text()?, text()?, text()?);
    let (host, target, agent, referer, print) = (text()?, text()?, text()?, text()?, text()?);
    let (answered, asked) = (notes.text()?, notes.text()?);
    let mut body = || notes.number().zip(notes.text()).map(|(size, begins)| told_body(begins, size));
    let (request_body, response_body) = (body()?, body()?);
    let (ja4, ja4h) = apart(&print);
    let path = redact::text(&path);
    Some(v1::Trace {
        id,
        operation_name: format!("{method} {path}"),
        service_name: if of.is_empty() { format!("gateon-{entry}") } else { of },
        duration_ms: millis(took),
        timestamp: audit::written(i64::try_from(at).unwrap_or(i64::MAX)),
        status: status.to_string(),
        path: path.into_owned(),
        source_ip: client,
        user_agent: redact::text(&agent).into_owned(),
        method,
        referer: redact::text(&referer).into_owned(),
        request_uri: redact::text(&format!("{host}{target}")).into_owned(),
        request_body,
        response_body,
        request_headers: told(asked),
        response_headers: told(answered),
        ja4: ja4.to_owned(),
        ja4h: ja4h.to_owned(),
        reputation: f64::from_bits(reputation),
        entrypoint_delay_ms: millis(entrypoint),
        route_delay_ms: millis(route),
        middleware_delay_ms: millis(middlewares),
        service_delay_ms: millis(service),
        ..v1::Trace::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noted(path: &str, asked: &[(&str, &[u8])]) -> Vec<u8> {
        let traced = Traced {
            at: 1_790_431_200_000_000,
            took: 1_500,
            delays: Delays { entrypoint: 1, route: 2, middlewares: 3, service: 1_000 },
            status: 404,
            reputation: 97.5,
            id: &"one",
            client: &"203.0.113.7",
            service: ["", "web"],
            method: "GET",
            path,
            host: "a.example",
            target: "/a?token=s3cr3t&b=1",
            agent: "curl",
            referer: "https://b.example/?code=s3cr3t",
            print: "ge11nn0100_494aa2c544e1",
            bodies: None,
        };
        let (mut notes, mut answered) = (Notes::default(), Notes::default());
        headers(&mut answered, [("Set-Cookie", b"a=s3cr3t".as_slice()), ("Vary", b"a"), ("Vary", b"b")].into_iter());
        traced.note(&mut notes, asked.iter().copied(), &answered.take());
        traced.note(&mut notes, std::iter::empty(), &[]);
        notes.take()
    }

    #[test]
    fn a_request_is_told_of_without_its_credentials() {
        let all = noted("/a", &[("Authorization", b"Bearer s3cr3t"), ("X", b"v=1 Bearer s3cr3ts3cr3t"), ("Y", &[0xff])]);
        let mut notes = Reader(&all);
        let one = read(&mut notes).unwrap_or_default();
        assert!(!format!("{one:?}").contains("s3cr3t"), "{one:?}");
        assert_eq!((one.id.as_str(), one.operation_name.as_str(), one.service_name.as_str()), ("one", "GET /a", "gateon-web"));
        assert_eq!((one.timestamp.as_str(), one.status.as_str()), ("2026-09-26T14:00:00.000000Z", "404"));
        assert_eq!(one.request_uri, "a.example/a?token=[REDACTED]&b=1");
        assert_eq!([one.duration_ms, one.service_delay_ms, one.middleware_delay_ms, one.reputation], [1.5, 1.0, 0.003, 97.5]);
        assert_eq!(one.response_headers.get("Vary").map(String::as_str), Some("a, b"));
        assert_eq!(one.request_headers.len(), 3);
        assert!(read(&mut notes).is_some() && read(&mut notes).is_none());
    }

    #[test]
    fn nobody_makes_a_trace_longer_than_it_may_be() {
        let long = "a".repeat(100_000);
        let headers: Vec<_> = (0..20).map(|_| ("x", long.as_bytes())).collect();
        let all = noted(&long, &headers);
        assert!(all.len() < 64 * 1024, "{}", all.len());
        let one = read(&mut Reader(&all)).unwrap_or_default();
        assert!(one.path.len() == LONGEST && one.request_headers.len() == 1);
    }
}
