// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whether the backends are well: each is tried from time to time, taken out
//! of rotation after it failed a few times in a row, and put back after it
//! did well as often.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use beerus::Logger;
use gateon_proto::v1::{self, HealthCheckType};
use kinetio::sync::Semaphore;
use kinetio::time::timeout;
use kinetio_http::codec::h1::parse_response_head;
use kinetio_http::protobuf::Message;

use super::plan::{Plan, Pool};
use crate::data::multiplex::Multiplex;
use crate::data::upstream::{Aim, Hail, Limits, Upstream};
use crate::domain::balance::Backend;
use crate::domain::fields::Fields;
use crate::domain::target::{Scheme, Target};

/// How many backends are tried at once.
const AT_ONCE: usize = 32;
/// The longest head of an answer.
const MOST_HEAD: usize = 16 * 1024;

/// What a backend is asked to find out how it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Question {
    /// Nothing: that it can be connected to is enough.
    Connect,
    /// For this path, over HTTP.
    Path(String),
    /// Its gRPC health service, about a service or all of it. One that was
    /// not said to have that service may be without it.
    Grpc {
        /// Which service it is asked about; empty for all of it.
        service: String,
        /// Whether the operator said that it has it.
        is_known: bool,
    },
}

/// How the backends of a service are tried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// How often.
    pub every: Duration,
    /// How long one may take.
    pub patience: Duration,
    /// How many failures in a row take one out.
    pub falls: u32,
    /// How many successes in a row put it back.
    pub rises: u32,
    /// What it is asked.
    pub question: Question,
    /// How it is spoken to, when not as its requests are.
    pub scheme: Option<Scheme>,
    /// Where, when not at the port its requests go to.
    pub port: Option<u16>,
}

impl Question {
    fn of(service: &v1::Service, usual: Scheme) -> Self {
        let path = service.health_check_path.trim();
        let protocol = service.health_check_protocol.trim().to_ascii_lowercase();
        let is_grpc = service.health_check_type == HealthCheckType::Grpc || protocol == "grpc";
        let is_http2 = || {
            let of = |url: &str| Target::parse(url, usual).map(|target| target.scheme);
            let mut all = service.weighted_targets.iter();
            matches!(protocol.as_str(), "h2" | "h2c") || all.any(|one| matches!(of(&one.url), Ok(Scheme::H2 | Scheme::H2c)))
        };
        if usual.is_stream() || service.health_check_type == HealthCheckType::Tcp || protocol == "tcp" {
            Self::Connect
        } else if is_grpc || (!path.starts_with('/') && is_http2()) {
            // No service has a name like a path: it was there before for HTTP.
            let service = if path.starts_with('/') { "" } else { path };
            Self::Grpc { service: service.to_owned(), is_known: is_grpc }
        } else if path.is_empty() {
            Self::Connect
        } else {
            Self::Path(path.to_owned())
        }
    }
}

impl Check {
    /// As a service's settings have it.
    pub fn of(service: &v1::Service, usual: Scheme) -> Self {
        let set = |value: i32| u32::try_from(value).ok().filter(|value| *value > 0);
        let millis = |value: i32, usual: u64| Duration::from_millis(set(value).map_or(usual, u64::from));
        let is_stream = usual.is_stream();
        let scheme = match service.health_check_protocol.trim().to_ascii_lowercase().as_str() {
            "http" => Some(Scheme::Http),
            "https" => Some(Scheme::Https),
            "h2" => Some(Scheme::H2),
            "h2c" | "grpc" => Some(Scheme::H2c),
            "tcp" => Some(Scheme::Tcp),
            _ => None,
        };
        Self {
            every: millis(service.l4_health_check_interval_ms, if is_stream { 10_000 } else { 15_000 }),
            patience: millis(service.l4_health_check_timeout_ms, if is_stream { 3000 } else { 5000 }),
            falls: set(service.unhealthy_threshold).unwrap_or(if is_stream { 3 } else { 2 }),
            rises: set(service.healthy_threshold).unwrap_or(2),
            question: Question::of(service, usual),
            scheme,
            port: u16::try_from(service.health_check_port).ok().filter(|port| *port > 0),
        }
    }

    /// Where a backend is tried.
    pub fn target(&self, of: &Target) -> Target {
        let scheme = match (self.scheme.unwrap_or(of.scheme), &self.question) {
            (Scheme::Http, Question::Grpc { .. }) => Scheme::H2c,
            (Scheme::Https, Question::Grpc { .. }) => Scheme::H2,
            (scheme, _) => scheme,
        };
        Target { scheme, port: self.port.unwrap_or(of.port), ..of.clone() }
    }
}

/// What is known of a backend.
struct Seen {
    /// When it is tried next.
    due: Instant,
    /// Whether it is being tried.
    is_busy: bool,
    /// How often in a row it did not do as its state has it.
    against: u32,
}

/// Tries the backends.
pub struct Health {
    upstream: Upstream,
    seen: RefCell<HashMap<u64, Seen>>,
    at_once: Semaphore,
    log: Logger,
}

impl Health {
    /// Nothing is known yet.
    pub fn new(limits: Limits, log: Logger) -> Rc<Self> {
        let upstream = Upstream::new(Limits { most: 0, ..limits }, log.clone());
        Rc::new(Self { upstream, seen: RefCell::default(), at_once: Semaphore::new(AT_ONCE), log })
    }

    /// Tries those that are due, and comes back before they have answered.
    pub fn tend(self: &Rc<Self>, plan: &Plan) {
        let now = Instant::now();
        let mut seen = self.seen.borrow_mut();
        let all = || plan.pools().flat_map(|pool| pool.backends.iter().map(move |backend| (pool, backend)));
        seen.retain(|serial, _| all().any(|(_, backend)| backend.serial == *serial));
        for (pool, backend) in all().filter(|(_, backend)| !backend.target.scheme.is_datagram()) {
            let one = seen.entry(backend.serial).or_insert(Seen { due: now, is_busy: false, against: 0 });
            if one.is_busy || one.due > now {
                continue;
            }
            one.is_busy = true;
            let (health, pool, backend) = (self.clone(), pool.clone(), backend.clone());
            drop(kinetio::spawn(async move { health.look(&pool, &backend).await }));
        }
    }

    async fn look(&self, pool: &Pool, backend: &Arc<Backend>) {
        let place = self.at_once.acquire().await;
        let tried = timeout(pool.check.patience, self.attempt(pool, backend)).await;
        drop(place);
        self.note(pool, backend, tried.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())));
    }

    /// Keeps how it went, and changes the rotation when it is time.
    fn note(&self, pool: &Pool, backend: &Backend, tried: io::Result<()>) {
        let mut seen = self.seen.borrow_mut();
        let Some(one) = seen.get_mut(&backend.serial) else { return };
        (one.is_busy, one.due) = (false, Instant::now() + pool.check.every);
        if tried.is_ok() == backend.is_up() {
            one.against = 0;
            return;
        }
        one.against += 1;
        let about: [(&str, &dyn std::fmt::Display); 2] = [("service", &pool.id), ("target", &backend.url)];
        match tried {
            Ok(()) if one.against >= pool.check.rises => {
                backend.set_up(true);
                self.log.info("a backend is well again, and gets requests", &about);
            }
            Err(e) if one.against >= pool.check.falls => {
                backend.set_up(false);
                let [service, target] = about;
                self.log.warn("a backend fails its health checks, and gets no requests", &[service, target, ("err", &e)]);
            }
            _ => return,
        }
        one.against = 0;
    }

    /// Tries a backend once.
    pub(super) async fn attempt(&self, pool: &Pool, backend: &Backend) -> io::Result<()> {
        let target = pool.check.target(&backend.target);
        let is_secure = matches!(target.scheme, Scheme::Https | Scheme::H2);
        let asked = Backend::new(&backend.url, target, backend.hail);
        let tls = match if asked.target.scheme == Scheme::H2 { &pool.multiplexed } else { &pool.tls } {
            Some(Ok(tls)) if is_secure => Some((tls, pool.name.as_deref().unwrap_or(&asked.target.host))),
            Some(Err(why)) if is_secure => return Err(io::Error::other(why.clone())),
            _ => None,
        };
        let hail = pool.hail(&asked).map(|version| Hail { version, client: None, at: None });
        let wire = self.upstream.dial(&Aim { backend: &asked, tls, hail }).await?;
        if matches!(asked.target.scheme, Scheme::H2 | Scheme::H2c) {
            return ask_multiplexed(&Multiplex::over(wire, is_secure), &pool.check.question, &asked.authority).await;
        }
        let (Question::Path(path), Scheme::Http | Scheme::Https) = (&pool.check.question, asked.target.scheme) else {
            return Ok(());
        };
        let authority = &asked.authority;
        let head = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: gateon-health\r\nConnection: close\r\n\r\n");
        wire.send(&mut head.into_bytes()).await?;
        let mut got = Vec::new();
        loop {
            let read = parse_response_head(&got, MOST_HEAD, false, |_: &str, _: &str| {});
            match read.map_err(|e| io::Error::other(format!("it does not answer in HTTP/1.1: {e:?}")))? {
                Some(head) if head.status.as_u16() >= 500 => {
                    return Err(io::Error::other(format!("{path} answers {}", head.status.as_u16())));
                }
                Some(head) if head.status.as_u16() >= 200 => return Ok(()),
                Some(head) => drop(got.drain(..head.head_len.min(got.len()))),
                None if wire.receive(&mut got).await? => {}
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
    }
}

/// Asks a backend that speaks HTTP/2.
async fn ask_multiplexed(on: &Multiplex, question: &Question, authority: &str) -> io::Result<()> {
    let mut fields = Fields::new();
    fields.push("user-agent", &[b"gateon-health"]);
    let path = match question {
        Question::Connect => return Ok(()),
        Question::Grpc { service, is_known } => return ask_grpc(on, service, *is_known, authority, fields).await,
        Question::Path(path) => path,
    };
    let (status, _) = on.ask(("GET", authority, path), &fields, false).await?.head().await?;
    if status.as_u16() >= 500 {
        return Err(io::Error::other(format!("{path} answers {}", status.as_u16())));
    }
    Ok(())
}

/// What a gRPC server answers when it is well: a message of two bytes, whose
/// field `status` is `SERVING`.
const WELL: [u8; 7] = [0, 0, 0, 0, 2, 8, 1];

async fn ask_grpc(on: &Multiplex, service: &str, is_known: bool, authority: &str, mut fields: Fields) -> io::Result<()> {
    fields.push("content-type", &[b"application/grpc"]);
    fields.push("te", &[b"trailers"]);
    let message = Asked { service: service.to_owned() }.encode_to_vec();
    let mut framed = vec![0];
    framed.extend_from_slice(&u32::try_from(message.len()).unwrap_or(0).to_be_bytes());
    framed.extend_from_slice(&message);
    let asked = on.ask(("POST", authority, "/grpc.health.v1.Health/Check"), &fields, true).await?;
    asked.write(&mut framed).await?;
    asked.finish();
    let (status, _) = asked.head().await?;
    let mut got = Vec::new();
    while got.len() < WELL.len() && asked.read(&mut got).await? {}
    // One without that service says so, or answers as it does for any path.
    let has_no_answer = got.is_empty() || status.as_u16() != 200;
    if got.starts_with(&WELL) || (!is_known && has_no_answer && status.as_u16() < 500) {
        return Ok(());
    }
    Err(io::Error::other("its gRPC health service does not say that it is serving"))
}

/// What the health service of a gRPC server is asked.
#[derive(Message, Default)]
struct Asked {
    #[proto(1)]
    service: String,
}
