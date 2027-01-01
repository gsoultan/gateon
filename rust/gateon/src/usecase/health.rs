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

use super::plan::{Plan, Pool};
use crate::data::upstream::{Aim, Limits, Upstream};
use crate::domain::balance::Backend;
use crate::domain::target::{Scheme, Target};

/// How many backends are tried at once.
const AT_ONCE: usize = 32;
/// The longest head of an answer.
const MOST_HEAD: usize = 16 * 1024;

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
    /// What it is asked for; it is only connected to when there is nothing.
    pub path: Option<String>,
    /// How it is spoken to, when not as its requests are.
    pub scheme: Option<Scheme>,
    /// Where, when not at the port its requests go to.
    pub port: Option<u16>,
}

impl Check {
    /// As a service's settings have it.
    pub fn of(service: &v1::Service, usual: Scheme) -> Self {
        let set = |value: i32| u32::try_from(value).ok().filter(|value| *value > 0);
        let millis = |value: i32, usual: u64| Duration::from_millis(set(value).map_or(usual, u64::from));
        let is_stream = usual.is_stream();
        let path = Some(service.health_check_path.trim()).filter(|path| !path.is_empty() && !is_stream);
        let scheme = match service.health_check_protocol.trim().to_ascii_lowercase().as_str() {
            "http" => Some(Scheme::Http),
            "https" => Some(Scheme::Https),
            "h2" => Some(Scheme::H2),
            "h2c" | "grpc" => Some(Scheme::H2c),
            "tcp" => Some(Scheme::Tcp),
            _ => None,
        };
        let is_connect_only = service.health_check_type == HealthCheckType::Tcp || scheme == Some(Scheme::Tcp);
        Self {
            every: millis(service.l4_health_check_interval_ms, if is_stream { 10_000 } else { 15_000 }),
            patience: millis(service.l4_health_check_timeout_ms, if is_stream { 3000 } else { 5000 }),
            falls: set(service.unhealthy_threshold).unwrap_or(if is_stream { 3 } else { 2 }),
            rises: set(service.healthy_threshold).unwrap_or(2),
            path: path.filter(|_| !is_connect_only).map(str::to_owned),
            scheme,
            port: u16::try_from(service.health_check_port).ok().filter(|port| *port > 0),
        }
    }

    /// Where a backend is tried.
    fn target(&self, of: &Target) -> Target {
        Target { scheme: self.scheme.unwrap_or(of.scheme), port: self.port.unwrap_or(of.port), ..of.clone() }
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

    async fn attempt(&self, pool: &Pool, backend: &Backend) -> io::Result<()> {
        let target = pool.check.target(&backend.target);
        let is_secure = matches!(target.scheme, Scheme::Https | Scheme::H2);
        let asked = Backend::new(&backend.url, target);
        let tls = match &pool.tls {
            Some(Ok(tls)) if is_secure => Some((tls, pool.name.as_deref().unwrap_or(&asked.target.host))),
            Some(Err(why)) if is_secure => return Err(io::Error::other(why.clone())),
            _ => None,
        };
        let wire = self.upstream.dial(&Aim { backend: &asked, tls }).await?;
        let (Some(path), Scheme::Http | Scheme::Https) = (&pool.check.path, asked.target.scheme) else { return Ok(()) };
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
