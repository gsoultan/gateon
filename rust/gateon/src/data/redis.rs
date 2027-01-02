// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The Redis that the nodes of a gateway share.
//!
//! Each core has its own connection, which all of its requests use at once:
//! what they ask while an answer is on its way goes out together. Requests wait
//! for what comes back, so one that does not answer is asked once a second by
//! one request, and the others are told at once.

use std::cell::{Cell, RefCell};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dbio_redis::kinetio::{Cluster, SharedConn};
use dbio_redis::{Args, Config, Error, FromReply};
use kinetio::sync::Semaphore;
use kinetio::time::timeout;

/// How long an answer may take, with connecting when that is needed.
const PATIENCE: Duration = Duration::from_millis(500);
/// How long one that did not answer is left alone.
const REST: Duration = Duration::from_secs(1);
/// How many connections to each node of a cluster a core has: there, one
/// serves a request at a time.
const CLUSTERS: usize = 8;

/// Where it is.
#[derive(Clone, PartialEq, Eq)]
pub struct Server {
    /// Its host and port; more than one are the nodes of a cluster.
    pub nodes: Vec<(String, u16)>,
    /// What it wants to hear, if anything.
    pub password: String,
    /// Which of its databases. A cluster has one.
    pub db: u32,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server").field("nodes", &self.nodes).field("db", &self.db).finish_non_exhaustive()
    }
}

impl Server {
    fn config(&self) -> Config {
        let mut config = Config::new();
        let nodes: Vec<_> = self.nodes.iter().map(|(host, port)| (host.as_str(), *port)).collect();
        config.hosts(&nodes).db(self.db).client_name("gateon").connect_timeout(Some(PATIENCE));
        if !self.password.is_empty() {
            config.password(&self.password);
        }
        config
    }
}

/// Why there is no answer.
enum Trouble {
    /// It is not to be had.
    Gone(Error),
    /// It would not do that.
    Said(Error),
}

impl From<Error> for Trouble {
    fn from(e: Error) -> Self {
        if e.is_fatal() { Self::Gone(e) } else { Self::Said(e) }
    }
}

/// The connections of one core.
pub struct Redis {
    server: RefCell<Option<Arc<Server>>>,
    one: RefCell<Option<SharedConn>>,
    opening: Semaphore,
    clusters: RefCell<Vec<Cluster>>,
    places: Semaphore,
    /// Until when nobody else asks.
    rest: Cell<Option<Instant>>,
}

impl Default for Redis {
    fn default() -> Self {
        Self {
            server: RefCell::default(),
            one: RefCell::default(),
            opening: Semaphore::new(1),
            clusters: RefCell::default(),
            places: Semaphore::new(CLUSTERS),
            rest: Cell::new(None),
        }
    }
}

impl Redis {
    /// Has it do something.
    ///
    /// # Errors
    /// Why there is no answer, for the operator.
    pub async fn run<T, A>(&self, server: &Arc<Server>, args: &A) -> Result<T, String>
    where
        T: for<'a> FromReply<'a>,
        A: Args + ?Sized,
    {
        self.aim(server);
        if let Some(until) = self.rest.get() {
            if Instant::now() < until {
                return Err("it did not answer a moment ago".to_owned());
            }
            // This one finds out whether it does by now.
            self.rest.set(Some(Instant::now() + REST));
        }
        let asked =
            async { if server.nodes.len() > 1 { self.of_many(server, args).await } else { self.of_one(server, args).await } };
        let (why, is_gone) = match timeout(PATIENCE, asked).await {
            Ok(Ok(answer)) => {
                self.rest.set(None);
                return Ok(answer);
            }
            Ok(Err(Trouble::Gone(e))) => (e.to_string(), true),
            Ok(Err(Trouble::Said(e))) => (e.to_string(), false),
            Err(_) => (format!("it took longer than {} ms", PATIENCE.as_millis()), true),
        };
        self.rest.set(is_gone.then(|| Instant::now() + REST));
        Err(why)
    }

    /// Forgets the connections to another.
    fn aim(&self, server: &Arc<Server>) {
        let mut known = self.server.borrow_mut();
        if known.as_ref().is_some_and(|known| Arc::ptr_eq(known, server)) {
            return;
        }
        if known.as_ref() != Some(server) {
            self.one.take();
            self.clusters.take();
            self.rest.set(None);
        }
        *known = Some(server.clone());
    }

    fn is_aimed(&self, server: &Arc<Server>) -> bool {
        self.server.borrow().as_ref() == Some(server)
    }

    fn open(&self) -> Option<SharedConn> {
        self.one.borrow().as_ref().filter(|conn| !conn.is_closed()).cloned()
    }

    async fn of_one<T, A>(&self, server: &Arc<Server>, args: &A) -> Result<T, Trouble>
    where
        T: for<'a> FromReply<'a>,
        A: Args + ?Sized,
    {
        if let Some(conn) = self.open() {
            match conn.cmd(args).await {
                // It may have been closed while nobody asked anything.
                Err(e) if e.is_fatal() => {}
                done => return Ok(done?),
            }
        }
        let conn = {
            let _only = self.opening.acquire().await;
            if let Some(conn) = self.open() {
                conn
            } else {
                let conn = SharedConn::connect_config(&server.config()).await.map_err(Trouble::Gone)?;
                if self.is_aimed(server) {
                    self.one.replace(Some(conn.clone()));
                }
                conn
            }
        };
        Ok(conn.cmd(args).await?)
    }

    async fn of_many<T, A>(&self, server: &Arc<Server>, args: &A) -> Result<T, Trouble>
    where
        T: for<'a> FromReply<'a>,
        A: Args + ?Sized,
    {
        let _place = self.places.acquire().await;
        let idle = self.clusters.borrow_mut().pop();
        let mut done = None;
        if let Some(mut cluster) = idle {
            let first = cluster.cmd(args).await;
            if !first.as_ref().is_err_and(Error::is_fatal) {
                done = Some((cluster, first));
            }
        }
        let (cluster, done) = match done {
            Some(done) => done,
            None => {
                let mut cluster = Cluster::connect_config(&server.config()).await.map_err(Trouble::Gone)?;
                let second = cluster.cmd(args).await;
                (cluster, second)
            }
        };
        if self.is_aimed(server) && !done.as_ref().is_err_and(Error::is_fatal) {
            self.clusters.borrow_mut().push(cluster);
        }
        Ok(done?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch;

    #[test]
    fn a_connection_that_was_closed_is_opened_again() -> Result<(), String> {
        let text = |e: beerus::Error| e.message;
        for named in scratch::redis().map_err(text)?.into_iter().take(1) {
            let (host, port) = named.split_once(':').ok_or("no port")?;
            let node = (host.to_owned(), port.parse().map_err(|_| "no port")?);
            let server = |db| Arc::new(Server { nodes: vec![node.clone()], password: String::new(), db });
            kinetio::block_on(async {
                let (own, other, open) = (Redis::default(), Redis::default(), server(0));
                let id = async || own.run::<i64, _>(&open, &("CLIENT", "ID")).await;
                let first = id().await?;
                assert_eq!(id().await?, first, "it is used again");
                other.run::<i64, _>(&open, &("CLIENT", "KILL", "ID", first)).await?;
                assert!(id().await? != first);
                // It would not do that, which is no reason to leave it alone.
                assert!(own.run::<i64, _>(&open, &("NOTHING",)).await.is_err());
                assert!(id().await.is_ok());
                // Settings it does not take are not tried over and over.
                let closed = server(9_999);
                let why = async || own.run::<i64, _>(&closed, &("CLIENT", "ID")).await.err().unwrap_or_default();
                let first = why().await;
                assert!(!first.is_empty() && first != why().await && why().await.contains("a moment ago"), "{first}");
                Ok::<_, String>(())
            })?;
        }
        Ok(())
    }
}
