// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the nodes of a gateway know together, in a Redis.
//!
//! When that does not answer, a limit is counted by each node alone and an
//! answer is fetched again. A key or a token that cannot be looked up is no
//! good: whoever took one back relies on that.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA256, digest};
use beerus::{Level, Result};
use data_encoding::HEXLOWER;
use dbio_redis::{Args, FromReply};
use gateon_proto::v1::RedisConfig;
use kinetio::sync::Semaphore;

use super::control::Control;
use super::link::{CachedAnswer, Rate, Who};
use crate::config::RedisEnv;
use crate::data::redis::Redis;
pub use crate::data::redis::Server;
use crate::domain::audit;
use crate::domain::fail::invalid;
use crate::domain::target;

const PORT: u16 = 6379;
/// How many answers one core writes down at once. What comes on top of that
/// is fetched again.
const WRITING: usize = 32;

/// Counts a request, and says for how many microseconds there may be none
/// when there were too many. What is kept is when the client will have all of
/// its allowance back, as [`Rate`] has it, and the clock is the one they all
/// share.
const TAKE: &str = "local t = redis.call('TIME')
local now = t[1] * 1000000 + t[2]
local full = math.max(tonumber(redis.call('GET', KEYS[1])) or 0, now) + tonumber(ARGV[1])
local wait = full - now - tonumber(ARGV[2])
if wait > 0 then return math.ceil(wait) end
redis.call('SET', KEYS[1], string.format('%.3f', full), 'PX', math.ceil((full - now) / 1000))
return 0";

/// The Redis that the settings or the environment name; the environment is
/// heard first. A name in the settings counts when that is switched on.
///
/// # Errors
/// When it is none.
pub fn server(config: Option<&RedisConfig>, env: &RedisEnv) -> Result<Option<Server>> {
    let config = config.cloned().unwrap_or_default();
    let named = env.addr.as_deref().or(config.enabled.then_some(config.addr.as_str())).unwrap_or_default();
    let mut nodes = Vec::new();
    for node in named.split(',').map(str::trim).filter(|node| !node.is_empty()) {
        let (host, port) = target::split(node)
            .filter(|(host, _)| !host.is_empty())
            .ok_or_else(|| invalid(format!("redis.addr: {node:?} is no host and port, such as redis.example.com:6379")))?;
        nodes.push((host.to_owned(), port.unwrap_or(PORT)));
    }
    let db = env.db.unwrap_or_else(|| u32::try_from(config.db).unwrap_or(0));
    if nodes.len() > 1 && db != 0 {
        return Err(invalid("redis.db: several addresses are the nodes of a cluster, which has no database but 0"));
    }
    let password = env.password.clone().unwrap_or(config.password);
    Ok((!nodes.is_empty()).then_some(Server { nodes, password, db }))
}

/// What one core asks the Redis.
pub struct Store {
    control: Arc<Control>,
    redis: Redis,
    /// The one of the plan.
    server: RefCell<Option<Arc<Server>>>,
    is_out: Cell<bool>,
    writing: Semaphore,
}

impl Store {
    /// One that knows no Redis yet.
    pub fn new(control: Arc<Control>) -> Self {
        let (redis, server) = (Redis::default(), RefCell::default());
        Self { control, redis, server, is_out: Cell::new(false), writing: Semaphore::new(WRITING) }
    }

    /// Asks this one from now on.
    pub fn aim(&self, server: Option<&Arc<Server>>) {
        self.server.replace(server.cloned());
    }

    async fn run<T, A>(&self, args: &A) -> Option<T>
    where
        T: for<'a> FromReply<'a>,
        A: Args + ?Sized,
    {
        let server = self.server.borrow().clone()?;
        let done = self.redis.run(&server, args).await;
        if self.is_out.replace(done.is_err()) != done.is_err() {
            match &done {
                Ok(_) => self.control.log(Level::Info, "Redis answers again", &[]),
                Err(why) => self.control.log(
                    Level::Warn,
                    "Redis does not do what it is asked: limits are counted by this node alone, no answer is cached, and \
                     no key or token that is looked up there is accepted",
                    &[("why", why)],
                ),
            }
        }
        done.ok()
    }

    /// Counts a request of somebody. Nothing when this node has to count
    /// alone.
    pub(crate) async fn take(&self, name: &str, rate: &Rate, who: Who) -> Option<Result<(), Duration>> {
        let (each, all) = rate.micros();
        let key = format!("gateon:rate:{name}{who}");
        let wait: u64 = self.run(&("EVAL", TAKE, 1_i64, key.as_str(), each.as_str(), all.as_str())).await?;
        Some(if wait == 0 { Ok(()) } else { Err(Duration::from_micros(wait)) })
    }

    /// The answer that some node has kept for a request.
    pub(crate) async fn kept(&self, name: &str, key: &str) -> Option<CachedAnswer> {
        let kept: Option<Vec<u8>> = self.run(&("GET", place(name, key).as_str())).await?;
        CachedAnswer::read(&kept?, now(), Instant::now())
    }

    /// Keeps an answer for all nodes. Nobody waits for that.
    pub(crate) fn keep(self: &Rc<Self>, name: &str, key: &str, (headers, body): (&[(String, String)], &[u8]), life: Duration) {
        let Some(place_to_write) = self.writing.try_acquire() else { return };
        let answer = CachedAnswer::written(headers, body, now());
        let (store, key) = (self.clone(), place(name, key));
        let life = i64::try_from(life.as_millis()).unwrap_or(i64::MAX);
        drop(kinetio::spawn(async move {
            let _: Option<()> = store.run(&("SET", key.as_str(), answer.as_slice(), "PX", life)).await;
            drop(place_to_write);
        }));
    }

    /// Whose a key is, if it is anybody's.
    ///
    /// # Errors
    /// When nobody can say.
    pub(crate) async fn owner(&self, prefix: &str, key: &str) -> Result<Option<String>, ()> {
        self.run::<Option<String>, _>(&("GET", format!("{prefix}{key}").as_str())).await.ok_or(())
    }

    /// Whether the token with this id was taken back.
    ///
    /// # Errors
    /// When nobody can say.
    pub(crate) async fn is_revoked(&self, prefix: &str, id: &str) -> Result<bool, ()> {
        self.run::<i64, _>(&("EXISTS", format!("{prefix}{id}").as_str())).await.map(|found| found > 0).ok_or(())
    }
}

/// Milliseconds since 1970.
fn now() -> u64 {
    u64::try_from(audit::now() / 1_000).unwrap_or(0)
}

/// Where an answer is kept. What a client asks for can be long.
fn place(name: &str, key: &str) -> String {
    format!("gateon:cache:v2:{name}{}", HEXLOWER.encode(digest(&SHA256, key.as_bytes()).as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_redis_is_where_the_settings_or_the_environment_say() -> Result<()> {
        let config = |enabled, addr: &str, db| RedisConfig { enabled, addr: addr.into(), password: "own".into(), db };
        let env = |addr: Option<&str>, password: Option<&str>, db| RedisEnv {
            addr: addr.map(str::to_owned),
            password: password.map(str::to_owned),
            db,
        };
        let (none, other) = (env(None, None, None), env(Some("b:1"), Some("its"), Some(4)));
        let at = |nodes: &[(&str, u16)], password: &str, db| {
            let nodes = nodes.iter().map(|(host, port)| ((*host).to_owned(), *port)).collect();
            Some(Server { nodes, password: password.into(), db })
        };
        for (config, env, expected) in [
            (config(true, " a ", 2), &none, at(&[("a", 6379)], "own", 2)),
            (config(false, "a", 2), &none, None),
            (config(true, " , ", 0), &none, None),
            (config(true, "a:1, [::1]:2", 0), &none, at(&[("a", 1), ("::1", 2)], "own", 0)),
            (config(false, "a", 2), &other, at(&[("b", 1)], "its", 4)),
            (config(true, "a", -1), &none, at(&[("a", 6379)], "own", 0)),
        ] {
            assert_eq!(server(Some(&config), env)?, expected, "{config:?}");
        }
        assert_eq!(server(None, &none)?, None);
        for (addr, db) in [("redis://a:1", 0), ("a:b", 0), (":1", 0), ("a:1,b:1", 1)] {
            assert!(server(Some(&config(true, addr, db)), &none).is_err(), "{addr}");
        }
        let shown = format!("{:?}", at(&[("a", 1)], "s3cret", 0));
        assert!(!shown.contains("s3cret"), "{shown}");
        Ok(())
    }
}
