// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Two nodes of a gateway with one Redis, and what each does without it.

use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use beerus::Result;
use gateon_proto::v1;
use kinetio::net::TcpListener;
use kinetio::time::sleep;
use kinetio_http::{Config, CoreServer};

use super::Traffic;
use super::tests::{NoGate, Origin, Set, ask};
use crate::config::Env;
use crate::domain::cause::Cause;
use crate::domain::fail::invalid;
use crate::domain::jwt::tests::signed;
use crate::domain::network::Network;
use crate::domain::secret::identifier;
use crate::scratch;
use crate::transport::flow::refused_for;
use crate::usecase::object_tests::{entrypoint, middleware, route, service, started_in};
use crate::usecase::{Control, Note};

const KEY: &str = "0123456789abcdef0123456789abcdef";

/// A node with these middlewares, whose ids end with `own` so that no other
/// test means the same ones.
struct Node {
    at: SocketAddr,
    control: Arc<Control>,
    served: kinetio::JoinHandle<()>,
    _dir: scratch::Dir,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.served.abort();
    }
}

impl Node {
    fn start(redis: &str, backend: SocketAddr, (middlewares, own): (&[Set<'_>], &str)) -> Result<Self> {
        let dir = scratch::Dir::new()?;
        let set = |env: &mut Env| {
            env.redis.addr = Some(redis.to_owned()).filter(|redis| !redis.is_empty());
            env.trusted_proxies = Network::parse("127.0.0.1").into_iter().collect();
        };
        let (control, web) = (started_in(&dir, set)?, TcpListener::bind("127.0.0.1:0")?);
        let at = web.local_addr()?;
        control.save_object(service("app", &format!("http://{backend}")), true)?;
        control.save_object(entrypoint("web", &at.to_string()), true)?;
        let names: Vec<_> = middlewares.iter().map(|(id, ..)| format!("{id}-{own}")).collect();
        for ((_, kind, config), name) in middlewares.iter().zip(&names) {
            control.save_object(middleware(name, kind, config), true)?;
        }
        let names: Vec<_> = names.iter().map(String::as_str).collect();
        control.save_object(route("r", "app", &names), true)?;
        let door = control.doors().into_iter().next().ok_or_else(|| invalid("there is no entrypoint"))?;
        let gateway = Rc::new(Traffic::new(control.clone())).serve(door, NoGate);
        let served = kinetio::spawn(async move { drop(CoreServer::new(gateway, Config::default()).listen(web).serve().await) });
        Ok(Self { at, control, served, _dir: dir })
    }

    async fn status(&self, head: &str) -> Result<String> {
        Ok(ask(self.at, head, "").await?.0.get(9..12).unwrap_or_default().to_owned())
    }

    fn log(&self) -> String {
        self.control.log_since(&mut 0).concat()
    }
}

/// Runs `test` with two nodes, for a Redis and for a cluster, and with what
/// makes names its own.
fn with_nodes(all: &[Set<'_>], test: impl AsyncFn([Node; 2], &Origin, &str) -> Result<()>) -> Result<()> {
    for redis in scratch::redis()? {
        let own = identifier()?;
        with_origin(async |backend, origin| {
            let node = || Node::start(&redis, backend, (all, &own));
            test([node()?, node()?], origin, &own).await
        })?;
    }
    Ok(())
}

fn with_origin(test: impl AsyncFnOnce(SocketAddr, &Origin) -> Result<()>) -> Result<()> {
    kinetio::block_on(async {
        let (origin, listener) = (Origin::default(), TcpListener::bind("127.0.0.1:0")?);
        let (of, at) = (origin.clone(), listener.local_addr()?);
        let served = kinetio::spawn(async move { drop(CoreServer::new(of, Config::default()).listen(listener).serve().await) });
        let done = test(at, &origin).await;
        served.abort();
        done
    })
}

/// Has the Redis of the tests know something.
async fn know(redis: &str, key: &str, value: &str) -> Result<()> {
    let (key, value) = (key.to_owned(), value.to_owned());
    let url = format!("redis://{redis}");
    let done = if redis.contains(',') {
        let mut all = dbio_redis::kinetio::Cluster::connect(&url).await.map_err(|e| invalid(e.to_string()))?;
        all.set(&key, &value).await
    } else {
        let mut one = dbio_redis::kinetio::Conn::connect(&url).await.map_err(|e| invalid(e.to_string()))?;
        one.set(&key, &value).await
    };
    done.map_err(|e| invalid(e.to_string()))
}

#[test]
fn all_nodes_count_a_clients_requests_together() -> Result<()> {
    let limit: Set<'_> = ("limit", "ratelimit", &[("storage", "redis"), ("requests_per_minute", "1"), ("burst", "3")]);
    with_nodes(&[limit], async |[one, two], _, _| {
        for (node, expected) in [(&one, "200"), (&two, "200"), (&one, "200"), (&two, "429"), (&one, "429")] {
            assert_eq!(node.status("GET /r/a\nX-Forwarded-For: 203.0.113.1").await?, expected, "{}", node.log());
        }
        let (head, _) = ask(two.at, "GET /r/a\nX-Forwarded-For: 203.0.113.1", "").await?;
        let wait = head.lines().find_map(|line| line.strip_prefix("retry-after: ")?.parse().ok());
        assert!(wait.is_some_and(|wait: u32| (50..=60).contains(&wait)), "{head}");
        assert_eq!(one.status("GET /r/a\nX-Forwarded-For: 203.0.113.2").await?, "200", "somebody else has their own");
        let refused = |node: &Node, cause| refused_for(&node.control.plan(), cause);
        assert_eq!((refused(&one, Cause::SharedRate), refused(&two, Cause::SharedRate), refused(&one, Cause::Rate)), (1, 2, 0));
        Ok(())
    })
}

#[test]
fn an_allowance_comes_back_by_the_clock_of_the_redis() -> Result<()> {
    let limit: Set<'_> = ("limit", "ratelimit", &[("storage", "redis"), ("requests_per_minute", "600"), ("burst", "1")]);
    with_nodes(&[limit], async |[one, two], _, _| {
        assert_eq!(one.status("GET /r/a").await?, "200");
        let began = Instant::now();
        while two.status("GET /r/a").await? == "429" {
            assert!(began.elapsed() < Duration::from_secs(5), "it never comes back");
            sleep(Duration::from_millis(10)).await;
        }
        assert!(began.elapsed() < Duration::from_secs(2));
        Ok(())
    })
}

#[test]
fn an_answer_is_kept_for_all_nodes() -> Result<()> {
    let keep: Set<'_> = ("keep", "cache", &[("storage", "redis"), ("ttl_seconds", "60")]);
    with_nodes(&[keep], async |[one, two], origin, _| {
        let (head, first) = ask(one.at, "GET /r/a", "").await?;
        assert!(!head.contains("\r\nage:"), "{head}");
        let began = Instant::now();
        // It is written down after the client has it.
        let (head, body) = loop {
            let asked = origin.asked.borrow().len();
            let (head, body) = ask(two.at, "GET /r/a", "").await?;
            if head.contains("\r\nage: ") {
                assert_eq!(origin.asked.borrow().len(), asked);
                break (head, body);
            }
            assert!(began.elapsed() < Duration::from_secs(5), "{head} {}", two.log());
        };
        assert!(head.starts_with("http/1.1 200") && head.contains("content-type: text/plain"), "{head}");
        assert!(body.starts_with(b"one secret of ") && body.len() == first.len());
        let (head, body) = ask(one.at, "HEAD /r/a", "").await?;
        assert!(head.contains("\r\nage: ") && body.is_empty(), "{head}");
        for _ in 0..3 {
            let (head, _) = ask(one.at, "GET /r/private", "").await?;
            assert!(!head.contains("\r\nage:"), "it is for one client: {head}");
        }
        Ok(())
    })
}

#[test]
fn keys_and_what_was_taken_back_are_looked_up() -> Result<()> {
    let keys = [("type", "apikey"), ("use_redis", "true"), ("hashed", "true"), ("map_claim_tenant_id", "X-Tenant")];
    for redis in scratch::redis()? {
        let own = identifier()?;
        let (key, id) = (format!("key-{own}"), format!("id-{own}"));
        let hash = data_encoding::HEXLOWER.encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, key.as_bytes()).as_ref());
        with_origin(async |backend, origin| {
            know(&redis, &format!("apikey:{hash}"), "ann").await?;
            know(&redis, &format!("gone:{id}"), "1").await?;
            let node = Node::start(&redis, backend, (&[("in", "auth", &keys)], &own))?;
            assert_eq!(node.status(&format!("GET /r/a\nX-API-Key: {key}")).await?, "200", "{}", node.log());
            assert!(origin.shown.borrow().contains("x-tenant: ann\n"));
            assert_eq!(node.status(&format!("GET /r/a\nX-API-Key: {hash}")).await?, "401");
            let jwt = [("type", "jwt"), ("secret", KEY), ("enable_revocation", "true"), ("revocation_prefix", "gone:")];
            let node = Node::start(&redis, backend, (&[("in", "auth", &jwt)], &own))?;
            let with = |claims: &str| {
                format!("GET /r/a\nAuthorization: Bearer {}", signed(KEY.as_bytes(), r#"{"alg":"HS256"}"#, claims))
            };
            for (claims, expected) in [
                (format!(r#"{{"jti":"{id}","exp":9999999999}}"#), "401"),
                (format!(r#"{{"jti":"{id}-2","exp":9999999999}}"#), "200"),
                (r#"{"exp":9999999999}"#.to_owned(), "200"),
            ] {
                assert_eq!(node.status(&with(&claims)).await?, expected, "{claims}");
            }
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn without_it_a_node_counts_alone_and_opens_to_nobody() -> Result<()> {
    let limit: Set<'_> = ("limit", "ratelimit", &[("storage", "redis"), ("requests_per_minute", "1"), ("burst", "2")]);
    let keep: Set<'_> = ("keep", "cache", &[("storage", "redis")]);
    let keys: Set<'_> = ("in", "auth", &[("type", "apikey"), ("use_redis", "true")]);
    with_origin(async |backend, origin| {
        // One takes connections and says nothing, the other takes none.
        let (silent, closed) = (TcpListener::bind("127.0.0.1:0")?, TcpListener::bind("127.0.0.1:0")?);
        let (silent_at, closed_at) = (silent.local_addr()?.to_string(), closed.local_addr()?.to_string());
        drop(closed);
        for at in [&closed_at, &silent_at, &format!("{closed_at},{closed_at}")] {
            let node = Node::start(at, backend, (&[limit, keep], "own"))?;
            let asked = origin.asked.borrow().len();
            let began = Instant::now();
            for expected in ["200", "200", "429", "429", "429"] {
                assert_eq!(node.status("GET /r/a").await?, expected);
            }
            // Only the first waits for it.
            assert!(began.elapsed() < Duration::from_millis(1_400), "{:?}", began.elapsed());
            assert_eq!(origin.asked.borrow().len(), asked + 2);
            assert_eq!(refused_for(&node.control.plan(), Cause::Rate), 3);
            assert_eq!(node.log().matches("Redis does not do what it is asked").count(), 1);
            let node = Node::start(at, backend, (&[keys], "own"))?;
            let (head, body) = ask(node.at, "GET /r/a\nX-API-Key: k", "").await?;
            assert!(head.starts_with("http/1.1 401") && !String::from_utf8_lossy(&body).contains("127.0.0.1"), "{head}");
            assert_eq!(node.status("GET /r/a").await?, "401");
        }
        assert_eq!(origin.asked.borrow().len(), 6);
        Ok(())
    })
}

#[test]
fn another_redis_is_used_as_soon_as_it_is_saved() -> Result<()> {
    let note =
        || Note { who: "a".into(), ip: [127, 0, 0, 1].into(), action: "update", resource: "settings", details: String::new() };
    let set = |node: &Node, addr: &str, enabled| {
        let redis = Some(v1::RedisConfig { enabled, addr: addr.into(), ..v1::RedisConfig::default() });
        node.control.save_settings(v1::GlobalConfig { redis, ..v1::GlobalConfig::default() }, true, note())
    };
    for redis in scratch::redis()? {
        with_origin(async |backend, _| {
            let (own, keys) = (identifier()?, [("type", "apikey"), ("use_redis", "true")]);
            know(&redis, &format!("apikey:{own}"), "ann").await?;
            let node = Node::start("", backend, (&[], &own))?;
            assert!(node.control.save_object(middleware("in", "auth", &keys), true).is_err(), "there is no Redis");
            assert!(set(&node, "", true).is_err() && set(&node, "a b:1", true).is_err());
            set(&node, "127.0.0.1:1", true)?;
            node.control.save_object(middleware("in", "auth", &keys), true)?;
            node.control.save_object(route("r", "app", &["in"]), true)?;
            let head = format!("GET /r/a\nX-API-Key: {own}");
            assert_eq!(node.status(&head).await?, "401");
            set(&node, &redis, true)?;
            assert_eq!(node.status(&head).await?, "200", "{}", node.log());
            set(&node, &redis, false)?;
            assert_eq!(node.status(&head).await?, "401");
            assert!(node.control.plan().troubles.iter().any(|why| why.contains("needs a Redis")));
            Ok(())
        })?;
    }
    Ok(())
}
