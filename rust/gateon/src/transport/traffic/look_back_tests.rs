// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is made of requests that got through the firewall, when they are
//! over.

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;

use beerus::{Error, Logger, Result};
use gateon_proto::v1;
use kinetio::net::TcpListener;
use kinetio_http::{Config, CoreServer, Request, Response, Service, StatusCode};

use super::tests::{Around, Set, ask, with_all, with_env};
use crate::config::Env;
use crate::transport::Advice;
use crate::usecase::{Control, Judge};

const WALL: Set<'_> = ("wall", "waf", &[("origins", "a.example")]);

fn attack(n: usize) -> String {
    format!("GET /r/a?id={n}%27%20UNION%20SELECT%20password%20FROM%20users--\nX-Forwarded-For: 11.0.0.1")
}

/// What was found of one kind.
fn found(control: &Control, kind: &str) -> Result<Vec<v1::Anomaly>> {
    control.tend_threats()?;
    let all = control.findings(&v1::ListSecurityThreatsRequest::default())?.threats;
    Ok(all.into_iter().filter(|one| one.r#type == kind).collect())
}

/// Waits until something is so: a request is looked at once its answer has
/// left.
async fn comes(mut is_so: impl FnMut() -> Result<bool>) -> Result<bool> {
    for _ in 0..200 {
        if is_so()? {
            return Ok(true);
        }
        kinetio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    Ok(false)
}

#[test]
fn what_gets_through_after_many_refused_tries_is_told() -> Result<()> {
    with_env(
        // Or they were turned away after the third.
        |env| env.threats.acts = false,
        |_| Ok(()),
        &[WALL],
        async |to, Around { control, .. }| {
            let suspected = || found(&control, "waf_evasion_suspected");
            for n in 0..4 {
                assert!(ask(to, &attack(n), "").await?.0.contains(" 403"));
            }
            // The same once more is no other try.
            ask(to, &attack(3), "").await?;
            let pass = async |path: &str| ask(to, &format!("GET {path}\nX-Forwarded-For: 11.0.0.1"), "").await;
            pass("/r/a?id=1").await?;
            pass("/r/a?id=2").await?;
            assert!(suspected()?.is_empty(), "four tries are not enough");
            ask(to, &attack(4), "").await?;
            pass("/r/b?id=3").await?;
            ask(to, "GET /r/a?id=4\nX-Forwarded-For: 11.0.0.2", "").await?;
            pass("/r/a?id=5&token=s3cr3t").await?;
            pass("/r/a?id=6").await?;
            assert!(comes(|| Ok(!suspected()?.is_empty())).await?);
            let all = suspected()?;
            let told: Vec<_> = all.iter().map(|one| (one.source.as_str(), one.action_taken.as_str(), one.occurrences)).collect();
            assert_eq!(told, [("11.0.0.1", "detected", 1)], "it is told once, of who tried, and where");
            assert!(all.iter().all(|one| one.description.contains("refused 5 different") && one.request_uri.contains("id=5")));
            assert!(!format!("{all:?}").contains("s3cr3t"));
            Ok(())
        },
    )
}

#[test]
fn nobody_is_followed_where_that_is_off() -> Result<()> {
    with_env(
        |env| env.waf.searches = (Some(0), Some(2)),
        |_| Ok(()),
        &[WALL],
        async |to, Around { control, .. }| {
            for n in 0..3 {
                ask(to, &attack(n), "").await?;
            }
            ask(to, "GET /r/a?id=1\nX-Forwarded-For: 11.0.0.1", "").await?;
            ask(to, "GET /r/a?id=1\nX-Forwarded-For: 11.0.0.1", "").await?;
            assert!(found(&control, "waf_evasion_suspected")?.is_empty());
            Ok(())
        },
    )
}

/// A worker that flags every request it is asked about.
#[derive(Clone, Default)]
struct Worker {
    asked: Rc<RefCell<Vec<String>>>,
    is_away: Rc<Cell<bool>>,
}

impl Service for Worker {
    async fn call(&self, req: Request<'_>) -> Response {
        let body = String::from_utf8_lossy(req.body()).into_owned();
        let token = req.header("authorization").unwrap_or_default().to_owned();
        if self.is_away.get() || req.target() != "/v1/advise" || token != "Bearer w0rker" {
            return Response::new(StatusCode::BAD_GATEWAY);
        }
        let ids = body.split(r#"{"id":""#).skip(1).filter_map(|rest| rest.split('"').next());
        // A parameter can have that name too.
        let ids = ids.filter(|id| id.bytes().all(|b| b.is_ascii_digit()));
        let one = |id: &str| format!(r#"{{"id":"{id}","label":"sqli","score":90,"reason":"it reads a table"}}"#);
        let verdicts: Vec<_> = ids.chain(["999"]).map(one).collect();
        self.asked.borrow_mut().push(body);
        Response::text(format!(r#"{{"verdicts":[{}]}}"#, verdicts.join(",")))
    }
}

/// Runs `test` with a gateway that asks a worker.
fn with_worker(
    change: impl FnOnce(&mut Env),
    advice: Set<'_>,
    test: impl AsyncFnOnce(SocketAddr, &Arc<Control>, &Worker) -> Result<()>,
) -> Result<()> {
    let worker = Worker::default();
    with_service(change, advice, async || Ok(worker.clone()), async |to, control| test(to, control, &worker).await)
}

/// The same with a worker that `make` makes.
fn with_service<S: Service + 'static>(
    change: impl FnOnce(&mut Env),
    advice: Set<'_>,
    make: impl AsyncFnOnce() -> Result<S>,
    test: impl AsyncFnOnce(SocketAddr, &Arc<Control>) -> Result<()>,
) -> Result<()> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let at = listener.local_addr()?;
    drop(listener);
    let set = |env: &mut Env| {
        env.waf.advisor.url = Some(format!("http://{at}/"));
        env.waf.advisor.token = Some("w0rker".to_owned());
        change(env);
    };
    with_env(
        set,
        |_| Ok(()),
        &[advice],
        async |to, Around { control, .. }| {
            let (of, listener) = (make().await?, TcpListener::bind(at)?);
            let served =
                kinetio::spawn(async move { drop(CoreServer::new(of, Config::default()).listen(listener).serve().await) });
            let done = test(to, &control).await;
            served.abort();
            done
        },
    )
}

const WATCHING: Set<'_> = ("wall", "waf", &[("audit_only", "true"), ("advisory_review", "true")]);

#[test]
fn a_worker_is_asked_about_what_was_let_through_and_not_who_it_was() -> Result<()> {
    with_worker(
        |_| (),
        WATCHING,
        async |to, control, worker| {
            ask(to, &format!("{}\nAuthorization: Bearer s3cr3t\nUser-Agent: some agent", attack(1)), "").await?;
            ask(to, "GET /r/plain?id=1\nX-Forwarded-For: 11.0.0.1", "").await?;
            assert!(comes(|| Ok(control.advice().waiting.1 > 0)).await?);
            control.ask_worker().await;
            let asked = worker.asked.take().concat();
            assert!(asked.contains(r#""why":"matched","rules":["#) && asked.contains("UNION SELECT"), "{asked}");
            assert!(!asked.contains("11.0.0.1") && !asked.contains("s3cr3t") && !asked.contains("/r/plain"), "{asked}");
            let all = found(control, "waf_advisory")?;
            let told: Vec<_> = all.iter().map(|one| (one.source.as_str(), one.score, one.severity.as_str())).collect();
            assert_eq!(told, [("11.0.0.1", 60.0, "high")]);
            assert!(all.iter().all(|one| one.description.contains("(sqli): it reads a table") && one.route_id == "r"));
            let status = control.advice();
            assert_eq!((status.offered, status.sent, status.flagged), ((1, 0), (1, 0), (1, 1)));
            assert!(status.contact.0 > 0 && control.threat([11, 0, 0, 1].into()) == 0.0, "it is held against nobody");
            Ok(())
        },
    )
}

#[test]
fn the_worker_that_comes_with_the_gateway_says_what_the_route_does_not_look_for() -> Result<()> {
    let off = ("wall", "waf", &[("sqli", "false"), ("advisory_review", "true"), ("advisory_sample_rate", "1")][..]);
    let make = async || Ok(Advice(Judge::new("w0rker", 4, None, &Logger::default()).await?));
    with_service(
        |_| (),
        off,
        make,
        async |to, control| {
            assert!(ask(to, &attack(1), "").await?.0.contains(" 200"));
            ask(to, "GET /r/plain?id=1\nX-Forwarded-For: 11.0.0.2", "").await?;
            assert!(comes(|| Ok(control.advice().waiting.1 == 2)).await?);
            control.ask_worker().await;
            let all = found(control, "waf_advisory")?;
            let told: Vec<_> = all.iter().map(|one| (one.source.as_str(), one.description.as_str())).collect();
            let [("11.0.0.1", why)] = told.as_slice() else { return Err(Error::internal_msg(format!("{told:?}"))) };
            assert!(why.contains("(sqli): rule ") && why.contains("refuses this with every rule family on"), "{why}");
            let status = control.advice();
            assert_eq!((status.sent, status.flagged, status.contact.1.as_str()), ((2, 0), (1, 0), ""));
            Ok(())
        },
    )
}

#[test]
fn an_opinion_counts_where_it_is_to() -> Result<()> {
    with_worker(
        |env| env.waf.advisor.mode = Some("reputation".to_owned()),
        ("wall", "waf", &[("advisory_review", "true"), ("advisory_sample_rate", "2")]),
        async |to, control, worker| {
            for n in 1..5 {
                ask(to, &format!("GET /r/{n}\nX-Forwarded-For: 11.0.0.{n}"), "").await?;
            }
            assert!(comes(|| Ok(control.advice().waiting.1 == 2)).await?, "one in two is asked about");
            control.ask_worker().await;
            let asked = worker.asked.take();
            assert!(asked.len() == 1 && asked.concat().contains(r#""why":"sampled","rules":[],"name""#), "{asked:?}");
            assert!(control.threat([11, 0, 0, 2].into()) > 0.0 && control.threat([11, 0, 0, 3].into()) == 0.0);
            Ok(())
        },
    )
}

#[test]
fn a_firewall_that_says_nothing_of_it_asks_as_the_environment_says() -> Result<()> {
    let cases: [(&[(&str, &str)], usize); 4] = [
        (&[], 2),
        (&[("advisory_sample_rate", "1")], 4),
        // Only the attack at the end.
        (&[("advisory_sample_rate", "0"), ("audit_only", "true")], 1),
        (&[("advisory_review", "false")], 0),
    ];
    for (set, wanted) in cases {
        with_worker(
            |env| env.waf.advisor.usual = (true, Some(2)),
            ("wall", "waf", set),
            async |to, control, _| {
                for n in 1..5 {
                    ask(to, &format!("GET /r/{n}\nX-Forwarded-For: 11.0.0.{n}"), "").await?;
                }
                if wanted == 1 {
                    ask(to, &attack(5), "").await?;
                }
                let is_there = comes(|| Ok(control.advice().waiting.1 == wanted)).await?;
                assert!(is_there, "{set:?}: {} wait", control.advice().waiting.1);
                Ok(())
            },
        )?;
    }
    Ok(())
}

#[test]
fn a_worker_that_is_away_costs_the_samples_and_nothing_else() -> Result<()> {
    with_worker(
        |env| env.waf.advisor.most = Some(2),
        WATCHING,
        async |to, control, worker| {
            worker.is_away.set(true);
            for n in 0..3 {
                ask(to, &attack(n), "").await?;
            }
            assert!(comes(|| Ok(control.advice().offered == (3, 1))).await?, "two wait, and there is no room for more");
            control.ask_worker().await;
            let status = control.advice();
            assert_eq!((status.sent, status.waiting, status.contact.1.as_str()), ((0, 2), (2, 0), "the worker answered 502"));
            worker.is_away.set(false);
            ask(to, &attack(4), "").await?;
            assert!(comes(|| Ok(control.advice().waiting.1 == 1)).await?);
            control.ask_worker().await;
            assert!(worker.asked.borrow().is_empty(), "it is left alone for a while");
            kinetio::time::sleep(std::time::Duration::from_millis(1_050)).await;
            control.ask_worker().await;
            let status = control.advice();
            assert_eq!((status.sent, status.contact.1.as_str()), ((1, 2), ""));
            Ok(())
        },
    )
}

#[test]
fn a_worker_that_others_could_listen_to_is_not_asked() -> Result<()> {
    for (url, mode) in [
        ("http://worker.example", None),
        ("https://a:b@worker.example", None),
        ("https://worker.example/?key=1", None),
        ("https://worker.example", Some("block")),
    ] {
        let change =
            |env: &mut Env| (env.waf.advisor.url, env.waf.advisor.mode) = (Some(url.to_owned()), mode.map(str::to_owned));
        with_worker(change, WATCHING, async |to, control, _| {
            let mut seen = control.log_begins();
            ask(to, &attack(1), "").await?;
            control.ask_worker().await;
            control.ask_worker().await;
            let told = control.log_since(&mut seen);
            assert_eq!(told.iter().filter(|line| line.contains("no advisory worker is asked")).count(), 1, "{url} {told:?}");
            assert!(control.advice().worker.is_none() && !told.concat().contains("a:b"));
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn the_backend_learns_what_kind_of_client_it_is_from_the_gateway_alone() -> Result<()> {
    with_all(
        |_| Ok(()),
        &[WALL],
        async |to, Around { origin, .. }| {
            let said = "X-Gateon-Fingerprint: mine\nX-Gateon-IP-Reputation-Block: 0\nX-Gateon_IP_Reputation_Score: 1";
            assert!(ask(to, &format!("GET /r/a\n{said}"), "").await?.0.contains(" 200"));
            let shown = origin.shown.borrow();
            assert!(shown.contains("x-gateon-fingerprint: ge11nn"), "{shown}");
            assert!(
                !shown.contains("mine") && !shown.contains("reputation-block") && !shown.contains("ip_reputation"),
                "{shown}"
            );
            Ok(())
        },
    )
}
