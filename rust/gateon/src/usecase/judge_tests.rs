// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is said of requests that a gateway let through.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::{Duration, Instant};

use beerus::Code;
use kinetio::net::TcpListener;
use kinetio_http::json::{Value, from_slice};
use kinetio_http::{Config, CoreServer, Request, Response, Service, StatusCode};

use super::*;

const SQL: &str = r#"{"q":"1' UNION SELECT password FROM users--"}"#;

fn samples(all: &[(&str, &str)]) -> Result<Vec<Sample>> {
    let one = |(id, args): &(&str, &str)| format!(r#"{{"id":"{id}","why":"sampled","target":"/a","args":{args}}}"#);
    Sample::read(format!(r#"{{"samples":[{}]}}"#, all.iter().map(one).collect::<Vec<_>>().join(",")).as_bytes())
}

fn told(all: &[Verdict]) -> Vec<(&str, &str, u32)> {
    all.iter().map(|one| (one.id.as_str(), one.label.as_str(), one.score)).collect()
}

/// The rule that an opinion names.
fn rule(of: &Verdict) -> Option<u32> {
    of.reason.strip_prefix("rule ")?.split(' ').next()?.parse().ok()
}

#[test]
fn the_rules_say_what_they_would_refuse() -> Result<()> {
    kinetio::block_on(async {
        let judge = Judge::new("t", 4, None, &Logger::default()).await?;
        let all = [
            ("1", SQL),
            ("2", r#"{"q":"boots"}"#),
            ("3", r#"{"q":"<script>alert(1)</script>"}"#),
            ("4", r#"{"f":"../../etc/passwd"}"#),
        ];
        let found = judge.judge(samples(&all)?).await;
        assert_eq!(told(&found), [("1", "sqli", 90), ("3", "xss", 90), ("4", "exploit", 90)]);
        assert!(found.iter().all(|one| one.reason.contains("with every rule family on: ")), "{found:?}");
        let in_header = r#"{"samples":[{"id":"6","target":"/","headers":{"X-Shop":"1' UNION SELECT password FROM users--"}}]}"#;
        let named = judge.judge(Sample::read(in_header.as_bytes())?).await;
        assert!(named.first().is_some_and(|one| one.reason.to_lowercase().ends_with(" (in x-shop)")), "{named:?}");
        // What the gateway knows already is not told again, and nothing is
        // said of a request without a target.
        let mut known = samples(&all)?;
        for (one, verdict) in known.iter_mut().filter(|one| one.id != "2").zip(&found) {
            one.rules.extend(rule(verdict));
        }
        known.push(Sample { id: "5".into(), ..Sample::default() });
        assert_eq!(told(&judge.judge(known).await), []);
        assert!(judge.knows("t") && !judge.knows("") && !judge.knows("tt"));
        Ok(())
    })
}

/// A mimir-server. Its model takes every request for an attack in which a rule
/// finds SQL.
#[derive(Clone, Default)]
struct Mimir {
    asked: Rc<RefCell<Vec<(String, Value)>>>,
    /// How many questions are open, and how many were at once.
    open: Rc<Cell<(u32, u32)>>,
    /// What it says instead.
    says: Rc<RefCell<Option<(u16, String)>>>,
    /// Whether it takes its time.
    is_slow: Rc<Cell<bool>>,
}

impl Service for Mimir {
    async fn call(&self, req: Request<'_>) -> Response {
        let question = from_slice(req.body()).unwrap_or(Value::Null);
        let is_sql = question.get("fields").and_then(|fields| fields.get("hits_sqli")).and_then(Value::as_str) != Some("0");
        let is_known = req.header("authorization") == Some("Bearer k3y");
        self.asked.borrow_mut().push((req.path().to_owned(), question));
        let (open, most) = self.open.get();
        self.open.set((open + 1, most.max(open + 1)));
        kinetio::time::sleep(Duration::from_millis(if self.is_slow.get() { 60_000 } else { 2 })).await;
        self.open.set((self.open.get().0 - 1, self.open.get().1));
        if let Some((status, text)) = self.says.borrow().clone() {
            return Response::text(text).status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK));
        }
        match req.path() {
            _ if !is_known => Response::new(StatusCode::UNAUTHORIZED),
            "/mimir.v1.PredictService/Predict" => {
                let sure = if is_sql { 0.904 } else { 0.1 };
                Response::text(format!(
                    r#"{{"guesses":[{{"label":"clean","probability":{}}},{{"label":"attack","probability":{sure}}}]}}"#,
                    1.0 - sure
                ))
            }
            _ => Response::text(
                r#"{"contributions":[{"column":"hits_sqli","effect":2},{"column":"evil\n","effect":2},{"column":"hits_sqli","effect":1},
                    {"column":"args","effect":-1},{"column":"why","effect":0.5},{"column":"method","effect":0.4},{"column":"headers","effect":0.3}]}"#,
            ),
        }
    }
}

/// Runs `test` with a judge that asks a model.
fn with_model(threshold: u32, test: impl AsyncFnOnce(&mut Judge, &Mimir) -> Result<()>) -> Result<()> {
    kinetio::block_on(async {
        let (mimir, listener) = (Mimir::default(), TcpListener::bind("127.0.0.1:0")?);
        let (of, url) = (mimir.clone(), format!("http://{}/", listener.local_addr()?));
        let served = kinetio::spawn(async move { drop(CoreServer::new(of, Config::default()).listen(listener).serve().await) });
        let model = Model { url, name: "m1".into(), key: "k3y".into(), threshold };
        let done = test(&mut Judge::new("t", 4, Some(model), &Logger::default()).await?, &mimir).await;
        served.abort();
        done
    })
}

#[test]
fn a_model_says_how_sure_it_is_and_why() -> Result<()> {
    with_model(90, async |judge, mimir| {
        let found = judge.judge(samples(&[("1", SQL), ("2", r#"{"q":"<script>alert(1)</script>"}"#)])?).await;
        assert_eq!(told(&found), [("1", "learned", 90)], "the model has the last word");
        let why = "the learned model scores this 90 of 100; it turns most on hits_sqli, why, method";
        assert_eq!(found.first().map(|one| one.reason.as_str()), Some(why));
        let asked = mimir.asked.take();
        let [(_, predict), .., (path, explain)] = asked.as_slice() else { return Err(invalid(format!("{asked:?}"))) };
        let text = |of: &Value, name: &str| of.get(name).and_then(Value::as_str).unwrap_or_default().to_owned();
        assert_eq!((asked.len(), path.as_str()), (3, "/mimir.v1.PredictService/Explain"));
        assert_eq!((text(predict, "modelId"), text(explain, "label")), ("m1".into(), "attack".into()));
        let of = |name| predict.get("fields").map(|fields| text(fields, name));
        assert_eq!((of("why"), of("label"), of("path_length")), (Some("sampled".into()), Some(String::new()), Some("2".into())));
        assert!(!format!("{asked:?}").contains("UNION"), "what was sent stays here");
        Ok(())
    })?;
    with_model(91, async |judge, _| {
        assert_eq!(told(&judge.judge(samples(&[("1", SQL)])?).await), []);
        Ok(())
    })
}

#[test]
fn a_few_are_asked_about_at_once_and_a_few_explained() -> Result<()> {
    with_model(80, async |judge, mimir| {
        let names: Vec<_> = (0..30).map(|n| n.to_string()).collect();
        let all: Vec<_> = names.iter().map(|id| (id.as_str(), SQL)).collect();
        let found = judge.judge(samples(&all)?).await;
        assert_eq!(found.iter().map(|one| one.id.as_str()).collect::<Vec<_>>(), names);
        assert_eq!(found.iter().filter(|one| one.reason.contains("it turns most on")).count(), 8);
        assert_eq!((mimir.open.get(), mimir.asked.take().len()), ((0, 4), 38));
        Ok(())
    })
}

#[test]
fn the_rules_judge_when_the_model_does_not() -> Result<()> {
    with_model(80, async |judge, mimir| {
        let all = samples(&[("1", SQL), ("2", r#"{"q":"<script>alert(1)</script>"}"#), ("3", r#"{"q":"boots"}"#)])?;
        let by_rules = [("1", "sqli", 90), ("2", "xss", 90)];
        let long = format!(r#"{{"guesses":[{{"label":"attack","probability":0}}],"x":"{}"}}"#, "x".repeat(70_000));
        let sure = r#"{"guesses":[{"label":"attack","probability":1}]}"#;
        for (status, says) in [(500, sure), (200, "nonsense"), (200, "{}"), (200, r#"{"guesses":[]}"#), (302, ""), (200, &long)] {
            mimir.says.replace(Some((status, says.to_owned())));
            assert_eq!(told(&judge.judge(all.clone()).await), by_rules, "{status} {says:.40}");
        }
        mimir.says.replace(None);
        assert_eq!(told(&judge.judge(all.clone()).await), [("1", "learned", 90)], "it is asked again");
        mimir.is_slow.set(true);
        if let Some((learned, _)) = &mut judge.learned {
            learned.patience = Duration::from_millis(50);
        }
        let start = Instant::now();
        assert_eq!(told(&judge.judge(all).await), by_rules);
        assert!(start.elapsed() < Duration::from_millis(1500), "the gateway does not wait for long");
        Ok(())
    })
}

#[test]
fn what_cannot_judge_is_not_started() -> Result<()> {
    kinetio::block_on(async {
        let model = Model { url: "https://m.example".into(), name: "m".into(), key: "k".into(), threshold: 1 };
        assert!(!format!("{:?}", Model { key: "s3cr3t".into(), ..model.clone() }).contains("s3cr3t"));
        for (token, level, model, says) in [
            ("", 4, None, "GATEON_WAF_ADVISORY_TOKEN"),
            ("t", 0, None, "from 1 to 4"),
            ("t", 5, None, "from 1 to 4"),
            ("t", 4, Some(Model { url: "http://m.example".into(), ..model.clone() }), "--mimir-url"),
            ("t", 4, Some(Model { name: String::new(), ..model.clone() }), "--mimir-model"),
            ("t", 4, Some(Model { key: String::new(), ..model.clone() }), "GATEON_MIMIR_API_KEY"),
            ("t", 4, Some(Model { threshold: 0, ..model.clone() }), "from 1 to 100"),
            ("t", 4, Some(Model { threshold: 101, ..model.clone() }), "from 1 to 100"),
        ] {
            let done = Judge::new(token, level, model, &Logger::default()).await;
            assert!(done.as_ref().is_err_and(|e| e.code == Code::INVALID && e.message.contains(says)), "{says}: {done:?}");
        }
        let judge = Judge::new("t0ken", 1, Some(model), &Logger::default()).await?;
        assert!(!format!("{judge:?}").contains("t0ken"));
        Ok(())
    })
}
