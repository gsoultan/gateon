// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the objects of a Kubernetes cluster make of the routes.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use beerus::{Code, Error, Result};
use gateon_proto::v1::{Route, Service};
use kinetio_http::tls::ServerConfig;
use kinetio_http::{Config, CoreServer, service_fn};
use rcgen::{CertificateParams, KeyPair};

use super::cluster::Followed;
use super::control::Control;
use super::object_tests::{route, service, started_in};
use crate::config::ClusterEnv;
use crate::data::cluster::Cluster;
use crate::domain::cluster::Ingress;
use crate::scratch;

/// What is answered for each kind, and what was asked.
type Talk = (HashMap<&'static str, VecDeque<String>>, Vec<String>);

#[derive(Clone, Default)]
struct Api(Arc<Mutex<Talk>>);

impl Api {
    fn held(&self) -> MutexGuard<'_, Talk> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn says(&self, kind: &'static str, status: u16, body: &str) {
        let text = format!("HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
        self.held().0.entry(kind).or_default().push_back(text);
    }

    /// Nothing has changed.
    fn is_still(&self, kind: &'static str) {
        self.says(kind, 200, "");
    }

    /// What was asked for this kind since.
    fn asked(&self, kind: &str) -> Vec<String> {
        let mut held = self.held();
        let (these, others) = std::mem::take(&mut held.1).into_iter().partition(|head: &String| head.contains(kind));
        held.1 = others;
        these
    }

    fn answer(&self, mut client: TcpStream) -> std::io::Result<()> {
        let (mut head, mut byte) = (Vec::new(), [0]);
        while !head.ends_with(b"\r\n\r\n") && client.read(&mut byte)? > 0 {
            head.extend_from_slice(&byte);
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        let kind = if head.contains("/httproutes?") { "httproutes" } else { "ingresses" };
        let said = {
            let mut held = self.held();
            held.1.push(head);
            held.0.get_mut(kind).and_then(VecDeque::pop_front)
        };
        client.write_all(said.unwrap_or_else(|| "HTTP/1.1 500 X\r\ncontent-length: 0\r\n\r\n".into()).as_bytes())
    }

    fn start(&self) -> Result<SocketAddr> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let (at, api) = (listener.local_addr()?, self.clone());
        std::thread::spawn(move || listener.incoming().flatten().for_each(|client| drop(api.answer(client))));
        Ok(at)
    }
}

fn ingress(name: &str, path: &str) -> String {
    format!(
        r#"{{"metadata":{{"namespace":"shop","name":"{name}","resourceVersion":"7"}},"spec":{{"rules":[{{"host":"{name}.example",
        "http":{{"paths":[{{"path":"{path}","backend":{{"service":{{"name":"{name}","port":{{"number":8080}}}}}}}}]}}}}]}}}}"#
    )
    .replace('\n', "")
}

fn http_route(name: &str) -> String {
    format!(
        r#"{{"metadata":{{"namespace":"shop","name":"{name}","resourceVersion":"7"}},"spec":{{"rules":[{{"backendRefs":[{{"name":"a","port":80,"weight":3}},{{"name":"b","port":80}}]}}]}}}}"#
    )
}

fn list(version: u32, next: &str, items: &[String]) -> String {
    format!(r#"{{"metadata":{{"resourceVersion":"{version}","continue":"{next}"}},"items":[{}]}}"#, items.join(","))
}

fn event(kind: &str, object: &str) -> String {
    format!("{{\"type\":\"{kind}\",\"object\":{object}}}\n")
}

/// A gateway in a cluster, which has had its first look at it.
struct Around {
    api: Api,
    control: Arc<Control>,
    followed: Followed,
}

impl Around {
    fn new(dir: &scratch::Dir, namespace: Option<&str>) -> Result<Self> {
        let api = Api::default();
        let url = format!("http://{}", api.start()?);
        std::fs::write(dir.path().join("token"), "a-token\n")?;
        let account = dir.path().to_owned();
        let control = started_in(dir, |env| {
            env.start.cluster = Some(ClusterEnv { url, account, namespace: namespace.map(str::to_owned) });
        })?;
        Ok(Self { api, control, followed: Followed::default() })
    }

    fn look(&mut self) {
        kinetio::block_on(self.control.follow_cluster(&mut self.followed));
    }

    fn routes(&self) -> Vec<(String, String)> {
        let all = self.control.objects.all::<Route>();
        all.values().map(|one| (one.id.clone(), one.rule.clone())).collect()
    }

    fn services(&self) -> Vec<String> {
        self.control.objects.all::<Service>().keys().cloned().collect()
    }
}

fn pair(id: &str, rule: &str) -> (String, String) {
    (id.into(), rule.into())
}

#[test]
fn routes_come_change_and_go_with_the_objects_that_ask_for_them() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let mut around = Around::new(&dir, None)?;
    // They look like ones of the cluster's, and one is in use by another.
    around.control.save_object(service("k8s-ingress.mine", "http://127.0.0.1:1"), true)?;
    around.control.save_object(
        Route { id: "k8s-ingress.x".into(), rule: "Host(`mine.example`)".into(), ..route("mine", "k8s-ingress.mine", &[]) },
        true,
    )?;
    around.api.says("ingresses", 200, &list(5, "more/+", &[ingress("a", "/")]));
    around.api.says("ingresses", 200, &list(5, "", &[ingress("b", "/b")]));
    around.api.says("httproutes", 200, &list(6, "", &[http_route("c")]));
    around.look();
    let (mine, a) = (pair("k8s-ingress.x", "Host(`mine.example`)"), pair("k8s-ingress.shop.a.r0.p0", "Host(`a.example`)"));
    let b = pair("k8s-ingress.shop.b.r0.p0", "Host(`b.example`) && PathPrefix(`/b`)");
    let c = pair("k8s-httproute.shop.c.r0.m0.h0", "PathPrefix(`/`)");
    assert_eq!(around.routes(), [c.clone(), a, b, mine.clone()]);
    let asked = around.api.asked("ingresses").concat();
    assert!(asked.contains("GET /apis/networking.k8s.io/v1/ingresses?limit=250&continue= "), "{asked}");
    assert!(
        asked.contains("&continue=more%2F%2B ") && asked.to_lowercase().contains("\r\nauthorization: bearer a-token\r\n"),
        "{asked}"
    );
    let shared = around.control.objects.all::<Service>().get("k8s-httproute.shop.c.svc.r0").cloned().unwrap_or_default();
    let targets: Vec<_> = shared.weighted_targets.iter().map(|to| (to.url.as_str(), to.weight)).collect();
    assert_eq!(targets, [("http://a.shop.svc.cluster.local:80", 3), ("http://b.shop.svc.cluster.local:80", 1)]);

    let bookmark = event("BOOKMARK", r#"{"metadata":{"resourceVersion":"9"}}"#);
    let changes = event("MODIFIED", &ingress("b", "/new")) + &event("DELETED", &ingress("a", "/")) + &bookmark;
    around.api.says("ingresses", 200, &changes);
    around.api.is_still("httproutes");
    around.look();
    let b = pair("k8s-ingress.shop.b.r0.p0", "Host(`b.example`) && PathPrefix(`/new`)");
    assert_eq!(around.routes(), [c, b, mine]);
    assert_eq!(around.services(), ["k8s-httproute.shop.c.svc.r0", "k8s-ingress.mine", "k8s-ingress.shop.b.svc.b.8080"]);
    around.api.is_still("ingresses");
    around.api.is_still("httproutes");
    around.look();
    let asked = around.api.asked("ingresses");
    assert!(asked.first().is_some_and(|head| head.contains("?watch=true&") && head.contains("&resourceVersion=5 ")), "{asked:?}");
    assert!(asked.get(1).is_some_and(|head| head.contains("&resourceVersion=9 ")), "{asked:?}");
    Ok(())
}

#[test]
fn what_an_administrator_adds_to_such_a_route_stays() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let mut around = Around::new(&dir, Some("shop"))?;
    let acme = ingress("a", "/").replacen("\"name\"", r#""annotations":{"kubernetes.io/tls-acme":"true"},"name""#, 1);
    around.api.says("ingresses", 200, &list(5, "", &[acme]));
    around.api.says("httproutes", 404, "");
    around.look();
    assert!(around.api.asked("ingresses").concat().contains("/v1/namespaces/shop/ingresses?"));
    let id = "k8s-ingress.shop.a.r0.p0";
    let change = |route: &mut Route| {
        assert!(route.tls.as_ref().is_some_and(|tls| tls.acme_enabled));
        (route.priority, route.rule) = (7, "Host(`other.example`)".into());
        Ok(())
    };
    around.control.edit_object::<Route>(id, true, change)?;
    // Without anything new, it is looked at now and then.
    around.followed.forget_comparing();
    around.api.is_still("ingresses");
    around.look();
    let held = around.control.objects.all::<Route>().get(id).cloned().unwrap_or_default();
    assert_eq!((held.priority, held.rule.as_str()), (7, "Host(`a.example`)"));
    let before = around.control.objects.changes();
    around.followed.forget_comparing();
    around.api.is_still("ingresses");
    around.look();
    assert_eq!(around.control.objects.changes(), before, "what is as it should be is not written again");
    around.api.says("ingresses", 200, &event("MODIFIED", &ingress("a", "/")));
    around.look();
    let held = around.control.objects.all::<Route>().get(id).cloned().unwrap_or_default();
    assert!(held.tls.as_ref().is_some_and(|tls| !tls.acme_enabled));
    Ok(())
}

#[test]
fn a_cluster_that_does_not_answer_takes_no_route_away() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let mut around = Around::new(&dir, None)?;
    around.api.says("ingresses", 200, &list(5, "", &[ingress("a", "/")]));
    around.api.says("httproutes", 200, &list(5, "", &[http_route("c")]));
    around.look();
    let all = around.routes();
    assert_eq!(all.len(), 2);
    // It forgot what has changed since, and is asked for all of it.
    around.api.says("ingresses", 200, &event("ERROR", r#"{"kind":"Status","code":410}"#));
    around.api.says("httproutes", 410, "");
    around.look();
    assert_eq!(around.routes(), all);
    around.api.says("ingresses", 200, &list(8, "", &[ingress("b", "/")]));
    around.api.says("httproutes", 500, "");
    around.look();
    let ids = |around: &Around| around.routes().into_iter().map(|(id, _)| id).collect::<Vec<_>>();
    assert_eq!(ids(&around), ["k8s-httproute.shop.c.r0.m0.h0", "k8s-ingress.shop.b.r0.p0"]);

    let asked = around.api.asked("httproutes");
    assert!(asked.len() == 3 && asked.last().is_some_and(|head| head.contains("?limit=")), "{asked:?}");

    // One that starts anew and may not see a kind leaves it alone.
    around.followed = Followed::default();
    around.api.says("ingresses", 200, &list(9, "", &[]));
    around.api.says("httproutes", 403, "");
    around.look();
    assert_eq!(ids(&around), ["k8s-httproute.shop.c.r0.m0.h0"]);
    around.api.is_still("ingresses");
    around.look();
    assert_eq!(around.api.asked("httproutes").len(), 1, "it is not asked again at once");
    // That there is no such kind any more is known.
    around.followed.forget_waiting();
    around.api.is_still("ingresses");
    around.api.says("httproutes", 404, "");
    around.look();
    assert_eq!((ids(&around).len(), around.services().len()), (0, 0));
    Ok(())
}

#[test]
fn the_token_is_for_the_cluster_and_nobody_else() -> Result<()> {
    kinetio::block_on(async {
        let made = || -> Result<(String, String)> {
            let key = KeyPair::generate().map_err(Error::internal)?;
            let params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).map_err(Error::internal)?;
            Ok((params.self_signed(&key).map_err(Error::internal)?.pem(), key.serialize_pem()))
        };
        let ((pem, key), (other, _)) = (made()?, made()?);
        let tls = Arc::new(ServerConfig::from_pem(&pem, &key).map_err(Error::internal)?);
        let listener = kinetio::net::TcpListener::bind("127.0.0.1:0")?;
        let url = format!("https://{}", listener.local_addr()?);
        let _served = kinetio::spawn(async move {
            let answer = service_fn(async |_| list(5, "", &[ingress("a", "/")]));
            let _ = CoreServer::new(answer, Config::default()).listen_tls(listener, tls).serve().await;
        });
        let dir = scratch::Dir::new()?;
        let env = ClusterEnv { url, account: dir.path().to_owned(), namespace: None };
        std::fs::write(dir.path().join("token"), "a-token")?;
        assert!(Cluster::of(&env).await.is_err(), "nobody says who the cluster is");
        for (authority, is_right) in [(pem, true), (other, false)] {
            std::fs::write(dir.path().join("ca.crt"), authority)?;
            let all = Cluster::of(&env).await?.all::<Ingress>().await;
            assert_eq!(all.as_ref().is_ok_and(|(all, _)| all.len() == 1), is_right);
            assert_eq!(all.is_err_and(|e| e.code == Code::UNAVAILABLE), !is_right);
        }
        Ok(())
    })
}
