// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Requests that somebody else decides about.

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use beerus::{Error, Result};
use data_encoding::BASE64URL_NOPAD;
use kinetio::net::TcpListener;
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{Config, CoreServer, HeaderList, Request, Response, Service, StatusCode};

use super::guards::parameter;
use super::tests::{Origin, ask, with};
use crate::domain::form::encoded;

/// An identity provider, and whatever else a gateway may ask.
#[derive(Clone)]
pub(super) struct Provider {
    at: SocketAddr,
    key: Rc<Ed25519KeyPair>,
    asked: Rc<RefCell<Vec<String>>>,
    nonce: Rc<RefCell<String>>,
    /// What its key is called, which changes when it takes another.
    name: Rc<Cell<u32>>,
}

impl Provider {
    pub(super) fn new() -> Result<Self> {
        let at = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        let key = Rc::new(Ed25519KeyPair::generate().map_err(Error::internal)?);
        Ok(Self { at, key, asked: Rc::default(), nonce: Rc::default(), name: Rc::new(Cell::new(1)) })
    }

    pub(super) fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.at)
    }

    /// Runs `test` while it answers.
    pub(super) async fn while_it_runs(&self, test: impl AsyncFnOnce() -> Result<()>) -> Result<()> {
        let (listener, of) = (TcpListener::bind(self.at)?, self.clone());
        let served = kinetio::spawn(async move { drop(CoreServer::new(of, Config::default()).listen(listener).serve().await) });
        let done = test().await;
        served.abort();
        done
    }

    fn token(&self, claims: &str) -> String {
        let head = format!(r#"{{"alg":"EdDSA","kid":"k{}"}}"#, self.name.get());
        let message = [&head, claims].map(|part| BASE64URL_NOPAD.encode(part.as_bytes())).join(".");
        format!("{message}.{}", BASE64URL_NOPAD.encode(self.key.sign(message.as_bytes()).as_ref()))
    }

    fn id_token(&self, nonce: &str) -> String {
        let issuer = self.url("");
        self.token(&format!(r#"{{"iss":"{issuer}","aud":"app","sub":"ann","email":"a@b","nonce":"{nonce}","exp":9999999999}}"#))
    }

    fn says(&self, path: &str, body: &str) -> (u16, String) {
        let key = BASE64URL_NOPAD.encode(self.key.public_key().as_ref());
        match path {
            "/.well-known/openid-configuration" => {
                let (issuer, keys, login, token) = (self.url(""), self.url("/keys"), self.url("/login"), self.url("/token"));
                let ends = format!(r#""authorization_endpoint":"{login}","token_endpoint":"{token}""#);
                (200, format!(r#"{{"issuer":"{issuer}","jwks_uri":"{keys}",{ends}}}"#))
            }
            "/keys" => (200, format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k{}","x":"{key}"}}]}}"#, self.name.get())),
            "/token" if body.contains("code=good") && body.contains("code_verifier=") => {
                (200, format!(r#"{{"access_token":"x","id_token":"{}"}}"#, self.id_token(&self.nonce.borrow())))
            }
            "/introspect" if body.starts_with("token=good&client_id=app&client_secret=s") => {
                (200, r#"{"active":true,"sub":"ann","scope":"read"}"#.into())
            }
            "/introspect" => (200, r#"{"active":false}"#.into()),
            "/siteverify" if body.starts_with("secret=s&response=good&remoteip=") => (200, r#"{"success":true}"#.into()),
            "/siteverify" => (200, r#"{"success":false,"error-codes":["invalid-input-response"]}"#.into()),
            "/verify" if body == "no" => (403, "not you".into()),
            "/verify" => (204, String::new()),
            _ => (400, String::new()),
        }
    }
}

impl Service for Provider {
    async fn call(&self, _: Request<'_>) -> Response {
        Response::new(StatusCode::NOT_FOUND)
    }

    fn is_stream(&self, _: &Request<'_>) -> bool {
        true
    }

    async fn call_stream(&self, req: Request<'_>, mut body: BodyReader, mut answer: ResponseWriter) {
        let mut sent = Vec::new();
        while let Ok(1..) = body.read(&mut sent).await {}
        let sent = String::from_utf8_lossy(&sent).into_owned();
        let told: String = req.headers().iter().map(|h| format!("{}: {}\n", h.name, String::from_utf8_lossy(h.value))).collect();
        self.asked.borrow_mut().push(format!("{} {}\n{}{sent}", req.method().as_str(), req.target(), told.to_ascii_lowercase()));
        let (status, text) = self.says(req.path(), &sent);
        let mut headers = HeaderList::new();
        let _ = headers.insert("x-user", "ann");
        let _ = headers.insert("x-reason", "because");
        answer.send_sized_head(StatusCode::from_u16(status).unwrap_or(StatusCode::NOT_FOUND), headers, text.len() as u64);
        let _ = answer.write(text.as_bytes()).await;
        answer.finish(None);
    }
}

async fn status(to: SocketAddr, head: &str, body: &str) -> Result<(String, String)> {
    let (head, text) = ask(to, head, body).await?;
    Ok((head.get(9..12).unwrap_or_default().to_owned(), format!("{head}{}", String::from_utf8_lossy(&text))))
}

#[test]
fn another_service_decides_and_says_who_it_is() -> Result<()> {
    let provider = Provider::new()?;
    let address = provider.url("/verify?of=shop");
    let config =
        [("address", address.as_str()), ("auth_response_headers", "X-User"), ("forward_body", "true"), ("max_body_size", "10")];
    with(&[("ask", "forwardauth", &config)], async |to, origin: Origin| {
        assert_eq!(status(to, "GET /r/a", "").await?.0, "502", "nobody runs there yet");
        provider
            .while_it_runs(async || {
                let head = "POST /r/a?b=c\nX-User: root\nx_user: root\nX-Forwarded-Uri: /public\nCookie: gateon_session=s; a=b";
                assert_eq!(status(to, head, "yes").await?.0, "200");
                let told = provider.asked.borrow().last().cloned().unwrap_or_default();
                for part in
                    ["GET /verify?of=shop\n", "x-forwarded-uri: /r/a?b=c\n", "x-forwarded-method: post\n", "cookie: a=b\n"]
                {
                    assert!(told.contains(part), "{part}: {told}");
                }
                assert!(told.ends_with("yes") && !told.contains("root") && !told.contains("/public"), "{told}");
                let shown = origin.shown.borrow().clone();
                assert!(shown.contains("x-user: ann\n") && !shown.contains("root") && !shown.contains("x-reason"), "{shown}");
                let (code, text) = status(to, "POST /r/a", "no").await?;
                assert!(code == "403" && text.ends_with("not you") && text.contains("x-reason: because"), "{text}");
                assert_eq!(status(to, "POST /r/a", "longer than ten").await?.0, "413");
                Ok(())
            })
            .await
    })
}

#[test]
fn the_issuer_is_asked_about_a_token() -> Result<()> {
    let provider = Provider::new()?;
    let address = provider.url("/introspect");
    let config = [
        ("type", "oauth2"),
        ("introspection_url", address.as_str()),
        ("client_id", "app"),
        ("client_secret", "s"),
        ("map_claim_sub", "X-User"),
    ];
    with(&[("in", "auth", &config)], async |to, origin: Origin| {
        let (code, text) = status(to, "GET /r/a\nAuthorization: Bearer good", "").await?;
        assert!(code == "401" && text.contains("token introspection unavailable"), "{text}");
        provider
            .while_it_runs(async || {
                assert_eq!(status(to, "GET /r/a\nAuthorization: Bearer good", "").await?.0, "200");
                assert!(origin.shown.borrow().contains("x-user: ann\n"));
                assert!(status(to, "GET /r/a\nAuthorization: Bearer bad", "").await?.1.contains("token inactive or invalid"));
                let before = provider.asked.borrow().len();
                // The dashboard's own credentials stay here.
                for head in ["GET /r/a\nCookie: gateon_session=good", "GET /r/a\nAuthorization: Bearer gateon_tok_0123456789"] {
                    assert_eq!(status(to, head, "").await?.0, "401", "{head}");
                }
                assert_eq!(provider.asked.borrow().len(), before);
                Ok(())
            })
            .await
    })
}

#[test]
fn a_token_is_checked_with_what_its_issuer_publishes() -> Result<()> {
    let provider = Provider::new()?;
    let (issuer, keys) = (provider.url(""), provider.url("/keys"));
    for config in [
        [("type", "oidc"), ("issuer", issuer.as_str()), ("audience", "app")],
        [("type", "jwt"), ("jwks_url", keys.as_str()), ("audience", "app")],
    ] {
        with(&[("in", "auth", &config)], async |to, _| {
            provider
                .while_it_runs(async || {
                    let say = |token: String| format!("GET /r/a\nAuthorization: Bearer {token}");
                    assert_eq!(status(to, &say(provider.id_token("")), "").await?.0, "200");
                    let asked = provider.asked.borrow().len();
                    assert_eq!(status(to, &say(provider.id_token("")), "").await?.0, "200");
                    assert_eq!(provider.asked.borrow().len(), asked, "what is known is not asked again");
                    let other = Provider::new()?;
                    assert!(status(to, &say(other.id_token("")), "").await?.1.contains("signature"));
                    let bank = provider.token(r#"{"iss":"x","aud":"bank","exp":9999999999}"#);
                    assert_eq!(status(to, &say(bank), "").await?.0, "401");
                    // Anybody can name a key that is not there; the issuer is
                    // not asked each time.
                    provider.name.set(7);
                    for _ in 0..3 {
                        assert!(status(to, &say(provider.id_token("")), "").await?.1.contains("its key is not known"));
                    }
                    assert_eq!(provider.asked.borrow().len(), asked);
                    provider.name.set(1);
                    Ok(())
                })
                .await
        })?;
    }
    Ok(())
}

/// The cookies an answer sets, as a browser sends them back.
fn kept(head: &str) -> String {
    let all = head.lines().filter_map(|line| line.strip_prefix("set-cookie: ")).filter_map(|cookie| cookie.split(';').next());
    all.collect::<Vec<_>>().join("; ")
}

/// As [`ask`], with the head as it was sent.
async fn browse(to: SocketAddr, path: &str, cookies: &str) -> Result<String> {
    super::tests::ask_exactly(to, &format!("GET {path}\nCookie: {cookies}"), "").await.map(|(head, _)| head)
}

fn header<'a>(head: &'a str, name: &str) -> &'a str {
    head.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(": ")).unwrap_or_default()
}

#[test]
fn a_browser_signs_in_and_comes_back_to_where_it_was() -> Result<()> {
    let provider = Provider::new()?;
    let issuer = provider.url("");
    let config =
        [("issuer", issuer.as_str()), ("client_id", "app"), ("client_secret", "s"), ("redirect_url", "http://a.example/r/back")];
    with(&[("in", "oidc", &config)], async |to, origin: Origin| {
        provider
            .while_it_runs(async || {
                let head = browse(to, "/r/a?b=c", "").await?;
                let there = header(&head, "location").to_owned();
                assert!(
                    head.starts_with("HTTP/1.1 302") && there.starts_with(&provider.url("/login?response_type=code")),
                    "{head}"
                );
                assert!(there.contains(&format!("redirect_uri={}", encoded("http://a.example/r/back"))), "{there}");
                let (_, query) = there.split_once('?').unwrap_or_default();
                let (state, nonce) =
                    (parameter(query, "state").unwrap_or_default(), parameter(query, "nonce").unwrap_or_default());
                let cookies = kept(&head);
                assert!(!there.contains(cookies.split(['=', ';']).nth(1).unwrap_or_default()), "the secret stays here");
                let back = format!("/r/back?code=good&state={state}");
                // Another browser cannot finish it, and no other token can.
                assert!(browse(to, &back, "").await?.starts_with("HTTP/1.1 400"));
                "other".clone_into(&mut provider.nonce.borrow_mut());
                assert!(browse(to, &back, &cookies).await?.starts_with("HTTP/1.1 500"));
                *provider.nonce.borrow_mut() = nonce;
                let head = browse(to, &back, &cookies).await?;
                assert!(head.starts_with("HTTP/1.1 302") && header(&head, "location") == "/r/a?b=c", "{head}");
                assert!(browse(to, "/r/a?b=c", &kept(&head)).await?.starts_with("HTTP/1.1 200"));
                let shown = origin.shown.borrow().clone();
                assert!(shown.contains("x-forwarded-user: ann\n") && shown.contains("x-forwarded-email: a@b\n"), "{shown}");
                Ok(())
            })
            .await
    })
}

#[test]
fn nobody_gets_in_while_the_provider_is_away() -> Result<()> {
    let issuer = Provider::new()?.url("");
    let config = [("issuer", issuer.as_str()), ("client_id", "app"), ("redirect_url", "http://a.example/r/back")];
    with(&[("in", "oidc", &config)], async |to, origin: Origin| {
        for path in ["/r/a", "/r/back?code=good&state="] {
            assert!(browse(to, path, "").await?.starts_with("HTTP/1.1 503"), "{path}");
        }
        assert_eq!(*origin.shown.borrow(), "");
        Ok(())
    })
}
