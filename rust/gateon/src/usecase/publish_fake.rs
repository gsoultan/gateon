// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Cloudflare and Let's Encrypt as the tests have them: one server that
//! remembers what it was told.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use beerus::{Error, Result};
use data_encoding::BASE64URL_NOPAD;
use kinetio_http::json::{Value, from_slice};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::CertificateSigningRequestDer;
use x509_parser::parse_x509_certificate;
use x509_parser::prelude::GeneralName;

use super::host_fake::greet;

/// What it remembers.
#[derive(Debug, Default)]
pub(super) struct Told {
    /// Every request: its method, its path, its body.
    pub asked: Vec<(String, String, String)>,
    /// A request that begins like this fails.
    pub refuses: Option<String>,
    /// And one like this.
    pub also_refuses: Option<String>,
    /// Kind, name, content and whether it is proxied, by id.
    pub records: BTreeMap<String, (String, String, String, bool)>,
    /// The certificates that are good, by id.
    pub signed: BTreeMap<String, String>,
    /// Those that were given to the zone.
    pub given: BTreeMap<String, String>,
    pub is_showing: bool,
    /// How often a given one is not shown yet.
    pub slow: usize,
    /// How many of the next nonces are refused.
    pub stale: usize,
    /// What the zone is, when it is not active.
    pub status: Option<String>,
    /// For what host a proof is wanted, when it is not the one asked about.
    pub other_host: Option<String>,
    /// How many more proofs are wanted.
    pub more_proofs: usize,
    /// For how many days it signs, when not for 90.
    pub days: Option<i64>,
    /// Whether what Cloudflare signs arrives as nothing that can be read.
    pub is_garbled: bool,
    /// Where the hosts are that it looks at.
    pub visits: Option<SocketAddr>,
    made: usize,
    nonce: usize,
    /// The ACME account's key.
    key: String,
    order: (String, bool, String),
}

/// The server.
#[derive(Clone)]
pub(super) struct Fake {
    pub url: String,
    told: Arc<Mutex<Told>>,
    /// What happens elsewhere while the zone is given a certificate.
    pub meanwhile: Arc<Mutex<Option<Elsewhere>>>,
}

type Elsewhere = Box<dyn FnOnce() + Send>;

fn text(of: &Value, name: &str) -> String {
    of.get(name).and_then(Value::as_str).unwrap_or_default().to_owned()
}

fn part(of: &Value, name: &str) -> Vec<u8> {
    BASE64URL_NOPAD.decode(text(of, name).as_bytes()).unwrap_or_default()
}

fn good(result: &str) -> (u16, String) {
    (200, format!(r#"{{"success":true,"errors":[],"result":{result}}}"#))
}

fn quoted(pem: &str) -> String {
    format!("\"{}\"", pem.replace('\n', "\\n"))
}

/// Signs a request as an authority nobody knows.
fn sign(request: CertificateSigningRequestParams, days: Option<i64>) -> Result<String> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(Error::internal)?;
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut request = request;
    let now = time::OffsetDateTime::now_utc();
    (request.params.not_before, request.params.not_after) = (now, now + time::Duration::days(days.unwrap_or(90)));
    request.signed_by(&Issuer::new(params, key)).map(|signed| signed.pem()).map_err(Error::internal)
}

impl Told {
    fn next(&mut self) -> String {
        self.made += 1;
        format!("id{}", self.made)
    }

    fn cloudflare(&mut self, method: &str, path: &str, body: &str) -> (u16, String) {
        let body: Value = from_slice(body.as_bytes()).unwrap_or_default();
        let last = path.rsplit('/').next().unwrap_or_default().to_owned();
        match (method, path) {
            ("GET", "/zones?name=example.com&per_page=5") => {
                let status = self.status.as_deref().unwrap_or("active");
                good(&format!(r#"[{{"id":"z1","name":"example.com","type":"full","status":"{status}"}}]"#))
            }
            ("GET", p) if p.starts_with("/zones?") => good("[]"),
            ("GET", "/zones/z1/settings/ssl") => good(r#"{"value":"strict"}"#),
            ("GET", "/zones/z1/settings/tls_client_auth") => {
                good(if self.is_showing { r#"{"value":"on"}"# } else { r#"{"value":"off"}"# })
            }
            ("PATCH", "/zones/z1/settings/tls_client_auth") => {
                self.is_showing = text(&body, "value") == "on";
                good("{}")
            }
            ("GET", p) if p.starts_with("/zones/z1/dns_records?name=") => {
                let name = p.split(['=', '&']).nth(1).unwrap_or_default();
                let those = self.records.values().filter(|(_, n, ..)| n == name);
                let those: Vec<_> = those
                    .map(|(kind, name, content, on)| {
                        format!(r#"{{"type":"{kind}","name":"{name}","content":"{content}","proxied":{on}}}"#)
                    })
                    .collect();
                good(&format!("[{}]", those.join(",")))
            }
            ("POST", "/zones/z1/dns_records") => {
                let (id, is_proxied) = (self.next(), matches!(body.get("proxied"), Some(Value::Bool(true))));
                let record = (text(&body, "type"), text(&body, "name"), text(&body, "content"), is_proxied);
                self.records.insert(id.clone(), record);
                good(&format!(r#"{{"id":"{id}"}}"#))
            }
            ("DELETE", p) if p.starts_with("/zones/z1/dns_records/") => {
                self.records.remove(&last).map_or((404, "{}".into()), |_| good("{}"))
            }
            _ => self.certificates(method, path, &body),
        }
    }

    fn certificates(&mut self, method: &str, path: &str, body: &Value) -> (u16, String) {
        let last = path.rsplit('/').next().unwrap_or_default().to_owned();
        match (method, path) {
            ("POST", "/certificates") => {
                let request = CertificateSigningRequestParams::from_pem(&text(body, "csr")).map_err(Error::internal);
                let Ok(pem) = request.and_then(|request| sign(request, self.days)) else { return (400, "{}".into()) };
                let id = self.next();
                self.signed.insert(id.clone(), pem.clone());
                good(&format!(r#"{{"id":"{id}","certificate":{}}}"#, quoted(if self.is_garbled { "nothing" } else { &pem })))
            }
            ("DELETE", p) if p.starts_with("/certificates/") => {
                self.signed.remove(&last).map_or((404, "{}".into()), |_| good("{}"))
            }
            ("POST", "/zones/z1/origin_tls_client_auth") => {
                let id = self.next();
                self.given.insert(id.clone(), text(body, "certificate"));
                good(&format!(r#"{{"id":"{id}","status":"pending_deployment"}}"#))
            }
            ("GET", p) if p.starts_with("/zones/z1/origin_tls_client_auth/") => {
                let is_shown = self.slow == 0;
                self.slow = self.slow.saturating_sub(1);
                good(if is_shown { r#"{"status":"active"}"# } else { r#"{"status":"pending_deployment"}"# })
            }
            ("DELETE", p) if p.starts_with("/zones/z1/origin_tls_client_auth/") => {
                self.given.remove(&last).map_or((404, "{}".into()), |_| good("{}"))
            }
            _ => (404, r#"{"success":false,"errors":[{"message":"no such thing"}]}"#.into()),
        }
    }

    /// What is in a signed request, when it is signed as it has to be.
    fn unsealed(&mut self, body: &str, url: &str) -> Option<Value> {
        let body: Value = from_slice(body.as_bytes()).ok()?;
        let header: Value = from_slice(&part(&body, "protected")).ok()?;
        if let Some(key) = header.get("jwk") {
            self.key = format!("{}.{}", text(key, "x"), text(key, "y"));
        } else if text(&header, "kid") != format!("{}/acme/account/1", url.split("/acme").next()?) {
            return None;
        }
        let (x, y) = self.key.split_once('.')?;
        let point = [&[4][..], &BASE64URL_NOPAD.decode(x.as_bytes()).ok()?, &BASE64URL_NOPAD.decode(y.as_bytes()).ok()?].concat();
        let signed = format!("{}.{}", text(&body, "protected"), text(&body, "payload"));
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point).verify(signed.as_bytes(), &part(&body, "signature")).ok()?;
        let is_fresh = text(&header, "nonce") == format!("n{}", self.nonce) && text(&header, "url") == url;
        is_fresh.then(|| from_slice(&part(&body, "payload")).unwrap_or_default())
    }

    /// Whether the record that was asked for is there.
    fn mark(&self) -> String {
        let (x, y) = self.key.split_once('.').unwrap_or_default();
        let mark = digest(&SHA256, format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#).as_bytes());
        BASE64URL_NOPAD.encode(mark.as_ref())
    }

    /// Whether the host itself says it.
    fn is_answered(&self) -> bool {
        let Some(at) = self.visits else { return false };
        let said = visit(at, &self.order.0, "/.well-known/acme-challenge/v1sit").unwrap_or_default();
        said.starts_with("HTTP/1.1 200") && said.ends_with(&format!("\r\n\r\nv1sit.{}", self.mark()))
    }

    /// Whether the host presents it to who greets it as an authority.
    fn is_presented(&self) -> bool {
        let proof = digest(&SHA256, format!("gr33t.{}", self.mark()).as_bytes());
        let seen = self.visits.and_then(|at| greet(at, &self.order.0).ok().flatten());
        seen.is_some_and(|seen| is_shown(&seen, &self.order.0, proof.as_ref()))
    }

    fn is_proven(&self) -> bool {
        let proof = digest(&SHA256, format!("t0ken.{}", self.mark()).as_bytes());
        let wanted =
            ("TXT".to_owned(), format!("_acme-challenge.{}", self.order.0), BASE64URL_NOPAD.encode(proof.as_ref()), false);
        self.records.values().any(|record| *record == wanted)
    }

    fn is_ours(&self, by: &str) -> bool {
        match by {
            "/acme/check" => self.is_proven(),
            "/acme/check-http" => self.is_answered(),
            _ => self.is_presented(),
        }
    }

    fn ordered(&mut self, asked: &Value, proof: &str) -> (u16, String) {
        let host = asked.get("identifiers").and_then(Value::as_array).and_then(<[Value]>::first);
        self.order = (host.map(|h| text(h, "value")).unwrap_or_default(), false, String::new());
        (
            201,
            format!(
                r#"{{"status":"pending","authorizations":[{}]}}"#,
                vec![format!("\"{}\"", proof); 1 + self.more_proofs].join(",")
            ),
        )
    }

    fn acme(&mut self, method: &str, at: &str, path: &str, body: &str) -> (u16, String) {
        let of = |name: &str| format!("{at}/acme/{name}");
        if path == "/acme/directory" {
            let (nonce, account, order) = (of("nonce"), of("account"), of("order"));
            return (200, format!(r#"{{"newNonce":"{nonce}","newAccount":"{account}","newOrder":"{order}"}}"#));
        }
        if method == "HEAD" {
            return (200, String::new());
        }
        if self.stale > 0 {
            self.stale -= 1;
            return (400, r#"{"type":"urn:ietf:params:acme:error:badNonce","detail":"an old nonce"}"#.into());
        }
        let Some(asked) = self.unsealed(body, &format!("{at}{path}")) else {
            return (400, r#"{"type":"urn:ietf:params:acme:error:malformed","detail":"not signed"}"#.into());
        };
        let status = |is: bool, done: &str| if is { done.to_owned() } else { "pending".to_owned() };
        match path {
            "/acme/account" => (201, "{}".into()),
            "/acme/order" => self.ordered(&asked, &of("proof")),
            "/acme/order/1" => {
                let is_signed = !self.order.2.is_empty();
                let status = if is_signed { "valid".into() } else { status(self.order.1, "ready") };
                (200, format!(r#"{{"status":"{status}","finalize":"{}","certificate":"{}"}}"#, of("finish"), of("signed")))
            }
            "/acme/proof" => (
                200,
                format!(
                    r#"{{"status":"{}","identifier":{{"type":"dns","value":"{}"}},"challenges":[{{"type":"http-01","url":"{}","token":"v1sit"}},{{"type":"dns-01","url":"{}","token":"t0ken"}},{{"type":"tls-alpn-01","url":"{}","token":"gr33t"}}]}}"#,
                    status(self.order.1, "valid"),
                    self.other_host.as_ref().unwrap_or(&self.order.0),
                    of("check-http"),
                    of("check"),
                    of("check-tls"),
                ),
            ),
            "/acme/check" | "/acme/check-http" | "/acme/check-tls" => {
                self.order.1 = self.is_ours(path);
                if self.order.1 { (200, "{}".into()) } else { (403, r#"{"detail":"no such record"}"#.into()) }
            }
            "/acme/finish" if self.order.1 => {
                let der = CertificateSigningRequestDer::from(part(&asked, "csr"));
                let request = CertificateSigningRequestParams::from_der(&der).map_err(Error::internal);
                self.order.2 = request.and_then(|request| sign(request, self.days)).unwrap_or_default();
                (200, "{}".into())
            }
            "/acme/signed" => (200, self.order.2.clone()),
            _ => (404, r#"{"detail":"no such thing"}"#.into()),
        }
    }
}

/// What `host` at this address says at `path`.
pub(super) fn visit(at: SocketAddr, host: &str, path: &str) -> Result<String> {
    let mut stream = TcpStream::connect(at)?;
    stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())?;
    let mut said = String::new();
    stream.read_to_string(&mut said)?;
    Ok(said)
}

/// Whether a certificate is for `host` alone, and has to be understood to
/// show this (RFC 8737, section 3).
fn is_shown(certificate: &[u8], host: &str, proof: &[u8]) -> bool {
    let Ok((_, seen)) = parse_x509_certificate(certificate) else { return false };
    let names = seen.subject_alternative_name().ok().flatten().map(|names| names.value.general_names.clone());
    let shown = seen.extensions().iter().find(|one| one.oid.to_id_string() == "1.3.6.1.5.5.7.1.31");
    names.is_some_and(|names| names == [GeneralName::DNSName(host)])
        && shown.is_some_and(|one| one.critical && one.value == [&[4, 32], proof].concat())
}

/// A whole request: its first line, and its body.
fn received(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut all = Vec::new();
    loop {
        let mut piece = [0; 4096];
        let count = stream.read(&mut piece).ok().filter(|count| *count > 0)?;
        all.extend(piece.get(..count)?);
        let text = String::from_utf8_lossy(&all).into_owned();
        let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
        let length = head.to_ascii_lowercase().split("content-length: ").nth(1).and_then(|l| l.lines().next()?.parse().ok());
        if body.len() >= length.unwrap_or(0) {
            return Some((head.lines().next()?.to_owned(), body.to_owned()));
        }
    }
}

impl Fake {
    pub(super) fn new() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let this = Self { url: format!("http://{}", listener.local_addr()?), told: Arc::default(), meanwhile: Arc::default() };
        let other = this.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let _ = other.serve(&mut stream);
            }
        });
        Ok(this)
    }

    pub(super) fn told(&self) -> MutexGuard<'_, Told> {
        self.told.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn serve(&self, stream: &mut TcpStream) -> Option<()> {
        let (first, body) = received(stream)?;
        let mut words = first.split(' ');
        let (method, path) = (words.next()?, words.next()?);
        let mut told = self.told();
        told.asked.push((method.to_owned(), path.to_owned(), body.clone()));
        let is_refused =
            [&told.refuses, &told.also_refuses].into_iter().flatten().any(|refused| first.starts_with(refused.as_str()));
        let (status, answer) = if is_refused {
            (403, r#"{"success":false,"errors":[{"message":"not with this token"}],"detail":"refused"}"#.into())
        } else if path.starts_with("/acme/") {
            told.acme(method, &self.url, path, &body)
        } else {
            told.cloudflare(method, path, &body)
        };
        told.nonce += usize::from(path.starts_with("/acme/"));
        let location = match path {
            "/acme/account" => format!("location: {}/acme/account/1\r\n", self.url),
            "/acme/order" => format!("location: {}/acme/order/1\r\n", self.url),
            _ => String::new(),
        };
        let head = format!(
            "HTTP/1.1 {status} X\r\nconnection: close\r\nreplay-nonce: n{}\r\n{location}content-length: {}\r\n\r\n",
            told.nonce,
            answer.len()
        );
        drop(told);
        if first.starts_with("POST /zones/z1/origin_tls_client_auth")
            && let Some(happens) = self.meanwhile.lock().unwrap_or_else(PoisonError::into_inner).take()
        {
            happens();
        }
        stream.write_all(format!("{head}{answer}").as_bytes()).ok()
    }
}
