// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Having a certificate signed by an authority that speaks ACME (RFC 8555),
//! such as Let's Encrypt. That a host is ours is shown by a record of its
//! zone (DNS-01), for which no port has to be open, or by an answer of the
//! host itself (HTTP-01), for which nobody has to be asked.

use std::sync::Mutex;
use std::sync::PoisonError;
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use beerus::{Code, Error, Result};
use data_encoding::{BASE64, BASE64URL_NOPAD};
use kinetio::time::sleep;
use kinetio_http::Method;
use kinetio_http::json::{Value, from_slice, to_vec};

use crate::data::remote::{Answer, Ask, ask};

/// Let's Encrypt.
pub(super) const USUAL: &str = "https://acme-v02.api.letsencrypt.org/directory";
const MOST: usize = 256 * 1024;
const PATIENCE: Duration = Duration::from_secs(20);
/// A nonce can be too old by the time it is used; asked again, it is not.
const TRIES: usize = 3;
/// How often it is asked whether something is done.
const PAUSE: Duration = Duration::from_secs(2);
/// An order for one host has one; one with many is not walked through.
const MOST_AUTHORIZATIONS: usize = 4;

/// Until when something has to be done. What is under way is never let go
/// of in the middle, where it would leave things behind; it is no longer
/// waited for.
#[derive(Clone, Copy, Debug)]
pub struct Deadline(Instant);

impl Deadline {
    pub(super) fn after(patience: Duration) -> Self {
        Self(Instant::now() + patience)
    }

    /// Whether there is time left.
    ///
    /// # Errors
    /// [`Code::TIMEOUT`] once it has passed.
    pub(super) fn check(self) -> Result<()> {
        if Instant::now() < self.0 { Ok(()) } else { Err(Error::new(Code::TIMEOUT, "it took too long")) }
    }

    /// Waits a little.
    ///
    /// # Errors
    /// As [`Deadline::check`].
    pub(super) async fn pause(self, pause: Duration) -> Result<()> {
        self.check()?;
        sleep(pause).await;
        Ok(())
    }

    /// The earlier of this and `patience` from now.
    pub(super) fn or_after(self, patience: Duration) -> Self {
        Self(self.0.min(Instant::now() + patience))
    }
}

fn failed(why: impl std::fmt::Display) -> Error {
    Error::new(Code::UNAVAILABLE, format!("the certificate authority {why}"))
}

/// What a record says that stands for `proof`.
pub(super) fn recorded(proof: &str) -> String {
    base64(digest(&SHA256, proof.as_bytes()))
}

/// Shows that a host is ours.
pub(super) trait Prove {
    /// What the authority calls showing it like this.
    const KIND: &str;
    /// Has `host` answer with `proof`, and says what undoes it.
    async fn show(&self, host: &str, proof: &str) -> Result<String>;
    /// Undoes it, whatever came of it.
    async fn hide(&self, shown: String);
}

/// Who asks: a key.
pub(super) struct Account {
    key: EcdsaKeyPair,
    email: String,
}

/// A new account's key, in base64.
pub(super) fn new_key() -> Result<String> {
    let key = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new());
    key.map(|key| BASE64.encode(key.as_ref())).map_err(|_| Error::internal_msg("the system gives no randomness"))
}

fn base64(bytes: impl AsRef<[u8]>) -> String {
    BASE64URL_NOPAD.encode(bytes.as_ref())
}

impl Account {
    pub(super) fn read(key: &str, email: &str) -> Result<Self> {
        let unreadable = || Error::internal_msg("the key of the ACME account cannot be read");
        let key = BASE64.decode(key.as_bytes()).map_err(|_| unreadable())?;
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &key).map_err(|_| unreadable())?;
        Ok(Self { key, email: email.trim().to_owned() })
    }

    /// Its public key, with its members in the order its mark is made of.
    fn public(&self) -> String {
        let point = self.key.public_key().as_ref();
        let (x, y) = point.get(1..).unwrap_or_default().split_at_checked(32).unwrap_or_default();
        format!(r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#, base64(x), base64(y))
    }

    /// What it is known by, in an answer to a token.
    pub(super) fn mark(&self) -> String {
        base64(digest(&SHA256, self.public().as_bytes()))
    }

    fn sign(&self, header: &str, content: &[u8]) -> Result<Vec<u8>> {
        let (header, content) = (base64(header), base64(content));
        let signature = self.key.sign(&SystemRandom::new(), format!("{header}.{content}").as_bytes());
        let signature = base64(signature.map_err(|_| Error::internal_msg("nothing could be signed"))?);
        Ok(format!(r#"{{"protected":"{header}","payload":"{content}","signature":"{signature}"}}"#).into_bytes())
    }
}

/// An authority, spoken to by one account.
pub(super) struct Authority<'a> {
    account: &'a Account,
    directory: Value,
    /// What the account is called, once it is known.
    name: String,
    nonce: Mutex<Option<String>>,
    deadline: Deadline,
    pause: Duration,
}

fn text<'v>(of: &'v Value, name: &str) -> &'v str {
    of.get(name).and_then(Value::as_str).unwrap_or_default()
}

fn quoted(text: &str) -> String {
    String::from_utf8(to_vec(&Value::String(text.to_owned()))).unwrap_or_default()
}

/// What an answer says that is none.
fn refusal(status: u16, body: &[u8]) -> Error {
    let problem: Value = from_slice(body).unwrap_or_default();
    let words: String = text(&problem, "detail").chars().filter(|c| !c.is_control()).take(300).collect();
    let words = if words.is_empty() { "gave no reason".to_owned() } else { format!("says: {words}") };
    failed(format!("{words} (status {status})"))
}

/// Why an authorization or an order failed.
fn blamed(of: &Value) -> String {
    let challenges = of.get("challenges").and_then(Value::as_array).unwrap_or_default();
    let errors = std::iter::once(of).chain(challenges).filter_map(|one| one.get("error"));
    let said = errors.map(|e| text(e, "detail")).find(|detail| !detail.is_empty());
    said.unwrap_or("it gives no reason").chars().filter(|c| !c.is_control()).take(300).collect()
}

impl<'a> Authority<'a> {
    /// Finds its way about, and makes the account known.
    pub(super) async fn meet(at: &str, account: &'a Account, deadline: Deadline, is_test: bool) -> Result<Self> {
        let asked = Ask { url: at, headers: &[], method: Method::Get, body: None, most: MOST, patience: PATIENCE };
        let answer = ask(asked).await?;
        if answer.status != 200 {
            return Err(refusal(answer.status, &answer.body));
        }
        let directory: Value = from_slice(&answer.body).map_err(|_| failed("has no directory at its address"))?;
        let pause = if is_test { Duration::from_millis(5) } else { PAUSE };
        let mut this = Self { account, directory, name: String::new(), nonce: Mutex::default(), deadline, pause };
        let contact = if account.email.is_empty() {
            String::new()
        } else {
            format!(r#","contact":[{}]"#, quoted(&format!("mailto:{}", account.email)))
        };
        let new = format!(r#"{{"termsOfServiceAgreed":true{contact}}}"#);
        let answer = this.post(&this.place("newAccount")?, new.as_bytes()).await?;
        this.name = answer.header("location").ok_or_else(|| failed("gave the account no name"))?.to_owned();
        Ok(this)
    }

    fn place(&self, name: &str) -> Result<String> {
        let url = text(&self.directory, name);
        if url.is_empty() { Err(failed(format!("has no {name} in its directory"))) } else { Ok(url.to_owned()) }
    }

    fn keep_nonce(&self, answer: &Answer) {
        let nonce = answer.header("replay-nonce").map(str::to_owned);
        *self.nonce.lock().unwrap_or_else(PoisonError::into_inner) = nonce;
    }

    async fn nonce(&self) -> Result<String> {
        let held = self.nonce.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(nonce) = held {
            return Ok(nonce);
        }
        let url = self.place("newNonce")?;
        let answer =
            ask(Ask { url: &url, headers: &[], method: Method::Head, body: None, most: MOST, patience: PATIENCE }).await?;
        answer.header("replay-nonce").map(str::to_owned).ok_or_else(|| failed("gives no nonce"))
    }

    /// Posts `content`, signed; with none, something is only read.
    async fn post(&self, url: &str, content: &[u8]) -> Result<Answer> {
        let mut last = failed("accepts no nonce it gives");
        for _ in 0..TRIES {
            self.deadline.check()?;
            let who = if self.name.is_empty() {
                format!(r#""jwk":{}"#, self.account.public())
            } else {
                format!(r#""kid":{}"#, quoted(&self.name))
            };
            let header = format!(r#"{{"alg":"ES256",{who},"nonce":{},"url":{}}}"#, quoted(&self.nonce().await?), quoted(url));
            let body = Some(self.account.sign(&header, content)?);
            let headers = [("content-type", "application/jose+json")];
            let answer = ask(Ask { url, headers: &headers, method: Method::Post, body, most: MOST, patience: PATIENCE }).await?;
            self.keep_nonce(&answer);
            if answer.status < 300 {
                return Ok(answer);
            }
            last = refusal(answer.status, &answer.body);
            let problem: Value = from_slice(&answer.body).unwrap_or_default();
            if text(&problem, "type") != "urn:ietf:params:acme:error:badNonce" {
                break;
            }
        }
        Err(last)
    }

    async fn read(&self, url: &str) -> Result<Value> {
        let answer = self.post(url, b"").await?;
        from_slice(&answer.body).map_err(|_| failed("gave an answer that cannot be read"))
    }

    /// Waits until what is at `url` is no longer `pending`, `processing` or
    /// what else is passed over.
    async fn settled(&self, url: &str, passed: &[&str]) -> Result<Value> {
        loop {
            let found = self.read(url).await?;
            if !passed.contains(&text(&found, "status")) {
                return Ok(found);
            }
            self.deadline.pause(self.pause).await?;
        }
    }

    /// Shows that the host of the authorization at `url` is ours.
    async fn authorize<P: Prove>(&self, url: &str, host: &str, by: &P) -> Result<()> {
        let found = self.read(url).await?;
        if text(&found, "status") == "valid" {
            return Ok(());
        }
        let named = found.get("identifier").map(|i| text(i, "value")).unwrap_or_default();
        if !named.eq_ignore_ascii_case(host) {
            // A record of the operator's zone is made for what was asked for
            // and nothing else.
            return Err(failed(format!("wants to be shown {named:?}, which it was not asked about")));
        }
        let all = found.get("challenges").and_then(Value::as_array).unwrap_or_default();
        let challenge = all.iter().find(|c| text(c, "type") == P::KIND);
        let challenge = challenge.ok_or_else(|| failed(format!("does not accept a proof of the kind {}", P::KIND)))?;
        let shown = by.show(host, &format!("{}.{}", text(challenge, "token"), self.account.mark())).await?;
        let judged = async {
            self.post(text(challenge, "url"), b"{}").await?;
            let judged = self.settled(url, &["pending", "processing"]).await?;
            if text(&judged, "status") == "valid" {
                return Ok(());
            }
            Err(failed(format!("was not convinced that {host} is ours: {}", blamed(&judged))))
        };
        let judged = judged.await;
        by.hide(shown).await;
        judged
    }

    /// Has the request `signing` (DER) for `host` signed, and answers with
    /// the certificate and those above it.
    pub(super) async fn sign(&self, host: &str, signing: &[u8], by: &impl Prove) -> Result<String> {
        let wanted = format!(r#"{{"identifiers":[{{"type":"dns","value":{}}}]}}"#, quoted(host));
        let answer = self.post(&self.place("newOrder")?, wanted.as_bytes()).await?;
        let order = answer.header("location").map(str::to_owned).ok_or_else(|| failed("gave the order no name"))?;
        let made: Value = from_slice(&answer.body).map_err(|_| failed("gave an order that cannot be read"))?;
        let all = made.get("authorizations").and_then(Value::as_array).unwrap_or_default();
        if all.len() > MOST_AUTHORIZATIONS {
            return Err(failed(format!("wants {} proofs for one host", all.len())));
        }
        for one in all.iter().filter_map(Value::as_str) {
            self.authorize(one, host, by).await?;
        }
        let ready = self.settled(&order, &["pending"]).await?;
        if text(&ready, "status") == "ready" {
            let asked = format!(r#"{{"csr":"{}"}}"#, base64(signing));
            self.post(text(&ready, "finalize"), asked.as_bytes()).await?;
        }
        let done = self.settled(&order, &["pending", "ready", "processing"]).await?;
        if text(&done, "status") != "valid" {
            return Err(failed(format!("signed nothing: {}", blamed(&done))));
        }
        let answer = self.post(text(&done, "certificate"), b"").await?;
        String::from_utf8(answer.body).map_err(|_| failed("gave a certificate that cannot be read"))
    }
}
