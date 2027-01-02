// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What Cloudflare's API is asked.

use std::net::SocketAddr;
use std::sync::PoisonError;
use std::time::Duration;

use beerus::{Code, Error, Result};
use gateon_proto::v1::{GetCloudflareIPsResponse, TestCloudflareTokenResponse};
use kinetio_http::Method;
use kinetio_http::json::{Number, Value, from_slice, to_vec};

use super::control::Control;
use crate::data::remote::{Ask, ask};
use crate::domain::fail::invalid;
use crate::domain::network::Network;
use crate::domain::publish::zones;

pub(super) const TURNSTILE: &str = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
const API: &str = "https://api.cloudflare.com/client/v4";
const PATIENCE: Duration = Duration::from_secs(10);
const MOST: usize = 1024 * 1024;

fn failed(why: impl Into<String>) -> Error {
    Error::new(Code::UNAVAILABLE, why.into())
}

/// The result in an answer, or what Cloudflare says is wrong.
fn opened(status: u16, body: &[u8]) -> Result<Value> {
    if status == 429 {
        return Err(failed("Cloudflare is limiting this token; try again in a few minutes."));
    }
    let strange = || failed(format!("Cloudflare gave an unexpected answer (status {status})."));
    let answer: Value = from_slice(body).map_err(|_| strange())?;
    if status < 400 && matches!(answer.get("success"), Some(Value::Bool(true))) {
        return answer.get("result").cloned().ok_or_else(strange);
    }
    let error = answer.get("errors").and_then(Value::as_array).and_then(<[Value]>::first);
    let words = error.and_then(|e| e.get("message")).and_then(Value::as_str).ok_or_else(strange)?;
    // It is shown, and no longer than it can be read.
    let words: String = words.chars().filter(|c| !c.is_control()).take(300).collect();
    Err(failed(format!("Cloudflare says: {words} (status {status}).")))
}

/// Where what publishing asks is.
#[derive(Debug)]
pub(super) struct ServicesAt {
    /// Cloudflare's API.
    pub cloudflare: String,
    /// Who says whether somebody is a person.
    pub turnstile: String,
    /// Who is asked about addresses, when it is none of those whom the
    /// operator chose.
    pub opinions: Option<String>,
    /// Who is asked for names, when it is not the usual.
    pub resolver: Option<SocketAddr>,
    /// How long a change there takes at most to be seen.
    pub patience: Duration,
}

impl Default for ServicesAt {
    fn default() -> Self {
        Self {
            cloudflare: API.into(),
            turnstile: TURNSTILE.into(),
            opinions: None,
            resolver: None,
            patience: Duration::from_secs(60),
        }
    }
}

impl ServicesAt {
    /// Who is asked for names that are new, which this host's own server may
    /// remember not to exist.
    pub fn names(&self) -> SocketAddr {
        self.resolver.unwrap_or_else(|| SocketAddr::from(([1, 1, 1, 1], 53)))
    }

    /// Whether the tests have their own.
    pub fn is_test(&self) -> bool {
        self.resolver.is_some()
    }

    /// How long to wait before asking again.
    pub fn pause(&self, usual: Duration) -> Duration {
        if self.is_test() { Duration::from_millis(5) } else { usual }
    }
}

/// Cloudflare, as the saved token may use it.
#[derive(Clone, Debug)]
pub(super) struct Cloudflare {
    api: String,
    token: String,
}

/// A zone.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Zone {
    /// What the API calls it.
    pub id: String,
    /// Its name.
    pub name: String,
    /// `full` or `partial`.
    pub kind: String,
    /// `active` once its nameservers are Cloudflare's.
    pub status: String,
}

/// A record of a zone.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Record {
    /// `A`, `AAAA`, `CNAME` or `TXT`.
    pub kind: String,
    /// Of which host.
    pub name: String,
    /// What it says.
    pub content: String,
    /// Whether visitors come through Cloudflare.
    pub is_proxied: bool,
}

/// A name the API gave something, as part of a path.
fn part(id: &str) -> Result<&str> {
    let is_id = !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    is_id.then_some(id).ok_or_else(|| failed("Cloudflare named something in a way that cannot be asked for."))
}

fn text(of: &Value, name: &str) -> String {
    of.get(name).and_then(Value::as_str).unwrap_or_default().to_owned()
}

fn is_true(of: &Value, name: &str) -> bool {
    matches!(of.get(name), Some(Value::Bool(true)))
}

fn object(fields: &[(&str, Value)]) -> Value {
    Value::Object(fields.iter().map(|(name, value)| ((*name).to_owned(), value.clone())).collect())
}

fn string(text: &str) -> Value {
    Value::String(text.to_owned())
}

impl Cloudflare {
    pub(super) fn new(api: &str, token: &str) -> Self {
        Self { api: api.to_owned(), token: token.to_owned() }
    }

    async fn ask(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value> {
        let url = format!("{}{path}", self.api);
        let bearer = format!("Bearer {}", self.token);
        let headers = [("accept", "application/json"), ("content-type", "application/json"), ("authorization", bearer.as_str())];
        let body = body.map(|body| to_vec(&body));
        let answer = ask(Ask { url: &url, headers: &headers, method, body, most: MOST, patience: PATIENCE }).await?;
        opened(answer.status, &answer.body)
    }

    /// The zone `host` is in, when the token can see it.
    pub async fn zone_of(&self, host: &str) -> Result<Option<Zone>> {
        for name in zones(host) {
            let found = self.ask(Method::Get, &format!("/zones?name={name}&per_page=5"), None).await?;
            let found = found.as_array().unwrap_or_default().iter().find(|z| text(z, "name").eq_ignore_ascii_case(name));
            if let Some(zone) = found {
                let (id, name) = (text(zone, "id"), text(zone, "name").to_ascii_lowercase());
                part(&id)?;
                return Ok(Some(Zone { id, name, kind: text(zone, "type"), status: text(zone, "status") }));
            }
        }
        Ok(None)
    }

    /// A setting of a zone.
    async fn setting(&self, zone: &str, name: &str) -> Result<String> {
        let path = format!("/zones/{}/settings/{name}", part(zone)?);
        self.ask(Method::Get, &path, None).await.map(|found| text(&found, "value"))
    }

    /// How it speaks to origins: `strict`, `full`, `flexible` or `off`.
    pub async fn ssl_mode(&self, zone: &str) -> Result<String> {
        self.setting(zone, "ssl").await
    }

    /// Whether it shows origins a certificate.
    pub async fn shows_certificate(&self, zone: &str) -> Result<bool> {
        self.setting(zone, "tls_client_auth").await.map(|value| value == "on")
    }

    /// Has it show origins a certificate, or not.
    pub async fn show_certificate(&self, zone: &str, on: bool) -> Result<()> {
        let path = format!("/zones/{}/settings/tls_client_auth", part(zone)?);
        let value = object(&[("value", string(if on { "on" } else { "off" }))]);
        self.ask(Method::Patch, &path, Some(value)).await.map(drop)
    }

    /// The records that say where `host` is.
    pub async fn records(&self, zone: &str, host: &str) -> Result<Vec<Record>> {
        let path = format!("/zones/{}/dns_records?name={host}&per_page=20", part(zone)?);
        let found = self.ask(Method::Get, &path, None).await?;
        let record = |r: &Value| Record {
            kind: text(r, "type"),
            name: text(r, "name"),
            content: text(r, "content"),
            is_proxied: is_true(r, "proxied"),
        };
        let records = found.as_array().unwrap_or_default().iter().map(record);
        Ok(records.filter(|r| matches!(r.kind.as_str(), "A" | "AAAA" | "CNAME")).collect())
    }

    /// Makes a record, and answers with its id.
    pub async fn add_record(&self, zone: &str, record: &Record) -> Result<String> {
        // 1 lets Cloudflare choose; a challenge is gone in a minute.
        let lasts = if record.kind == "TXT" { 60 } else { 1 };
        let body = object(&[
            ("type", string(&record.kind)),
            ("name", string(&record.name)),
            ("content", string(&record.content)),
            ("proxied", Value::Bool(record.is_proxied)),
            ("ttl", Value::Number(Number::Int(lasts))),
            ("comment", string("managed by gateon")),
        ]);
        let made = self.ask(Method::Post, &format!("/zones/{}/dns_records", part(zone)?), Some(body)).await?;
        part(&text(&made, "id")).map(str::to_owned)
    }

    /// Removes one.
    pub async fn remove_record(&self, zone: &str, id: &str) -> Result<()> {
        self.ask(Method::Delete, &format!("/zones/{}/dns_records/{}", part(zone)?, part(id)?), None).await.map(drop)
    }

    /// Has Cloudflare sign a certificate that it alone trusts. Answers with
    /// its id and the certificate.
    pub async fn sign(&self, request: &str, host: &str, is_rsa: bool) -> Result<(String, String)> {
        let body = object(&[
            ("csr", string(request)),
            ("hostnames", Value::Array(vec![string(host)])),
            ("request_type", string(if is_rsa { "origin-rsa" } else { "origin-ecc" })),
            // Not the 15 years it gives by itself: a key that leaks is of no
            // use within a year.
            ("requested_validity", Value::Number(Number::Int(365))),
        ]);
        let made = self.ask(Method::Post, "/certificates", Some(body)).await?;
        Ok((part(&text(&made, "id"))?.to_owned(), text(&made, "certificate")))
    }

    /// Revokes one it signed.
    pub async fn revoke(&self, id: &str) -> Result<()> {
        self.ask(Method::Delete, &format!("/certificates/{}", part(id)?), None).await.map(drop)
    }

    /// Gives a zone the certificate it shows origins, and answers with its
    /// id and whether it is shown already. Who shows it needs its key.
    pub async fn give(&self, zone: &str, certificate: &str, key: &str) -> Result<(String, bool)> {
        let body = object(&[("certificate", string(certificate)), ("private_key", string(key))]);
        let path = format!("/zones/{}/origin_tls_client_auth", part(zone)?);
        let made = self.ask(Method::Post, &path, Some(body)).await?;
        Ok((part(&text(&made, "id"))?.to_owned(), text(&made, "status") == "active"))
    }

    /// Whether a given certificate is shown by now.
    pub async fn is_shown(&self, zone: &str, id: &str) -> Result<bool> {
        let path = format!("/zones/{}/origin_tls_client_auth/{}", part(zone)?, part(id)?);
        self.ask(Method::Get, &path, None).await.map(|found| text(&found, "status") == "active")
    }

    /// Takes a given certificate back.
    pub async fn take_back(&self, zone: &str, id: &str) -> Result<()> {
        let path = format!("/zones/{}/origin_tls_client_auth/{}", part(zone)?, part(id)?);
        self.ask(Method::Delete, &path, None).await.map(drop)
    }
}

/// Whether Cloudflare takes this token.
async fn is_taken(api: &str, token: &str, account: &str) -> Result<()> {
    let path = match account {
        "" => "/user/tokens/verify".to_owned(),
        id if id.bytes().all(|b| b.is_ascii_alphanumeric()) => format!("/accounts/{id}/tokens/verify"),
        _ => return Err(invalid("The account id is 32 letters and digits, from the overview page of the account.")),
    };
    let told = Cloudflare::new(api, token).ask(Method::Get, &path, None).await?;
    match told.get("status").and_then(Value::as_str) {
        Some("active") => Ok(()),
        status => {
            let status: String = status.unwrap_or("not active").chars().filter(char::is_ascii_lowercase).take(40).collect();
            Err(failed(format!("Cloudflare says the token is {status}.")))
        }
    }
}

/// The networks in a list; what is none of any is a mistake in all of it.
fn networks(found: &Value, name: &str) -> Result<Vec<String>> {
    let list = found.get(name).and_then(Value::as_array).unwrap_or_default();
    let list: Option<Vec<_>> =
        list.iter().map(|n| n.as_str().filter(|n| Network::parse(n).is_some()).map(str::to_owned)).collect();
    list.filter(|list| !list.is_empty()).ok_or_else(|| failed("Cloudflare did not answer with its networks."))
}

async fn networks_at(api: &str) -> Result<GetCloudflareIPsResponse> {
    let (url, headers) = (format!("{api}/ips"), [("accept", "application/json")]);
    let asked = Ask { url: &url, headers: &headers, method: Method::Get, body: None, most: MOST, patience: PATIENCE };
    let answer = ask(asked).await?;
    let found = opened(answer.status, &answer.body)?;
    Ok(GetCloudflareIPsResponse { ipv4_cidrs: networks(&found, "ipv4_cidrs")?, ipv6_cidrs: networks(&found, "ipv6_cidrs")? })
}

impl Control {
    fn cloudflare_at(&self) -> String {
        self.services_at.lock().unwrap_or_else(PoisonError::into_inner).cloudflare.clone()
    }

    /// Cloudflare by the saved token, when there is one.
    pub(super) fn cloudflare(&self) -> Option<Cloudflare> {
        let token = self.config().cloudflare.as_ref().map(|c| c.api_token.trim().to_owned());
        token.filter(|token| !token.is_empty()).map(|token| Cloudflare::new(&self.cloudflare_at(), &token))
    }

    /// Whether Cloudflare takes the token that is saved. That it does not is
    /// an answer.
    pub async fn test_cloudflare(&self) -> TestCloudflareTokenResponse {
        let saved = self.config().cloudflare.clone().unwrap_or_default();
        let token = saved.api_token.trim();
        if token.is_empty() {
            let message = "No Cloudflare API token is saved.".into();
            return TestCloudflareTokenResponse { message, ..TestCloudflareTokenResponse::default() };
        }
        let (ok, message) = match is_taken(&self.cloudflare_at(), token, saved.account_id.trim()).await {
            Ok(()) => (true, "Cloudflare accepted the token.".into()),
            Err(e) => (false, e.message),
        };
        TestCloudflareTokenResponse { ok, configured: true, message }
    }

    /// The networks Cloudflare's servers connect from, as it publishes them.
    ///
    /// # Errors
    /// [`Code::UNAVAILABLE`](beerus::Code) when it does not say.
    pub async fn cloudflare_networks(&self) -> Result<GetCloudflareIPsResponse> {
        networks_at(&self.cloudflare_at()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usecase::probe_tests::{asked, page, server};

    #[test]
    fn a_token_is_what_cloudflare_says_it_is() -> Result<()> {
        let active = r#"{"success": true, "errors": [], "result": {"id": "1", "status": "active"}}"#;
        let refused = r#"{"success": false, "errors": [{"code": 1000, "message": "Invalid API Token"}], "result": null}"#;
        for (answer, account, path, words) in [
            (page("", active), "", "GET /user/tokens/verify HTTP/1.1", ""),
            (page("", active), "ab12", "GET /accounts/ab12/tokens/verify HTTP/1.1", ""),
            (page("", &active.replace("active", "expired")), "", "", "the token is expired"),
            (page("", refused), "", "", "Cloudflare says: Invalid API Token"),
            (page("", refused).replace("200 OK", "401 Unauthorized"), "", "", "(status 401)"),
            (page("", active).replace("200 OK", "429 Slow"), "", "", "limiting"),
            (page("", "<html>"), "", "", "unexpected answer (status 200)"),
        ] {
            let (addr, talk) = server(&[answer])?;
            let done = kinetio::block_on(is_taken(&format!("http://{addr}"), "t0k", account));
            assert_eq!(done.is_ok(), words.is_empty(), "{done:?}");
            assert!(done.err().is_none_or(|e| e.message.contains(words) && !e.message.contains("t0k")), "{words}");
            let asked = asked(&talk).concat();
            assert!(asked.starts_with(path) && asked.contains("authorization: Bearer t0k\r\n"), "{asked}");
        }
        assert!(kinetio::block_on(is_taken("http://127.0.0.1:9", "t", "../x")).is_err_and(|e| e.code == Code::INVALID));
        Ok(())
    }

    #[test]
    fn its_networks_are_networks() -> Result<()> {
        let of =
            |v4: &str| page("", &format!(r#"{{"success":true,"result":{{"ipv4_cidrs":{v4},"ipv6_cidrs":["2400:cb00::/32"]}}}}"#));
        let (addr, talk) = server(&[of(r#"["173.245.48.0/20"]"#), of(r#"["0.0.0.0/0x"]"#), of("[]")])?;
        let api = format!("http://{addr}");
        assert_eq!(kinetio::block_on(networks_at(&api))?.ipv4_cidrs, ["173.245.48.0/20"]);
        assert!(!asked(&talk).concat().contains("authorization"));
        for _ in 0..2 {
            assert!(kinetio::block_on(networks_at(&api)).is_err());
        }
        Ok(())
    }
}
