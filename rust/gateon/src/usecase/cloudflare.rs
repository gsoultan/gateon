// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What Cloudflare's API is asked.

use std::time::Duration;

use beerus::{Code, Error, Result};
use gateon_proto::v1::{GetCloudflareIPsResponse, TestCloudflareTokenResponse};
use kinetio_http::json::{Value, from_slice};

use super::control::Control;
use crate::data::remote::{Ask, ask};
use crate::domain::fail::invalid;
use crate::domain::network::Network;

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

async fn get(api: &str, path: &str, token: &str) -> Result<Value> {
    let bearer = format!("Bearer {token}");
    let headers = [("accept", "application/json"), ("authorization", bearer.as_str())];
    let headers = if token.is_empty() { headers.get(..1).unwrap_or_default() } else { &headers };
    let url = format!("{api}{path}");
    let answer = ask(Ask { url: &url, headers, body: None, most: MOST, patience: PATIENCE }).await?;
    opened(answer.status, &answer.body)
}

/// Whether Cloudflare takes this token.
async fn is_taken(api: &str, token: &str, account: &str) -> Result<()> {
    let path = match account {
        "" => "/user/tokens/verify".to_owned(),
        id if id.bytes().all(|b| b.is_ascii_alphanumeric()) => format!("/accounts/{id}/tokens/verify"),
        _ => return Err(invalid("The account id is 32 letters and digits, from the overview page of the account.")),
    };
    let told = get(api, &path, token).await?;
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
    let found = get(api, "/ips", "").await?;
    Ok(GetCloudflareIPsResponse { ipv4_cidrs: networks(&found, "ipv4_cidrs")?, ipv6_cidrs: networks(&found, "ipv6_cidrs")? })
}

impl Control {
    /// Whether Cloudflare takes the token that is saved. That it does not is
    /// an answer.
    pub async fn test_cloudflare(&self) -> TestCloudflareTokenResponse {
        let saved = self.config().cloudflare.clone().unwrap_or_default();
        let token = saved.api_token.trim();
        if token.is_empty() {
            let message = "No Cloudflare API token is saved.".into();
            return TestCloudflareTokenResponse { message, ..TestCloudflareTokenResponse::default() };
        }
        let (ok, message) = match is_taken(API, token, saved.account_id.trim()).await {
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
        networks_at(API).await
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
