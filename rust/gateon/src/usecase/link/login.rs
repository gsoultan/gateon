// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Browsers that sign in at an OpenID provider.

use aws_lc_rs::digest::{SHA256, digest};
use beerus::Result;
use beerus::httpx::percent_decode;
use data_encoding::{BASE64, BASE64URL_NOPAD, HEXLOWER};
use kinetio_http::Method;
use kinetio_http::json::{Value, from_slice};

use super::caller::reveal;
use super::issuer::Published;
use crate::data::remote::{Ask, ask};
use crate::domain::claims::Claims;
use crate::domain::form::{encoded, form};
use crate::domain::policy;
use crate::domain::secret::{is_same, random};

/// The largest answer of a provider, which has a few tokens in it.
const MOST: usize = 256 * 1024;
const PATIENCE: std::time::Duration = std::time::Duration::from_secs(10);

/// A route's sign-in.
#[derive(Debug)]
pub struct Login {
    published: Published,
    client: String,
    secret: Option<Hidden>,
    back: String,
    /// The path browsers come back to.
    pub back_path: String,
    scopes: String,
    /// What its cookies are called: of a sign-in that goes on, of where that
    /// began, and of who has signed in. Those of two routes of one host are
    /// not each other's.
    pub cookies: [String; 3],
}

struct Hidden(String);

impl std::fmt::Debug for Hidden {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hidden(..)")
    }
}

/// What is made of the one secret of a sign-in. None of them says anything
/// of another or of the secret, which only the browser that began it has.
fn of(seed: &str, what: &str) -> String {
    BASE64URL_NOPAD.encode(digest(&SHA256, format!("{what}:{seed}").as_bytes()).as_ref())
}

impl Login {
    /// The sign-in of a route.
    ///
    /// # Errors
    /// When its secret is not to be had.
    pub fn new(how: &policy::Login, route: &str, management: u16) -> Result<Option<Self>> {
        let Some(published) = Published::provider(&how.issuer, &how.client_id, management) else { return Ok(None) };
        let hash = digest(&SHA256, route.as_bytes());
        let key = HEXLOWER.encode(hash.as_ref().get(..6).unwrap_or_default());
        let base = &how.back.target.base;
        Ok(Some(Self {
            published,
            client: how.client_id.clone(),
            secret: how.secret.as_ref().map(reveal).transpose()?.map(Hidden),
            back: how.back.text.clone(),
            back_path: if base.is_empty() { "/".into() } else { percent_decode(base, false).map_or(base.clone(), Into::into) },
            scopes: how.scopes.join(" "),
            cookies: ["state", "origin", "session"].map(|of| format!("gateon_{of}_{key}")),
        }))
    }

    /// Whether the provider can be reached.
    ///
    /// # Errors
    /// Why it cannot, for the operator.
    pub async fn is_ready(&self) -> Result<(), String> {
        self.published.known(false).await.map(drop)
    }

    /// Who a session is of.
    pub async fn session(&self, token: &str) -> Option<Claims> {
        self.published.read(token).await.ok()
    }

    /// Where a browser is sent to sign in, and the secret it keeps until it
    /// comes back.
    ///
    /// # Errors
    /// Why it cannot, for the operator.
    pub async fn begin(&self) -> Result<(String, String), String> {
        let known = self.published.known(false).await?;
        let (at, _) = known.login.as_ref().ok_or("the provider does not say where browsers sign in")?;
        let seed = BASE64URL_NOPAD.encode(&random::<32>().map_err(|e| e.message.to_string())?);
        let challenge = BASE64URL_NOPAD.encode(digest(&SHA256, of(&seed, "verifier").as_bytes()).as_ref());
        let asked = form(&[
            ("response_type", "code"),
            ("client_id", &self.client),
            ("redirect_uri", &self.back),
            ("scope", &self.scopes),
            ("state", &of(&seed, "state")),
            ("nonce", &of(&seed, "nonce")),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        let mark = if at.contains('?') { '&' } else { '?' };
        Ok((format!("{at}{mark}{asked}"), seed))
    }

    /// Whether a browser that comes back with `state` is the one that left
    /// with this secret.
    pub fn is_back(&self, seed: &str, state: &str) -> bool {
        !seed.is_empty() && is_same(&of(seed, "state"), state)
    }

    /// Exchanges what the browser brought for a token that says who signed
    /// in, and for how many seconds.
    ///
    /// # Errors
    /// Why there is none, for the operator.
    pub async fn finish(&self, seed: &str, code: &str) -> Result<(String, i64), String> {
        let known = self.published.known(false).await?;
        let (_, at) = known.login.as_ref().ok_or("the provider does not say where codes are exchanged")?;
        let verifier = of(seed, "verifier");
        let mut pairs = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &self.back),
            ("code_verifier", &verifier),
        ];
        let mut headers = vec![("content-type", "application/x-www-form-urlencoded"), ("accept", "application/json")];
        let basic;
        match &self.secret {
            Some(Hidden(secret)) if !known.is_by_form => {
                let both = format!("{}:{}", encoded(&self.client), encoded(secret));
                basic = format!("Basic {}", BASE64.encode(both.as_bytes()));
                headers.push(("authorization", &basic));
            }
            Some(Hidden(secret)) => pairs.extend([("client_id", self.client.as_str()), ("client_secret", secret)]),
            None => pairs.push(("client_id", &self.client)),
        }
        let body = Some(form(&pairs).into_bytes());
        let question = Ask { url: at, headers: &headers, method: Method::Post, body, most: MOST, patience: PATIENCE };
        let answer = ask(question).await.map_err(|e| e.message.to_string())?;
        if answer.status != 200 {
            return Err(format!("the provider took no code: it answered with status {}", answer.status));
        }
        let answer: Value = from_slice(&answer.body).map_err(|_| "the provider's answer is no JSON")?;
        let token = answer.get("id_token").and_then(Value::as_str).ok_or("the provider's answer has no id_token")?;
        let claims = self.published.read(token).await.map_err(|(why, more)| more.unwrap_or(why))?;
        if !claims.text("nonce").is_some_and(|nonce| is_same(nonce, &of(seed, "nonce"))) {
            return Err("the provider's token is of another sign-in".into());
        }
        let end = claims.get("exp").and_then(Value::as_number).and_then(|end| end.as_i64());
        Ok((token.to_owned(), end.unwrap_or_default()))
    }
}
