// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Asking a service that the gateway or its administrator chose.
//!
//! It goes through the proxy the environment names. What comes of it says
//! nothing of the URL, which can have a secret in it.

use std::time::Duration;

use beerus::{Code, Error, Result};
use kinetio_http::client::{Client, ClientError, Proxies};
use kinetio_http::tls::ClientConfig;
use kinetio_http::{HeaderList, Method};

/// How long a server has to take a connection.
const CONNECTING: Duration = Duration::from_secs(10);
const MOST_REDIRECTS: usize = 3;

/// A question.
#[derive(Clone, Debug)]
pub struct Ask<'a> {
    /// To where.
    pub url: &'a str,
    /// What goes with it.
    pub headers: &'a [(&'a str, &'a str)],
    /// What is done there.
    pub method: Method,
    /// What is sent.
    pub body: Option<Vec<u8>>,
    /// The largest answer that is taken.
    pub most: usize,
    /// How long all of it may take.
    pub patience: Duration,
}

/// An answer.
#[derive(Debug)]
pub struct Answer {
    /// Its status.
    pub status: u16,
    /// Its body.
    pub body: Vec<u8>,
    headers: HeaderList,
}

impl Answer {
    /// What it says under this name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)
    }
}

fn failed(why: &str) -> Error {
    Error::new(Code::UNAVAILABLE, why)
}

fn explained(e: &ClientError) -> Error {
    failed(&e.to_string())
}

/// Somebody who asks one service again and again, and keeps the connection.
#[derive(Debug)]
pub struct Asker(Client);

impl Asker {
    /// One who takes an answer of `most` bytes, and waits for so long.
    ///
    /// # Errors
    /// When the system's authorities or the proxy cannot be used.
    pub async fn new(most: usize, patience: Duration) -> Result<Self> {
        client(most, patience).await.map(Self)
    }

    /// As [`ask`].
    ///
    /// # Errors
    /// As [`ask`].
    pub async fn ask(&self, ask: &Ask<'_>) -> Result<Answer> {
        send(&self.0, ask).await
    }
}

async fn client(most: usize, patience: Duration) -> Result<Client> {
    let trusted = kinetio::spawn_blocking(ClientConfig::system).await.map_err(Error::internal)?;
    let client = Client::builder().timeout(patience).connect_timeout(CONNECTING.min(patience)).max_response_size(most);
    let proxies = Proxies::from_env().map_err(|why| failed(&format!("the proxy the environment names cannot be used: {why}")))?;
    Ok(client.tls(trusted).proxies(proxies).build())
}

async fn send(client: &Client, ask: &Ask<'_>) -> Result<Answer> {
    let request = client.request(ask.method, ask.url).header("user-agent", "Gateon");
    let request = ask.headers.iter().fold(request, |request, (name, value)| request.header(name, value));
    let answer = request.body(ask.body.clone().unwrap_or_default()).send().await.map_err(|e| explained(&e))?;
    let (status, headers) = (answer.status().as_u16(), answer.headers().clone());
    Ok(Answer { status, headers, body: answer.into_body() })
}

/// Asks. A redirect is an answer: the headers are for this server alone.
///
/// # Errors
/// [`Code::UNAVAILABLE`] with why there is no answer.
pub async fn ask(ask: Ask<'_>) -> Result<Answer> {
    send(&client(ask.most, ask.patience).await?, &ask).await
}

/// Fetches a public file, from where the server says it is.
///
/// # Errors
/// As [`ask`], and when the server has no such file.
pub async fn fetch(url: &str, most: usize, patience: Duration) -> Result<Vec<u8>> {
    let client = client(most, patience).await?;
    let mut url = url.to_owned();
    for _ in 0..=MOST_REDIRECTS {
        let answer = send(&client, &Ask { url: &url, headers: &[], method: Method::Get, body: None, most, patience }).await?;
        match (answer.status, answer.header("location").map(str::to_owned)) {
            (200, _) => return Ok(answer.body),
            (301 | 302 | 303 | 307 | 308, Some(next)) => {
                // Nobody on the way may say what the file is.
                if !next.starts_with("https://") {
                    return Err(failed("the server redirects to where there is no TLS"));
                }
                url = next;
            }
            (404, _) => return Err(Error::new(Code::NOT_FOUND, "the server has no such file")),
            (status, _) => return Err(failed(&format!("the server answered with status {status}"))),
        }
    }
    Err(failed("the server redirects too often"))
}
