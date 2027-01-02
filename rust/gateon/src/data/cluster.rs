// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Asking the API of the Kubernetes cluster that the gateway runs in.

use std::path::{Path, PathBuf};
use std::time::Duration;

use beerus::{Code, Error, Result};
use kinetio_http::client::Client;
use kinetio_http::json::{Error as JsonError, FromJson, from_slice};
use kinetio_http::tls::ClientConfig;

use crate::config::ClusterEnv;
use crate::domain::cluster::Object;
use crate::domain::form;

/// How many objects are asked for at a time.
const PAGE: usize = 250;
/// The most of one kind that are followed.
const MOST: usize = 10_000;
/// The largest answer that is read. An object has less than two megabytes.
const ANSWER: usize = 64 * 1024 * 1024;
/// How long the API waits for changes before it answers.
const WAIT: u64 = 5;
/// How long it may take to answer.
const PATIENCE: Duration = Duration::from_secs(30);

/// The way to the cluster's API. It keeps its connections.
#[derive(Debug)]
pub struct Cluster {
    client: Client,
    url: String,
    namespace: Option<String>,
    token: PathBuf,
}

/// What an object was before, and what it is.
#[derive(Debug)]
pub enum Change<T> {
    /// It is there, and like this.
    Is(Box<T>),
    /// It is gone.
    Gone(Box<T>),
}

#[derive(FromJson)]
struct Head {
    metadata: Option<Version>,
}

#[derive(FromJson)]
struct Version {
    #[json(rename = "resourceVersion")]
    version: Option<String>,
    #[json(rename = "continue")]
    next: Option<String>,
}

#[derive(FromJson)]
struct Event {
    #[json(rename = "type")]
    kind: String,
    object: Head,
}

fn unread(e: &JsonError) -> Error {
    Error::new(Code::UNAVAILABLE, format!("the cluster's answer cannot be read: {e}"))
}

/// That what was asked for is too long ago to go on from there.
fn too_old() -> Error {
    Error::new(Code::CONFLICT, "the cluster does not know any more what has changed since")
}

impl Cluster {
    /// The one that the environment names.
    ///
    /// # Errors
    /// When its authority cannot be read: without it, nobody knows whom the
    /// token would be given to.
    pub async fn of(env: &ClusterEnv) -> Result<Self> {
        let client = Client::builder().timeout(PATIENCE).max_response_size(ANSWER);
        let client = if env.url.starts_with("https://") {
            let roots = read(&env.account.join("ca.crt")).await?;
            client.tls(ClientConfig::with_roots_pem(&roots).map_err(Error::internal)?)
        } else {
            client
        };
        let token = env.account.join("token");
        Ok(Self { client: client.build(), url: env.url.clone(), namespace: env.namespace.clone(), token })
    }

    async fn ask<T: Object>(&self, query: &str) -> Result<Vec<u8>> {
        // It is replaced from time to time.
        let token = read(&self.token).await?;
        let (group, kind) = T::PLACE;
        let within = self.namespace.as_ref().map(|name| format!("namespaces/{name}/")).unwrap_or_default();
        let url = format!("{}/apis/{group}/{within}{kind}?{query}", self.url);
        let request = self.client.get(&url).header("authorization", &format!("Bearer {}", token.trim()));
        let answer = request.header("accept", "application/json").header("user-agent", "Gateon").send().await;
        let answer = answer.map_err(|e| Error::new(Code::UNAVAILABLE, format!("the cluster cannot be asked: {e}")))?;
        match answer.status().as_u16() {
            200 => Ok(answer.into_body()),
            404 => Err(Error::new(Code::NOT_FOUND, "the cluster does not know this kind")),
            410 => Err(too_old()),
            403 => Err(Error::new(Code::FORBIDDEN, "the gateway's service account may not list and watch them")),
            status => Err(Error::new(Code::UNAVAILABLE, format!("the cluster answers with status {status}"))),
        }
    }

    /// All there are, and the version that they are of.
    ///
    /// # Errors
    /// [`Code::NOT_FOUND`] when the cluster has no such kind; when it does
    /// not answer, or has too many.
    pub async fn all<T: Object>(&self) -> Result<(Vec<T>, String)> {
        let (mut all, mut next) = (Vec::new(), String::new());
        loop {
            let text = self.ask::<T>(&format!("limit={PAGE}&continue={}", form::encoded(&next))).await?;
            let head: Head = from_slice(&text).map_err(|e| unread(&e))?;
            all.extend(T::all(&text).map_err(|e| unread(&e))?);
            if all.len() > MOST {
                return Err(Error::new(Code::UNAVAILABLE, format!("the cluster has more than {MOST} of them")));
            }
            let Version { version, next: more } = head.metadata.unwrap_or(Version { version: None, next: None });
            match more.filter(|more| !more.is_empty()) {
                Some(more) => next = more,
                None => return Ok((all, version.unwrap_or_default())),
            }
        }
    }

    /// What has changed since `version`, and the version after that. The
    /// cluster waits some seconds for something to tell.
    ///
    /// # Errors
    /// [`Code::CONFLICT`] when the cluster has forgotten; when it does not
    /// answer.
    pub async fn since<T: Object>(&self, version: &str) -> Result<(Vec<Change<T>>, String)> {
        let version_is = form::encoded(version);
        let query = format!("watch=true&allowWatchBookmarks=true&timeoutSeconds={WAIT}&resourceVersion={version_is}");
        let text = self.ask::<T>(&query).await?;
        let (mut all, mut version) = (Vec::new(), version.to_owned());
        for line in text.split(|byte| *byte == b'\n').filter(|line| !line.trim_ascii().is_empty()) {
            let event: Event = from_slice(line).map_err(|e| unread(&e))?;
            let object = || T::one(line).map(Box::new).map_err(|e| unread(&e));
            match event.kind.as_str() {
                "ADDED" | "MODIFIED" => all.push(Change::Is(object()?)),
                "DELETED" => all.push(Change::Gone(object()?)),
                "BOOKMARK" => {}
                // What came before it is in the list that is asked for next.
                _ => return Err(too_old()),
            }
            if let Some(newer) = event.object.metadata.and_then(|head| head.version) {
                version = newer;
            }
        }
        Ok((all, version))
    }
}

async fn read(file: &Path) -> Result<String> {
    let path = file.to_owned();
    let text = kinetio::spawn_blocking(move || std::fs::read_to_string(path)).await;
    text.map_err(|e| Error::new(Code::UNAVAILABLE, format!("{} of the service account cannot be read: {e}", file.display())))
}
