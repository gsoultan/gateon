// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Asking a Wardeon hub: the Connect protocol, one message each way.

use std::time::Duration;

use gateon_proto::wardeon::{Event, PushRequest, PushResponse, TakeActionsRequest, TakeActionsResponse};
use kinetio_http::Method;
use kinetio_http::protobuf::Message;

use super::remote::{Ask, Asker};
use crate::domain::hub::{Hub, Trouble};

/// The longest answer that is read.
const ANSWER: usize = 64 * 1024;
/// How long it has to take events.
const SENDING: Duration = Duration::from_secs(15);
/// How long it may keep a question for blocks: it answers after five minutes
/// at the latest.
pub const ASKING: Duration = Duration::from_secs(330);
/// What it is sent, and sends.
const MEDIA: &str = "application/proto";

/// The way to a hub. It keeps the connection.
#[derive(Debug)]
pub struct Line {
    hub: Hub,
    asker: Asker,
}

/// An event as it is sent. Those of one call are put behind each other.
pub fn sealed(event: Event) -> Box<[u8]> {
    PushRequest { events: vec![event], ..PushRequest::default() }.encode_to_vec().into()
}

impl Line {
    /// One to `hub`.
    ///
    /// # Errors
    /// When the system's authorities or the proxy cannot be used.
    pub async fn to(hub: Hub) -> beerus::Result<Self> {
        Ok(Self { hub, asker: Asker::new(ANSWER, ASKING + SENDING).await? })
    }

    /// Whose it is.
    pub fn hub(&self) -> &Hub {
        &self.hub
    }

    async fn call<A: Message>(&self, what: &str, body: Vec<u8>, patience: Duration) -> Result<A, Trouble> {
        let bearer = format!("Bearer {}", self.hub.token);
        let mut headers = vec![("content-type", MEDIA), ("connect-protocol-version", "1")];
        if !self.hub.token.is_empty() {
            headers.push(("authorization", &bearer));
        }
        let url = format!("{}/wardeon.v1.{what}", self.hub.url);
        let ask = Ask { url: &url, headers: &headers, method: Method::Post, body: Some(body), most: ANSWER, patience };
        // Its own limit is later, so that it is known which of the two it was.
        let answer = kinetio::time::timeout(patience, self.asker.ask(&ask)).await.map_err(|_| Trouble::Late)?;
        let answer = answer.map_err(|_| Trouble::Away)?;
        let is_message = answer.header("content-type").is_some_and(|media| media.starts_with(MEDIA));
        if answer.status != 200 || !is_message {
            return Err(Trouble::of(answer.status, &answer.body));
        }
        A::decode(&answer.body).map_err(|_| Trouble::NoHub)
    }

    /// Sends events that are [`sealed`], one behind the other.
    ///
    /// # Errors
    /// When they were not taken.
    pub async fn send(&self, events: &[u8]) -> Result<(), Trouble> {
        let mut body = PushRequest { sender: self.hub.sender.clone(), ..PushRequest::default() }.encode_to_vec();
        body.extend_from_slice(events);
        self.call::<PushResponse>("IngestService/Push", body, SENDING).await.map(drop)
    }

    /// Asks what it wants done, and waits until it wants something.
    ///
    /// # Errors
    /// When it does not say.
    pub async fn ask(&self, mut told: TakeActionsRequest) -> Result<TakeActionsResponse, Trouble> {
        told.sender.clone_from(&self.hub.sender);
        self.call("ResponseService/TakeActions", told.encode_to_vec(), ASKING).await
    }
}
