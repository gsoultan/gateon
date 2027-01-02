// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The gateway's log as it is written, over a WebSocket. That a page of
//! another site asked for it is seen by the gate.

use std::time::{Duration, Instant};

use beerus::Ctx;
use kinetio::time::timeout;
use kinetio_http::Request;
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::ws::{self, Message};

use super::answer;
use super::api::{Api, may};
use super::caller::{self, Caller};
use super::watch::{STILL, whole};
use crate::domain::role::{Action, Resource};

const RIGHT: (Action, Resource) = (Action::Read, Resource::Diagnostics);
/// How often new lines are looked for.
const TICK: Duration = Duration::from_millis(250);
/// How long sending a line may take: somebody who reads none is gone.
const WRITE: Duration = Duration::from_secs(10);
/// How long a client may be silent though it is pinged every [`STILL`].
const SILENT: Duration = Duration::from_secs(4 * STILL.as_secs());
/// The largest message of a client, of which none is expected.
const MOST: usize = 512;

/// What the protocol calls an end by a rule of the server's.
const POLICY_VIOLATION: u16 = 1008;

/// Binds it.
pub fn bind(api: &mut Api) {
    let control = api.control.clone();
    let longest = control.env().traffic.longest_stream;
    api.rest.handle_stream(
        "GET /v1/logs",
        async move |ctx: Ctx, req: &Request<'_>, body: BodyReader, response: ResponseWriter| {
            if let Err(e) = Caller::in_ctx(&ctx).and_then(|c| may(&control, c.signed_in()?, RIGHT.0, RIGHT.1)) {
                return whole(response, answer::refusal(&ctx, &e, answer::status(&e))).await;
            }
            let token = caller::token(req).unwrap_or_default().to_owned();
            let Some(mut socket) = ws::accept(req, body, response) else { return };
            socket.set_max_message(MOST);
            let socket = socket.into_shared();
            let (began, mut asked) = (Instant::now(), Instant::now());
            let mut seen = control.log_begins();
            let why = loop {
                for line in control.log_since(&mut seen) {
                    if !matches!(timeout(WRITE, socket.send(&Message::Text((*line).to_owned()))).await, Ok(Ok(()))) {
                        return;
                    }
                }
                if asked.elapsed() >= STILL {
                    asked = Instant::now();
                    let session = control.authenticate(&token).await;
                    if session.and_then(|s| may(&control, &s, RIGHT.0, RIGHT.1)).is_err() {
                        break "you may not see the log any more";
                    }
                    let is_there = socket.last_heard().elapsed() < SILENT;
                    if !is_there || !matches!(timeout(WRITE, socket.ping(b"")).await, Ok(Ok(()))) {
                        return;
                    }
                }
                if longest.is_some_and(|longest| began.elapsed() >= longest) {
                    break "it has been open for as long as it may";
                }
                if ctx.err().is_some() {
                    break "the gateway stops";
                }
                // What they say does not matter, that they are there does.
                let until = Instant::now() + TICK;
                while let Ok(heard) = timeout(until.saturating_duration_since(Instant::now()), socket.recv()).await {
                    if !matches!(heard, Ok(Some(_))) {
                        return;
                    }
                }
            };
            socket.close(POLICY_VIOLATION, why).await;
        },
    );
}

#[cfg(test)]
mod tests {
    use beerus::{Error, Result};
    use kinetio_http::HeaderList;
    use kinetio_http::client::{WebSocketClient, WsConnectError};

    use super::*;
    use crate::scratch;
    use crate::transport::tests::{ask, gated, move_in, set_up};

    const LONG: Duration = Duration::from_secs(10);

    async fn open(addr: std::net::SocketAddr, caller: &str, origin: &str) -> Result<WebSocketClient, WsConnectError> {
        let mut headers = HeaderList::new();
        let _ = headers.insert("authorization", caller.to_owned());
        let _ = headers.insert("origin", origin.to_owned());
        WebSocketClient::connect(&format!("http://{addr}/v1/logs"), None, &headers, LONG).await
    }

    /// The code the gateway ends it with, and whether a line came before.
    async fn watch(socket: &WebSocketClient) -> Result<(Option<u16>, bool)> {
        let mut is_told = false;
        loop {
            match timeout(LONG, socket.recv()).await {
                Ok(Ok(Some(line))) => is_told |= format!("{line:?}").contains("this gateway is tried out"),
                Ok(_) => return Ok((socket.close_reason().and_then(|(code, _)| code), is_told)),
                Err(_) => return Err(Error::internal_msg("it goes on")),
            }
        }
    }

    #[test]
    fn who_watches_the_log_sees_it_until_they_are_signed_out() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let caller = set_up(&dir)?;
        gated(move_in(&dir), |addr| {
            let credentials = [("authorization", caller.as_str())];
            assert_eq!(ask(addr, "GET /v1/logs", &[], "")?.0, 401);
            assert_eq!(ask(addr, "GET /v1/logs", &credentials, "")?.0, 426);
            kinetio::block_on(async {
                let of = |refused: Result<WebSocketClient, WsConnectError>| refused.err().map(|e| format!("{e:?}"));
                let foreign = of(open(addr, &caller, "http://evil.example").await).unwrap_or_default();
                assert!(foreign.contains("403"), "{foreign}");
                let socket = open(addr, &caller, &format!("http://{addr}")).await.map_err(Error::internal)?;
                let json = ("content-type", "application/json");
                assert_eq!(ask(addr, "POST /v1/logout", &[json, credentials[0]], "{}")?.0, 200);
                assert_eq!(watch(&socket).await?, (Some(POLICY_VIOLATION), true));
                Ok(())
            })
        })
    }

    #[test]
    fn nobody_watches_longer_than_they_may() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let caller = set_up(&dir)?;
        let home = move_in(&dir);
        gated(
            |env| {
                home(env);
                env.traffic.longest_stream = Some(Duration::from_millis(300));
            },
            |addr| {
                kinetio::block_on(async {
                    let socket = open(addr, &caller, "").await.map_err(Error::internal)?;
                    assert_eq!(watch(&socket).await?, (Some(POLICY_VIOLATION), true));
                    Ok(())
                })
            },
        )
    }
}
