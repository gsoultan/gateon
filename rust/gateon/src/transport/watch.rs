// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Answers that stay open and go on telling, as server-sent events.

use std::sync::Arc;
use std::time::{Duration, Instant};

use beerus::Ctx;
use kinetio_http::Request;
use kinetio_http::sse::{Event, Sse};
use kinetio_http::stream::{BodyReader, ResponseWriter};

use super::answer;
use super::api::{Api, may};
use super::caller::{self, Caller};
use crate::domain::role::{Action, Resource};
use crate::usecase::Control;

/// How often it is asked whether whoever watches still may, and whether they
/// are still there.
pub const STILL: Duration = if cfg!(test) { Duration::from_secs(1) } else { Duration::from_secs(15) };

/// Binds `path`, open to those whose role allows `right`. Every `tick`,
/// `next` says what is new since it was asked last, where it may block;
/// `begin` is where it begins.
pub fn bind<S: Send + 'static>(
    api: &mut Api,
    path: &'static str,
    (action, resource): (Action, Resource),
    tick: Duration,
    begin: impl Fn(&Control) -> S + 'static,
    next: impl Fn(&Control, &mut S) -> Vec<String> + Send + Sync + 'static,
) {
    let (control, next) = (api.control.clone(), Arc::new(next));
    let longest = control.env().traffic.longest_stream;
    api.rest.handle_stream(path, async move |ctx: Ctx, req: &Request<'_>, _: BodyReader, response: ResponseWriter| {
        let allowed = Caller::in_ctx(&ctx).and_then(|c| may(&control, c.signed_in()?, action, resource));
        if let Err(e) = allowed {
            return whole(response, answer::refusal(&ctx, &e, answer::status(&e))).await;
        }
        let token = caller::token(req).unwrap_or_default();
        let mut seen = begin(&control);
        let mut events = Sse::start(response);
        // The head goes out with the first bytes of the body.
        if events.comment("open").await.is_err() {
            return;
        }
        let (began, mut quiet) = (Instant::now(), Duration::ZERO);
        // A browser asks again by itself when it ends.
        while longest.is_none_or(|longest| began.elapsed() < longest) {
            if ctx.sleep(tick).await.is_err() {
                return;
            }
            let next = next.clone();
            let told = control.run(move |control| {
                let events = next(control, &mut seen);
                Ok((events, seen))
            });
            let Ok((events_of_now, seen_now)) = told.await else { return };
            seen = seen_now;
            for event in events_of_now {
                if events.send(&Event::data(&event)).await.is_err() {
                    return;
                }
            }
            quiet += tick;
            if quiet < STILL {
                continue;
            }
            quiet = Duration::ZERO;
            // Somebody who was signed out sees no more.
            let session = control.authenticate(token).await;
            let is_allowed = session.and_then(|s| may(&control, &s, action, resource)).is_ok();
            if !is_allowed || events.comment("still here").await.is_err() {
                return;
            }
        }
    });
}

/// Sends an answer that is whole already.
pub async fn whole(mut response: ResponseWriter, refusal: kinetio_http::Response) {
    let (status, headers, body) = refusal.into_parts();
    response.send_sized_head(status, headers, body.len() as u64);
    if response.write(body.as_bytes()).await.is_ok() {
        response.finish(None);
    }
}
