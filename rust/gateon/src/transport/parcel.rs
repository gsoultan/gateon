// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Taking an archived hour of traces away: as it is, or its lines. It may be
//! larger than memory, and is never in it whole.

use std::sync::Arc;
use std::time::Duration;

use beerus::Ctx;
use kinetio::time::timeout;
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{HeaderList, Request, StatusCode};

use super::answer;
use super::api::{Api, may};
use super::caller::Caller;
use super::watch::whole;
use crate::data::traces::Parcel;
use crate::domain::role::{Action, Resource};
use crate::usecase::Control;

/// How much is sent at once.
const PART: usize = 256 * 1024;
/// How long a client may take for that.
const PATIENCE: Duration = Duration::from_secs(30);
/// Binds it.
pub fn bind(api: &mut Api) {
    let control = api.control.clone();
    api.rest.handle_stream(
        "GET /v1/traces/archives/{name}",
        async move |ctx: Ctx, req: &Request<'_>, _: BodyReader, response: ResponseWriter| {
            let name = req.path().rsplit('/').next().unwrap_or_default().to_owned();
            let opened = async {
                may(&control, Caller::in_ctx(&ctx)?.signed_in()?, Action::Read, Resource::Diagnostics)?;
                let wanted = name.clone();
                control.run(move |c| c.trace_archive(&wanted)).await
            };
            let (parcel, _place) = match opened.await {
                Ok(opened) => opened,
                Err(e) => return whole(response, answer::refusal(&ctx, &e, answer::status(&e))).await,
            };
            let is_plain = req.query().is_some_and(|query| query.split('&').any(|pair| pair == "format=ndjson"));
            send(&control, Arc::new(parcel), &name, is_plain, response).await;
        },
    );
}

async fn send(control: &Arc<Control>, parcel: Arc<Parcel>, name: &str, is_plain: bool, mut response: ResponseWriter) {
    let name = if is_plain { name.trim_end_matches(".zst") } else { name };
    let mut headers = HeaderList::new();
    for (key, value) in [
        ("Content-Type", if is_plain { "application/x-ndjson" } else { "application/zstd" }.to_owned()),
        ("Content-Disposition", format!("attachment; filename=\"{name}\"")),
        ("X-Content-Type-Options", "nosniff".to_owned()),
        ("Cache-Control", "no-store".to_owned()),
    ] {
        // It is made of what a header can hold.
        let _ = headers.insert(key, value);
    }
    if is_plain {
        response.send_head(StatusCode::OK, headers);
    } else {
        response.send_sized_head(StatusCode::OK, headers, parcel.size);
    }
    let (mut n, mut at) = (0, 0);
    loop {
        let from = parcel.clone();
        let part = control
            .run(move |_| Ok(if is_plain { from.lines(n)? } else { Some(from.bytes(at, PART)?).filter(|b| !b.is_empty()) }));
        match part.await {
            Ok(Some(part)) => {
                (n, at) = (n + 1, at + part.len() as u64);
                if !matches!(timeout(PATIENCE, response.write(&part)).await, Ok(Ok(()))) {
                    return response.abort();
                }
            }
            Ok(None) => return response.finish(None),
            // That it is not all is told by its ending too early.
            Err(_) => return response.abort(),
        }
    }
}
