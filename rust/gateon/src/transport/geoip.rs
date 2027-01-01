// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The databases that say where an address is.

use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use beerus::{Code, Ctx, Error, Result};
use kinetio_http::Request;
use kinetio_http::json::{ToJson, to_vec};
use kinetio_http::stream::{BodyReader, ResponseWriter};

use super::api::{Access, Api, At, may, nothing};
use super::caller::Caller;
use super::form::Incoming;
use super::{answer, watch};
use crate::domain::fail;
use crate::domain::role::{Action, Resource};
use crate::usecase::{Control, GEOIP, Note};

/// The largest database: the one of cities has 70 MB.
const MOST: u64 = 128 * 1024 * 1024;
/// How much is written at once.
const CHUNK: usize = 1024 * 1024;
/// How long there may be nothing of it.
const PATIENCE: Duration = Duration::from_secs(30);

#[derive(ToJson)]
struct Fence {
    state: &'static str,
    reason: String,
}

#[derive(ToJson)]
struct Status {
    exists: bool,
    path: String,
    info: String,
    geofence: Fence,
}

#[derive(ToJson)]
struct Stored {
    path: String,
}

/// Binds them.
pub fn bind(api: &mut Api) {
    api.op("GetGeoIPStatus", Access::Role(Action::Read, Resource::Middlewares)).rest("GET /v1/geoip/status", nothing).run_json(
        async |at: At, (): ()| {
            let (found, fence) = at.run(|c| Ok(c.geoip_status())).await?;
            let (path, info) = found.map_or_else(
                || (String::new(), "There is no database".to_owned()),
                |(path, d)| (path.display().to_string(), if d.description.is_empty() { d.kind } else { d.description }),
            );
            let geofence = Fence { state: fence.state, reason: fence.reason };
            Ok(to_vec(&Status { exists: !path.is_empty(), path, info, geofence }))
        },
    );
    let control = api.control.clone();
    api.rest.handle_stream(
        "POST /v1/geoip/upload",
        async move |ctx: Ctx, req: &Request<'_>, body: BodyReader, response: ResponseWriter| {
            let answer = match upload(&ctx, req, body, &control).await {
                Ok(path) => answer::json(200, to_vec(&Stored { path })),
                Err(e) => answer::refusal(&ctx, &e, answer::status(&e)),
            };
            watch::whole(response, answer).await;
        },
    );
}

/// Where an upload is while it arrives. However it ends, it is not left
/// there, and the next one may begin.
struct Arriving {
    control: Arc<Control>,
    path: PathBuf,
}

impl Arriving {
    fn begin(control: &Arc<Control>) -> Result<Self> {
        if control.receiving.swap(true, Ordering::AcqRel) {
            return Err(Error::new(*fail::BUSY, "another database is being uploaded; try again when it is done"));
        }
        let path = control.env().data_dir.join(GEOIP).join(".upload.partial");
        Ok(Self { control: control.clone(), path })
    }
}

impl Drop for Arriving {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        self.control.receiving.store(false, Ordering::Release);
    }
}

async fn upload(ctx: &Ctx, req: &Request<'_>, mut body: BodyReader, control: &Arc<Control>) -> Result<String> {
    let session = Caller::in_ctx(ctx)?.signed_in()?;
    may(control, session, Action::Write, Resource::Middlewares)?;
    let note = Note {
        who: session.username.clone(),
        ip: Caller::in_ctx(ctx)?.ip,
        action: "upload",
        resource: "geoip",
        details: String::new(),
    };
    let mut form = Incoming::new(req.header("content-type"), "file")?;
    let arriving = Arriving::begin(control)?;
    let path = arriving.path.clone();
    let mut file = control
        .run(move |_| {
            path.parent().map_or(Ok(()), std::fs::create_dir_all)?;
            Ok(File::create(path)?)
        })
        .await?;
    let (mut part, mut content, mut length) = (Vec::new(), Vec::new(), 0);
    loop {
        part.clear();
        let more = kinetio::time::timeout(PATIENCE, body.read(&mut part)).await;
        let more = more.map_err(|_| Error::new(Code::TIMEOUT, "the upload did not arrive in time"))?;
        let more = more.map_err(|_| Error::new(Code::CANCELED, "the upload ended before its end"))?;
        length += more as u64;
        if length > MOST {
            return Err(Error::new(*fail::TOO_LARGE, "the file is too large for a GeoIP database"));
        }
        form.push(&part, &mut content)?;
        if content.len() >= CHUNK || more == 0 {
            let chunk = std::mem::take(&mut content);
            file = control.run(move |_| file.write_all(&chunk).map(|()| file).map_err(Error::from)).await?;
        }
        if more == 0 {
            break;
        }
    }
    form.finish()?;
    let path = arriving.path.clone();
    let kept = control.run(move |control| {
        file.sync_all()?;
        let kept = control.keep_geoip(&path)?;
        control.note(Note { details: format!("Uploaded {kept}"), ..note });
        Ok(kept)
    });
    kept.await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch;
    use crate::usecase::first_run_tests::env;

    #[test]
    fn one_upload_at_a_time_and_nothing_of_it_stays() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let control = Control::open(env(dir.path())?)?;
        let first = Arriving::begin(&control)?;
        std::fs::create_dir_all(dir.path().join(GEOIP))?;
        std::fs::write(&first.path, "half of it")?;
        assert!(Arriving::begin(&control).is_err());
        let path = first.path.clone();
        drop(first);
        assert!(!path.exists() && Arriving::begin(&control).is_ok());
        Ok(())
    }
}
