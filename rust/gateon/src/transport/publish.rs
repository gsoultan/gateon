// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Publishing an app.

use beerus::{Error, Result};
use gateon_proto::v1;

use super::api::{Access, Api, At, json};
use crate::domain::fail::{forbidden, invalid};
use crate::domain::role::{Action, Resource};

/// Whether the caller may do all that publishing does; one that may not is
/// told before anything is asked of anybody.
fn may(at: &At) -> Result<()> {
    let all = [
        Resource::Routes,
        Resource::Services,
        Resource::Middlewares,
        Resource::TlsOptions,
        Resource::Certificates,
        Resource::Global,
    ];
    if all.into_iter().all(|one| at.may(Action::Write, one)) { Ok(()) } else { Err(forbidden()) }
}

fn missing() -> Error {
    invalid("nothing to publish: request is missing")
}

/// Binds it.
pub fn bind(api: &mut Api) {
    let write = Access::Role(Action::Write, Resource::Routes);
    api.op("PlanPublish", write).rest("POST /v1/publish/plan", json).long().run(async |at: At, asked: v1::PlanPublishRequest| {
        may(&at)?;
        at.control.plan_publish(asked.request.ok_or_else(missing)?).await
    });
    api.op("Publish", write).rest("POST /v1/publish", json).long().run(async |at: At, asked: v1::ApplyPublishRequest| {
        may(&at)?;
        let (request, is_admin) = (asked.request.ok_or_else(missing)?, at.is_admin());
        let (control, note) = (at.control.clone(), at.says("publish", "route", String::new()));
        // It goes to its end when the caller hangs up: half an app is not
        // published, and what was begun is taken back.
        at.to_its_end(async move { control.publish(request, &asked.plan_hash, is_admin, note).await }).await
    });
}
