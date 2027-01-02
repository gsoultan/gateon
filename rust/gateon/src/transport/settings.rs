// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The settings of the gateway as a whole.

use beerus::Result;
use gateon_proto::v1;

use super::api::{Access, Api, At, json, nothing};
use crate::domain::fail;
use crate::domain::role::{Action, Resource};

/// Binds them.
pub fn bind(api: &mut Api) {
    let (read, write) = (Access::Role(Action::Read, Resource::Global), Access::Role(Action::Write, Resource::Global));
    api.op("GetGlobalConfig", read)
        .run(async |at: At, _: v1::GetGlobalConfigRequest| Ok(v1::GetGlobalConfigResponse { config: Some(show(&at).await?) }));
    api.op("ReadSettings", read)
        .rest("GET /v1/global", nothing)
        .run_rest(async |at: At, _: v1::GetGlobalConfigRequest| show(&at).await);
    api.op("UpdateGlobalConfig", write).run(async |at: At, asked: v1::UpdateGlobalConfigRequest| {
        save(&at, asked.config.ok_or_else(|| fail::invalid("nothing to save: config is missing"))?).await
    });
    api.op("SaveSettings", write)
        .rest("PUT /v1/global", json)
        .rest("POST /v1/global", json)
        .rest("PUT /v1/config", json)
        .run_rest(async |at: At, config: v1::GlobalConfig| save(&at, config).await);
}

async fn show(at: &At) -> Result<v1::GlobalConfig> {
    let mut shown = at.control.show_settings(at.may(Action::Write, Resource::Global));
    if let Some(tls) = shown.tls.as_mut().filter(|t| !t.certificates.is_empty()) {
        let held = std::mem::take(&mut tls.certificates);
        tls.certificates = at.run(move |c| Ok(c.validated(held))).await?;
    }
    Ok(shown)
}

async fn save(at: &At, config: v1::GlobalConfig) -> Result<v1::UpdateGlobalConfigResponse> {
    let is_admin = at.is_admin();
    let note = at.says("update", "global_config", String::new());
    at.run(move |c| c.save_settings(config, is_admin, note)).await?;
    Ok(v1::UpdateGlobalConfigResponse { success: true })
}
