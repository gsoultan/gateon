// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How the gateway and its machine are doing, for people and for programs.

use std::fmt::Write;
use std::time::Duration;

use beerus::{Ctx, Error, Result};
use gateon_proto::v1;
use kinetio_http::json::{ToJson, to_vec};
use kinetio_http::{Request, Response};

use super::answer;
use super::api::{Access, Api, At, json, may, nothing};
use super::caller::{self, Caller};
use super::gate::METRICS;
use super::watch;
use crate::domain::role::{Action, Resource};
use crate::usecase::{Control, VERSION, is_api_token};

const READ: Access = Access::Role(Action::Read, Resource::Diagnostics);

#[derive(ToJson)]
struct System {
    os: &'static str,
    arch: &'static str,
    cpus: u64,
    /// The dashboard's name for what runs at once: threads.
    goroutines: u64,
    version: String,
    uptime_seconds: f64,
    memory_alloc: u64,
}

#[derive(ToJson)]
struct Interface {
    name: String,
    mac: String,
    up: bool,
    running: bool,
    loopback: bool,
    addrs: Vec<String>,
    recommended: bool,
}

#[derive(ToJson)]
struct Ebpf {
    enabled: bool,
    attached: bool,
}

#[derive(ToJson)]
struct Interfaces {
    interfaces: Vec<Interface>,
    ebpf: Ebpf,
}

/// Newer releases.
fn updates(api: &mut Api) {
    let status = |at: &At| Some(at.control.update_status());
    api.op("GetUpdateStatus", READ)
        .rest("GET /v1/update/status", nothing)
        .run_rest(async |at: At, ()| Ok(at.control.update_status()));
    api.op("GetUpdateStatus", READ)
        .run(async move |at: At, _: v1::GetUpdateStatusRequest| Ok(v1::GetUpdateStatusResponse { status: status(&at) }));
    let check = Access::Role(Action::Write, Resource::Global);
    api.op("CheckForUpdate", check).rest("POST /v1/update/check", nothing).run_rest(async |at: At, ()| {
        at.control.check_for_update().await;
        Ok(at.control.update_status())
    });
    api.op("CheckForUpdate", check).run(async move |at: At, _: v1::CheckForUpdateRequest| {
        at.control.check_for_update().await;
        Ok(v1::CheckForUpdateResponse { status: status(&at) })
    });
    let replace = Access::Administrator(Action::Write, Resource::Global);
    api.op("InstallUpdate", replace)
        .rest("POST /v1/update/install", json)
        .run_rest(async |at: At, _: v1::InstallUpdateRequest| at.control.replace_release());
    api.op("InstallUpdate", replace).run(async |at: At, _: v1::InstallUpdateRequest| {
        at.control.replace_release().map(|status| v1::InstallUpdateResponse { status: Some(status) })
    });
    api.op("RollbackUpdate", replace)
        .rest("POST /v1/update/rollback", json)
        .run_rest(async |at: At, _: v1::RollbackUpdateRequest| at.control.replace_release());
    api.op("RollbackUpdate", replace).run(async |at: At, _: v1::RollbackUpdateRequest| {
        at.control.replace_release().map(|status| v1::RollbackUpdateResponse { status: Some(status) })
    });
}

/// Binds them.
pub fn bind(api: &mut Api) {
    updates(api);
    api.op("GetStatus", READ)
        .rest("GET /v1/status", nothing)
        .run(async |at: At, _: v1::GetStatusRequest| at.run(|c| Ok(c.status())).await);
    let tick = Duration::from_secs(2);
    watch::bind(
        api,
        "GET /v1/status/watch",
        (Action::Read, Resource::Diagnostics),
        tick,
        |_| (),
        |control, ()| {
            gateon_proto::json::encode(&control.status()).ok().and_then(|json| String::from_utf8(json).ok()).into_iter().collect()
        },
    );
    api.op("GetSystem", READ).rest("GET /v1/diag/sys", nothing).run_json(async |at: At, (): ()| {
        let (usage, uptime_seconds) = at.run(|c| Ok((c.usage(), c.uptime()))).await?;
        Ok(to_vec(&System {
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            cpus: std::thread::available_parallelism().map_or(1, |n| n.get() as u64),
            goroutines: usage.threads,
            version: format!("gateon {VERSION}"),
            uptime_seconds,
            memory_alloc: usage.resident,
        }))
    });
    api.op("ListInterfaces", READ).rest("GET /v1/system/interfaces", nothing).run_json(interfaces);
    api.op("DescribeApi", Access::SignedIn)
        .rest("GET /v1/openapi.json", nothing)
        .run_json(async |_: At, (): ()| Ok(include_bytes!("openapi.json").to_vec()));
    let control = api.control.clone();
    api.open.insert(METRICS.to_owned());
    api.rest.handle_fn("GET /metrics", async move |ctx: Ctx, req: &Request<'_>| match scrape(&ctx, req, &control).await {
        Ok(text) => Response::new(kinetio_http::StatusCode::OK).header("content-type", "text/plain; version=0.0.4").body(text),
        Err(e) => answer::refusal(&ctx, &e, answer::status(&e)),
    });
}

async fn interfaces(at: At, (): ()) -> Result<Vec<u8>> {
    let (found, usual) = at.run(|c| Ok(c.interfaces())).await?;
    let interfaces = found.into_iter().enumerate().map(|(i, interface)| Interface {
        name: interface.name,
        mac: interface.mac,
        up: interface.is_up,
        running: interface.is_running,
        loopback: interface.is_loopback,
        addrs: interface.addresses.iter().map(ToString::to_string).collect(),
        recommended: usual == Some(i),
    });
    let enabled = at.control.config().ebpf.as_ref().is_some_and(|e| e.enabled);
    Ok(to_vec(&Interfaces { interfaces: interfaces.collect(), ebpf: Ebpf { enabled, attached: false } }))
}

/// The metrics, for a token that was made for them or somebody who may see
/// how the gateway is doing. A token is good for this one path.
async fn scrape(ctx: &Ctx, req: &Request<'_>, control: &std::sync::Arc<Control>) -> Result<String> {
    match caller::token(req).filter(|token| is_api_token(token)) {
        Some(token) => {
            let token = token.to_owned();
            control.run(move |c| c.check_scraper(&token)).await?;
        }
        None => may(control, Caller::in_ctx(ctx)?.signed_in()?, Action::Read, Resource::Diagnostics)?,
    }
    control.run(|c| metrics(c).map_err(Error::internal)).await
}

fn metrics(control: &Control) -> std::result::Result<String, std::fmt::Error> {
    let usage = control.usage();
    let is_update = control.update_status().update_available;
    let mut out = String::new();
    let whole = |n: u64| n.to_string();
    for (name, help, value) in [
        ("uptime_seconds", "Seconds since the gateway was started.", control.uptime().to_string()),
        ("threads", "Threads of the gateway.", whole(usage.threads)),
        ("memory_alloc_bytes", "Memory the gateway has in use.", whole(usage.resident)),
        ("cpu_usage_percent", "How busy the machine's processors are.", usage.cpu_percent.to_string()),
        ("memory_usage_percent", "How much of the machine's memory is in use.", usage.memory_percent.to_string()),
        ("storage_usage_bytes", "How much of the disk with the gateway's data is taken.", whole(usage.disk_used)),
        ("storage_total_bytes", "The size of that disk.", whole(usage.disk_total)),
        ("update_available", "Whether a newer release is known.", u8::from(is_update).to_string()),
    ] {
        writeln!(out, "# HELP gateon_{name} {help}\n# TYPE gateon_{name} gauge\ngateon_{name} {value}")?;
    }
    writeln!(out, "# HELP gateon_build_info The release that runs.\n# TYPE gateon_build_info gauge")?;
    writeln!(out, "gateon_build_info{{version=\"{VERSION}\"}} 1")?;
    Ok(out)
}
