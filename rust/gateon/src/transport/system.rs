// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How the gateway and its machine are doing, for people and for programs.

use std::time::Duration;

use beerus::{Ctx, Result};
use gateon_proto::v1;
use kinetio_http::json::{ToJson, to_vec};
use kinetio_http::{Request, Response};

use super::answer;
use super::api::{Access, Api, At, json, may, nothing};
use super::caller::{self, Caller};
use super::diagnose::{Known, More};
use super::exposition;
use super::gate::METRICS;
use super::watch;
use crate::domain::role::{Action, Resource};
use crate::usecase::{Control, Filtering, VERSION, is_api_token};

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
    #[json(rename = "portKnocking")]
    is_knocking: bool,
}

#[derive(ToJson)]
struct Interfaces {
    interfaces: Vec<Interface>,
    ebpf: More<Ebpf>,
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
    let install = async |at: At, asked: v1::InstallUpdateRequest| {
        let note = at.says("install_update", "global", String::new());
        at.run(move |c| c.install_release(&asked.version, note).map(|()| c.update_status())).await
    };
    api.op("InstallUpdate", replace).rest("POST /v1/update/install", json).run_rest(install);
    api.op("InstallUpdate", replace).run(async move |at: At, asked: v1::InstallUpdateRequest| {
        install(at, asked).await.map(|status| v1::InstallUpdateResponse { status: Some(status) })
    });
    let roll_back = async |at: At, asked: v1::RollbackUpdateRequest| {
        let note = at.says("rollback_update", "global", String::new());
        at.run(move |c| c.roll_back(&asked.version, note).map(|()| c.update_status())).await
    };
    api.op("RollbackUpdate", replace).rest("POST /v1/update/rollback", json).run_rest(roll_back);
    api.op("RollbackUpdate", replace).run(async move |at: At, asked: v1::RollbackUpdateRequest| {
        roll_back(at, asked).await.map(|status| v1::RollbackUpdateResponse { status: Some(status) })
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
    let ((found, usual), of) = at.run(|c| Ok((c.interfaces(), c.filtering()))).await?;
    let interfaces = found.into_iter().enumerate().map(|(i, interface)| Interface {
        name: interface.name,
        mac: interface.mac,
        up: interface.is_up,
        running: interface.is_running,
        loopback: interface.is_loopback,
        addrs: interface.addresses.iter().map(ToString::to_string).collect(),
        recommended: usual == Some(i),
    });
    Ok(to_vec(&Interfaces { interfaces: interfaces.collect(), ebpf: filter(of) }))
}

/// How the filter in the kernel is doing.
fn filter(of: Filtering) -> More<Ebpf> {
    let known = Known::of([
        ("interface", of.place.as_ref().map(|place| place.interface.clone())),
        ("attachMode", of.place.as_ref().map(|place| place.mode.to_owned())),
        ("loadError", of.why),
    ]);
    let ebpf = Ebpf { enabled: of.is_wanted, attached: of.place.is_some(), is_knocking: of.is_knocking };
    More(ebpf, known)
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
    control.run(|c| Ok(exposition::text(c))).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::kernel::Place;

    #[test]
    fn the_filter_in_the_kernel_is_shown_as_it_is() {
        let text = |of: Filtering| String::from_utf8(to_vec(&filter(of))).unwrap_or_default();
        assert_eq!(text(Filtering::default()), r#"{"enabled":false,"attached":false,"portKnocking":false}"#);
        let refused = Filtering { is_wanted: true, why: Some("No \"room\".".into()), ..Filtering::default() };
        let all = r#"{"enabled":true,"attached":false,"portKnocking":false,"loadError":"No \"room\"."}"#;
        assert_eq!(text(refused), all);
        let place = Place { interface: "ens5".into(), index: 2, mode: "tcx" };
        let attached = Filtering { is_wanted: true, place: Some(place), is_knocking: true, ..Filtering::default() };
        let all = r#"{"enabled":true,"attached":true,"portKnocking":true,"interface":"ens5","attachMode":"tcx"}"#;
        assert_eq!(text(attached), all);
    }
}
