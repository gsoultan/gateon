// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What has the gateway ask somebody else: a server somebody names,
//! Cloudflare, or a language model.

use std::collections::BTreeMap;

use beerus::{Code, Result};
use gateon_proto::v1;
use kinetio_http::json::{FromJson, ToJson, from_slice, to_vec};

use super::api::{Access, Api, At, json, nothing};
use crate::domain::fail::invalid;
use crate::domain::role::{Action, Resource};
use crate::usecase::Note;

/// What to test.
#[derive(Clone, Default, FromJson)]
struct Aim {
    target: Option<String>,
    method: Option<String>,
}

#[derive(ToJson)]
struct Hit {
    success: bool,
    status_code: u16,
    headers: Headers,
}

#[derive(ToJson)]
struct Miss {
    success: bool,
    error: String,
}

/// Each header with all its values.
struct Headers(BTreeMap<String, Vec<String>>);

impl ToJson for Headers {
    fn write_json(&self, out: &mut Vec<u8>) {
        out.push(b'{');
        for (i, (name, values)) in self.0.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            name.write_json(out);
            out.push(b':');
            values.write_json(out);
        }
        out.push(b'}');
    }
}

/// Binds them.
pub fn bind(api: &mut Api) {
    let diagnose = Access::Role(Action::Write, Resource::Diagnostics);
    api.op("TestTarget", diagnose)
        .rest("POST /v1/diag/test-target", |input| from_slice(input.body()).map_err(|e| invalid(format!("invalid json: {e}"))))
        .run_json(test_target);
    let services = Access::Role(Action::Write, Resource::Services);
    api.op("DiscoverGrpcServices", services).rest("POST /v1/discover/grpc", json).run(
        async |at: At, asked: v1::DiscoverGrpcServicesRequest| {
            let services = at.control.discover_grpc(&asked.url, asked.tls_config).await?;
            Ok(v1::DiscoverGrpcServicesResponse { services })
        },
    );
    api.op("DiscoverTech", services).run(async |at: At, asked: v1::DiscoverTechRequest| {
        let note = at.says("discover_tech", "service", String::new());
        let found = at.control.discover_tech(&asked.url, asked.tls_config).await?;
        // The query can have a secret in it.
        let place = asked.url.split(['?', '#']).next().unwrap_or_default();
        at.control.note(Note { details: format!("{place}: {}", found.tech), ..note });
        Ok(found)
    });
    api.op("TraceRoute", Access::Role(Action::Read, Resource::Diagnostics))
        .rest("POST /v1/diagnostics/traceroute", json)
        .run(async |at: At, asked: v1::TraceRouteRequest| at.run(move |control| control.trace_route(&asked.ip)).await);
    cloudflare(api);
    assistant(api);
}

fn cloudflare(api: &mut Api) {
    let global = Access::Role(Action::Write, Resource::Global);
    api.op("TestCloudflareToken", global)
        .rest("POST /v1/cloudflare/test", nothing)
        .run(async |at: At, _: v1::TestCloudflareTokenRequest| Ok(at.control.test_cloudflare().await));
    api.op("GetCloudflareIPs", Access::Role(Action::Read, Resource::Middlewares))
        .run(async |at: At, _: v1::GetCloudflareIPsRequest| at.control.cloudflare_networks().await);
}

fn assistant(api: &mut Api) {
    let read = Access::Role(Action::Read, Resource::Diagnostics);
    // A model can take two minutes, as long as the settings let it.
    api.op("AnalyzeConfig", read)
        .rest("POST /v1/AnalyzeConfig", json)
        .long()
        .run(async |at: At, _: v1::AnalyzeConfigRequest| at.control.analyze_config().await);
    api.op("AnalyzeLogs", read)
        .rest("POST /v1/AnalyzeLogs", json)
        .long()
        .run(async |at: At, asked: v1::AnalyzeLogsRequest| Ok(at.control.analyze_logs(&asked.logs).await));
    api.op("TestAIProvider", Access::Role(Action::Write, Resource::Global))
        .rest("POST /v1/ai-advisory/test", nothing)
        .long()
        .run(async |at: At, _: v1::TestAIProviderRequest| Ok(at.control.test_assistant().await));
}

async fn test_target(at: At, aim: Aim) -> Result<Vec<u8>> {
    let target = aim.target.filter(|target| !target.trim().is_empty()).ok_or_else(|| invalid("target is missing"))?;
    match at.control.test_target(target.trim(), aim.method.as_deref().unwrap_or_default().trim()).await {
        Ok(answer) => {
            let mut headers = BTreeMap::<_, Vec<_>>::new();
            for (name, value) in answer.headers {
                headers.entry(name.to_ascii_lowercase()).or_default().push(value);
            }
            let hit = Hit { success: answer.status < 400, status_code: answer.status, headers: Headers(headers) };
            Ok(to_vec(&hit))
        }
        Err(e) if [Code::INVALID, Code::UNAVAILABLE].contains(&e.code) => Ok(to_vec(&Miss { success: false, error: e.message })),
        Err(e) => Err(e),
    }
}
