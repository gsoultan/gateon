// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What was found out about those who send requests, and what is done about
//! them.

use std::time::Duration;

use beerus::httpx::HttpInput;
use beerus::{Code, Error, Result};
use gateon_proto::v1;
use kinetio_http::json::{ToJson, to_vec};

use super::accounts::id;
use super::api::{Access, Api, At, json, nothing, number, text};
use super::watch;
use crate::domain::audit;
use crate::domain::role::{Action, Resource};
use crate::usecase::Fixer;

const READ: Access = Access::Role(Action::Read, Resource::Diagnostics);
const WRITE: Access = Access::Role(Action::Write, Resource::Diagnostics);

#[derive(ToJson)]
struct Incidents {
    incidents: [(); 0],
    #[json(rename = "totalSeen")]
    seen: u64,
    retained: u64,
    #[json(rename = "generatedAt")]
    at: String,
}

fn listed(input: &HttpInput<'_>) -> Result<v1::ListSecurityThreatsRequest> {
    Ok(v1::ListSecurityThreatsRequest {
        limit: number(input, "limit"),
        offset: number(input, "offset"),
        search: text(input, "search"),
        category: text(input, "category"),
        status: text(input, "status"),
    })
}

/// Binds them.
pub fn bind(api: &mut Api) {
    found(api);
    done(api);
}

fn found(api: &mut Api) {
    api.op("ListSecurityThreats", READ)
        .rest("GET /v1/diag/security-threats", listed)
        .run(async |at: At, asked: v1::ListSecurityThreatsRequest| at.run(move |c| c.findings(&asked)).await);
    api.op("GetSecurityThreat", READ)
        .rest("GET /v1/diag/security-threats/{id...}", |input| Ok(v1::GetSecurityThreatRequest { id: id(input)? }))
        .run(async |_: At, asked: v1::GetSecurityThreatRequest| -> Result<v1::GetSecurityThreatResponse> {
            Err(Error::new(Code::NOT_FOUND, format!("there is no record of a finding {:?}", asked.id)))
        });
    let tick = Duration::from_secs(5);
    watch::bind(
        api,
        "GET /v1/diag/security-threats/watch",
        (Action::Read, Resource::Diagnostics),
        tick,
        |_| (),
        |_, ()| Vec::new(),
    );
    api.op("ListReputations", READ)
        .rest("GET /v1/security/reputations", |input| Ok(v1::ListReputationsRequest { limit: number(input, "limit") }))
        .run(async |_: At, _: v1::ListReputationsRequest| Ok(v1::ListReputationsResponse::default()));
    api.op("ListIncidents", READ).rest("GET /v1/security/incidents", nothing).run_json(async |_: At, (): ()| {
        Ok(to_vec(&Incidents { incidents: [], seen: 0, retained: 0, at: audit::written(audit::now()) }))
    });
}

fn done(api: &mut Api) {
    api.op("MitigateThreat", WRITE).rest("POST /v1/diagnostics/mitigate", json).run(
        async |at: At, asked: v1::MitigateThreatRequest| {
            let details = |done: &v1::MitigateThreatResponse| done.message.clone();
            at.change(("block", "diagnostics"), details, move |c| c.block(&asked)).await
        },
    );
    api.op("RemoveMitigatedThreat", WRITE).rest("POST /v1/diagnostics/remove-mitigation", json).run(
        async |at: At, asked: v1::RemoveMitigatedThreatRequest| {
            let details = |done: &v1::RemoveMitigatedThreatResponse| done.message.clone();
            at.change(("unblock", "diagnostics"), details, move |c| c.lift_block(&asked)).await
        },
    );
    api.op("ApplyRecommendation", WRITE).rest("POST /v1/diagnostics/recommendation", json).run(
        async |at: At, asked: v1::ApplyRecommendationRequest| {
            let by = Fixer {
                role: at.caller.signed_in()?.role.clone(),
                is_admin: at.is_admin(),
                note: at.says("update", "global", String::new()),
            };
            let kind = asked.anomaly_type.clone();
            let details = move |done: &v1::ApplyRecommendationResponse| format!("{kind}: {}", done.message);
            at.change(("apply_recommendation", "diagnostics"), details, move |c| c.fix(&asked, &by)).await
        },
    );
}
