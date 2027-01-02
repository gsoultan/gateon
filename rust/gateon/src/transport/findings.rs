// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What was found out about those who send requests, and what is done about
//! them.

use std::sync::Arc;
use std::time::Duration;

use beerus::Result;
use beerus::httpx::HttpInput;
use gateon_proto::v1;
use kinetio_http::json::{ToJson, to_string, to_vec};

use super::accounts::id;
use super::api::{Access, Api, At, json, number, text};
use super::watch;
use crate::domain::audit;
use crate::domain::fingerprint::apart;
use crate::domain::incident::Incident;
use crate::domain::role::{Action, Resource};
use crate::usecase::{Control, Fixer, Threat};

const READ: Access = Access::Role(Action::Read, Resource::Diagnostics);
const WRITE: Access = Access::Role(Action::Write, Resource::Diagnostics);

/// How often those who watch are told of what was found.
const SOON: Duration = Duration::from_secs(1);
/// How many incidents are listed when nobody says.
const INCIDENTS: usize = 100;

/// A finding as the dashboard's first page reads it, whose names are not
/// those of the API.
#[derive(ToJson)]
pub struct Sighted {
    id: String,
    #[json(rename = "type")]
    kind: String,
    #[json(rename = "sourceIp")]
    client: String,
    fingerprint: String,
    score: f64,
    details: String,
    timestamp: String,
    latitude: f64,
    longitude: f64,
    ja4h: String,
    #[json(rename = "routeId")]
    route: String,
    #[json(rename = "requestUri")]
    uri: String,
    category: String,
    severity: String,
    #[json(rename = "actionTaken")]
    outcome: String,
    #[json(rename = "countryCode")]
    country: String,
    mitigated: bool,
    #[json(rename = "requestHeaders")]
    headers: String,
    #[json(rename = "userAgent")]
    agent: String,
    #[json(rename = "httpMethod")]
    method: String,
    recommendation: String,
    #[json(rename = "triggeredRules")]
    rules: String,
    reputation: f64,
    hits: i64,
}

impl From<&Threat> for Sighted {
    fn from(of: &Threat) -> Self {
        let of = of.clone();
        Self {
            timestamp: audit::written(of.at),
            mitigated: of.is_blocked(),
            id: of.id,
            kind: of.kind,
            client: of.client,
            fingerprint: of.print.clone(),
            score: of.score,
            details: of.details,
            latitude: of.latitude,
            longitude: of.longitude,
            ja4h: apart(&of.print).1.to_owned(),
            route: of.route,
            uri: of.uri,
            category: of.category,
            severity: of.severity,
            outcome: of.outcome,
            country: of.country,
            headers: of.headers,
            agent: of.agent,
            method: of.method,
            recommendation: of.advice,
            rules: of.rules,
            reputation: of.reputation,
            hits: of.hits,
        }
    }
}

#[derive(ToJson)]
struct Incidents {
    incidents: Vec<Arc<Incident>>,
    #[json(rename = "totalSeen")]
    seen: u64,
    retained: usize,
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
        .run(async |at: At, asked: v1::GetSecurityThreatRequest| {
            let threat = at.run(move |c| c.finding(&asked.id)).await?;
            Ok(v1::GetSecurityThreatResponse { threat: Some(threat) })
        });
    api.op("ListSecurityThreatArchives", READ)
        .run(async |at: At, asked: v1::ListSecurityThreatArchivesRequest| at.run(move |c| c.threat_archives(&asked)).await);
    api.op("GetSecurityThreatArchive", READ)
        .run(async |at: At, asked: v1::GetSecurityThreatArchiveRequest| at.run(move |c| c.archived_threats(&asked)).await);
    watch::bind(
        api,
        "GET /v1/diag/security-threats/watch",
        (Action::Read, Resource::Diagnostics),
        SOON,
        Control::latest_found,
        |control, seen| {
            let (new, latest) = control.found_since(*seen);
            *seen = latest;
            new.iter().map(|one| to_string(&Sighted::from(&**one))).collect()
        },
    );
    api.op("ListReputations", READ)
        .rest("GET /v1/security/reputations", |input| Ok(v1::ListReputationsRequest { limit: number(input, "limit") }))
        .run(async |at: At, asked: v1::ListReputationsRequest| at.run(move |c| Ok(c.reputations(asked.limit))).await);
    let most = |input: &HttpInput<'_>| Ok(number(input, "limit"));
    api.op("ListIncidents", READ).rest("GET /v1/security/incidents", most).run_json(async |at: At, most: i32| {
        let most = usize::try_from(most).ok().filter(|most| *most > 0).unwrap_or(INCIDENTS);
        let (incidents, seen, retained) = at.control.incidents(most);
        Ok(to_vec(&Incidents { incidents, seen, retained, at: audit::written(audit::now()) }))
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
