// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The rules of the firewall.

use std::collections::BTreeMap;

use beerus::httpx::HttpInput;
use beerus::{Code, Error, Result};
use gateon_proto::v1;
use gateon_waf::switches::Switches;
use kinetio_http::json::{ToJson, to_vec};

use super::accounts::id;
use super::api::{Access, Api, At, json, nothing, number, text};
use crate::domain::role::{Action, Resource};
use crate::usecase::Wanted;

/// How many routes may have their schema learned at once.
const LEARNING: u32 = 64;

#[derive(ToJson)]
struct Running {
    mode: &'static str,
    #[json(rename = "paranoiaLevel")]
    level: u8,
    categories: BTreeMap<&'static str, bool>,
    #[json(rename = "auditLogRelevantOnly")]
    is_relevant_only: bool,
}

impl From<Option<Switches>> for Running {
    fn from(switches: Option<Switches>) -> Self {
        let Some(switches) = switches else {
            return Self { mode: "off", level: 0, categories: BTreeMap::new(), is_relevant_only: false };
        };
        Self {
            mode: if switches.is_audit_only { "audit_only" } else { "enforcing" },
            level: switches.level,
            categories: switches.families().collect(),
            is_relevant_only: switches.is_relevant_only,
        }
    }
}

#[derive(ToJson)]
struct OfRoute {
    id: String,
    name: String,
    effective: Running,
}

#[derive(ToJson)]
struct Effective {
    global: Running,
    #[json(rename = "routeWafs")]
    routes: Vec<OfRoute>,
}

fn paged(input: &HttpInput<'_>) -> (i32, i32, String, String) {
    let limit = number(input, "pageSize").max(number(input, "page_size")).max(0);
    let size = if limit == 0 { 50 } else { limit };
    (limit, number(input, "page").max(0).saturating_mul(size), text(input, "search"), text(input, "category"))
}

/// Binds them.
pub fn bind(api: &mut Api) {
    let (read, write) = (Access::Role(Action::Read, Resource::WafRules), Access::Role(Action::Write, Resource::WafRules));
    api.op("ListWafRules", read)
        .rest("GET /v1/waf/rules", |input| {
            let (limit, offset, search, category) = paged(input);
            Ok(v1::ListWafRulesRequest { limit, offset, search, category })
        })
        .run(async |at: At, asked: v1::ListWafRulesRequest| {
            let v1::ListWafRulesRequest { limit, offset, search, category } = asked;
            at.run(move |c| c.waf_rules(&Wanted { limit, offset, search, category })).await
        });
    api.op("ListBuiltinWafRules", read)
        .rest("GET /v1/waf/rules/builtin", |input| {
            let (limit, offset, search, category) = paged(input);
            Ok(v1::ListBuiltinWafRulesRequest { limit, offset, search, category })
        })
        .run(async |at: At, asked: v1::ListBuiltinWafRulesRequest| {
            let v1::ListBuiltinWafRulesRequest { limit, offset, search, category } = asked;
            at.run(move |c| c.builtin_waf_rules(&Wanted { limit, offset, search, category })).await
        });
    changes(api, write);
    api.op("GetEffectiveWaf", Access::Role(Action::Read, Resource::Global)).rest("GET /v1/waf/effective", nothing).run_json(
        async |at: At, (): ()| {
            let (gateway, routes) = at.run(|c| Ok(c.running_wafs())).await?;
            let routes = routes.into_iter().map(|r| OfRoute { id: r.id, name: r.name, effective: Some(r.switches).into() });
            Ok(to_vec(&Effective { global: gateway.into(), routes: routes.collect() }))
        },
    );
    learned(api);
}

fn changes(api: &mut Api, write: Access) {
    api.op("CreateWafRule", write).rest("POST /v1/waf/rules", json).created().run(
        async |at: At, asked: v1::CreateWafRuleRequest| {
            let details = |made: &v1::WafRule| format!("Created WAF rule: {}", made.id);
            let rule = at.change(("create", "waf_rule"), details, move |c| c.add_waf_rule(asked.rule.as_ref())).await?;
            Ok(v1::CreateWafRuleResponse { success: true, rule: Some(rule) })
        },
    );
    api.op("UpdateWafRule", write).rest("PUT /v1/waf/rules", json).run(async |at: At, asked: v1::UpdateWafRuleRequest| {
        let id = asked.rule.as_ref().map_or_else(String::new, |r| r.id.clone());
        let details = move |(): &()| format!("Updated WAF rule: {id}");
        at.change(("update", "waf_rule"), details, move |c| c.change_waf_rule(asked.rule.as_ref())).await?;
        Ok(v1::UpdateWafRuleResponse { success: true })
    });
    api.op("DeleteWafRule", write)
        .rest("DELETE /v1/waf/rules/{id}", |input| Ok(v1::DeleteWafRuleRequest { id: id(input)? }))
        .run(async |at: At, asked: v1::DeleteWafRuleRequest| {
            let id = asked.id.clone();
            let details = move |(): &()| format!("Deleted WAF rule: {id}");
            at.change(("delete", "waf_rule"), details, move |c| c.remove_waf_rule(&asked.id)).await?;
            Ok(v1::DeleteWafRuleResponse { success: true })
        });
}

#[derive(ToJson)]
struct Drafts {
    drafts: [(); 0],
    #[json(rename = "routesRejected")]
    rejected: u64,
    #[json(rename = "maxRoutes")]
    most: u32,
}

#[derive(Default, ToJson)]
struct Advisory {
    configured: bool,
    #[json(rename = "queueCapacity")]
    capacity: u64,
    queued: u64,
    offered: u64,
    dropped: u64,
    sent: u64,
    failed: u64,
    flagged: u64,
    unmatched: u64,
    #[json(rename = "lastContact")]
    last_contact: i64,
}

/// What the firewall keeps of the requests it judged. It judges none yet, so
/// there is nothing.
fn learned(api: &mut Api) {
    let read = Access::Role(Action::Read, Resource::Middlewares);
    api.op("GetWafCorpus", Access::Role(Action::Write, Resource::WafRules))
        .rest("GET /v1/waf/corpus", nothing)
        .of_type("application/x-ndjson")
        .run_json(async |_: At, (): ()| Ok(Vec::new()));
    api.op("GetWafAdvisory", read)
        .rest("GET /v1/waf/advisory", nothing)
        .run_json(async |_: At, (): ()| Ok(to_vec(&Advisory::default())));
    api.op("ListWafSchemaDrafts", read)
        .rest("GET /v1/waf/schema-drafts", nothing)
        .run_json(async |_: At, (): ()| Ok(to_vec(&Drafts { drafts: [], rejected: 0, most: LEARNING })));
    api.op("ForgetWafSchemaDraft", Access::Role(Action::Write, Resource::Middlewares))
        .rest("DELETE /v1/waf/schema-drafts/{route}", nothing)
        .empty()
        .run_json(async |_: At, (): ()| -> Result<Vec<u8>> {
            Err(Error::new(Code::NOT_FOUND, "no route of that name is learning its schema"))
        });
}
