// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The audit trail, and the tokens programs read metrics with.

use std::time::Duration;

use beerus::Result;
use beerus::httpx::HttpInput;
use gateon_proto::v1;
use kinetio_http::json::{self as writer, ToJson};

use super::accounts::id;
use super::api::{Access, Api, At, json, nothing, number, text};
use super::watch;
use crate::domain::fail;
use crate::domain::role::{Action, Resource};
use crate::usecase::{Control, Entry};

/// How many entries a page has when nobody says.
const PAGE: i32 = 100;
/// How often those who watch are told what is new.
const TICK: Duration = Duration::from_millis(500);

/// Binds them.
pub fn bind(api: &mut Api) {
    let read = Access::Role(Action::Read, Resource::Diagnostics);
    api.op("ListAuditLogs", read).run(async |at: At, asked: v1::ListAuditLogsRequest| {
        let asked = sized(asked);
        let (page, page_size) = (asked.page, asked.page_size);
        let (entries, total_count) = at.run(move |c| c.entries(asked.page, asked.page_size, &asked.search)).await?;
        Ok(v1::ListAuditLogsResponse { logs: entries.into_iter().map(Into::into).collect(), total_count, page, page_size })
    });
    api.op("ReadAuditLogs", read)
        .rest("GET /v1/audit/logs", |input| {
            Ok(sized(v1::ListAuditLogsRequest {
                limit: number(input, "limit"),
                page: number(input, "page").max(0),
                page_size: number(input, "pageSize").max(number(input, "page_size")),
                search: text(input, "search"),
            }))
        })
        .run_json(async |at: At, asked: v1::ListAuditLogsRequest| {
            let (page, page_size) = (asked.page, asked.page_size);
            let (logs, total) = at.run(move |c| c.entries(asked.page, asked.page_size, &asked.search)).await?;
            Ok(writer::to_vec(&Page { logs, total, page, page_size }))
        });
    watch::bind(
        api,
        "GET /v1/audit/logs/watch",
        (Action::Read, Resource::Diagnostics),
        TICK,
        |control: &Control| control.trail().latest(),
        |control, seen| {
            let (new, latest) = control.trail().since(*seen);
            *seen = latest;
            new.iter().map(|entry| writer::to_string(&**entry)).collect()
        },
    );
    archives(api, read);
    let verify = api.op("VerifyAuditChain", Access::Administrator(Action::Read, Resource::Diagnostics));
    verify.rest("GET /v1/audit/verify", asked_to_verify).run(async |at: At, asked: v1::VerifyAuditChainRequest| {
        let note = at.says("verify_failed", "audit_chain", String::new());
        at.run(move |c| c.check_trail(&asked).inspect(|answer| c.note_check(answer, note))).await
    });
    tokens(api);
}

fn asked_to_verify(input: &HttpInput<'_>) -> Result<v1::VerifyAuditChainRequest> {
    Ok(v1::VerifyAuditChainRequest {
        from: text(input, "from"),
        to: text(input, "to"),
        after_id: text(input, "afterId"),
        limit: number(input, "limit"),
    })
}

fn archives(api: &mut Api, read: Access) {
    api.op("ListAuditArchives", read).rest("GET /v1/audit/archives", nothing).run(
        async |at: At, _: v1::ListAuditArchivesRequest| {
            Ok(v1::ListAuditArchivesResponse { archives: at.run(|c| c.archives()).await? })
        },
    );
    api.op("GetAuditArchive", read).run(async |at: At, asked: v1::GetAuditArchiveRequest| {
        Ok(v1::GetAuditArchiveResponse { logs: at.run(move |c| c.archived_entries(&asked.filename)).await? })
    });
    api.op("ReadAuditArchive", read)
        .rest("GET /v1/audit/archives/{filename}", |input| {
            input.path("filename").map(std::borrow::Cow::into_owned).ok_or_else(|| fail::invalid("a file name is required"))
        })
        .run_json(async |at: At, name: String| at.run(move |c| c.archived(&name)).await);
}

fn tokens(api: &mut Api) {
    let (read, write) =
        (Access::Administrator(Action::Read, Resource::Users), Access::Administrator(Action::Write, Resource::Users));
    api.op("ListApiTokens", read)
        .rest("GET /v1/api-tokens", |input| {
            let page_size = number(input, "pageSize").max(number(input, "page_size"));
            Ok(v1::ListApiTokensRequest { page: number(input, "page"), page_size })
        })
        .run(async |at: At, asked: v1::ListApiTokensRequest| at.run(move |c| c.api_tokens(&asked)).await);
    api.op("CreateApiToken", write).rest("POST /v1/api-tokens", json).run(async |at: At, asked: v1::CreateApiTokenRequest| {
        let by = at.caller.signed_in()?.username.clone();
        let details = |made: &v1::CreateApiTokenResponse| {
            let token = made.token.clone().unwrap_or_default();
            format!("Created API token {} ({}) for {}", token.id, token.name, token.scopes.join(", "))
        };
        at.change(("create", "api_token"), details, move |c| c.make_api_token(&asked, &by)).await
    });
    api.op("RevokeApiToken", write)
        .rest("DELETE /v1/api-tokens/{id}", |input| Ok(v1::RevokeApiTokenRequest { id: id(input)? }))
        .run(async |at: At, asked: v1::RevokeApiTokenRequest| {
            let id = asked.id.clone();
            let details = move |(): &()| format!("Revoked API token {id}");
            at.change(("revoke", "api_token"), details, move |c| c.revoke_api_token(&asked.id)).await?;
            Ok(v1::RevokeApiTokenResponse { success: true })
        });
}

/// With a page size, which older clients call a limit.
fn sized(mut asked: v1::ListAuditLogsRequest) -> v1::ListAuditLogsRequest {
    if asked.page_size <= 0 {
        asked.page_size = if asked.limit > 0 { asked.limit } else { PAGE };
    }
    asked
}

/// A page as REST writes it, whose entries say what they follow.
struct Page {
    logs: Vec<Entry>,
    total: i32,
    page: i32,
    page_size: i32,
}

impl ToJson for Page {
    fn write_json(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"{\"logs\":");
        self.logs.write_json(out);
        for (name, value) in [("totalCount", self.total), ("page", self.page), ("pageSize", self.page_size)] {
            out.extend_from_slice(format!(",\"{name}\":{value}").as_bytes());
        }
        out.push(b'}');
    }
}
