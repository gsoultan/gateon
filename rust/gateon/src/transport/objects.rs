// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The configured objects.

use beerus::Result;
use beerus::httpx::HttpInput;
use gateon_proto::v1;

use super::accounts::id;
use super::api::{Access, Api, At, json, number, text};
use crate::domain::fail;
use crate::domain::role::{Action, Resource};

/// Binds them.
pub fn bind(api: &mut Api) {
    routes(api);
    tls_options(api);
}

/// A page number and size, and what is looked for.
fn page(input: &HttpInput<'_>) -> (i32, i32, String) {
    (number(input, "page").max(0), number(input, "pageSize").max(number(input, "page_size")).max(0), text(input, "search"))
}

/// What a list of routes is narrowed to; the RPC has no such fields.
#[derive(Clone, Debug, Default)]
struct RouteFilter {
    page: v1::ListRoutesRequest,
    kind: String,
    host: String,
    path: String,
    status: String,
}

fn routes(api: &mut Api) {
    let read = Access::Role(Action::Read, Resource::Routes);
    api.op("ListRoutes", read)
        .run(async |at: At, page: v1::ListRoutesRequest| list_routes(&at, RouteFilter { page, ..RouteFilter::default() }));
    api.op("FindRoutes", read)
        .rest("GET /v1/routes", |input| {
            let (page, page_size, search) = page(input);
            Ok(RouteFilter {
                page: v1::ListRoutesRequest { page, page_size, search },
                kind: text(input, "type"),
                host: text(input, "host").to_lowercase(),
                path: text(input, "path").to_lowercase(),
                status: text(input, "status"),
            })
        })
        .run_rest(async |at: At, filter: RouteFilter| list_routes(&at, filter));
}

fn list_routes(at: &At, filter: RouteFilter) -> Result<v1::ListRoutesResponse> {
    let page = filter.page;
    let (routes, total_count) = at.control.objects(page.page, page.page_size, &page.search, |route: &v1::Route| {
        let rule = route.rule.to_lowercase();
        (filter.kind.is_empty() || route.r#type.eq_ignore_ascii_case(&filter.kind))
            && rule.contains(&filter.host)
            && rule.contains(&filter.path)
            && (filter.status != "active" || !route.disabled)
            && (filter.status != "paused" || route.disabled)
    });
    Ok(v1::ListRoutesResponse { routes, total_count, page: page.page, page_size: page.page_size })
}

fn tls_options(api: &mut Api) {
    let (read, write) = (Access::Role(Action::Read, Resource::TlsOptions), Access::Role(Action::Write, Resource::TlsOptions));
    api.op("ListTLSOptions", read)
        .rest("GET /v1/tls-options", |input| {
            let (page, page_size, search) = page(input);
            Ok(v1::ListTLSOptionsRequest { page, page_size, search })
        })
        .run(async |at: At, request: v1::ListTLSOptionsRequest| {
            let (tls_options, total_count) =
                at.control.objects(request.page, request.page_size, &request.search, |_: &v1::TLSOption| true);
            Ok(v1::ListTLSOptionsResponse { tls_options, total_count, page: request.page, page_size: request.page_size })
        });
    api.op("UpdateTLSOption", write).run(async |at: At, request: v1::UpdateTLSOptionRequest| {
        let option = request.tls_option.ok_or_else(|| fail::invalid("a TLS option is required"))?;
        at.run(move |c| c.save_object(option)).await?;
        Ok(v1::UpdateTLSOptionResponse { success: true })
    });
    // REST answers with what was saved, which has its id.
    api.op("SaveTLSOption", write)
        .rest("PUT /v1/tls-options", json)
        .run_rest(async |at: At, option: v1::TLSOption| at.run(move |c| c.save_object(option)).await);
    api.op("DeleteTLSOption", write)
        .rest("DELETE /v1/tls-options/{id}", |input| Ok(v1::DeleteTLSOptionRequest { id: id(input)? }))
        .empty()
        .run(async |at: At, request: v1::DeleteTLSOptionRequest| {
            at.run(move |c| c.delete_object::<v1::TLSOption>(&request.id)).await?;
            Ok(v1::DeleteTLSOptionResponse { success: true })
        });
}
