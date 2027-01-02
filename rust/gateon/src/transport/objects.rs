// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The configured objects.

use beerus::Result;
use beerus::httpx::HttpInput;
use gateon_proto::v1;

use super::accounts::id;
use super::api::{Access, Api, At, json, nothing, number, text};
use crate::domain::fail;
use crate::domain::role::{Action, Resource};
use crate::domain::withheld;
use crate::usecase::{By, Kept};

/// Binds them.
pub fn bind(api: &mut Api) {
    routes(api);
    services(api);
    entrypoints(api);
    middlewares(api);
    tls_options(api);
}

/// A page number and size, and what is looked for.
fn page(input: &HttpInput<'_>) -> (i32, i32, String) {
    (number(input, "page").max(0), number(input, "pageSize").max(number(input, "page_size")).max(0), text(input, "search"))
}

/// Binds listing a kind: the RPC, its REST paths, and the two messages.
macro_rules! list {
    ($api:ident, $rpc:literal, $resource:ident, [$($path:literal),+], $ask:ident, $tell:ident, $items:ident, $shown:expr) => {
        $api.op($rpc, Access::Role(Action::Read, Resource::$resource))
            $(.rest($path, |input| {
                let (page, page_size, search) = page(input);
                Ok(v1::$ask { page, page_size, search })
            }))+
            .run(async |at: At, asked: v1::$ask| {
                let (found, total_count) = at.control.objects(asked.page, asked.page_size, &asked.search, |_| true);
                let shown: fn(&At, _) -> _ = $shown;
                let $items = found.into_iter().map(|item| shown(&at, item)).collect();
                Ok(v1::$tell { $items, total_count, page: asked.page, page_size: asked.page_size })
            });
    };
}

/// Binds saving and deleting a kind.
macro_rules! change {
    ($api:ident, $resource:ident, $kind:ident, $field:ident, $save:literal, $delete:literal, $put:literal, $remove:literal,
     $ask:ident, $tell:ident, $ask_delete:ident, $tell_delete:ident, $shown:expr) => {
        change!(
            $api,
            $resource,
            $kind,
            $field,
            $save,
            $delete,
            $put,
            $remove,
            $ask,
            $tell,
            $ask_delete,
            $tell_delete,
            $shown,
            save
        )
    };
    ($api:ident, $resource:ident, $kind:ident, $field:ident, $save:literal, $delete:literal, $put:literal, $remove:literal,
     $ask:ident, $tell:ident, $ask_delete:ident, $tell_delete:ident, $shown:expr, $keep:ident) => {
        let write = Access::Role(Action::Write, Resource::$resource);
        $api.op($save, write).run(async |at: At, asked: v1::$ask| {
            let item =
                asked.$field.ok_or_else(|| fail::invalid(concat!("nothing to save: ", stringify!($field), " is missing")))?;
            $keep(&at, item).await?;
            Ok(v1::$tell { success: true })
        });
        // REST answers with what was saved, which has its id.
        $api.op(concat!("Save", stringify!($kind)), write).rest($put, json).run_rest(async |at: At, item: v1::$kind| {
            let shown: fn(v1::$kind) -> v1::$kind = $shown;
            $keep(&at, item).await.map(shown)
        });
        $api.op($delete, write).rest($remove, |input| Ok(v1::$ask_delete { id: id(input)? })).empty().run(
            async |at: At, asked: v1::$ask_delete| {
                let id = asked.id.clone();
                let what = ("delete", <v1::$kind as Kept>::KIND);
                let details = move |_: &_| format!("Deleted {} {id}", what.1);
                at.change(what, details, move |c| c.delete_object::<v1::$kind>(&asked.id)).await?;
                Ok(v1::$tell_delete { success: true })
            },
        );
    };
}

async fn save<T: Kept>(at: &At, item: T) -> Result<T> {
    let is_admin = at.is_admin();
    let what = ("update", T::KIND);
    at.change(what, |saved: &T| format!("Saved {} {}", T::KIND, saved.id()), move |c| c.save_object(item, is_admin)).await
}

/// Saves a route, which has the certificate it asks for by then.
async fn save_route(at: &At, mut route: v1::Route) -> Result<v1::Route> {
    if route.tls.as_ref().is_none_or(|t| t.certificate_source == v1::CertificateSource::Unspecified) {
        return save(at, route).await;
    }
    let (this, note) = (at.clone(), at.says("certify", v1::Route::KIND, String::new()));
    at.to_its_end(async move {
        let by = By { is_admin: this.is_admin(), note: &note };
        let may = may_certify(&this);
        let certified = this.control.certify(&mut route, &by, may, this.control.publish_deadline()).await?;
        let saved = save(&this, route).await;
        if let Some(certified) = certified {
            this.control.certified(certified, saved.is_ok(), &by).await;
        }
        saved
    })
    .await
}

/// Whether the caller may add the certificate a route asks for.
pub fn may_certify(at: &At) -> bool {
    at.may(Action::Write, Resource::Certificates) && at.may(Action::Write, Resource::Global)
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
    change!(
        api,
        Routes,
        Route,
        route,
        "UpdateRoute",
        "DeleteRoute",
        "PUT /v1/routes",
        "DELETE /v1/routes/{id}",
        UpdateRouteRequest,
        UpdateRouteResponse,
        DeleteRouteRequest,
        DeleteRouteResponse,
        |r| r,
        save_route
    );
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

fn services(api: &mut Api) {
    list!(api, "ListServices", Services, ["GET /v1/services"], ListServicesRequest, ListServicesResponse, services, |_, s| s);
    change!(
        api,
        Services,
        Service,
        service,
        "UpdateService",
        "DeleteService",
        "PUT /v1/services",
        "DELETE /v1/services/{id}",
        UpdateServiceRequest,
        UpdateServiceResponse,
        DeleteServiceRequest,
        DeleteServiceResponse,
        |s| s
    );
    let write = Access::Role(Action::Write, Resource::Services);
    api.op("StartCanary", write).rest("POST /v1/services/canary", json).run_rest(
        async |at: At, asked: v1::StartCanaryRequest| {
            let note = at.says("canary", "service", String::new());
            let task_id = at.run(move |c| c.start_canary(&asked, note)).await?;
            Ok(v1::StartCanaryResponse { success: true, task_id })
        },
    );
}

fn entrypoints(api: &mut Api) {
    list!(
        api,
        "ListEntryPoints",
        Entrypoints,
        ["GET /v1/entrypoints", "GET /v1/entryPoints"],
        ListEntryPointsRequest,
        ListEntryPointsResponse,
        entry_points,
        |_, e| e
    );
    change!(
        api,
        Entrypoints,
        EntryPoint,
        entry_point,
        "UpdateEntryPoint",
        "DeleteEntryPoint",
        "PUT /v1/entryPoints",
        "DELETE /v1/entryPoints/{id}",
        UpdateEntryPointRequest,
        UpdateEntryPointResponse,
        DeleteEntryPointRequest,
        DeleteEntryPointResponse,
        |e| e
    );
}

/// Bundles the dashboard offers.
const PRESETS: &str = include_str!("presets.json");

fn middlewares(api: &mut Api) {
    let read = Access::Role(Action::Read, Resource::Middlewares);
    list!(
        api,
        "ListMiddlewares",
        Middlewares,
        ["GET /v1/middlewares"],
        ListMiddlewaresRequest,
        ListMiddlewaresResponse,
        middlewares,
        |at, m| withheld::mask(m, at.may(Action::Write, Resource::Middlewares))
    );
    change!(
        api,
        Middlewares,
        Middleware,
        middleware,
        "UpdateMiddleware",
        "DeleteMiddleware",
        "PUT /v1/middlewares",
        "DELETE /v1/middlewares/{id}",
        UpdateMiddlewareRequest,
        UpdateMiddlewareResponse,
        DeleteMiddlewareRequest,
        DeleteMiddlewareResponse,
        |m| withheld::mask(m, true)
    );
    api.op("ListMiddlewarePresets", read)
        .rest("GET /v1/middlewares/presets", nothing)
        .run_json(async |_: At, (): ()| Ok(PRESETS.trim_end().into()));
    api.op("ListMiddlewareRoutes", read).rest("GET /v1/middlewares/{id}/routes", id).run_json(async |at: At, id: String| {
        let (routes, _) = at.control.objects(0, 0, "", |route: &v1::Route| route.middlewares.contains(&id));
        if routes.is_empty() {
            return Ok(r#"{"routes":null}"#.into());
        }
        let routes = routes.iter().map(|r| gateon_proto::json::encode_file(r).map_err(beerus::Error::internal));
        let mut out = b"{\"routes\":[".to_vec();
        out.extend(routes.collect::<Result<Vec<_>>>()?.join(&b','));
        out.extend_from_slice(b"]}");
        Ok(out)
    });
}

fn tls_options(api: &mut Api) {
    list!(
        api,
        "ListTLSOptions",
        TlsOptions,
        ["GET /v1/tls-options"],
        ListTLSOptionsRequest,
        ListTLSOptionsResponse,
        tls_options,
        |_, o| o
    );
    change!(
        api,
        TlsOptions,
        TLSOption,
        tls_option,
        "UpdateTLSOption",
        "DeleteTLSOption",
        "PUT /v1/tls-options",
        "DELETE /v1/tls-options/{id}",
        UpdateTLSOptionRequest,
        UpdateTLSOptionResponse,
        DeleteTLSOptionRequest,
        DeleteTLSOptionResponse,
        |o| o
    );
}
