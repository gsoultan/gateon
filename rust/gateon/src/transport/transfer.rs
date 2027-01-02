// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Export and import.

use beerus::httpx::HttpInput;
use beerus::{Error, Result};
use gateon_proto::json::{encode_items, indent, read_list};
use gateon_proto::v1;
use kinetio_http::json::{Error as JsonError, Parser, ToJson};
use kinetio_http::protobuf::Message;

use super::api::{Access, Api, At, nothing};
use super::objects::may_certify;
use crate::domain::fail;
use crate::domain::role::{Action, Resource};
use crate::usecase::{Bundle, By, Control, Imported, Kept};

/// Binds them.
pub fn bind(api: &mut Api) {
    let (read, write) = (Access::Role(Action::Read, Resource::Config), Access::Role(Action::Write, Resource::Config));
    api.op("ExportConfig", read).rest("GET /v1/config/export", nothing).download("gateon-config.json").run_json(
        async |at: At, (): ()| {
            let can_write = at.may(Action::Write, Resource::Middlewares);
            Ok(indent(&write_bundle(&at.control.export(can_write))?))
        },
    );
    api.op("ImportConfig", write)
        .rest("POST /v1/config/import", |input| Ok((is_preview(input)?, bundle(input.body()))))
        .run_json(import);
    api.op("ValidateConfig", write).rest("POST /v1/config/validate", |input| Ok(bundle(input.body()))).run_json(
        async |at: At, read: Result<Bundle>| {
            let bundle = match read {
                Ok(bundle) => bundle,
                Err(e) => return Ok(object(&[("valid", b"false".into()), ("error", text(&e.message))])),
            };
            let is_admin = at.is_admin();
            let problems = at.run(move |c| Ok(c.rehearse(bundle, is_admin).refused)).await?;
            let is_valid = problems.is_empty();
            let mut members = vec![("valid", is_valid.to_string().into_bytes())];
            members.extend((!is_valid).then(|| ("errors", texts(&problems))));
            Ok(object(&members))
        },
    );
}

async fn import(at: At, (is_preview, bundle): (bool, Result<Bundle>)) -> Result<Vec<u8>> {
    let (bundle, is_admin) = (bundle?, at.is_admin());
    if !is_preview {
        let this = at.clone();
        return at.to_its_end(async move { import_all(&this, bundle).await }).await;
    }
    let ((created, updated), problems) =
        at.run(move |c| Ok((c.preview(bundle.clone()), c.rehearse(bundle, is_admin).refused))).await?;
    let mut diff = vec![("created", write_bundle(&created)?), ("updated", write_bundle(&updated)?)];
    diff.extend((!problems.is_empty()).then(|| ("refused", texts(&problems))));
    Ok(object(&[("success", b"true".into()), ("dry_run", b"true".into()), ("diff", object(&diff))]))
}

/// How many certificates one import has signed: a file with more has to be
/// split, or somebody would wait for an hour.
const MOST_CERTIFIED: usize = 16;

/// Imports a file. Its routes have the certificates they ask for by then.
async fn import_all(at: &At, mut bundle: Bundle) -> Result<Vec<u8>> {
    let note = at.says("certify", v1::Route::KIND, String::new());
    let (by, may, deadline) = (By { is_admin: at.is_admin(), note: &note }, may_certify(at), at.control.publish_deadline());
    let (mut certified, mut refused) = (Vec::new(), Vec::new());
    for mut route in std::mem::take(&mut bundle.routes) {
        let id = route.id.clone();
        let done = if certified.len() < MOST_CERTIFIED {
            at.control.certify(&mut route, &by, may, deadline).await
        } else if route.tls.as_ref().is_none_or(|t| t.certificate_source == v1::CertificateSource::Unspecified) {
            Ok(None)
        } else {
            Err(fail::invalid(format!(
                "one file can have at most {MOST_CERTIFIED} certificates signed; import it again for the rest"
            )))
        };
        match done {
            Ok(new) => {
                certified.extend(new.map(|new| (new, id, route.tls.clone())));
                bundle.routes.push(route);
            }
            Err(e) => refused.push(format!("{} {id}: {}", v1::Route::KIND, e.message)),
        }
    }
    let is_admin = at.is_admin();
    let details = |done: &Imported| {
        format!(
            "Imported {} routes, {} services, {} entrypoints and {} middlewares; {} refused",
            done.routes,
            done.services,
            done.entry_points,
            done.middlewares,
            done.refused.len()
        )
    };
    let work = move |c: &Control| {
        let mut done = c.import(bundle, is_admin);
        done.refused.extend(refused);
        Ok(done)
    };
    let done = at.change(("import", "config"), details, work).await;
    for (new, id, tls) in certified {
        let is_saved = at.control.objects(0, 1, "", |route: &v1::Route| route.id == id && route.tls == tls).1 > 0;
        at.control.certified(new, is_saved, &by).await;
    }
    done.map(|done| report(&done))
}

fn report(done: &Imported) -> Vec<u8> {
    let count = |n: usize| n.to_string().into_bytes();
    let applied = object(&[
        ("routes", count(done.routes)),
        ("services", count(done.services)),
        ("entry_points", count(done.entry_points)),
        ("middlewares", count(done.middlewares)),
    ]);
    let mut members = vec![("success", done.is_success().to_string().into_bytes()), ("applied", applied)];
    members.extend((!done.refused.is_empty()).then(|| ("errors", texts(&done.refused))));
    object(&members)
}

/// Whether only a preview is asked for, in either spelling. What is not
/// understood is refused: taken for a no, it would overwrite what there is.
fn is_preview(input: &HttpInput<'_>) -> Result<bool> {
    let mut is_preview = false;
    for name in ["dry_run", "dryRun"] {
        for value in input.query(name) {
            is_preview |= match value.to_ascii_lowercase().as_str() {
                "true" | "1" | "t" => true,
                "false" | "0" | "f" => false,
                _ => return Err(fail::invalid(format!("{name} must be true or false, got {value:?}"))),
            };
        }
    }
    Ok(is_preview)
}

fn bundle(body: &[u8]) -> Result<Bundle> {
    let read = || -> Result<Bundle, JsonError> {
        let mut parser = Parser::new(body);
        let mut bundle = Bundle::default();
        let mut object = parser.object()?;
        while let Some(key) = object.next_key(&mut parser)? {
            match &*key {
                "services" => bundle.services = read_list(&mut parser)?,
                "entry_points" | "entryPoints" => bundle.entry_points = read_list(&mut parser)?,
                "middlewares" => bundle.middlewares = read_list(&mut parser)?,
                "routes" => bundle.routes = read_list(&mut parser)?,
                _ => parser.skip_value()?,
            }
        }
        parser.finish()?;
        Ok(bundle)
    };
    read().map_err(|e| fail::invalid(format!("invalid json: {e}")))
}

fn write_bundle(bundle: &Bundle) -> Result<Vec<u8>> {
    /// None at all is `null`, as it always was.
    fn list<M: Message>(items: &[M]) -> Result<Vec<u8>> {
        if items.is_empty() { Ok(b"null".into()) } else { encode_items(items).map_err(Error::internal) }
    }
    Ok(object(&[
        ("routes", list(&bundle.routes)?),
        ("services", list(&bundle.services)?),
        ("entry_points", list(&bundle.entry_points)?),
        ("middlewares", list(&bundle.middlewares)?),
    ]))
}

/// An object of members that are JSON already.
fn object(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![b'{'];
    for (at, (name, value)) in members.iter().enumerate() {
        if at > 0 {
            out.push(b',');
        }
        name.write_json(&mut out);
        out.push(b':');
        out.extend_from_slice(value);
    }
    out.push(b'}');
    out
}

fn text(value: &str) -> Vec<u8> {
    let mut out = Vec::new();
    value.write_json(&mut out);
    out
}

fn texts(values: &[String]) -> Vec<u8> {
    let mut out = vec![b'['];
    out.extend(values.iter().map(|v| text(v)).collect::<Vec<_>>().join(&b','));
    out.push(b']');
    out
}
