// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Export and import.

use beerus::httpx::HttpInput;
use beerus::{Error, Result};
use gateon_proto::json::{encode_items, indent, read_list};
use kinetio_http::json::{Error as JsonError, Parser, ToJson};
use kinetio_http::protobuf::Message;

use super::api::{Access, Api, At, nothing};
use crate::domain::fail;
use crate::domain::role::{Action, Resource};
use crate::usecase::{Bundle, Control, Imported};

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
        let work = move |c: &Control| Ok(c.import(bundle, is_admin));
        return at.change(("import", "config"), details, work).await.map(|done| report(&done));
    }
    let ((created, updated), problems) =
        at.run(move |c| Ok((c.preview(bundle.clone()), c.rehearse(bundle, is_admin).refused))).await?;
    let mut diff = vec![("created", write_bundle(&created)?), ("updated", write_bundle(&updated)?)];
    diff.extend((!problems.is_empty()).then(|| ("refused", texts(&problems))));
    Ok(object(&[("success", b"true".into()), ("dry_run", b"true".into()), ("diff", object(&diff))]))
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
