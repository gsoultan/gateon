// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Certificates.

use beerus::httpx::HttpInput;
use beerus::{Error, Result};
use gateon_proto::v1;
use kinetio_http::json::{self as writer, FromJson, ToJson};

use super::api::{Access, Api, At, nothing, number};
use super::form;
use crate::domain::certificate::built_ins;
use crate::domain::fail;
use crate::domain::role::{Action, Resource};
use crate::usecase::{Control, Stored};

/// A certificate or key as it is pasted.
#[derive(Clone, FromJson)]
struct Pasted {
    content: String,
    r#type: Option<String>,
}

#[derive(ToJson)]
struct Answer {
    path: String,
}

/// Binds them.
pub fn bind(api: &mut Api) {
    let (read, write) = (Access::Role(Action::Read, Resource::Certificates), Access::Role(Action::Write, Resource::Certificates));
    api.op("ListCertificates", read).rest("GET /v1/certs", nothing).run_json(async |at: At, (): ()| {
        let held = at.control.config().tls.as_ref().map(|t| t.certificates.clone()).unwrap_or_default();
        if held.is_empty() {
            return Ok(b"null".into());
        }
        let shown = at.run(move |c| Ok(c.validated(held))).await?;
        gateon_proto::json::encode_items(&shown).map_err(Error::internal)
    });
    api.op("ListBuiltinCertificateAuthorities", read)
        .rest("GET /v1/certs/builtin", |input| {
            let page_size = number(input, "pageSize").max(number(input, "page_size"));
            Ok(v1::ListBuiltinCertificateAuthoritiesRequest { page: number(input, "page"), page_size })
        })
        .run(async |_: At, asked: v1::ListBuiltinCertificateAuthoritiesRequest| {
            let all = built_ins()?;
            let (page, size) = (usize::try_from(asked.page).unwrap_or(0), usize::try_from(asked.page_size).unwrap_or(0));
            let total_count = i32::try_from(all.len()).unwrap_or(i32::MAX);
            let size = if size == 0 { all.len() } else { size };
            let authorities = all.into_iter().skip(page.saturating_mul(size)).take(size).collect();
            Ok(v1::ListBuiltinCertificateAuthoritiesResponse {
                authorities,
                total_count,
                page: asked.page,
                page_size: asked.page_size,
            })
        });
    api.op("UploadCertificate", write).rest("POST /v1/certs/upload", uploaded).run_json(async |at: At, file: form::Upload| {
        store(&at, "upload", move |c| c.store_certificate(&file.name, &file.content)).await
    });
    api.op("PasteCertificate", write)
        .rest("POST /v1/certs/paste", |input| {
            let pasted: Pasted = writer::from_slice(input.body()).map_err(|e| fail::invalid(format!("invalid json: {e}")))?;
            Ok(pasted)
        })
        .run_json(async |at: At, pasted: Pasted| {
            let kind = pasted.r#type.unwrap_or_default();
            store(&at, "paste", move |c| c.paste_certificate(&pasted.content, &kind)).await
        });
}

fn uploaded(input: &HttpInput<'_>) -> Result<form::Upload> {
    form::file(input.header("content-type"), input.body(), "file")
}

async fn store(at: &At, how: &'static str, work: impl FnOnce(&Control) -> Result<Stored> + Send + 'static) -> Result<Vec<u8>> {
    // By its fingerprint: the entry must not hold a key.
    let details = |stored: &Stored| {
        let verb = if stored.is_replaced { "Replaced" } else { "Wrote" };
        format!("{verb} {} (sha256 {})", stored.path, stored.fingerprint)
    };
    let stored = at.change((how, "certificate"), details, work).await?;
    Ok(writer::to_vec(&Answer { path: stored.path }))
}
