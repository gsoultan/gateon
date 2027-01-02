// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Mutual TLS to services, and the certificates the gateway renews.

use beerus::httpx::HttpInput;
use beerus::{Code, Error, Result};
use gateon_proto::v1;

use super::accounts::id;
use super::api::{Access, Api, At, json, number};
use crate::domain::role::{Action, Resource};

/// The page a list is asked for.
fn page(input: &HttpInput<'_>) -> (i32, i32) {
    (number(input, "page"), number(input, "pageSize").max(number(input, "page_size")))
}

/// These write a service, and sign certificates: both have to be allowed.
fn certifies(at: &At) -> Result<()> {
    if at.may(Action::Write, Resource::Certificates) {
        return Ok(());
    }
    Err(Error::new(Code::FORBIDDEN, "mutual TLS to a service needs write access to services and certificates"))
}

/// Binds them.
pub fn bind(api: &mut Api) {
    api.op("ListManagedCertificates", Access::Role(Action::Read, Resource::Certificates))
        .rest("GET /v1/certs/managed", |input| {
            let (page, page_size) = page(input);
            Ok(v1::ListManagedCertificatesRequest { page, page_size })
        })
        .run(async |at: At, asked: v1::ListManagedCertificatesRequest| at.run(move |c| c.managed_certificates(&asked)).await);
    api.op("ListServiceInstanceCertificates", Access::Role(Action::Read, Resource::Services))
        .rest("GET /v1/services/{id}/certificates", |input| {
            let (page, page_size) = page(input);
            Ok(v1::ListServiceInstanceCertificatesRequest { service_id: id(input)?, page, page_size })
        })
        .run(async |at: At, asked: v1::ListServiceInstanceCertificatesRequest| {
            at.run(move |c| c.instance_certificates(&asked)).await
        });
    let write = Access::Role(Action::Write, Resource::Services);
    api.op("SetServiceMutualTLS", write)
        .rest("PUT /v1/services/{id}/mtls", |input| Ok(v1::SetServiceMutualTLSRequest { service_id: id(input)?, ..json(input)? }))
        .run(set);
    api.op("IssueServiceInstanceCertificate", write)
        .rest("POST /v1/services/{id}/certificates", |input| {
            Ok(v1::IssueServiceInstanceCertificateRequest { service_id: id(input)?, ..json(input)? })
        })
        .run(issue);
    api.op("RevokeServiceInstanceCertificate", write)
        .rest("DELETE /v1/services/{id}/certificates/{serial}", |input| {
            let serial = input.path("serial").map(std::borrow::Cow::into_owned).unwrap_or_default();
            Ok(v1::RevokeServiceInstanceCertificateRequest { service_id: id(input)?, serial })
        })
        .run(revoke);
}

async fn set(at: At, asked: v1::SetServiceMutualTLSRequest) -> Result<v1::SetServiceMutualTLSResponse> {
    certifies(&at)?;
    let is_admin = at.is_admin();
    let details = format!("Set mutual TLS of service {} to {}", asked.service_id, asked.enabled);
    at.change(("update", "service"), move |_: &_| details, move |c| c.set_mutual_tls(&asked, is_admin)).await
}

async fn issue(at: At, asked: v1::IssueServiceInstanceCertificateRequest) -> Result<v1::IssueServiceInstanceCertificateResponse> {
    certifies(&at)?;
    let by = at.caller.signed_in()?.username.clone();
    // The entry names it by its fingerprint: the key is in the answer alone.
    let details = |issued: &v1::IssueServiceInstanceCertificateResponse| {
        let told = issued.certificate.clone().unwrap_or_default();
        format!(
            "Issued certificate {} (sha256 {}) to instance {} of service {}",
            told.serial, told.fingerprint, told.instance, told.service_id
        )
    };
    at.change(("create", "service_certificate"), details, move |c| c.issue_instance(&asked, &by)).await
}

async fn revoke(
    at: At,
    asked: v1::RevokeServiceInstanceCertificateRequest,
) -> Result<v1::RevokeServiceInstanceCertificateResponse> {
    certifies(&at)?;
    let details = |told: &v1::ServiceInstanceCertificate| {
        format!(
            "Revoked certificate {} (sha256 {}) of instance {} of service {}",
            told.serial, told.fingerprint, told.instance, told.service_id
        )
    };
    let revoked = at.change(("delete", "service_certificate"), details, move |c| c.revoke_instance(&asked)).await?;
    Ok(v1::RevokeServiceInstanceCertificateResponse { certificate: Some(revoked) })
}
