// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! `ClamAV` on the gateway's host.

use beerus::Result;
use gateon_proto::v1;

use super::api::{Access, Api, At, json, nothing};
use crate::domain::fail::{BUSY, NOT_READY};
use crate::domain::role::{Action, Resource};

/// Whether it is begun, and otherwise why not. What the host lacks is an
/// answer the dashboard shows, and no error.
fn begun(done: Result<()>, what: &str) -> Result<(bool, String)> {
    match done {
        Ok(()) => Ok((true, what.into())),
        Err(e) if [*BUSY, *NOT_READY].contains(&e.code) => Ok((false, e.message)),
        Err(e) => Err(e),
    }
}

/// A request that can be empty.
fn perhaps(input: &beerus::httpx::HttpInput<'_>) -> Result<v1::UninstallClamavRequest> {
    if input.body().trim_ascii().is_empty() { Ok(v1::UninstallClamavRequest::default()) } else { json(input) }
}

/// Binds them.
pub fn bind(api: &mut Api) {
    let host = Access::Administrator(Action::Write, Resource::Global);
    api.op("InstallClamav", host).rest("POST /v1/security/clamav/install", json).run(
        async |at: At, asked: v1::InstallClamavRequest| {
            let note = at.says("install", "clamav", format!("ClamAV is to be installed ({})", asked.mode.as_str_name()));
            let done =
                at.run(move |c| begun(c.install_clamav(asked.mode, &asked.sudo_password, note), "Installation started")).await;
            done.map(|(success, message)| v1::InstallClamavResponse { success, message })
        },
    );
    api.op("UninstallClamav", host).rest("POST /v1/security/clamav/uninstall", perhaps).run(
        async |at: At, asked: v1::UninstallClamavRequest| {
            let note = at.says("uninstall", "clamav", "ClamAV is to be removed".into());
            let done = at.run(move |c| begun(c.remove_clamav(&asked.sudo_password, note), "Removal started")).await;
            done.map(|(success, message)| v1::UninstallClamavResponse { success, message })
        },
    );
    api.op("RunDeepScan", Access::Role(Action::Write, Resource::Global)).rest("POST /v1/security/clamav/scan", nothing).run(
        async |at: At, _: v1::RunDeepScanRequest| {
            let note = at.says("run_scan", "clamav", "A scan of the host is to begin".into());
            at.run(move |c| {
                let (success, message) = begun(c.scan_host(note).map(drop), "The host is being scanned")?;
                Ok(v1::RunDeepScanResponse { success, message, status: Some(c.scan_status()) })
            })
            .await
        },
    );
    api.op("GetClamavScanStatus", Access::Role(Action::Read, Resource::Global))
        .rest("GET /v1/security/clamav/scan-status", nothing)
        .run(async |at: At, _: v1::GetClamavScanStatusRequest| {
            let status = Some(at.control.scan_status());
            Ok(v1::GetClamavScanStatusResponse { success: true, message: String::new(), status })
        });
}
