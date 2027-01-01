// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What may be configured.

use beerus::Result;
use gateon_proto::v1::TLSOption;

use super::fail::invalid;

const VERSIONS: [&str; 2] = ["TLS1.2", "TLS1.3"];
const CLIENT_AUTH: [&str; 5] =
    ["NoClientCert", "RequestClientCert", "RequireAnyClientCert", "VerifyClientCertIfGiven", "RequireAndVerifyClientCert"];

/// Whether a set of TLS options can be put in force. One that cannot is
/// refused when it is saved: kept, it would be a setting that does nothing.
///
/// # Errors
/// Which field cannot, and what it may be.
pub fn check_tls_option(option: &TLSOption) -> Result<()> {
    let rank = |field: &str, version: &str| match VERSIONS.iter().position(|v| *v == version) {
        Some(rank) => Ok(Some(rank)),
        None if version.is_empty() => Ok(None),
        None => Err(invalid(format!("{field} is {version:?}; this gateway speaks {}", VERSIONS.join(" and ")))),
    };
    let least = rank("minTlsVersion", &option.min_tls_version)?;
    let most = rank("maxTlsVersion", &option.max_tls_version)?;
    if let (Some(least), Some(most)) = (least, most)
        && least > most
    {
        return Err(invalid("minTlsVersion is newer than maxTlsVersion, which leaves no version to speak"));
    }
    let auth = option.client_auth_type.as_str();
    if !auth.is_empty() && !CLIENT_AUTH.contains(&auth) {
        return Err(invalid(format!("clientAuthType is {auth:?}; it is one of {}", CLIENT_AUTH.join(", "))));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_that_cannot_be_kept_are_refused() {
        for (least, most, auth, is_allowed) in [
            ("", "", "", true),
            ("TLS1.2", "TLS1.3", "RequireAndVerifyClientCert", true),
            ("TLS1.3", "", "", true),
            ("TLS1.0", "", "", false),
            ("TLS1.3", "TLS1.2", "", false),
            ("", "tls1.3", "", false),
            ("", "", "Always", false),
        ] {
            let option = TLSOption {
                min_tls_version: least.into(),
                max_tls_version: most.into(),
                client_auth_type: auth.into(),
                ..TLSOption::default()
            };
            assert_eq!(check_tls_option(&option).is_ok(), is_allowed, "{least:?} {most:?} {auth:?}");
        }
    }
}
