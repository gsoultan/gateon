// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What may be configured.

use beerus::Result;
use gateon_proto::v1::{Middleware, Route, TLSOption};

use super::fail::invalid;
use super::policy::Policy;
use super::rule::Rule;
use super::withheld;

const VERSIONS: [&str; 2] = ["TLS1.2", "TLS1.3"];
const PROTOCOLS: [&str; 3] = ["h2", "http/1.1", "h3"];
const CLIENT_AUTH: [&str; 5] =
    ["NoClientCert", "RequestClientCert", "RequireAnyClientCert", "VerifyClientCertIfGiven", "RequireAndVerifyClientCert"];

/// Whether a route can be chosen and served.
///
/// # Errors
/// What keeps it from that.
pub fn check_route(route: &Route) -> Result<()> {
    if route.service_id.is_empty() {
        return Err(invalid("missing service_id"));
    }
    let kind = route.r#type.to_ascii_lowercase();
    if !["", "http", "grpc", "graphql", "tcp", "udp"].contains(&kind.as_str()) {
        return Err(invalid(format!("route type {kind:?} is not http, grpc, graphql, tcp or udp")));
    }
    if !route.rule.trim().is_empty() {
        return Rule::parse(&route.rule).map(drop);
    }
    // TCP and UDP are chosen by entrypoint.
    if matches!(kind.as_str(), "tcp" | "udp") { Ok(()) } else { Err(invalid("missing rule (required for http/grpc routes)")) }
}

/// Whether a middleware is of a kind there is, with whole settings.
///
/// # Errors
/// What is wrong with it.
pub fn check_middleware(middleware: &Middleware) -> Result<()> {
    let held = withheld::held(middleware);
    if !held.is_empty() {
        return Err(invalid(format!("{}: the placeholder for a stored secret is no value", held.join(", "))));
    }
    Policy::read(middleware).map(drop)
}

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
    if let Some(protocol) = option.alpn_protocols.iter().find(|p| !PROTOCOLS.contains(&p.trim())) {
        return Err(invalid(format!("alpnProtocols has {protocol:?}; this gateway speaks {}", PROTOCOLS.join(" and "))));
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
        let of = |protocol: &str| TLSOption { alpn_protocols: vec!["h2".into(), protocol.into()], ..TLSOption::default() };
        assert!(check_tls_option(&of("http/1.1")).is_ok() && check_tls_option(&of("grpc-exp")).is_err());
    }
}
