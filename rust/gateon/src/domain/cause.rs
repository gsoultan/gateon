// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Why a request did not get what it asked for.

use super::policy::{Shows, Work};

/// Who turned a request away, as the dashboard tells them apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The firewall.
    Firewall,
    /// A limit on how many come.
    Rate,
    /// A list of countries.
    Countries,
    /// Who asks for credentials.
    Auth,
    /// Turnstile.
    Turnstile,
    /// Who checks signatures.
    Signature,
    /// Who keeps programs out.
    Bots,
    /// Who looks through uploads.
    Uploads,
    /// A trap.
    Deception,
    /// A block of whoever sent it.
    Mitigation,
    /// Any other check of what a request says.
    Checks,
    /// None of them.
    Other,
}

macro_rules! causes {
    ($($(#[$about:meta])* $name:ident: $stage:ident, $reason:literal, $series:expr;)*) => {
        /// Why a request did not get what it asked for. There are only these,
        /// so that nobody who sends one can make up another.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Cause {
            $($(#[$about])* $name,)*
        }

        impl Cause {
            /// All of them.
            pub const ALL: [Self; [$(Self::$name),*].len()] = [$(Self::$name),*];

            /// Who it was.
            pub const fn stage(self) -> Stage {
                match self { $(Self::$name => Stage::$stage,)* }
            }

            /// What it is called where failures are listed.
            pub const fn reason(self) -> &'static str {
                match self { $(Self::$name => $reason,)* }
            }

            /// The metric that has it as well, a label beside the route, and
            /// what that says.
            pub const fn series(self) -> Option<(&'static str, &'static str, &'static str)> {
                match self { $(Self::$name => $series,)* }
            }
        }
    };
}

causes! {
    /// The firewall refused it.
    Firewall: Firewall, "waf", None;
    /// The firewall refused the backend's answer.
    Leak: Other, "waf_response", None;
    /// The firewall ended what was said over a `WebSocket`.
    Socket: Other, "waf_websocket", Some(("middleware_waf_websocket_closed_total", "reason", "refused"));
    /// There were too many of its client, or tenant.
    Rate: Rate, "ratelimit:local", Some(("middleware_ratelimit_rejected_total", "limiter_type", "local"));
    /// There were too many of its client, or tenant, on all nodes.
    SharedRate: Rate, "ratelimit:redis", Some(("middleware_ratelimit_rejected_total", "limiter_type", "redis"));
    /// Its client has too many at once.
    Client: Other, "max_connections_per_ip", None;
    /// There are too many at once.
    Crowd: Other, "max_connections", None;
    /// It is too large.
    Large: Other, "max_request_body_bytes", None;
    /// Its client took too long to send it.
    Slow: Other, "read_timeout", None;
    /// It is from a country nobody may come from.
    Abroad: Countries, "geoip", None;
    /// It has no JWT that is good.
    Jwt: Auth, "auth:jwt", Some(("middleware_auth_failures_total", "auth_type", "jwt"));
    /// It has no PASETO that is good.
    Paseto: Auth, "auth:paseto", Some(("middleware_auth_failures_total", "auth_type", "paseto"));
    /// It has no key that is good.
    ApiKey: Auth, "auth:api_key", Some(("middleware_auth_failures_total", "auth_type", "api_key"));
    /// It has no password that is good.
    Basic: Auth, "auth:basic", Some(("middleware_auth_failures_total", "auth_type", "basic"));
    /// It has no token that its issuer knows.
    Opaque: Auth, "auth:oauth2", Some(("middleware_auth_failures_total", "auth_type", "oauth2"));
    /// Nobody signed in who may send it.
    Login: Auth, "auth:oidc", Some(("middleware_auth_failures_total", "auth_type", "oidc"));
    /// Who was asked about it said no.
    Forward: Auth, "auth:forward", Some(("middleware_auth_failures_total", "auth_type", "forward"));
    /// Its session belongs to somebody else's certificate.
    Binding: Auth, "auth:tls_binding", Some(("middleware_auth_failures_total", "auth_type", "tls_binding"));
    /// Nobody can have come so far since they were last seen.
    Leap: Auth, "auth:travel", Some(("middleware_auth_failures_total", "auth_type", "travel"));
    /// It is not signed as it has to be.
    Signature: Signature, "hmac", Some(("middleware_hmac_failures_total", "", ""));
    /// It did not show that a person sent it.
    Turnstile: Turnstile, "turnstile", Some(("middleware_turnstile_total", "outcome", "fail"));
    /// A program sent it.
    Bot: Bots, "bot", Some(("middleware_bot_management_total", "outcome", "blocked"));
    /// A browser has to do something first.
    Challenge: Bots, "bot:challenge", Some(("middleware_bot_management_total", "outcome", "challenge_served"));
    /// What it uploads may not come in.
    Upload: Uploads, "file_security", Some(("middleware_file_security_blocked_total", "reason", "file_security"));
    /// It fell for a trap.
    Trap: Deception, "deception", Some(("middleware_deception_blocked_total", "trap_type", "honeypot_triggered"));
    /// Whoever sent it is turned away.
    Blocked: Mitigation, "ip_mitigation", Some(("middleware_advanced_security_blocked_total", "threat_type", "ip_mitigation"));
    /// Its `GraphQL` asks for too much.
    Graphql: Checks, "graphql", Some(("middleware_advanced_security_blocked_total", "threat_type", "graphql"));
    /// It is not what the route's schema says.
    Schema: Checks, "schema", Some(("middleware_advanced_security_blocked_total", "threat_type", "schema"));
    /// A module of the operator's refused it.
    Module: Checks, "wasm", Some(("middleware_advanced_security_blocked_total", "threat_type", "wasm"));
    /// A rule of the operator's refused it.
    Policy: Other, "policy", None;
    /// It is not from an address that may send it.
    Address: Other, "ipfilter", None;
    /// The service gets a rest.
    Resting: Other, "circuit_open", None;
    /// No route takes it.
    Unrouted: Other, "no_route", None;
    /// It is no request that could be read.
    Malformed: Other, "malformed", None;
    /// It came without TLS.
    Plain: Other, "https_required", None;
    /// Its connection was made for a host that asks for something else.
    Misdirected: Other, "misdirected", None;
    /// Its route cannot be served as it is written.
    Broken: Other, "route_not_available", None;
    /// The backend cannot be reached, or there is none.
    Down: Other, "service_down", None;
    /// The backend did not answer in time.
    Silent: Other, "timeout", None;
    /// The client went before it had its answer.
    Left: Other, "client_gone", None;
    /// The backend works on as many as it may.
    Full: Other, "backend_max_inflight", None;
    /// Too much is looked through already.
    Busy: Other, "inspection_busy", None;
    /// Anything else.
    Other: Other, "other", None;
}

impl Cause {
    /// Why a middleware that does this turns a request away.
    pub const fn of(work: &Work) -> Self {
        match work {
            Work::Firewall(_) | Work::Recognition(_) => Self::Firewall,
            Work::Rate(_) => Self::Rate,
            Work::InFlight(_) => Self::Crowd,
            Work::Body(_) => Self::Large,
            Work::Countries(_) => Self::Abroad,
            Work::Auth(auth) => match auth.shows {
                Shows::Jwt { .. } => Self::Jwt,
                Shows::Paseto { .. } => Self::Paseto,
                Shows::ApiKey { .. } => Self::ApiKey,
                Shows::Basic { .. } => Self::Basic,
                Shows::Opaque { .. } => Self::Opaque,
            },
            Work::Login(_) => Self::Login,
            Work::Forward(_) => Self::Forward,
            Work::Binding(_) => Self::Binding,
            Work::Signature(_) => Self::Signature,
            Work::Turnstile(_) => Self::Turnstile,
            Work::Bots(_) => Self::Bot,
            Work::Pow(_) => Self::Challenge,
            Work::Uploads(_) => Self::Upload,
            Work::Honeypot(_) | Work::Decoys(_) => Self::Trap,
            Work::Graphql(_) => Self::Graphql,
            Work::Schema(_) => Self::Schema,
            Work::Module(_) => Self::Module,
            Work::Rules(_) => Self::Policy,
            Work::Addresses(_) => Self::Address,
            Work::Breaker(_) => Self::Resting,
            _ => Self::Other,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn each_has_a_name_of_its_own() {
        let names: BTreeSet<_> = Cause::ALL.iter().map(|cause| cause.reason()).collect();
        assert_eq!(names.len(), Cause::ALL.len());
        let series: Vec<_> = Cause::ALL.iter().filter_map(|cause| cause.series()).collect();
        assert_eq!(series.iter().collect::<BTreeSet<_>>().len(), series.len(), "no two are added up in the same one");
        assert!(Cause::ALL.iter().enumerate().all(|(at, cause)| *cause as usize == at));
    }
}
