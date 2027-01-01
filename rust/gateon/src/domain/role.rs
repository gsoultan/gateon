// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who may do what.

use gateon_proto::v1::RBACConfig;

/// May do everything.
pub const ADMIN: &str = "admin";
/// May change the configuration, and may not manage accounts.
pub const OPERATOR: &str = "operator";
/// May only read.
pub const VIEWER: &str = "viewer";

/// Whether `role` is one an account can have.
pub fn is_role(role: &str) -> bool {
    matches!(role, ADMIN | OPERATOR | VIEWER)
}

/// Looking, or changing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Looking.
    Read,
    /// Changing.
    Write,
}

/// What is looked at or changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resource {
    /// Accounts, and the tokens programs sign in with.
    Users,
    /// Routes.
    Routes,
    /// Services.
    Services,
    /// Entrypoints.
    Entrypoints,
    /// Middlewares.
    Middlewares,
    /// TLS options.
    TlsOptions,
    /// The settings of the gateway as a whole.
    Global,
    /// Everything at once: export and import.
    Config,
    /// Certificates and their keys.
    Certificates,
    /// The rules of the firewall.
    WafRules,
    /// How the gateway is doing, and what has happened to it.
    Diagnostics,
}

impl Resource {
    /// Its name in the configuration's role policies.
    fn name(self) -> &'static str {
        match self {
            Self::Users => "users",
            Self::Routes => "routes",
            Self::Services => "services",
            Self::Entrypoints => "entrypoints",
            Self::Middlewares => "middlewares",
            Self::TlsOptions => "tls_options",
            Self::Global => "global",
            Self::Config => "config",
            Self::Certificates => "certificates",
            Self::WafRules => "waf_rules",
            Self::Diagnostics => "diagnostics",
        }
    }
}

/// Whether `role` may. Role policies replace the built-in ones when they are
/// turned on; an administrator may do everything under either.
pub fn is_allowed(policies: Option<&RBACConfig>, role: &str, action: Action, resource: Resource) -> bool {
    if role == ADMIN {
        return true;
    }
    if let Some(policies) = policies.filter(|p| p.enabled) {
        let action = if action == Action::Read { "read" } else { "write" };
        let holds = |policy: &str, wanted: &str| policy == "*" || policy == wanted;
        return policies
            .roles
            .iter()
            .filter(|policy| policy.role == role)
            .flat_map(|policy| &policy.permissions)
            .any(|p| holds(&p.resource, resource.name()) && holds(&p.action, action));
    }
    match (role, action) {
        (OPERATOR, _) => resource != Resource::Users,
        (VIEWER, Action::Read) => !matches!(resource, Resource::Users | Resource::Config),
        _ => false,
    }
}
