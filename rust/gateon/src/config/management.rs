// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Where the management listener is, and whom it answers.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

use beerus::Result;
use gateon_proto::v1::{CorsConfig, ManagementConfig};

use super::env::Env;
use crate::domain::fail::invalid;
use crate::domain::network::Network;
use crate::domain::policy::Cors;

/// The port of the management API.
pub const PORT: u16 = 8080;
const LOOPBACK: &str = "127.0.0.1,::1";

/// The management listener, from the environment and the configuration.
#[derive(Clone, Debug)]
pub struct Management {
    /// Where it listens.
    pub addr: SocketAddr,
    /// The only name it answers to; any, when none is set.
    pub host: Option<String>,
    /// Who may connect.
    pub allowed: Vec<Network>,
    /// Other sites that may send changes, as `scheme://host[:port]`.
    pub origins: Vec<String>,
    /// What their pages are told; nothing when there are none.
    pub cors: Option<Cors>,
}

fn list(text: &str) -> impl Iterator<Item = &str> {
    text.split(',').map(str::trim).filter(|t| !t.is_empty())
}

fn is_origin(text: &str) -> bool {
    let host = text.strip_prefix("https://").or_else(|| text.strip_prefix("http://"));
    host.is_some_and(|h| !h.is_empty() && !h.contains(['/', '?', '#', '@', '*']))
}

/// What a page has to read for a call to work at all. What is configured
/// comes in addition, or it would break every one of them.
const EXPOSED: [&str; 3] = ["Grpc-Status", "Grpc-Message", "Grpc-Encoding"];

/// What the pages of `origins` are told.
fn cors(env: &Env, config: Option<&CorsConfig>, origins: &[String]) -> Option<Cors> {
    let usual = CorsConfig::default();
    let config = config.unwrap_or(&usual);
    let or = |list: &[String], usual: &[&str]| {
        let said: Vec<_> = list.iter().map(|one| one.trim().to_owned()).filter(|one| !one.is_empty()).collect();
        if said.is_empty() { usual.iter().map(|one| (*one).to_owned()).collect() } else { said }
    };
    let mut exposed = or(&[], &EXPOSED);
    exposed.extend(
        or(&config.exposed_headers, &[]).into_iter().filter(|one| !EXPOSED.iter().any(|own| own.eq_ignore_ascii_case(one))),
    );
    (!origins.is_empty()).then(|| Cors {
        origins: origins.to_vec(),
        methods: or(&config.allowed_methods, &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]),
        headers: or(&config.allowed_headers, &["*"]),
        exposed,
        has_credentials: config.allow_credentials || env.management.has_credentials,
        age: u32::try_from(config.max_age).unwrap_or(0),
    })
}

impl Management {
    /// Reads both.
    ///
    /// # Errors
    /// For an address, port, network or origin that is not one. Left out, a
    /// network would shut its people out and nobody would know why.
    pub fn of(env: &Env, config: Option<&ManagementConfig>) -> Result<Self> {
        let named = |of: &Option<String>, in_config: fn(&ManagementConfig) -> &String| {
            of.clone().or_else(|| config.map(in_config).cloned()).filter(|t| !t.is_empty())
        };
        let bind = named(&env.management.bind, |c| &c.bind).unwrap_or_else(|| "127.0.0.1".into());
        let port = match env.management.port {
            Some(port) => port,
            None => match config.map(|c| c.port.trim()).filter(|p| !p.is_empty()) {
                Some(port) => port.parse().map_err(|_| invalid(format!("management.port is {port:?}, which is not a port")))?,
                None => env.port.unwrap_or(PORT),
            },
        };
        let host = bind.trim_matches(['[', ']']);
        let addr = (host, port).to_socket_addrs().ok().and_then(|mut found| found.next());
        let addr = addr.ok_or_else(|| invalid(format!("management.bind is {bind:?}, which is not an address of this host")))?;
        let in_config = config.map(|c| c.allowed_ips.join(",")).filter(|ips| !ips.is_empty());
        let allowed = env.management.allowed_ips.clone().or(in_config).unwrap_or_else(|| LOOPBACK.into());
        let allowed = list(&allowed).map(|ip| {
            Network::parse(ip).ok_or_else(|| invalid(format!("management.allowed_ips: {ip:?} is not an address or a network")))
        });
        let in_config = config.and_then(|c| c.cors.as_ref()).map(|c| c.allowed_origins.join(",")).filter(|o| !o.is_empty());
        let origins = in_config.or_else(|| env.management.origins.clone()).unwrap_or_default();
        // "*" was a way to let every site read; none may write.
        let origins = list(&origins).filter(|o| *o != "*").map(|origin| {
            if is_origin(origin) {
                Ok(origin.to_ascii_lowercase())
            } else {
                Err(invalid(format!("management.cors.allowed_origins: {origin:?} is not scheme://host[:port]")))
            }
        });
        let origins = origins.collect::<Result<Vec<_>>>()?;
        Ok(Self {
            addr,
            cors: cors(env, config.and_then(|c| c.cors.as_ref()), &origins),
            host: env.management.host.clone().or_else(|| host.parse::<IpAddr>().is_err().then(|| host.to_ascii_lowercase())),
            allowed: allowed.collect::<Result<_>>()?,
            origins,
        })
    }

    /// Whether anybody who can reach the host may connect.
    pub fn is_open_to_all(&self) -> bool {
        self.addr.ip().is_unspecified() && self.allowed.iter().any(Network::is_everyone)
    }
}

/// Whether entrypoints answer for the management API. A list of hosts for it
/// keeps nobody away: the client writes which host it asks for.
pub fn is_public(env: &Env, config: Option<&ManagementConfig>) -> bool {
    env.management.is_public || config.is_some_and(|c| c.allow_public_management || !c.allowed_hosts.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::env::ManagementEnv;

    #[test]
    fn the_environment_goes_before_the_configuration() -> Result<()> {
        let mut env = Env::read()?;
        env.management = ManagementEnv::default();
        env.port = Some(7000);
        let nothing = Management::of(&env, None)?;
        assert_eq!((nothing.addr.to_string().as_str(), nothing.host, nothing.allowed.len()), ("127.0.0.1:7000", None, 2));
        let config = ManagementConfig {
            bind: "0.0.0.0".into(),
            port: "9000".into(),
            allowed_ips: vec!["0.0.0.0/0".into()],
            ..ManagementConfig::default()
        };
        let open = Management::of(&env, Some(&config))?;
        assert!(open.addr.port() == 9000 && open.is_open_to_all());
        env.management.port = Some(9001);
        env.management.allowed_ips = Some("10.0.0.0/8, 192.0.2.1".into());
        let closed = Management::of(&env, Some(&config))?;
        assert!(closed.addr.port() == 9001 && closed.allowed.len() == 2 && !closed.is_open_to_all());
        Ok(())
    }

    #[test]
    fn what_is_not_understood_is_refused() -> Result<()> {
        let env = Env::read()?;
        for (name, config) in [
            ("port", ManagementConfig { port: "http".into(), ..ManagementConfig::default() }),
            ("allowed_ips", ManagementConfig { allowed_ips: vec!["office".into()], ..ManagementConfig::default() }),
            ("bind", ManagementConfig { bind: "no such host".into(), ..ManagementConfig::default() }),
        ] {
            let refusal = Management::of(&env, Some(&config)).err().map(|e| e.message).unwrap_or_default();
            assert!(refusal.contains(name), "{name}: {refusal}");
        }
        for (text, is_one) in [
            ("https://a.example", true),
            ("http://a.example:8080", true),
            ("a.example", false),
            ("https://a.example/x", false),
            ("https://*.example", false),
        ] {
            assert_eq!(is_origin(text), is_one, "{text}");
        }
        Ok(())
    }
}
