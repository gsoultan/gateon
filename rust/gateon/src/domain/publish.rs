// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What somebody asks for who publishes an app: this host, from these
//! servers.

use std::net::IpAddr;

use beerus::Result;
use gateon_proto::v1::{
    self, CertificateKeyType, CertificateSource, ClientAuthority, Middleware, PublishProfile, PublishRequest, TlsVersionPolicy,
};

use super::certificate::BUILT_IN;
use super::fail::invalid;
use super::target::split;

/// What one request may carry.
const MOST_TARGETS: usize = 64;
const MOST_ORIGINS: usize = 16;
const MOST_ENTRYPOINTS: usize = 16;
const MOST_HOST: usize = 253;
const MOST_PATH: usize = 512;
/// How many names of a host its zone is looked for under.
const MOST_ZONES: usize = 6;

/// The client authority of the certificate Cloudflare shares among all of
/// its customers.
pub const SHARED_AUTHORITY: &str = "publish-cloudflare-origin-pull";
/// The one of the certificates this gateway gives to zones.
pub const ZONE_AUTHORITY: &str = "publish-gateon-origin-pull";

/// A request that can be carried out as it is written.
#[derive(Clone, Debug)]
pub struct Spec {
    /// As it was sent.
    pub asked: PublishRequest,
    /// In lower case.
    pub host: String,
    /// Starts with a slash.
    pub path: String,
    /// The policies it gets.
    pub profile: PublishProfile,
    /// Whether the servers speak gRPC.
    pub is_grpc: bool,
    /// The servers.
    pub targets: Vec<v1::Target>,
    /// How they are chosen from.
    pub balancing: String,
    /// Whether TLS 1.2 will do.
    pub takes_tls12: bool,
    /// Whether the certificate's key is RSA, for an old client.
    pub is_rsa: bool,
    /// Who signs its certificate.
    pub source: CertificateSource,
    /// Whether visitors come through Cloudflare.
    pub is_proxied: bool,
    /// The pages that may call it with gRPC-Web; none when it is not
    /// translated.
    pub origins: Vec<String>,
    /// What the service is called.
    pub service: String,
}

/// Who may connect to a published route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Callers {
    /// Anybody.
    Any,
    /// Who shows Cloudflare's shared certificate.
    Cloudflare,
    /// Who shows the one this gateway gave to the zone.
    Zone,
}

/// A host's name as it is compared.
pub fn host_name(host: &str) -> String {
    let host = host.trim().to_ascii_lowercase();
    host.strip_suffix('.').unwrap_or(&host).to_owned()
}

fn is_name(host: &str) -> bool {
    let is_label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    // A name that ends in a number is an address to some.
    let is_top = |label: &str| !label.bytes().all(|b| b.is_ascii_digit());
    host.len() <= MOST_HOST && host.split('.').all(is_label) && host.rsplit('.').next().is_some_and(is_top)
}

/// The names a zone with `host` in it can have, the longest first. None
/// when it is no host of the Internet.
pub fn zones(host: &str) -> Vec<&str> {
    if !is_name(host) {
        return Vec::new();
    }
    std::iter::successors(Some(host), |name| Some(name.split_once('.')?.1))
        .filter(|name| name.contains('.'))
        .take(MOST_ZONES)
        .collect()
}

fn host_of(asked: &PublishRequest) -> Result<String> {
    let host = host_name(&asked.host);
    if host.is_empty() {
        return Err(invalid("a host is required"));
    }
    if host.contains('*') {
        return Err(invalid("a wildcard host cannot be published; name the host, such as app.example.com"));
    }
    if zones(&host).is_empty() {
        return Err(invalid(format!("{:?} is not the name of a host on the Internet", asked.host)));
    }
    Ok(host)
}

fn path_of(asked: &PublishRequest) -> Result<String> {
    let path = Some(asked.path_prefix.trim()).filter(|path| !path.is_empty()).unwrap_or("/");
    let is_odd = |c: char| c.is_whitespace() || c.is_control() || "`\"'?#\\".contains(c);
    if !path.starts_with('/') || path.len() > MOST_PATH || path.contains(is_odd) {
        return Err(invalid(format!("path prefix {path:?} must start with / and have no spaces, quotes, ? or #")));
    }
    Ok(path.to_owned())
}

/// A target with a scheme and a port. A URL that says another protocol is
/// not silently read as this one.
fn target(asked: &v1::Target, protocol: &str) -> Result<v1::Target> {
    let text = asked.url.trim();
    let (scheme, rest) = text.split_once("://").unwrap_or((protocol, text));
    if !scheme.eq_ignore_ascii_case(protocol) {
        return Err(invalid(format!("instance {text:?} uses {scheme}, but the protocol is {protocol}")));
    }
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let is_plain = !rest.contains(['/', '@', '?', '#']) && !rest.contains(char::is_whitespace);
    if !is_plain || !split(rest).is_some_and(|(host, port)| !host.is_empty() && port.is_some_and(|p| p > 0)) {
        return Err(invalid(format!("instance {text:?} must be an address and a port, such as 10.0.0.12:8080")));
    }
    Ok(v1::Target {
        url: format!("{protocol}://{rest}"),
        weight: asked.weight.max(1),
        protocol: protocol.to_owned(),
        ..v1::Target::default()
    })
}

fn targets(asked: &PublishRequest, protocol: &str) -> Result<Vec<v1::Target>> {
    if !asked.existing_service_id.is_empty() || !asked.discovery_url.is_empty() {
        return Ok(Vec::new());
    }
    let one = [v1::Target { url: asked.upstream_url.clone(), weight: 1, ..v1::Target::default() }];
    let named = match &asked.upstream_targets[..] {
        [] if asked.upstream_url.is_empty() => {
            return Err(invalid("a server is required: an address, several instances, a registry or an existing service"));
        }
        [] => &one,
        several => several,
    };
    if named.len() > MOST_TARGETS {
        return Err(invalid(format!("at most {MOST_TARGETS} instances can be published at once")));
    }
    named.iter().map(|one| target(one, protocol)).collect()
}

/// The pages that may call a gRPC app.
fn origins(asked: &PublishRequest, host: &str) -> Result<Vec<String>> {
    if asked.grpc_web_origins.len() > MOST_ORIGINS {
        return Err(invalid(format!("at most {MOST_ORIGINS} browser origins can be allowed")));
    }
    let origin = |text: &String| {
        let text = text.trim();
        let is_origin = text.split_once("://").is_some_and(|(scheme, authority)| {
            matches!(scheme, "https" | "http")
                && !authority.contains(['/', '@', '?', '#', '*', ','])
                && split(authority).is_some_and(|(host, _)| !host.is_empty() && !host.contains(char::is_whitespace))
        });
        let refused = || {
            invalid(format!("browser origin {text:?} must be a scheme and a host, such as https://www.example.com, without *"))
        };
        is_origin.then(|| text.to_owned()).ok_or_else(refused)
    };
    let own = std::iter::once(Ok(format!("https://{host}")));
    own.chain(asked.grpc_web_origins.iter().map(origin)).collect()
}

fn balancing(asked: &PublishRequest) -> Result<String> {
    let name = asked.load_balancer_policy.trim();
    match name {
        "" => Ok("round_robin".into()),
        "round_robin" | "least_conn" | "weighted_round_robin" | "intelligent" => Ok(name.to_owned()),
        _ => Err(invalid(format!("load balancing {name:?} is not round_robin, least_conn, weighted_round_robin or intelligent"))),
    }
}

impl Spec {
    /// Reads a request and fills in what it leaves open.
    ///
    /// # Errors
    /// What of it cannot be carried out as it is written.
    pub fn of(asked: PublishRequest) -> Result<Self> {
        let (host, path) = (host_of(&asked)?, path_of(&asked)?);
        let protocol = asked.upstream_protocol.trim().to_ascii_lowercase();
        let (protocol, is_grpc) = match protocol.as_str() {
            "" | "http" => ("http", false),
            "https" => ("https", false),
            "h2c" => ("h2c", true),
            "h2" => ("h2", true),
            _ => return Err(invalid(format!("upstream protocol {protocol:?} is not http, https, h2c or h2"))),
        };
        if asked.certificate_source == CertificateSource::Existing && asked.existing_certificate_id.is_empty() {
            return Err(invalid("an existing certificate must be chosen"));
        }
        if asked.entrypoint_ids.len() > MOST_ENTRYPOINTS {
            return Err(invalid(format!("at most {MOST_ENTRYPOINTS} listeners can be chosen")));
        }
        let service = Some(asked.service_name.trim()).filter(|name| !name.is_empty());
        Ok(Self {
            targets: targets(&asked, protocol)?,
            balancing: balancing(&asked)?,
            origins: if is_grpc && !asked.grpc_web_disabled { origins(&asked, &host)? } else { Vec::new() },
            service: service.map_or_else(|| host.replace('.', "-"), str::to_owned),
            profile: if asked.profile == PublishProfile::Unspecified { PublishProfile::WebApp } else { asked.profile },
            source: if asked.certificate_source == CertificateSource::Unspecified {
                CertificateSource::Auto
            } else {
                asked.certificate_source
            },
            takes_tls12: asked.tls_versions == TlsVersionPolicy::Tls12And13,
            is_rsa: asked.key_type == CertificateKeyType::Rsa2048,
            is_proxied: !asked.dns_only,
            host,
            path,
            is_grpc,
            asked,
        })
    }

    /// The rule of its route.
    pub fn rule(&self) -> String {
        let host = format!("Host(`{}`)", self.host);
        if self.path == "/" { host } else { format!("{host} && PathPrefix(`{}`)", self.path) }
    }

    /// The policies it gets, in the order they are met. They are shared: ten
    /// published apps have four of them, not forty.
    pub fn policies(&self) -> Vec<Middleware> {
        let of = |name: &str, kind: &str, config: &[(&str, &str)]| Middleware {
            name: name.into(),
            r#type: kind.into(),
            config: config.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect(),
            ..Middleware::default()
        };
        let waf = || of("publish-waf", "waf", &[("paranoia_level", "1")]);
        let limit = || {
            let config = [("requests_per_minute", "600"), ("burst", "100"), ("strategy", "ip"), ("storage", "local")];
            of("publish-ratelimit", "ratelimit", &config)
        };
        let headers = || {
            let config = [
                ("set_response_X-Content-Type-Options", "nosniff"),
                ("set_response_X-Frame-Options", "SAMEORIGIN"),
                ("set_response_Referrer-Policy", "strict-origin-when-cross-origin"),
                ("sts_seconds", "31536000"),
            ];
            of("publish-security-headers", "headers", &config)
        };
        let mut policies = match self.profile {
            PublishProfile::Minimal => Vec::new(),
            PublishProfile::Api => vec![waf(), limit()],
            PublishProfile::WebApp | PublishProfile::Unspecified => {
                vec![waf(), headers(), limit(), of("publish-compress", "compress", &[])]
            }
        };
        if !self.origins.is_empty() {
            let name = format!("publish-grpcweb-{}", self.host.replace('.', "-"));
            policies.push(of(&name, "grpcweb", &[("allowed_origins", &self.origins.join(","))]));
        }
        policies
    }
}

/// The TLS settings of published routes, shared like the policies: the name
/// says what is in them.
pub fn tls_option(takes_tls12: bool, callers: Callers) -> v1::TLSOption {
    let (name, least) = if takes_tls12 { ("publish-tls12", "TLS1.2") } else { ("publish-tls13", "TLS1.3") };
    let (suffix, authority) = match callers {
        Callers::Any => ("", None),
        Callers::Cloudflare => ("-cloudflare-only", Some(SHARED_AUTHORITY)),
        Callers::Zone => ("-cloudflare-zone", Some(ZONE_AUTHORITY)),
    };
    v1::TLSOption {
        name: format!("{name}{suffix}"),
        min_tls_version: least.into(),
        max_tls_version: "TLS1.3".into(),
        alpn_protocols: vec!["h2".into(), "http/1.1".into()],
        client_auth_type: authority.map_or_else(String::new, |_| "RequireAndVerifyClientCert".into()),
        client_authority_ids: authority.into_iter().map(str::to_owned).collect(),
        ..v1::TLSOption::default()
    }
}

/// Cloudflare's own authority, which the gateway has with it.
pub fn shared_authority() -> ClientAuthority {
    ClientAuthority {
        id: SHARED_AUTHORITY.into(),
        name: "Cloudflare origin pull".into(),
        ca_file: format!("{BUILT_IN}cloudflare-origin-pull-ca"),
    }
}

/// The address a record can point to.
pub fn address(text: &str) -> Option<IpAddr> {
    text.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked() -> PublishRequest {
        PublishRequest { host: "App.Example.com.".into(), upstream_url: "10.0.0.12:8080".into(), ..PublishRequest::default() }
    }

    #[test]
    fn what_is_left_open_is_filled_in() -> Result<()> {
        let spec = Spec::of(asked())?;
        assert_eq!((spec.host.as_str(), spec.path.as_str(), spec.service.as_str()), ("app.example.com", "/", "app-example-com"));
        assert_eq!(spec.targets.iter().map(|t| (t.url.as_str(), t.weight)).collect::<Vec<_>>(), [("http://10.0.0.12:8080", 1)]);
        assert_eq!((spec.source, spec.balancing.as_str()), (CertificateSource::Auto, "round_robin"));
        assert!(spec.is_proxied && !spec.takes_tls12 && !spec.is_rsa && spec.origins.is_empty());
        assert_eq!(spec.rule(), "Host(`app.example.com`)");
        let names = |spec: &Spec| spec.policies().into_iter().map(|p| p.r#type).collect::<Vec<_>>();
        assert_eq!(names(&spec), ["waf", "headers", "ratelimit", "compress"]);
        let grpc = Spec::of(PublishRequest {
            upstream_url: "h2c://[::1]:50051/".into(),
            upstream_protocol: "h2c".into(),
            path_prefix: "/api".into(),
            profile: PublishProfile::Api,
            grpc_web_origins: vec!["https://www.example.com:8443".into()],
            ..asked()
        })?;
        assert_eq!(names(&grpc), ["waf", "ratelimit", "grpcweb"]);
        assert_eq!(grpc.origins, ["https://app.example.com", "https://www.example.com:8443"]);
        assert_eq!(grpc.rule(), "Host(`app.example.com`) && PathPrefix(`/api`)");
        Ok(())
    }

    #[test]
    fn what_cannot_be_carried_out_as_written_is_refused() {
        type Change = fn(&mut PublishRequest);
        let changes: [(&str, Change); 21] = [
            ("a host is required", |r| r.host.clear()),
            ("wildcard", |r| r.host = "*.example.com".into()),
            ("host on the Internet", |r| r.host = "localhost".into()),
            ("host on the Internet", |r| r.host = "192.0.2.1".into()),
            ("host on the Internet", |r| r.host = "a_b.example.com".into()),
            ("host on the Internet", |r| r.host = "x`) || Host(`y.example.com".into()),
            ("path prefix", |r| r.path_prefix = "/a`) || PathPrefix(`/".into()),
            ("path prefix", |r| r.path_prefix = "api".into()),
            ("a server is required", |r| r.upstream_url.clear()),
            ("address and a port", |r| r.upstream_url = "10.0.0.12".into()),
            ("address and a port", |r| r.upstream_url = "http://u:p@10.0.0.12:80".into()),
            ("address and a port", |r| r.upstream_url = "http://10.0.0.12:80/base".into()),
            ("uses https", |r| r.upstream_url = "https://10.0.0.12:443".into()),
            ("is not http, https", |r| r.upstream_protocol = "ftp".into()),
            ("at most 64", |r| r.upstream_targets = vec![v1::Target { url: "a:1".into(), ..v1::Target::default() }; 65]),
            ("load balancing", |r| r.load_balancer_policy = "random".into()),
            ("must be chosen", |r| r.certificate_source = CertificateSource::Existing),
            ("listeners", |r| r.entrypoint_ids = vec!["a".into(); 17]),
            ("browser origin", |r| (r.upstream_protocol, r.grpc_web_origins) = ("h2c".into(), vec!["*".into()])),
            ("browser origin", |r| {
                (r.upstream_protocol, r.grpc_web_origins) = ("h2c".into(), vec!["https://a.b,https://*".into()])
            }),
            ("browser origins", |r| (r.upstream_protocol, r.grpc_web_origins) = ("h2c".into(), vec!["https://a.b".into(); 17])),
        ];
        for (why, change) in changes {
            let mut asked = asked();
            change(&mut asked);
            let refusal = Spec::of(asked).err().map(|e| e.message).unwrap_or_default();
            assert!(refusal.contains(why), "{why}: {refusal}");
        }
    }

    #[test]
    fn a_zone_is_looked_for_from_the_longest_name() {
        assert_eq!(zones("a.b.example.com"), ["a.b.example.com", "b.example.com", "example.com"]);
        assert_eq!(zones("1.2.3.4.5.6.7.8.example.com").len(), MOST_ZONES);
        assert!(zones("com").is_empty() && zones("").is_empty() && zones("a..b").is_empty());
    }
}
