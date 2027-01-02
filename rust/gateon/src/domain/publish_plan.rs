// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What publishing an app would make, and what stands in the way, said
//! before anything is made.

use std::net::IpAddr;

use aws_lc_rs::digest::{Context, SHA256};
use data_encoding::HEXLOWER;
use gateon_proto::v1::{
    Certificate, CertificateSource as Source, ClientAuthority, DnsProvider, EntryPoint, Middleware, PublishPlan, PublishStep,
    Route, Service, TLSOption, ZoneDetection,
};
use kinetio_http::protobuf::Message;

use super::publish::{Callers, SHARED_AUTHORITY, Spec, ZONE_AUTHORITY, address, tls_option};
use super::rule::Rule;

/// What a step makes or changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A certificate.
    Certificate,
    /// A service.
    Service,
    /// A policy.
    Middleware,
    /// TLS settings of routes.
    TlsOption,
    /// Who signs for clients.
    Authority,
    /// A setting of the zone at Cloudflare.
    ZoneSetting,
    /// A route.
    Route,
    /// A record of the zone.
    DnsRecord,
    /// The gateway's own certificate for a service.
    MutualTls,
}

impl Kind {
    /// Its name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Certificate => "certificate",
            Self::Service => "service",
            Self::Middleware => "middleware",
            Self::TlsOption => "tls_option",
            Self::Authority => "client_authority",
            Self::ZoneSetting => "zone_setting",
            Self::Route => "route",
            Self::DnsRecord => "dns_record",
            Self::MutualTls => "mutual_tls",
        }
    }
}

/// What a plan is made from, as it was found.
#[derive(Clone, Debug)]
pub struct Facts {
    /// Who serves the host's zone.
    pub zone: ZoneDetection,
    /// The certificates of the settings.
    pub certificates: Vec<Certificate>,
    /// The client authorities of the settings.
    pub authorities: Vec<ClientAuthority>,
    /// Every service.
    pub services: Vec<Service>,
    /// Every policy.
    pub middlewares: Vec<Middleware>,
    /// Every TLS option.
    pub options: Vec<TLSOption>,
    /// Every route.
    pub routes: Vec<Route>,
    /// Every listener.
    pub entrypoints: Vec<EntryPoint>,
    /// This host's address on the Internet, when it is known.
    pub address: Option<IpAddr>,
    /// Whether the zone has a certificate of this gateway, or why it cannot
    /// have one.
    pub zone_certificate: Result<bool, String>,
    /// Whether Cloudflare shows a certificate to the zone's origins, or why
    /// it is not known.
    pub shows_certificate: Result<bool, String>,
    /// Whether Cloudflare's word on who visits is taken.
    pub trusts_cloudflare: bool,
}

/// Something that is there, or is to be made.
#[derive(Clone, Debug)]
pub enum Part<T> {
    /// It is there.
    Held(T),
    /// It is to be made like this.
    New(T),
}

/// A plan, with what carrying it out needs.
#[derive(Clone, Debug)]
pub struct Plan {
    /// What was asked for.
    pub spec: Spec,
    /// What is shown.
    pub shown: PublishPlan,
    /// A service that is there.
    pub service: Option<Service>,
    /// The policies, in order.
    pub policies: Vec<Part<Middleware>>,
    /// The TLS settings.
    pub option: Part<TLSOption>,
    /// Who may connect.
    pub callers: Callers,
    /// Whether their authority is to be added.
    pub adds_authority: bool,
    /// Whether the zone is to get a certificate of this gateway.
    pub certifies_zone: bool,
    /// The routes that looked for the shared certificate, and whether they
    /// take TLS 1.2.
    pub moved: Vec<(Route, bool)>,
    /// Whether Cloudflare is to be told to show a certificate.
    pub asks_to_show: bool,
    /// Whether it is known that it shows none so far.
    pub shows_none: bool,
    /// The listeners.
    pub entrypoints: Vec<String>,
    /// What the record points to, when it is to be made.
    pub record: Option<IpAddr>,
}

fn action(is_there: bool) -> &'static str {
    if is_there { "reuse" } else { "create" }
}

fn many<'a>(names: impl Iterator<Item = &'a str>) -> String {
    names.collect::<Vec<_>>().join(", ")
}

/// Whether the token can change the zone.
fn is_ours(zone: &ZoneDetection) -> bool {
    !zone.zone_id.is_empty()
}

impl Plan {
    /// Plans what `spec` asks for, given the facts.
    pub fn of(spec: Spec, facts: &Facts) -> Self {
        let zone = &facts.zone;
        let on_cloudflare = zone.provider == DnsProvider::Cloudflare;
        // Elsewhere visitors connect directly, and would all be refused.
        let is_shut = on_cloudflare && spec.is_proxied && !spec.asked.allow_any_source;
        let callers = match &facts.zone_certificate {
            _ if !is_shut => Callers::Any,
            Ok(_) if is_ours(zone) => Callers::Zone,
            _ => Callers::Cloudflare,
        };
        let mut plan = Self {
            option: Part::New(tls_option(spec.takes_tls12, callers)),
            spec,
            shown: PublishPlan { zone: Some(zone.clone()), ..PublishPlan::default() },
            service: None,
            policies: Vec::new(),
            callers,
            adds_authority: false,
            certifies_zone: false,
            moved: Vec::new(),
            asks_to_show: false,
            shows_none: false,
            entrypoints: Vec::new(),
            record: None,
        };
        plan.certificate(facts);
        plan.service(facts);
        plan.policies(facts);
        plan.option(facts);
        plan.callers(facts);
        plan.route(facts);
        plan.record(facts);
        plan.cautions(facts);
        plan.shown.plan_hash = plan.mark();
        plan
    }

    fn step(&mut self, kind: Kind, action: &str, name: &str, detail: impl Into<String>) {
        let (kind, action, name) = (kind.name().into(), action.into(), name.into());
        self.shown.steps.push(PublishStep { kind, action, name, detail: detail.into(), ..PublishStep::default() });
    }

    fn warn(&mut self, text: impl Into<String>) {
        self.shown.warnings.push(text.into());
    }

    fn block(&mut self, text: impl Into<String>) {
        self.shown.blockers.push(text.into());
    }

    fn certificate(&mut self, facts: &Facts) {
        let (host, zone) = (self.spec.host.clone(), &facts.zone);
        let is_automatic = self.spec.source == Source::Auto;
        let source = if is_automatic { automatic(zone, self.spec.is_proxied) } else { self.spec.source };
        self.shown.certificate_source = source;
        if is_automatic && zone.provider == DnsProvider::Cloudflare && !is_ours(zone) {
            self.warn(format!(
                "{} is on Cloudflare, but the API token cannot see the zone, so the gateway can neither issue a Cloudflare \
                 certificate nor create the record. It will use Let's Encrypt; give the token Zone · Zone · Read, Zone · DNS · \
                 Edit and Zone · SSL and Certificates · Edit on this zone to do more.",
                zone.zone_name
            ));
        }
        match source {
            Source::Existing => {
                let id = self.spec.asked.existing_certificate_id.clone();
                match facts.certificates.iter().find(|c| c.id == id) {
                    Some(held) => self.step(Kind::Certificate, "reuse", &held.name, "The certificate you chose."),
                    None => self.block(format!("Certificate {id:?} does not exist.")),
                }
            }
            Source::CloudflareOriginCa | Source::AcmeDns01Cloudflare if !is_ours(zone) => self.block(format!(
                "A {} needs an API token that can see its zone, with {}.",
                certificate_name(source, &host),
                permission(source)
            )),
            Source::CloudflareOriginCa if !self.spec.is_proxied => self.block(
                "A Cloudflare Origin CA certificate is trusted by Cloudflare alone; with a DNS-only record browsers would show a \
                 warning. Proxy the record or choose Automatic.",
            ),
            _ => self.issued(source, &host, zone),
        }
    }

    fn issued(&mut self, source: Source, host: &str, zone: &ZoneDetection) {
        let key = if self.spec.is_rsa { "RSA 2048" } else { "ECDSA P-256" };
        let detail = match source {
            Source::CloudflareOriginCa => format!("{key}, valid for a year and renewed 30 days before it ends."),
            Source::AcmeDns01Cloudflare => format!(
                "{key}, obtained while publishing through a TXT record the gateway writes in {} and removes again; no port has to \
                 be open for it. Renewed when a third of its life is left.",
                zone.zone_name
            ),
            _ => "Obtained over HTTP-01 once visitors can reach this gateway; port 80 must be open for it.".into(),
        };
        self.step(Kind::Certificate, "create", &certificate_name(source, host), detail);
        let depth = host.strip_suffix(&zone.zone_name).map_or(0, |below| below.matches('.').count());
        if source == Source::CloudflareOriginCa && zone.zone_type == "full" && depth > 1 {
            self.warn(format!(
                "Cloudflare's free certificate for visitors covers {} and one level below it; {host} needs Total TLS or Advanced \
                 Certificate Manager, or visitors will see a certificate error.",
                zone.zone_name
            ));
        }
    }

    fn service(&mut self, facts: &Facts) {
        let asked = &self.spec.asked;
        let (id, wants_mutual, registry) = (asked.existing_service_id.clone(), asked.mutual_tls, asked.discovery_url.clone());
        if !id.is_empty() {
            let Some(held) = facts.services.iter().find(|s| s.id == id).cloned() else {
                return self.block(format!("Service {id:?} does not exist."));
            };
            self.step(Kind::Service, "reuse", &held.name, "The service you chose, unchanged.");
            self.service = Some(held);
            if wants_mutual {
                self.block("The service you chose is reused unchanged; turn on its mutual TLS on the Services page.");
            }
            return;
        }
        let name = self.spec.service.clone();
        if facts.services.iter().any(|s| s.name == name) {
            return self.block(format!(
                "A service named {name:?} already exists; choose it as an existing service or name this one differently."
            ));
        }
        let count = self.spec.targets.len();
        let detail = if registry.is_empty() {
            format!("{count} instance(s), {}, each health-checked on its own.", self.spec.balancing.replace('_', " "))
        } else {
            format!("Instances found through {registry}, looked up again while it runs.")
        };
        self.step(Kind::Service, "create", &name, detail);
        if wants_mutual && !registry.is_empty() {
            self.block(
                "Mutual TLS needs a list of instances, because each is issued a certificate for its own address; those found \
                 through a registry are not known in advance.",
            );
        } else if wants_mutual {
            self.step(
                Kind::MutualTls,
                "create",
                &format!("Mutual TLS to {name}"),
                "The gateway shows its own certificate to each instance and checks theirs; issue each instance its certificate on \
                 the Services page.",
            );
        }
        if count > 1 {
            self.warn("The gateway has no sticky sessions: an app on several instances must keep sessions in shared storage or a cookie.");
        }
    }

    fn policies(&mut self, facts: &Facts) {
        for wanted in self.spec.policies() {
            let (name, kind) = (wanted.name.clone(), wanted.r#type.clone());
            let held = facts.middlewares.iter().find(|m| m.name == name).cloned();
            if let Some(other) = held.as_ref().filter(|m| m.r#type != kind) {
                self.block(format!(
                    "A {} policy is named {name:?}, which publishing uses for its {kind} policy; rename it.",
                    other.r#type
                ));
            }
            self.step(Kind::Middleware, action(held.is_some()), &name, format!("Policy: {kind}."));
            self.policies.push(held.map_or(Part::New(wanted), Part::Held));
        }
    }

    fn option(&mut self, facts: &Facts) {
        let wanted = tls_option(self.spec.takes_tls12, self.callers);
        let name = wanted.name.clone();
        let held = facts.options.iter().find(|o| o.name == name).cloned();
        // Reused by its name, it has to do what the name says.
        if held.as_ref().is_some_and(|h| !is_as_strict(h, &wanted)) {
            self.block(format!(
                "The TLS option {name:?} was changed and no longer checks clients as publishing needs; rename it, and publishing \
                 makes its own again."
            ));
        }
        let detail = format!("Accepts {} to {}.", wanted.min_tls_version, wanted.max_tls_version);
        self.step(Kind::TlsOption, action(held.is_some()), &name, detail);
        self.option = held.map_or(Part::New(wanted), Part::Held);
    }

    fn callers(&mut self, facts: &Facts) {
        let has = |id: &str| facts.authorities.iter().any(|a| a.id == id);
        match self.callers {
            Callers::Any => {}
            Callers::Zone => {
                self.adds_authority = !has(ZONE_AUTHORITY);
                let name = "Cloudflare origin pull (this gateway's zones)";
                let detail = "Checks the certificate the gateway gives to each zone, signed by its own authority for that.";
                self.step(Kind::Authority, action(!self.adds_authority), name, detail);
                self.zone_certificate(facts);
                self.showing(facts);
                self.warn(format!(
                    "Only connections through Cloudflare for {} are accepted: Cloudflare shows a certificate this gateway signed \
                     for the zone, which no other customer's zone can show.",
                    facts.zone.zone_name
                ));
            }
            Callers::Cloudflare => {
                self.adds_authority = !has(SHARED_AUTHORITY);
                let (name, detail) = ("Cloudflare origin pull", "Checks the client certificate Cloudflare shows.");
                self.step(Kind::Authority, action(!self.adds_authority), name, detail);
                if !is_ours(&facts.zone) {
                    return self.block(
                        "Accepting only Cloudflare needs an API token that can see the zone, to have Cloudflare show its \
                         certificate; or choose to accept any source.",
                    );
                }
                self.showing(facts);
                let why = facts.zone_certificate.as_ref().err().map(|why| format!(" {why}")).unwrap_or_default();
                self.warn(format!(
                    "Only connections through Cloudflare are accepted. The certificate checked is the one all of its customers \
                     share: it proves that a connection came through Cloudflare, not through your account.{why}"
                ));
            }
        }
    }

    fn zone_certificate(&mut self, facts: &Facts) {
        let zone = &facts.zone.zone_name;
        self.certifies_zone = facts.zone_certificate == Ok(false);
        self.step(
            Kind::Certificate,
            action(!self.certifies_zone),
            &format!("Origin-pull certificate for {zone}"),
            format!(
                "Given to Cloudflare, which shows it instead of the shared one to every origin of {zone}; renewed 30 days before \
                 it ends."
            ),
        );
        self.moved = moved(facts);
        for (route, _) in &self.moved.clone() {
            let detail = "Checks for the zone's own certificate, which Cloudflare shows instead of the shared one from now on.";
            self.step(Kind::Route, "update", &route.name, detail);
        }
        if !self.certifies_zone {
            return;
        }
        let shared = super::publish::shared_authority().ca_file;
        for other in facts.authorities.iter().filter(|a| a.ca_file == shared && a.id != SHARED_AUTHORITY) {
            self.warn(format!(
                "Client authority {:?} trusts Cloudflare's shared certificate. Cloudflare shows {zone}'s own from now on, so a \
                 route in that zone that uses it will refuse Cloudflare.",
                other.name
            ));
        }
    }

    fn showing(&mut self, facts: &Facts) {
        if let Err(why) = &facts.shows_certificate {
            self.warn(format!("Whether Authenticated Origin Pulls is on could not be read ({why}); publishing turns it on."));
        }
        self.asks_to_show = facts.shows_certificate != Ok(true);
        self.shows_none = facts.shows_certificate == Ok(false);
        self.step(
            Kind::ZoneSetting,
            action(!self.asks_to_show),
            &format!("Authenticated Origin Pulls on {}", facts.zone.zone_name),
            "Cloudflare shows its client certificate to origins; those that do not ask for one ignore it.",
        );
    }

    fn route(&mut self, facts: &Facts) {
        let chosen = self.spec.asked.entrypoint_ids.clone();
        let is_usual =
            |e: &EntryPoint| chosen.is_empty() && e.tls.as_ref().is_some_and(|t| t.enabled) && e.address.ends_with(":443");
        let found = facts.entrypoints.iter().filter(|e| chosen.contains(&e.id) || is_usual(e));
        self.entrypoints = found.map(|e| e.id.clone()).collect();
        if chosen.iter().any(|id| !self.entrypoints.contains(id)) {
            self.block("A listener you chose does not exist.");
        } else if self.entrypoints.is_empty() {
            self.block("There is no HTTPS listener on port 443; add one on the Listeners page, or choose one.");
        }
        let (host, path) = (self.spec.host.clone(), self.spec.path.clone());
        let same = |route: &&Route| {
            Rule::parse(&route.rule).is_ok_and(|rule| {
                rule.host().is_some_and(|h| h.eq_ignore_ascii_case(&host)) && rule.prefix().unwrap_or("/") == path
            })
        };
        for route in facts.routes.iter().filter(same) {
            self.block(format!("Route {:?} already serves {host}{path}; edit it on the Routes page instead.", route.name));
        }
        self.step(Kind::Route, "create", &host, format!("Sends {host}{path} to the service, after the policies."));
    }

    fn record(&mut self, facts: &Facts) {
        let (host, zone) = (self.spec.host.clone(), &facts.zone);
        if self.spec.asked.skip_dns_record {
            return self.step(Kind::DnsRecord, "skip", &host, "You chose to manage the record yourself.");
        }
        if zone.provider != DnsProvider::Cloudflare || !is_ours(zone) {
            let detail =
                format!("Create an A record for {host} that points to this gateway's public address at your DNS provider.");
            return self.step(Kind::DnsRecord, "skip", &host, detail);
        }
        let given = self.spec.asked.public_address.clone();
        let Some(target) = (if given.trim().is_empty() { facts.address } else { address(&given) }) else {
            return self.block("The gateway could not find its public address; enter the address the record should point to.");
        };
        if zone.record_exists {
            if address(&zone.record_content) == Some(target) && zone.record_proxied == self.spec.is_proxied {
                return self.step(Kind::DnsRecord, "reuse", &host, format!("Already points to {target}."));
            }
            let how = if zone.record_proxied { "proxied" } else { "DNS-only" };
            return self.block(format!(
                "{host} already has a record that points to {} ({how}); change or remove it, or manage the record yourself.",
                zone.record_content
            ));
        }
        self.record = Some(target);
        let how = if self.spec.is_proxied { "proxied through Cloudflare" } else { "DNS-only" };
        self.step(Kind::DnsRecord, "create", &host, format!("Points to {target}, {how}."));
    }

    fn cautions(&mut self, facts: &Facts) {
        let (is_proxied, mode) = (self.spec.is_proxied, facts.zone.ssl_mode.as_str());
        if facts.zone.provider == DnsProvider::Cloudflare && is_proxied {
            if matches!(mode, "off" | "flexible") {
                self.warn(format!(
                    "The zone's SSL/TLS mode is {mode:?}: Cloudflare sends visitors' traffic to the gateway unencrypted. Set it to \
                     Full (strict) at Cloudflare."
                ));
            }
            if !facts.trusts_cloudflare {
                self.warn(
                    "Trust Cloudflare headers is off, so every visitor will appear as an address of Cloudflare in logs and to \
                     limits for each client. Turn it on in Settings if every request comes through Cloudflare.",
                );
            }
        }
        if !is_proxied && !self.spec.takes_tls12 {
            self.warn(
                "Browsers connect directly and only TLS 1.3 is accepted; very old ones cannot connect. Allow TLS 1.2 if you need them.",
            );
        }
        if self.spec.is_grpc && is_proxied {
            self.warn("gRPC clients through Cloudflare need gRPC turned on in the zone's Network settings.");
        }
        if !self.spec.origins.is_empty() {
            self.warn("Browsers can make unary and server-streaming gRPC calls only: gRPC-Web has no others.");
        }
    }

    /// Marks what carrying this out would do. What was found different since
    /// gives another mark.
    fn mark(&self) -> String {
        let mut hash = Context::new(&SHA256);
        let mut add = |bytes: &[u8]| {
            hash.update(&(bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        };
        add(&self.spec.asked.encode_to_vec());
        add(&self.shown.encode_to_vec());
        self.entrypoints.iter().for_each(|id| add(id.as_bytes()));
        for (route, _) in &self.moved {
            add(route.id.as_bytes());
        }
        HEXLOWER.encode(hash.finish().as_ref()).chars().take(32).collect()
    }

    /// Whether it changes whom the gateway believes.
    pub fn widens_trust(&self) -> bool {
        self.adds_authority
    }
}

/// Who signs when nobody says: Cloudflare, where it alone connects;
/// otherwise somebody browsers know.
pub fn automatic(zone: &ZoneDetection, is_proxied: bool) -> Source {
    match (is_ours(zone), is_proxied) {
        (false, _) => Source::AcmeHttp01,
        (true, true) => Source::CloudflareOriginCa,
        (true, false) => Source::AcmeDns01Cloudflare,
    }
}

/// How a certificate is called.
pub fn certificate_name(source: Source, host: &str) -> String {
    match source {
        Source::CloudflareOriginCa => format!("Cloudflare Origin CA certificate for {host}"),
        Source::AcmeDns01Cloudflare => format!("Let's Encrypt certificate for {host} (DNS-01)"),
        _ => format!("Let's Encrypt certificate for {host}"),
    }
}

/// What the token needs to have one signed.
pub fn permission(source: Source) -> &'static str {
    if source == Source::AcmeDns01Cloudflare { "Zone · DNS · Edit" } else { "Zone · SSL and Certificates · Edit" }
}

/// Whether an option lets in nobody the wanted one would not.
pub fn is_as_strict(held: &TLSOption, wanted: &TLSOption) -> bool {
    wanted.client_authority_ids.is_empty()
        || (held.client_auth_type == wanted.client_auth_type && held.client_authority_ids == wanted.client_authority_ids)
}

/// The routes of the zone that check for the shared certificate.
fn moved(facts: &Facts) -> Vec<(Route, bool)> {
    let zone = &facts.zone.zone_name;
    let below = format!(".{zone}");
    let mut moved = Vec::new();
    for takes_tls12 in [false, true] {
        let name = tls_option(takes_tls12, Callers::Cloudflare).name;
        let ids = || facts.options.iter().filter(|o| o.name == name).map(|o| o.id.as_str());
        let is_moved = |route: &&Route| {
            route.tls.as_ref().is_some_and(|t| ids().any(|id| id == t.option_id))
                && Rule::parse(&route.rule)
                    .is_ok_and(|r| r.host().map(str::to_ascii_lowercase).is_some_and(|h| h == *zone || h.ends_with(&below)))
        };
        moved.extend(facts.routes.iter().filter(is_moved).map(|route| (route.clone(), takes_tls12)));
    }
    moved
}

/// What stands in the way, in one line.
pub fn blocked(plan: &PublishPlan) -> Option<String> {
    (!plan.blockers.is_empty()).then(|| many(plan.blockers.iter().map(String::as_str)))
}

#[cfg(test)]
mod tests {
    use beerus::Result;
    use gateon_proto::v1::{PublishRequest, RouteTLSConfig, Target, TlsConfig};

    use super::*;

    fn asked() -> PublishRequest {
        PublishRequest { host: "app.example.com".into(), upstream_url: "10.0.0.12:80".into(), ..PublishRequest::default() }
    }

    fn zone() -> ZoneDetection {
        ZoneDetection {
            provider: DnsProvider::Cloudflare,
            zone_name: "example.com".into(),
            zone_id: "z1".into(),
            zone_type: "full".into(),
            ssl_mode: "strict".into(),
            ..ZoneDetection::default()
        }
    }

    fn facts() -> Facts {
        let tls = Some(TlsConfig { enabled: true, ..TlsConfig::default() });
        Facts {
            zone: zone(),
            certificates: vec![Certificate { id: "own".into(), name: "Own".into(), ..Certificate::default() }],
            authorities: Vec::new(),
            services: vec![Service { id: "s".into(), name: "held".into(), ..Service::default() }],
            middlewares: Vec::new(),
            options: Vec::new(),
            routes: Vec::new(),
            entrypoints: vec![EntryPoint { id: "web".into(), address: ":443".into(), tls, ..EntryPoint::default() }],
            address: Some(IpAddr::from([192, 0, 2, 1])),
            zone_certificate: Ok(false),
            shows_certificate: Ok(false),
            trusts_cloudflare: true,
        }
    }

    fn plan(change: impl FnOnce(&mut PublishRequest, &mut Facts)) -> Result<Plan> {
        let (mut asked, mut facts) = (asked(), facts());
        change(&mut asked, &mut facts);
        Ok(Plan::of(Spec::of(asked)?, &facts))
    }

    fn option(name: &str, authority: &str) -> TLSOption {
        TLSOption {
            id: name.into(),
            name: name.into(),
            client_auth_type: "RequireAndVerifyClientCert".into(),
            client_authority_ids: vec![authority.into()],
            ..TLSOption::default()
        }
    }

    #[test]
    fn who_signs_follows_from_who_connects() -> Result<()> {
        let source = |change: fn(&mut PublishRequest, &mut Facts)| plan(change).map(|p| (p.shown.certificate_source, p.callers));
        assert_eq!(source(|_, _| ())?, (Source::CloudflareOriginCa, Callers::Zone));
        assert_eq!(source(|a, _| a.dns_only = true)?, (Source::AcmeDns01Cloudflare, Callers::Any));
        assert_eq!(source(|a, _| a.allow_any_source = true)?, (Source::CloudflareOriginCa, Callers::Any));
        assert_eq!(source(|_, f| f.zone_certificate = Err("No key.".into()))?, (Source::CloudflareOriginCa, Callers::Cloudflare));
        assert_eq!(source(|_, f| f.zone = ZoneDetection::default())?, (Source::AcmeHttp01, Callers::Any));
        assert_eq!(source(|_, f| f.zone.zone_id.clear())?, (Source::AcmeHttp01, Callers::Cloudflare));
        Ok(())
    }

    #[test]
    fn what_is_in_the_way_is_said() -> Result<()> {
        type Change = fn(&mut PublishRequest, &mut Facts);
        let changes: [(&str, Change); 18] = [
            ("does not exist", |a, _| {
                (a.certificate_source, a.existing_certificate_id) = (Source::Existing, "gone".into());
            }),
            ("needs an API token", |a, f| {
                a.certificate_source = Source::CloudflareOriginCa;
                f.zone.zone_id.clear();
            }),
            ("trusted by Cloudflare alone", |a, _| (a.certificate_source, a.dns_only) = (Source::CloudflareOriginCa, true)),
            ("Service \"gone\" does not exist", |a, _| a.existing_service_id = "gone".into()),
            ("on the Services page", |a, _| (a.existing_service_id, a.mutual_tls) = ("s".into(), true)),
            ("already exists", |a, _| a.service_name = "held".into()),
            ("not known in advance", |a, _| (a.discovery_url, a.mutual_tls) = ("dns://app".into(), true)),
            ("rename it", |_, f| {
                f.middlewares =
                    vec![Middleware { name: "publish-waf".into(), r#type: "headers".into(), ..Middleware::default() }];
            }),
            ("no longer checks clients", |_, f| f.options = vec![option("publish-tls13-cloudflare-zone", "another")]),
            ("no longer checks clients", |_, f| {
                let held = option("publish-tls13-cloudflare-zone", ZONE_AUTHORITY);
                f.options = vec![TLSOption { client_auth_type: "RequestClientCert".into(), ..held }];
            }),
            ("accept any source", |_, f| f.zone.zone_id.clear()),
            ("does not exist", |a, _| a.entrypoint_ids = vec!["web".into(), "gone".into()]),
            ("no HTTPS listener", |_, f| f.entrypoints.iter_mut().for_each(|e| e.address = ":8443".into())),
            ("no HTTPS listener", |_, f| f.entrypoints.iter_mut().for_each(|e| e.tls = None)),
            ("already serves", |_, f| f.routes = vec![Route { rule: "Host(`APP.example.com`)".into(), ..Route::default() }]),
            ("could not find its public address", |_, f| f.address = None),
            ("already has a record", |_, f| (f.zone.record_exists, f.zone.record_content) = (true, "192.0.2.2".into())),
            ("already has a record", |_, f| (f.zone.record_exists, f.zone.record_content) = (true, "192.0.2.1".into())),
        ];
        assert_eq!(blocked(&plan(|_, _| ())?.shown), None);
        for (why, change) in changes {
            let found = blocked(&plan(change)?.shown).unwrap_or_default();
            assert!(found.contains(why), "{why}: {found}");
        }
        // Another path of the host is another app.
        let other = Route { rule: "Host(`app.example.com`) && PathPrefix(`/api`)".into(), ..Route::default() };
        assert_eq!(blocked(&plan(|_, f| f.routes = vec![other])?.shown), None);
        Ok(())
    }

    #[test]
    fn what_to_be_careful_about_is_said() -> Result<()> {
        type Change = fn(&mut PublishRequest, &mut Facts);
        let changes: [(&str, Change); 12] = [
            ("cannot see the zone", |_, f| f.zone.zone_id.clear()),
            ("Total TLS", |a, _| a.host = "a.b.example.com".into()),
            ("sticky sessions", |a, _| {
                let of = |url: &str| Target { url: url.into(), ..Target::default() };
                a.upstream_targets = vec![of("a:1"), of("b:1")];
            }),
            ("No key.", |_, f| f.zone_certificate = Err("No key.".into())),
            ("could not be read (no)", |_, f| f.shows_certificate = Err("no".into())),
            ("unencrypted", |_, f| f.zone.ssl_mode = "flexible".into()),
            ("Trust Cloudflare headers is off", |_, f| f.trusts_cloudflare = false),
            ("only TLS 1.3", |a, _| a.dns_only = true),
            ("gRPC turned on", |a, _| a.upstream_protocol = "h2c".into()),
            ("gRPC-Web", |a, _| a.upstream_protocol = "h2c".into()),
            ("trusts Cloudflare's shared certificate", |_, f| {
                f.authorities = vec![ClientAuthority { id: "mine".into(), ..super::super::publish::shared_authority() }];
            }),
            ("no other customer's zone", |_, _| ()),
        ];
        let usual = plan(|_, _| ())?.shown.warnings;
        for (i, (why, change)) in changes.into_iter().enumerate() {
            let found = plan(change)?.shown.warnings;
            assert!(found.iter().any(|w| w.contains(why)), "{why}: {found:?}");
            assert!(i == 11 || !usual.iter().any(|w| w.contains(why)), "{why}");
        }
        Ok(())
    }

    #[test]
    fn what_is_there_is_used_and_what_changed_gives_another_mark() -> Result<()> {
        let usual = plan(|_, _| ())?;
        assert!(usual.adds_authority && usual.widens_trust() && usual.certifies_zone && usual.asks_to_show && usual.shows_none);
        assert_eq!(usual.shown.plan_hash, plan(|_, _| ())?.shown.plan_hash);
        let held = plan(|_, f| {
            f.authorities = vec![ClientAuthority { id: ZONE_AUTHORITY.into(), ..ClientAuthority::default() }];
            f.options = vec![option("publish-tls13-cloudflare-zone", ZONE_AUTHORITY)];
            f.middlewares = vec![Middleware { name: "publish-waf".into(), r#type: "waf".into(), ..Middleware::default() }];
            (f.zone_certificate, f.shows_certificate) = (Ok(true), Ok(true));
            (f.zone.record_exists, f.zone.record_proxied, f.zone.record_content) = (true, true, "192.0.2.1".into());
        })?;
        assert!(!held.adds_authority && !held.certifies_zone && !held.asks_to_show && held.record.is_none());
        assert!(matches!((&held.option, held.policies.first()), (Part::Held(_), Some(Part::Held(_)))));
        assert_eq!(blocked(&held.shown), None);
        type Change = fn(&mut PublishRequest, &mut Facts);
        let changes: [Change; 5] = [
            |a, _| a.health_check_path = "/up".into(),
            |_, f| f.address = Some(IpAddr::from([192, 0, 2, 9])),
            |_, f| f.entrypoints.iter_mut().for_each(|e| e.id = "other".into()),
            |_, f| f.shows_certificate = Ok(true),
            |_, f| f.authorities = vec![ClientAuthority { id: ZONE_AUTHORITY.into(), ..ClientAuthority::default() }],
        ];
        for (i, change) in changes.into_iter().enumerate() {
            assert!(plan(change)?.shown.plan_hash != usual.shown.plan_hash, "{i}");
        }
        Ok(())
    }

    #[test]
    fn routes_of_the_zone_go_along() -> Result<()> {
        let of = |id: &str, host: &str, option: &str| Route {
            id: id.into(),
            rule: format!("Host(`{host}`)"),
            tls: Some(RouteTLSConfig { option_id: option.into(), ..RouteTLSConfig::default() }),
            ..Route::default()
        };
        let (old, older) = ("publish-tls13-cloudflare-only", "publish-tls12-cloudflare-only");
        let found = plan(|_, f| {
            f.options = vec![option(old, SHARED_AUTHORITY), option(older, SHARED_AUTHORITY), option("mine", SHARED_AUTHORITY)];
            f.routes = vec![
                of("a", "a.example.com", old),
                of("b", "example.com", older),
                of("c", "c.notexample.com", old),
                of("d", "d.example.com", "mine"),
            ];
        })?;
        let moved: Vec<_> = found.moved.iter().map(|(route, takes_tls12)| (route.id.as_str(), *takes_tls12)).collect();
        assert_eq!(moved, [("a", false), ("b", true)]);
        assert_eq!(found.shown.steps.iter().filter(|s| s.action == "update").count(), 2);
        Ok(())
    }
}
