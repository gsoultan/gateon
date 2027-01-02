// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is presented over TLS, and on which terms: by the name a client asks
//! for.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use beerus::Result;
use gateon_proto::v1::{self, TlsConfig};
use kinetio_http::tls::{Choice, Hello, ServerConfig};
use rustls::SignatureScheme;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use super::control::Control;
use super::files::Files;
use super::plan::Way;
use super::terms::{Met, Ready, Terms};
use super::trust::MANAGED;
use crate::domain::certificate;
use crate::domain::fail::invalid;
use crate::domain::on_demand;
use crate::domain::rule::is_host;

/// What the gateway's own terms are kept under. No set of options has this
/// name.
const OWN: &str = "";

/// The certificates one host can be served with.
#[derive(Clone, Debug, Default)]
struct Several(Vec<Arc<CertifiedKey>>);

impl Several {
    /// The one for `name` that the client can check, or else the first it
    /// can check: it says itself that the name is another.
    fn choose(&self, name: Option<&str>, schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        let usable = || self.0.iter().filter(|pair| pair.key.choose_scheme(schemes).is_some());
        let named = name.and_then(|name| usable().find(|pair| pair.cert.first().is_some_and(|c| certificate::is_for(c, name))));
        named.or_else(|| usable().next()).cloned()
    }
}

/// The certificates of all hosts.
#[derive(Debug, Default)]
struct Hosts {
    own: Vec<(String, Several)>,
    usual: Several,
}

impl ResolvesServerCert for Hosts {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let (name, schemes) = (hello.server_name(), hello.signature_schemes());
        let own = name.and_then(|name| self.own.iter().find(|(host, _)| is_host(host, name)));
        own.map_or(&self.usual, |(_, own)| own).choose(name, schemes)
    }
}

/// What each host's clients meet.
#[derive(Debug, Default)]
pub struct Secured {
    /// The hosts that are served over TLS, each with its set of options.
    options: Vec<(String, Option<String>)>,
    /// The terms of every set that is used, and the gateway's own.
    terms: BTreeMap<String, Result<Ready>>,
    /// The hosts that should have a certificate and have none yet.
    pub lacking: Vec<String>,
}

/// What it is read from, beside the routes.
pub struct Given<'a> {
    /// The sets of options there are.
    pub options: &'a BTreeMap<String, Arc<v1::TLSOption>>,
    /// The gateway's settings.
    pub settings: &'a TlsConfig,
    /// The hosts that have a certificate without anybody adding it.
    pub wanted: &'a BTreeSet<String>,
    /// Where files are.
    pub files: &'a Files<'a>,
    /// What there was before.
    pub before: &'a Secured,
}

/// A name of its own goes before every name of a domain, and a smaller
/// domain before the one it is in.
fn rank(host: &str) -> (bool, Reverse<usize>) {
    (host.starts_with('*'), Reverse(host.len()))
}

impl Given<'_> {
    fn option(&self, id: &str) -> Option<&v1::TLSOption> {
        self.options.get(id).map(AsRef::as_ref)
    }

    /// The certificates, and the hosts that lack one.
    fn hosts(&self, ways: &[(&v1::Route, Arc<Way>)], troubles: &mut Vec<String>) -> (Hosts, Vec<String>) {
        let mut pairs = BTreeMap::new();
        for one in &self.settings.certificates {
            match load(one, self.files) {
                Ok(pair) => drop(pairs.insert(one.id.as_str(), Arc::new(pair))),
                Err(e) => troubles.push(format!("certificate {:?} is not presented: {}", one.id, e.message)),
            }
        }
        let (mut own, mut lacking) = (Vec::new(), Vec::new());
        for (route, way) in ways {
            let named = route.tls.iter().flat_map(|tls| &tls.certificate_ids).filter_map(|id| pairs.get(id.as_str()).cloned());
            let certificates = Several(named.collect());
            // Without a certificate of its own it is served with the usual
            // ones.
            if !certificates.0.is_empty() {
                own.extend(way.rule.hosts().into_iter().map(|host| (host.to_owned(), certificates.clone())));
            }
        }
        for host in self.wanted.iter().filter(|host| !own.iter().any(|(of, _)| of.eq_ignore_ascii_case(host))).collect::<Vec<_>>()
        {
            let id = on_demand::id(host);
            let file = |end: &str| format!("{MANAGED}/{id}.{end}");
            let one = v1::Certificate { cert_file: file("crt"), key_file: file("key"), ..v1::Certificate::default() };
            match load(&one, self.files) {
                Ok(pair) => own.push((host.clone(), Several(vec![Arc::new(pair)]))),
                Err(_) => lacking.push(host.clone()),
            }
        }
        own.sort_by_key(|(host, _)| rank(host));
        (Hosts { own, usual: Several(pairs.into_values().collect()) }, lacking)
    }
}

impl Secured {
    /// Reads what the routes and the settings say. What cannot be presented
    /// is said in `troubles`, and left out.
    pub fn read(ways: &[(&v1::Route, Arc<Way>)], given: &Given<'_>, troubles: &mut Vec<String>) -> Self {
        let (hosts, lacking) = given.hosts(ways, troubles);
        let mut this = Self { options: Vec::new(), terms: BTreeMap::new(), lacking };
        for (route, way) in ways.iter().filter(|(route, _)| route.tls.is_some()) {
            let is_strict = way.option.as_deref().and_then(|id| given.option(id)).is_some_and(|option| option.sni_strict);
            let named = way.rule.hosts().into_iter().filter(|host| !(is_strict && host.starts_with('*')));
            let before = this.options.len();
            this.options.extend(named.map(|host| (host.to_owned(), way.option.clone())));
            if way.option.is_some() && this.options.len() == before {
                troubles.push(format!(
                    "route {:?} has TLS options and names no host they could be chosen by: nobody is served there over TLS",
                    route.id
                ));
            }
        }
        // Of two routes of one host the one that asks for more is heard:
        // the other takes whoever comes.
        this.options.sort_by_key(|(host, option)| (rank(host), option.is_none()));
        for (route, way) in ways.iter().filter(|(_, way)| way.option.is_some()) {
            let other = way.rule.hosts().into_iter().find_map(|host| {
                let (_, first) = this.options.iter().find(|(of, _)| of.eq_ignore_ascii_case(host))?;
                first.as_ref().filter(|first| way.option.as_ref() != Some(*first)).map(|first| (host, first))
            });
            if let Some((host, first)) = other {
                troubles.push(format!(
                    "route {:?} is served to nobody over TLS: its host {host} has the TLS options {first:?} of another route",
                    route.id
                ));
            }
        }
        this.agree(given, &(Arc::new(hosts) as _), troubles);
        this
    }

    /// Makes the terms ready that are used.
    fn agree(&mut self, given: &Given<'_>, hosts: &Arc<dyn ResolvesServerCert>, troubles: &mut Vec<String>) {
        let used: BTreeSet<_> = self.options.iter().filter_map(|(_, option)| option.clone()).chain([OWN.to_owned()]).collect();
        for id in used {
            let option = given.option(&id);
            let read = match option {
                None if id != OWN => Err(invalid("there are none of that id")),
                option => Terms::read(given.settings, option, given.files),
            };
            let ready = read.and_then(|terms| terms.ready(hosts.clone(), &given.before.terms));
            if let Err(e) = &ready {
                let whose = if id == OWN { "the TLS settings".to_owned() } else { format!("the TLS options {id:?}") };
                troubles.push(format!("nobody is served with {whose}: {}", e.message));
            }
            self.terms.insert(id, ready);
        }
    }

    /// The set of options that holds for who asks for `name`.
    fn option(&self, name: Option<&str>) -> &str {
        let found = name.and_then(|name| self.options.iter().find(|(host, _)| is_host(host, name)));
        found.and_then(|(_, option)| option.as_deref()).unwrap_or(OWN)
    }

    /// On which terms a client is served that says this. One that cannot be
    /// served as it should be is not.
    fn choose(&self, hello: &Hello<'_>) -> Option<Choice> {
        let ready = self.terms.get(self.option(hello.server_name()))?;
        ready.as_ref().ok().map(|ready| ready.meet(hello))
    }

    /// Whether a connection was made on the terms of a set of options, as
    /// they are now. The client names the host for the handshake and then
    /// the one it wants something of, and these can be two.
    pub fn is_met(&self, option: &str, met: Option<&Met>) -> bool {
        let ready = self.terms.get(option).and_then(|ready| ready.as_ref().ok());
        ready.zip(met).is_some_and(|(ready, met)| ready.is_met(met))
    }
}

fn load(one: &v1::Certificate, files: &Files<'_>) -> Result<CertifiedKey> {
    let mut pair = certificate::pair(&files.read("cert_file", &one.cert_file)?, &files.read("key_file", &one.key_file)?)?;
    if !one.ca_file.is_empty() {
        let above = certificate::chain(&files.read("ca_file", &one.ca_file)?)?;
        for certificate in above {
            if !pair.cert.contains(&certificate) {
                pair.cert.push(certificate);
            }
        }
    }
    Ok(pair)
}

impl Control {
    /// What the entrypoints do TLS with: what the plan in force has for the
    /// host a client asks for.
    ///
    /// # Errors
    /// Which of the settings cannot be put in force.
    pub fn server_tls(self: &Arc<Self>) -> Result<ServerConfig> {
        let plan = self.plan();
        let own = plan.secured.terms.get(OWN).ok_or_else(|| invalid("there is nothing to do TLS with"))?;
        let config = own.as_ref().map_err(|e| invalid(e.message.clone()))?.config().clone();
        let control = self.clone();
        Ok(config.choose_with(move |hello| control.mark.greeted.meet(hello).or_else(|| control.plan().secured.choose(hello))))
    }
}
