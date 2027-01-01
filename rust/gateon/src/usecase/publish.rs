// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Publishing an app in one step: what it takes is planned and shown, and
//! then made as it was shown, all of it or nothing.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};

use beerus::{Code, Error, Level, Result};
use gateon_proto::v1::{
    self, CertificateSource as Source, HealthCheckType, PublishPlan, PublishRequest, PublishResult, PublishStep,
};

use super::acme::Deadline;
use super::cloudflare::Record;
use super::control::Control;
use super::managed::{By, Wish, no_token, zone_certificate};
use super::objects::Kept;
use super::trail::Note;
use crate::data::ManagedCertificate;
use crate::domain::fail::{NOT_READY, RATE};
use crate::domain::managed::Signer;
use crate::domain::publish::{Callers, Spec, ZONE_AUTHORITY, shared_authority, tls_option};
use crate::domain::publish_plan::{Facts, Kind, Part, Plan, blocked, certificate_name, is_as_strict};

/// How many are published at once.
const MOST: usize = 4;

/// The hosts that are being published.
#[derive(Debug, Default)]
pub(super) struct Publishing(Mutex<BTreeSet<String>>);

/// One of them, until this is dropped.
pub(super) struct Turn<'a>(&'a Publishing, String);

impl Publishing {
    /// # Errors
    /// [`RATE`] when too many are, or this one is.
    pub(super) fn begin(&self, host: &str) -> Result<Turn<'_>> {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if all.len() >= MOST || !all.insert(host.to_owned()) {
            return Err(Error::new(*RATE, "another publish is running; try again in a moment"));
        }
        Ok(Turn(self, host.to_owned()))
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.0.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.1);
    }
}

/// What takes a step back.
enum Undo {
    /// It went with another.
    Nothing,
    /// An object is removed.
    Object(fn(&Control, &str) -> Result<()>, String),
    /// A certificate of a host is.
    Certificate(String),
    /// A client authority is.
    Authority(String),
    /// A zone's certificate is.
    Zone(Box<ManagedCertificate>),
    /// Cloudflare shows a zone's origins no certificate.
    Showing(String),
    /// It is not known how it was.
    Unknown,
    /// A route gets the TLS option it had.
    Moved(String, (String, String)),
    /// A record of a zone is removed.
    Record(String, String),
}

/// A plan being carried out.
struct Run<'a> {
    control: &'a Arc<Control>,
    by: &'a By<'a>,
    plan: Plan,
    deadline: Deadline,
    /// What was done, and what undoes it.
    done: Vec<(PublishStep, Undo)>,
    certificate: Option<String>,
    service: String,
    route: String,
    policies: Vec<String>,
    option: String,
}

fn about(what: &str) -> impl Fn(Error) -> Error + '_ {
    move |e| Error::new(e.code, format!("{what}: {}", e.message))
}

impl Control {
    async fn facts(self: &Arc<Self>, spec: &Spec) -> Result<Facts> {
        fn all<T: Kept>(control: &Control) -> Vec<T> {
            control.objects.all::<T>().values().map(|item| T::clone(item)).collect()
        }
        let zone = self.zone_of(&spec.host).await;
        let id = zone.zone_id.clone();
        let zone_certificate = if id.is_empty() {
            Err(String::new())
        } else {
            let has = self.run(move |control| {
                control.trust_seal().map_err(|_| {
                    Error::new(
                        *NOT_READY,
                        "One of the gateway's own needs GATEON_ENCRYPTION_KEY, so that the key that signs it is never stored in \
                         the clear.",
                    )
                })?;
                control.trust()?.managed(&zone_certificate(&id))
            });
            has.await.map(|held| held.is_some()).map_err(|e| e.message)
        };
        let shows_certificate = match self.cloudflare() {
            Some(cloudflare) if !zone.zone_id.is_empty() => {
                cloudflare.shows_certificate(&zone.zone_id).await.map_err(|e| e.message)
            }
            _ => Err("the token cannot see the zone".into()),
        };
        if spec.asked.public_address.trim().is_empty() && self.public_address().is_none() {
            self.look_from_outside().await;
        }
        let (config, audit) = (self.config(), self.firewall_logs());
        let tls = config.tls.clone().unwrap_or_default();
        Ok(Facts {
            zone,
            certificates: tls.certificates,
            authorities: tls.client_authorities,
            services: all(self),
            middlewares: all(self),
            options: all(self),
            routes: all(self),
            entrypoints: all(self),
            address: self.public_address(),
            zone_certificate,
            shows_certificate,
            trusts_cloudflare: self.host(&config, &audit).trusts_cloudflare,
        })
    }

    /// Says what publishing this would make. Nothing is made.
    ///
    /// # Errors
    /// [`Code::INVALID`] for what cannot be carried out as it is written.
    pub async fn plan_publish(self: &Arc<Self>, asked: PublishRequest) -> Result<PublishPlan> {
        let spec = Spec::of(asked)?;
        let facts = self.facts(&spec).await?;
        Ok(Plan::of(spec, &facts).shown)
    }

    /// Makes what the plan marked `mark` says. When a step fails, all before
    /// it are taken back, and the answer says so.
    ///
    /// # Errors
    /// Before anything is made: when the plan is another by now or something
    /// is in the way ([`NOT_READY`]), when it is not theirs to do, or when
    /// too much is published at once.
    pub async fn publish(
        self: &Arc<Self>,
        asked: PublishRequest,
        mark: &str,
        is_admin: bool,
        note: Note,
    ) -> Result<PublishResult> {
        let spec = Spec::of(asked)?;
        let (host, path) = (spec.host.clone(), spec.path.clone());
        let _turn = self.publishing.begin(&host)?;
        let deadline = Deadline::after(self.env().publish_patience);
        let facts = self.facts(&spec).await?;
        let plan = Plan::of(spec, &facts);
        if let Some(why) = blocked(&plan.shown) {
            return Err(Error::new(*NOT_READY, format!("something is in the way: {why}")));
        }
        if plan.shown.plan_hash != mark {
            return Err(Error::new(
                *NOT_READY,
                "what publishing would do has changed since it was reviewed; review the plan again",
            ));
        }
        if plan.widens_trust() && !is_admin {
            return Err(Error::new(
                Code::FORBIDDEN,
                "this is the first route here that accepts only Cloudflare, which adds a client authority to the settings: an \
                 administrator has to publish it, or choose to accept any source",
            ));
        }
        let by = By { is_admin, note: &note };
        let mut run = Run::new(self, &by, plan, deadline);
        let failure = run.all().await.err();
        let result = match failure {
            None => run.result(format!("https://{host}{path}")),
            Some(why) => run.back(&why).await,
        };
        self.note(Note { details: told(&host, &result), ..note.clone() });
        Ok(result)
    }
}

/// What the audit trail says of it.
fn told(host: &str, result: &PublishResult) -> String {
    let steps = result.steps.iter().filter(|s| !s.kind.is_empty());
    let steps: Vec<_> = steps.map(|s| format!("{} {} {} ({})", s.action, s.kind, s.name, s.outcome)).collect();
    format!("Published {host}: ok={} rolled_back={}; {}", result.ok, result.rolled_back, steps.join(", "))
}

impl<'a> Run<'a> {
    fn new(control: &'a Arc<Control>, by: &'a By<'a>, plan: Plan, deadline: Deadline) -> Self {
        Self {
            control,
            by,
            plan,
            deadline,
            done: Vec::new(),
            certificate: None,
            service: String::new(),
            route: String::new(),
            policies: Vec::new(),
            option: String::new(),
        }
    }

    fn did(&mut self, kind: Kind, name: &str, id: &str, undo: Undo) {
        let step = PublishStep {
            kind: kind.name().into(),
            action: if matches!(undo, Undo::Moved(..)) { "update" } else { "create" }.into(),
            name: name.into(),
            id: id.into(),
            outcome: "done".into(),
            ..PublishStep::default()
        };
        self.done.push((step, undo));
    }

    /// Saves an object, which taking this back removes.
    async fn make<T: Kept>(&mut self, kind: Kind, name: &str, item: T) -> Result<String> {
        let is_admin = self.by.is_admin;
        let made = self.control.run(move |control| control.save_object(item, is_admin)).await;
        let id = made.map_err(about(&format!("creating the {} {name}", kind.name())))?.id().to_owned();
        self.did(kind, name, &id, Undo::Object(Control::delete_object::<T>, id.clone()));
        Ok(id)
    }

    async fn all(&mut self) -> Result<()> {
        self.deadline.check()?;
        self.certify().await?;
        self.deadline.check()?;
        self.serve().await?;
        for policy in self.plan.policies.clone() {
            let id = match policy {
                Part::Held(held) => held.id,
                Part::New(new) => self.make(Kind::Middleware, &new.name.clone(), new).await?,
            };
            self.policies.push(id);
        }
        self.authorize().await?;
        self.option = match self.plan.option.clone() {
            Part::Held(held) => held.id,
            Part::New(new) => self.make(Kind::TlsOption, &new.name.clone(), new).await?,
        };
        self.deadline.check()?;
        self.certify_zone().await?;
        for (route, takes_tls12) in self.plan.moved.clone() {
            self.move_route(route, takes_tls12).await?;
        }
        self.deadline.check()?;
        self.show_certificate().await?;
        self.route().await?;
        self.deadline.check()?;
        self.record().await
    }

    async fn certify(&mut self) -> Result<()> {
        let source = self.plan.shown.certificate_source;
        if source == Source::Existing {
            self.certificate = Some(self.plan.spec.asked.existing_certificate_id.clone());
            return Ok(());
        }
        let Some(signer) = Signer::of(source) else { return Ok(()) };
        let (spec, zone) = (&self.plan.spec, self.zone().0);
        let (name, wish) =
            (certificate_name(source, &spec.host), Wish { signer, host: spec.host.clone(), is_rsa: spec.is_rsa, zone });
        let id = self.control.install(wish, self.deadline, self.by).await;
        let id = id.map_err(about(&format!("obtaining the {name}")))?;
        self.did(Kind::Certificate, &name, &id, Undo::Certificate(id.clone()));
        self.certificate = Some(id);
        Ok(())
    }

    /// The zone's id and name.
    fn zone(&self) -> (String, String) {
        self.plan.shown.zone.as_ref().map(|zone| (zone.zone_id.clone(), zone.zone_name.clone())).unwrap_or_default()
    }

    async fn serve(&mut self) -> Result<()> {
        if let Some(held) = &self.plan.service {
            self.service.clone_from(&held.id);
            return Ok(());
        }
        let spec = self.plan.spec.clone();
        let checks = spec.asked.health_check_path.trim().to_owned();
        let health_check_type =
            if checks.is_empty() || spec.is_grpc { HealthCheckType::default() } else { HealthCheckType::Http };
        let service = v1::Service {
            name: spec.service.clone(),
            weighted_targets: spec.targets,
            load_balancer_policy: spec.balancing,
            health_check_path: checks,
            health_check_type,
            discovery_url: spec.asked.discovery_url.trim().to_owned(),
            backend_type: if spec.is_grpc { "grpc" } else { "http" }.into(),
            ..v1::Service::default()
        };
        self.service = self.make(Kind::Service, &spec.service, service).await?;
        if spec.asked.mutual_tls {
            let (asked, is_admin) =
                (v1::SetServiceMutualTLSRequest { service_id: self.service.clone(), enabled: true }, self.by.is_admin);
            let done = self.control.run(move |control| control.set_mutual_tls(&asked, is_admin)).await;
            done.map_err(about("turning on mutual TLS"))?;
            let id = self.service.clone();
            self.did(Kind::MutualTls, &format!("Mutual TLS to {}", spec.service), &id, Undo::Nothing);
        }
        Ok(())
    }

    async fn authorize(&mut self) -> Result<()> {
        if !self.plan.adds_authority {
            return Ok(());
        }
        let (is_zone, note, is_admin) = (self.plan.callers == Callers::Zone, self.by.note.clone(), self.by.is_admin);
        let added = self.control.run(move |control| {
            let new = if is_zone {
                v1::ClientAuthority {
                    id: ZONE_AUTHORITY.into(),
                    name: "Cloudflare origin pull (this gateway's zones)".into(),
                    ca_file: control.found_zone_authority()?,
                }
            } else {
                shared_authority()
            };
            let (id, name) = (new.id.clone(), new.name.clone());
            control.edit_settings(is_admin, note, |config| {
                let all = &mut config.tls.get_or_insert_default().client_authorities;
                all.retain(|held| held.id != new.id);
                all.push(new);
            })?;
            Ok((id, name))
        });
        let (id, name) = added.await.map_err(about("adding the client authority"))?;
        self.did(Kind::Authority, &name, &id, Undo::Authority(id.clone()));
        Ok(())
    }

    async fn certify_zone(&mut self) -> Result<()> {
        if !self.plan.certifies_zone {
            return Ok(());
        }
        let (zone, host) = self.zone();
        let name = format!("Origin-pull certificate for {host}");
        let wish = Wish { signer: Signer::OriginPull, host, is_rsa: false, zone: zone.clone() };
        let made = self.control.obtain(wish, self.deadline).await.map_err(about(&format!("giving Cloudflare the {name}")))?;
        let made = ManagedCertificate { id: zone_certificate(&zone), ..made };
        let mut new = made.clone();
        let added = self.control.run(move |control| control.trust()?.add_managed(&mut new)).await;
        if !matches!(added, Ok(true)) {
            // Another gateway on the database gave the zone one meanwhile:
            // that one stays.
            let _ = self.control.give_back(&made).await;
            return added.map(drop).map_err(about("keeping the zone's certificate"));
        }
        let id = made.id.clone();
        self.did(Kind::Certificate, &name, &id, Undo::Zone(Box::new(made)));
        Ok(())
    }

    /// Has a route look for the zone's certificate instead of the one all of
    /// Cloudflare's customers share.
    async fn move_route(&mut self, route: v1::Route, takes_tls12: bool) -> Result<()> {
        let wanted = tls_option(takes_tls12, Callers::Zone);
        let held = self.control.objects.all::<v1::TLSOption>().values().find(|o| o.name == wanted.name).cloned();
        let to = match held {
            Some(held) if is_as_strict(&held, &wanted) => held.id.clone(),
            Some(held) => {
                return Err(Error::new(
                    *NOT_READY,
                    format!("the TLS option {:?} does not check clients as its name says", held.name),
                ));
            }
            None => self.make(Kind::TlsOption, &wanted.name.clone(), wanted).await?,
        };
        let from = route.tls.as_ref().map(|t| t.option_id.clone()).unwrap_or_default();
        self.change_option(&route.id, &from, &to).await.map_err(about(&format!("moving the route {}", route.name)))?;
        self.did(Kind::Route, &route.name, &route.id, Undo::Moved(route.id.clone(), (to, from)));
        Ok(())
    }

    async fn change_option(&self, route: &str, from: &str, to: &str) -> Result<()> {
        let (route, from, to, is_admin) = (route.to_owned(), from.to_owned(), to.to_owned(), self.by.is_admin);
        let change = move |route: &mut v1::Route| {
            let tls = route.tls.as_mut().filter(|tls| tls.option_id == from);
            // Somebody changed it meanwhile, who knows why.
            let tls = tls.ok_or_else(|| Error::new(Code::CONFLICT, "its TLS option was changed meanwhile"))?;
            tls.option_id = to;
            Ok(())
        };
        self.control.run(move |control| control.edit_object(&route, is_admin, change)).await.map(drop)
    }

    async fn show_certificate(&mut self) -> Result<()> {
        if !self.plan.asks_to_show {
            return Ok(());
        }
        let (zone, name) = self.zone();
        let cloudflare = self.control.cloudflare().ok_or_else(no_token)?;
        cloudflare.show_certificate(&zone, true).await.map_err(about("turning on Authenticated Origin Pulls"))?;
        // What could not be read may have been on: it is not turned off for
        // a guess.
        let undo = if self.plan.shows_none { Undo::Showing(zone.clone()) } else { Undo::Unknown };
        self.did(Kind::ZoneSetting, &format!("Authenticated Origin Pulls on {name}"), &zone, undo);
        Ok(())
    }

    async fn route(&mut self) -> Result<()> {
        let (spec, source) = (&self.plan.spec, self.plan.shown.certificate_source);
        let is_grpc = spec.is_grpc || self.plan.service.as_ref().is_some_and(|s| s.backend_type == "grpc");
        let host = spec.host.clone();
        let tls = v1::RouteTLSConfig {
            option_id: self.option.clone(),
            // Shown on the route as how its certificate is had.
            certificate_source: if source == Source::Existing { Source::Unspecified } else { spec.source },
            certificate_ids: self.certificate.iter().cloned().collect(),
            acme_enabled: self.certificate.is_none(),
        };
        let route = v1::Route {
            name: host.clone(),
            r#type: if is_grpc { "grpc" } else { "http" }.into(),
            entrypoints: self.plan.entrypoints.clone(),
            rule: spec.rule(),
            service_id: self.service.clone(),
            middlewares: self.policies.clone(),
            tls: Some(tls),
            ..v1::Route::default()
        };
        self.route = self.make(Kind::Route, &host, route).await?;
        Ok(())
    }

    async fn record(&mut self) -> Result<()> {
        let Some(at) = self.plan.record else { return Ok(()) };
        let (zone, host) = (self.zone().0, self.plan.spec.host.clone());
        let record = Record {
            kind: if at.is_ipv4() { "A" } else { "AAAA" }.into(),
            name: host.clone(),
            content: at.to_string(),
            is_proxied: self.plan.spec.is_proxied,
        };
        let cloudflare = self.control.cloudflare().ok_or_else(no_token)?;
        let id = cloudflare.add_record(&zone, &record).await.map_err(about("creating the DNS record"))?;
        self.did(Kind::DnsRecord, &host, &id, Undo::Record(zone, id.clone()));
        Ok(())
    }

    fn result(self, url: String) -> PublishResult {
        let mut steps: Vec<_> = self.done.into_iter().map(|(step, _)| step).collect();
        if self.certificate.is_none() {
            // The first visitor has it asked for.
            steps.insert(
                0,
                PublishStep {
                    kind: Kind::Certificate.name().into(),
                    action: "create".into(),
                    name: certificate_name(Source::AcmeHttp01, &self.plan.spec.host),
                    outcome: "pending".into(),
                    error: "It is obtained when the first visitor comes.".into(),
                    ..PublishStep::default()
                },
            );
        }
        PublishResult { ok: true, steps, route_id: self.route, service_id: self.service, url, ..PublishResult::default() }
    }

    /// Takes back what was done, the last first.
    async fn back(mut self, why: &Error) -> PublishResult {
        let mut steps = Vec::new();
        for (mut step, undo) in std::mem::take(&mut self.done).into_iter().rev() {
            if let Err(e) = self.undo(undo).await {
                let text = "publishing could not take a step back; remove it by hand";
                self.control.log(
                    Level::Warn,
                    text,
                    &[("kind", &step.kind), ("name", &step.name), ("id", &step.id), ("err", &e.message)],
                );
                (step.outcome, step.error) = ("rollback_failed".into(), e.message);
            } else {
                step.outcome = "rolled_back".into();
            }
            steps.push(step);
        }
        steps.reverse();
        steps.push(PublishStep { outcome: "failed".into(), error: why.message.clone(), ..PublishStep::default() });
        PublishResult { rolled_back: true, error: why.message.clone(), steps, ..PublishResult::default() }
    }

    async fn undo(&self, undo: Undo) -> Result<()> {
        let control = self.control;
        let cloudflare = || control.cloudflare().ok_or_else(no_token);
        match undo {
            Undo::Nothing => Ok(()),
            Undo::Unknown => Err(Error::new(*NOT_READY, "it could not be read how this was before; it stays on")),
            Undo::Object(remove, id) => control.run(move |control| remove(control, &id)).await,
            Undo::Certificate(id) => control.uninstall(&id, self.by).await,
            Undo::Authority(id) => {
                let (note, is_admin) = (self.by.note.clone(), self.by.is_admin);
                let removed = control.run(move |control| {
                    control.edit_settings(is_admin, note, |config| {
                        config.tls.get_or_insert_default().client_authorities.retain(|a| a.id != id);
                    })
                });
                removed.await
            }
            Undo::Zone(held) => {
                let id = held.id.clone();
                control.run(move |control| control.trust()?.remove_managed(&id)).await?;
                control.give_back(&held).await
            }
            Undo::Showing(zone) => cloudflare()?.show_certificate(&zone, false).await,
            Undo::Moved(route, (from, to)) => self.change_option(&route, &from, &to).await,
            Undo::Record(zone, id) => cloudflare()?.remove_record(&zone, &id).await,
        }
    }
}
