// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The certificate of a route that says where to get it from: it is had
//! before the route is saved, so that no route is kept that cannot be
//! visited.

use std::sync::Arc;

use beerus::{Level, Result};
use gateon_proto::v1::{self, CertificateSource as Source, ZoneDetection};

use super::acme::Deadline;
use super::control::Control;
use super::managed::{By, Wish};
use crate::domain::fail::{forbidden, invalid};
use crate::domain::managed::{PREFIX, Signer};
use crate::domain::publish::{host_name, zones};
use crate::domain::publish_plan::{certificate_name, permission};
use crate::domain::rule::Rule;

/// What was had for a route that is to be saved.
#[derive(Debug)]
#[must_use = "what is not settled stays behind"]
pub struct Certified {
    /// The certificates the route had.
    before: Vec<String>,
    new: Option<String>,
}

/// Who signs when the route leaves it open.
fn automatic(zone: &ZoneDetection) -> Source {
    match (zone.zone_id.is_empty(), zone.record_exists && zone.record_proxied) {
        (true, _) => Source::AcmeHttp01,
        (false, true) => Source::CloudflareOriginCa,
        // Who visits it directly does not know Cloudflare's authority.
        (false, false) => Source::AcmeDns01Cloudflare,
    }
}

fn is_managed(id: &str) -> bool {
    id.starts_with(PREFIX)
}

fn host_of(route: &v1::Route) -> Result<String> {
    let host = Rule::parse(&route.rule).ok().and_then(|rule| rule.host().map(host_name)).unwrap_or_default();
    if zones(&host).is_empty() {
        return Err(invalid("an automatic certificate needs a rule that names one host, such as Host(`app.example.com`)"));
    }
    Ok(host)
}

impl Control {
    /// Until when what begins now has to be done.
    pub fn publish_deadline(&self) -> Deadline {
        Deadline::after(self.env().publish_patience)
    }

    /// Whether the route has what it asks for already.
    async fn is_certified(self: &Arc<Self>, route: &v1::Route, host: &str, source: Source) -> Result<bool> {
        let tls = route.tls.clone().unwrap_or_default();
        let held: Vec<String> = tls.certificate_ids.iter().filter_map(|id| id.strip_prefix(PREFIX)).map(str::to_owned).collect();
        if matches!(source, Source::Auto | Source::AcmeHttp01) && tls.acme_enabled && held.is_empty() {
            return Ok(true);
        }
        if source == Source::AcmeHttp01 || held.is_empty() {
            return Ok(false);
        }
        let host = host.to_owned();
        let has = self.run(move |control| {
            let trust = control.trust()?;
            for id in held {
                let is_it = trust.managed(&id)?.is_some_and(|c| {
                    c.hosts.split(',').any(|h| h == host)
                        && (source == Source::Auto || Signer::of(source).is_some_and(|s| s.name() == c.issuer))
                });
                if is_it {
                    return Ok(true);
                }
            }
            Ok(false)
        });
        has.await
    }

    /// Has a certificate signed for a route that is to have one, and puts it
    /// on the route. None when there was nothing to do; otherwise
    /// [`certified`](Self::certified) has to follow. Whether the caller `may` add
    /// one is asked only when one is needed.
    ///
    /// # Errors
    /// Why there is no certificate: the route is not to be saved then.
    pub async fn certify(
        self: &Arc<Self>,
        route: &mut v1::Route,
        by: &By<'_>,
        may: bool,
        deadline: Deadline,
    ) -> Result<Option<Certified>> {
        let source = route.tls.as_ref().map(|t| t.certificate_source).unwrap_or_default();
        match source {
            Source::Unspecified => return Ok(None),
            Source::Auto | Source::AcmeHttp01 => {}
            _ if Signer::of(source).is_some() => {}
            _ => {
                return Err(invalid(
                    "a route's certificate can be Automatic, Cloudflare Origin CA or Let's Encrypt (DNS-01 or HTTP-01)",
                ));
            }
        }
        let host = host_of(route)?;
        if self.is_certified(route, &host, source).await? {
            return Ok(None);
        }
        if !may {
            return Err(forbidden());
        }
        let _turn = self.publishing.begin(&host)?;
        let held = self.objects.all::<v1::Route>().get(&route.id).and_then(|held| held.tls.clone()).unwrap_or_default();
        let before = held.certificate_ids.into_iter().filter(|id| is_managed(id)).collect();
        let zone = self.zone_of(&host).await;
        let source = if source == Source::Auto { automatic(&zone) } else { source };
        let tls = route.tls.get_or_insert_default();
        let Some(signer) = Signer::of(source) else {
            tls.acme_enabled = true;
            tls.certificate_ids.retain(|id| !is_managed(id));
            return Ok(Some(Certified { before, new: None }));
        };
        if zone.zone_id.is_empty() {
            let name = certificate_name(source, &host);
            return Err(invalid(format!("a {name} needs an API token that can see its zone, with {}", permission(source))));
        }
        let new = self.install(Wish { signer, host, is_rsa: false, zone: zone.zone_id }, deadline, by).await?;
        tls.certificate_ids = vec![new.clone()];
        tls.acme_enabled = false;
        Ok(Some(Certified { before, new: Some(new) }))
    }

    /// Once the route was saved, removes the certificates it no longer has
    /// and no other has either; when it was not, the new one.
    pub async fn certified(self: &Arc<Self>, certified: Certified, is_saved: bool, by: &By<'_>) {
        let unused = if is_saved { certified.before } else { certified.new.into_iter().collect() };
        for id in unused {
            let is_used = |route: &v1::Route| route.tls.as_ref().is_some_and(|t| t.certificate_ids.contains(&id));
            if !self.objects.routes_with(is_used).is_empty() {
                continue;
            }
            if let Err(e) = self.uninstall(&id, by).await {
                self.log(Level::Warn, "a certificate no route has could not be removed", &[("id", &id), ("err", &e.message)]);
            }
        }
    }
}
