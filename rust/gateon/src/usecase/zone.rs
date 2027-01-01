// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Finding out who serves the zone a host is in.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use gateon_proto::v1::{DnsProvider, ZoneDetection};
use kinetio::time::timeout;

use super::cloudflare::{Cloudflare, ServicesAt};
use super::control::Control;
use crate::data::names::{Record, look_up};
use crate::domain::publish::zones;

/// How long its nameservers are looked for.
const PATIENCE: Duration = Duration::from_secs(5);
const CLOUDFLARES: &str = ".ns.cloudflare.com";

/// Whom this host asks for names.
fn own_server() -> Option<SocketAddr> {
    let text = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    let named = text.lines().filter_map(|line| line.trim().strip_prefix("nameserver")).find_map(|at| at.trim().parse().ok())?;
    Some(SocketAddr::new(named, 53)).filter(|at: &SocketAddr| at.ip() != IpAddr::from([0, 0, 0, 0]))
}

/// The zone, when the token can act on it; otherwise why not.
async fn by_token(cloudflare: &Cloudflare, host: &str) -> Result<ZoneDetection, String> {
    let zone = match cloudflare.zone_of(host).await {
        Err(e) => return Err(format!("The Cloudflare API could not be asked ({}).", e.message)),
        Ok(None) => return Err(format!("The Cloudflare API token cannot see a zone for {host}.")),
        Ok(Some(zone)) if zone.status != "active" => {
            return Err(format!("Cloudflare zone {} is {}, so its nameservers have not moved yet.", zone.name, zone.status));
        }
        Ok(Some(zone)) => zone,
    };
    // A token that may not read these still publishes; the plan says what is
    // not known.
    let ssl_mode = cloudflare.ssl_mode(&zone.id).await.unwrap_or_default();
    let record = cloudflare.records(&zone.id, host).await.unwrap_or_default().into_iter().next();
    Ok(ZoneDetection {
        provider: DnsProvider::Cloudflare,
        evidence: format!("Found Cloudflare zone {} through the API token.", zone.name),
        zone_name: zone.name,
        zone_id: zone.id,
        zone_type: zone.kind,
        zone_status: zone.status,
        ssl_mode,
        record_exists: record.is_some(),
        record_proxied: record.as_ref().is_some_and(|r| r.is_proxied),
        record_content: record.map(|r| r.content).unwrap_or_default(),
        ..ZoneDetection::default()
    })
}

/// The zone by whose nameservers it has, and who they are.
async fn by_servers(at: SocketAddr, host: &str) -> Option<(String, Vec<String>)> {
    for name in zones(host) {
        let servers = look_up(at, name, Record::Servers).await.ok()?;
        if !servers.is_empty() {
            return Some((name.to_owned(), servers));
        }
    }
    None
}

impl Control {
    /// Who serves the zone of `host`, and how that was found out.
    pub(super) async fn zone_of(&self, host: &str) -> ZoneDetection {
        let Some(shortest) = zones(host).last().map(|name| (*name).to_owned()) else {
            return ZoneDetection {
                provider: DnsProvider::Unknown,
                evidence: format!("{host} is not a public host name."),
                ..ZoneDetection::default()
            };
        };
        let why = match self.cloudflare() {
            None => "No Cloudflare API token is saved.".to_owned(),
            Some(cloudflare) => match by_token(&cloudflare, host).await {
                Ok(found) => return found,
                Err(why) => why,
            },
        };
        let at = self.services(|at| if at.is_test() { None } else { own_server() });
        let at = at.unwrap_or_else(|| self.services(ServicesAt::names));
        let Ok(Some((zone_name, name_servers))) = timeout(PATIENCE, by_servers(at, host)).await else {
            let evidence = format!("{why} The nameservers of {shortest} could not be looked up.");
            return ZoneDetection { provider: DnsProvider::Unknown, zone_name: shortest, evidence, ..ZoneDetection::default() };
        };
        let is_cloudflare = name_servers.iter().all(|name| name.ends_with(CLOUDFLARES));
        let (provider, what) = if is_cloudflare {
            (DnsProvider::Cloudflare, "are Cloudflare's, but the gateway cannot act on the zone without a token that can see it.")
        } else {
            (DnsProvider::Other, "are not Cloudflare's.")
        };
        let evidence = format!("{why} The nameservers of {zone_name} {what}");
        ZoneDetection { provider, zone_name, name_servers, evidence, ..ZoneDetection::default() }
    }
}
