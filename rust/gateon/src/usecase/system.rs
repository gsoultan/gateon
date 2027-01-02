// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How the gateway and its machine are doing.

use std::path::{Path, PathBuf};
use std::sync::PoisonError;

use beerus::{Code, Error, Result};
use gateon_proto::v1;

use super::control::Control;
use super::files::Files;
use crate::config::VERSION;
use crate::data::geoip::{self, Database};
use crate::data::host::{Interface, Usage, default_interface, interfaces};
use crate::data::places::Places;
use crate::domain::fail::invalid;
use crate::domain::geofence::{Fence, fence};

/// The databases an upload can be, by what they are called in their kind,
/// and the file each is kept in.
const EDITIONS: [(&str, &str); 3] =
    [("City", "GeoLite2-City.mmdb"), ("Country", "GeoLite2-Country.mmdb"), ("ASN", "GeoLite2-ASN.mmdb")];
/// Where they are, under the data directory.
pub const GEOIP: &str = "geoip";

#[expect(clippy::cast_precision_loss, reason = "shown with two digits")]
fn gigabytes(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0 * 1024.0)
}

fn count(n: impl TryInto<i32>) -> i32 {
    n.try_into().unwrap_or(i32::MAX)
}

/// The tier that is in force, and whether the environment sets it.
fn profile(config: &v1::GlobalConfig, pinned: Option<&str>) -> (String, bool) {
    let known = |name: &str| match name.trim().to_ascii_lowercase().as_str() {
        tier @ ("minimal" | "standard" | "enterprise") => tier.to_owned(),
        _ => "standard".to_owned(),
    };
    pinned.map_or_else(|| (known(&config.profile), false), |name| (known(name), true))
}

impl Control {
    /// How much of the machine is in use.
    pub fn usage(&self) -> Usage {
        self.meter.lock().unwrap_or_else(PoisonError::into_inner).read(&self.env().data_dir)
    }

    /// The tier that is in force.
    pub fn tier(&self) -> String {
        profile(&self.config(), self.env().profile.as_deref()).0
    }

    /// What the dashboard shows at the top.
    pub fn status(&self) -> v1::GetStatusResponse {
        let usage = self.usage();
        let (profile, profile_pinned) = profile(&self.config(), self.env().profile.as_deref());
        v1::GetStatusResponse {
            status: "running".into(),
            version: VERSION.into(),
            uptime: i64::try_from(self.started.elapsed().as_secs()).unwrap_or(i64::MAX),
            memory_usage: i64::try_from(usage.resident).unwrap_or(i64::MAX),
            routes_count: count(self.objects.all::<v1::Route>().len()),
            services_count: count(self.objects.all::<v1::Service>().len()),
            entry_points_count: count(self.objects.all::<v1::EntryPoint>().len()),
            middlewares_count: count(self.objects.all::<v1::Middleware>().len()),
            cpu_usage: usage.cpu_percent,
            memory_usage_percent: usage.memory_percent,
            cpu_cores: count(std::thread::available_parallelism().map_or(1, std::num::NonZero::get)),
            memory_total_gb: gigabytes(usage.memory_total),
            storage_usage_gb: gigabytes(usage.disk_used),
            storage_total_gb: gigabytes(usage.disk_total),
            storage_usage_percent: if usage.disk_total == 0 {
                0.0
            } else {
                gigabytes(usage.disk_used) * 100.0 / gigabytes(usage.disk_total)
            },
            clamav_installed: self.is_clamav_there(),
            profile,
            profile_pinned,
        }
    }

    /// Seconds since the gateway was started.
    pub fn uptime(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    /// The network interfaces, and which of them carries the traffic.
    pub fn interfaces(&self) -> (Vec<Interface>, Option<usize>) {
        let found = interfaces();
        let usual = default_interface();
        let usual = found.iter().position(|i| Some(&i.name) == usual.as_ref());
        let is_likely = |i: &Interface| i.is_up && !i.is_loopback && i.addresses.iter().any(|a| a.is_ipv4() && !a.is_loopback());
        let usual = usual.or_else(|| found.iter().position(is_likely));
        (found, usual)
    }

    /// The file a GeoIP setting names, or else the usual one.
    fn geoip_file(&self, named: &str, given: Option<&PathBuf>, usual: &str) -> PathBuf {
        match named.trim() {
            "" => given.cloned().unwrap_or_else(|| self.env().data_dir.join(GEOIP).join(usual)),
            named => Files::of(self.env()).find(named),
        }
    }

    /// The database that says in which country an address is, and its file.
    pub(super) fn geoip(&self, config: Option<&v1::GeoIPConfig>) -> Option<(PathBuf, Database)> {
        let named = |of: fn(&v1::GeoIPConfig) -> &String| config.map(of).map_or("", String::as_str);
        let [of_cities, of_countries, _] = &self.env().start.geoip;
        let city = self.geoip_file(named(|g| &g.db_path), of_cities.as_ref(), "GeoLite2-City.mmdb");
        let country = self.geoip_file(named(|g| &g.country_db_path), of_countries.as_ref(), "GeoLite2-Country.mmdb");
        [city, country].into_iter().find_map(|path| {
            let found = geoip::read(&path).filter(|d| !d.kind.contains("ASN"))?;
            Some((path, found))
        })
    }

    /// Whose networks these addresses are in; empty where nobody knows.
    pub(super) fn owners<'a>(&self, addresses: impl Iterator<Item = &'a str>) -> Vec<String> {
        let config = self.config();
        let named = config.geoip.as_ref().map_or("", |geoip| &geoip.asn_db_path);
        let [.., given] = &self.env().start.geoip;
        let places = Places::open(&self.geoip_file(named, given.as_ref(), "GeoLite2-ASN.mmdb"));
        addresses.map(|ip| places.as_ref().and_then(|of| of.owner(ip.parse().ok()?)).unwrap_or_default()).collect()
    }

    /// That database, and what the lists of countries do with it or without.
    pub fn geoip_status(&self) -> (Option<(PathBuf, Database)>, Fence) {
        let config = self.config();
        let found = self.geoip(config.geoip.as_ref());
        let fence = fence(config.geoip.as_ref(), found.is_some());
        (found, fence)
    }

    /// Puts a database that was sent here in place of the one of its kind.
    ///
    /// # Errors
    /// [`Code::INVALID`] when it is none.
    pub fn keep_geoip(&self, sent: &Path) -> Result<String> {
        let found = geoip::read(sent).ok_or_else(|| invalid("the file is no GeoIP database, or not all of one"))?;
        let edition = EDITIONS.iter().find(|(kind, _)| found.kind.contains(kind));
        let (_, name) =
            edition.ok_or_else(|| invalid(format!("the gateway has no use for a database of the kind {:?}", found.kind)))?;
        std::fs::rename(sent, self.env().data_dir.join(GEOIP).join(name))?;
        // The traffic is served by what it says.
        self.objects.touch();
        Ok(format!("{GEOIP}/{name}"))
    }

    /// Whether a program may read the metrics with this token.
    ///
    /// # Errors
    /// [`Code::UNAUTHORIZED`].
    pub fn check_scraper(&self, token: &str) -> Result<()> {
        if self.is_scraper(token)? { Ok(()) } else { Err(Error::new(Code::UNAUTHORIZED, "invalid or expired token")) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_geoip_file_is_where_the_settings_or_the_environment_say() -> beerus::Result<()> {
        let dir = crate::scratch::Dir::new()?;
        let control = crate::usecase::object_tests::started(&dir)?;
        let given = PathBuf::from("/given.mmdb");
        let usual = dir.path().join("geoip/x.mmdb");
        for (named, given, expected) in
            [("", None, &usual), ("", Some(&given), &given), ("/own.mmdb", Some(&given), &"/own.mmdb".into())]
        {
            assert_eq!(control.geoip_file(named, given, "x.mmdb"), *expected);
        }
        Ok(())
    }
}
