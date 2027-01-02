// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The way from here to an address, as far as it is known.

use std::net::IpAddr;

use beerus::Result;
use gateon_proto::v1::{TraceHop, TraceRouteResponse};

use super::control::Control;
use crate::data::places::Places;
use crate::domain::fail::invalid;

impl Control {
    /// Where this host and that address are. Nothing is sent there, for the
    /// address is often an attacker's, so the routers between are not known
    /// and no time is given; neither is ever made up.
    ///
    /// # Errors
    /// When it is no address.
    pub fn trace_route(&self, to: &str) -> Result<TraceRouteResponse> {
        let to: IpAddr = to.trim().parse().map_err(|_| invalid("an IP address is required"))?;
        let config = self.config();
        let places = self.geoip(config.geoip.as_ref()).and_then(|(path, _)| Places::open(&path));
        let hops = self.public_address().into_iter().chain([to]).zip(1..).map(|(ip, hop)| {
            let place = places.as_ref().and_then(|p| p.of(ip)).unwrap_or_default();
            TraceHop {
                hop,
                ip: ip.to_string(),
                latitude: place.latitude,
                longitude: place.longitude,
                country_code: if place.country.is_empty() { "XX".into() } else { place.country },
                city: place.city,
                rtt_ms: 0,
            }
        });
        Ok(TraceRouteResponse { hops: hops.collect() })
    }
}

#[cfg(test)]
mod tests {
    use beerus::Code;

    use super::*;
    use crate::data::places::tests::jakarta;
    use crate::scratch;
    use crate::usecase::first_run_tests::env;

    #[test]
    fn it_says_what_is_known_and_makes_nothing_up() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let control = Control::open(env(dir.path())?)?;
        let hop = |(ip, country, city): (&str, &str, &str), latitude, longitude| TraceHop {
            hop: 1,
            ip: ip.into(),
            country_code: country.into(),
            city: city.into(),
            latitude,
            longitude,
            rtt_ms: 0,
        };
        assert_eq!(control.trace_route("200.1.2.3")?.hops, [hop(("200.1.2.3", "XX", ""), 0.0, 0.0)]);
        std::fs::create_dir_all(dir.path().join("geoip"))?;
        std::fs::write(dir.path().join("geoip/GeoLite2-City.mmdb"), jakarta(28))?;
        assert_eq!(control.trace_route(" 200.1.2.3")?.hops, [hop(("200.1.2.3", "ID", "Jakarta"), -6.2, 106.8)]);
        for bad in ["", "example.com", "1.2.3.4/8"] {
            assert!(control.trace_route(bad).is_err_and(|e| e.code == Code::INVALID), "{bad}");
        }
        Ok(())
    }
}
