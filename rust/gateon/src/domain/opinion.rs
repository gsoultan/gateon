// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What others say about an address: how they are asked, and how sure they
//! are that it does harm.

use std::net::IpAddr;

use beerus::Result;
use gateon_proto::v1::IPReputationIntegration;
use kinetio_http::json::{Value, from_slice};

use super::fail::invalid;

/// How sure a provider has to be when nobody says.
pub const ENOUGH: i32 = 20;
/// How many engines have to agree before they count for more than a doubt: one
/// or two of some ninety are often wrong.
const AGREED: u64 = 3;
/// What fewer count for.
const DOUBT: u64 = 10;

/// Somebody who is asked about addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Provider {
    /// `AbuseIPDB`, where administrators report addresses.
    AbuseIpDb,
    /// `VirusTotal`, which asks many engines.
    VirusTotal,
    /// The Open Threat Exchange of `AlienVault`.
    Otx,
}

impl Provider {
    /// The one that the settings call so.
    pub fn of(kind: &str) -> Option<Self> {
        match kind {
            "abuseipdb" => Some(Self::AbuseIpDb),
            "virustotal" => Some(Self::VirusTotal),
            "alienvault" => Some(Self::Otx),
            _ => None,
        }
    }

    /// Its name, for a person.
    pub const fn name(self) -> &'static str {
        match self {
            Self::AbuseIpDb => "AbuseIPDB",
            Self::VirusTotal => "VirusTotal",
            Self::Otx => "AlienVault OTX",
        }
    }

    /// Where it is.
    pub const fn home(self) -> &'static str {
        match self {
            Self::AbuseIpDb => "https://api.abuseipdb.com",
            Self::VirusTotal => "https://www.virustotal.com",
            Self::Otx => "https://otx.alienvault.com",
        }
    }

    /// The header its key goes in.
    pub const fn header(self) -> &'static str {
        match self {
            Self::AbuseIpDb => "key",
            Self::VirusTotal => "x-apikey",
            Self::Otx => "x-otx-api-key",
        }
    }

    /// What it is asked about an address, at its home.
    pub fn path(self, ip: IpAddr) -> String {
        let ip = ip.to_canonical();
        match self {
            Self::AbuseIpDb => format!("/api/v2/check?ipAddress={ip}&maxAgeInDays=90"),
            Self::VirusTotal => format!("/api/v3/ip_addresses/{ip}"),
            Self::Otx => format!("/api/v1/indicators/{}/{ip}/general", if ip.is_ipv4() { "IPv4" } else { "IPv6" }),
        }
    }

    /// How sure it is, from 0 to 100, by its answer; none when that is no
    /// answer to the question.
    pub fn sure(self, answer: &[u8]) -> Option<u32> {
        let answer: Value = from_slice(answer).ok()?;
        let at = |path: &[&str]| path.iter().try_fold(&answer, |of, name| of.get(name));
        let count = |path: &[&str]| match at(path)? {
            Value::Number(number) => number.as_u64(),
            _ => None,
        };
        let sure = match self {
            Self::AbuseIpDb => count(&["data", "abuseConfidenceScore"])?,
            Self::VirusTotal => {
                let stats = |name| count(&["data", "attributes", "last_analysis_stats", name]);
                engines(stats("malicious")?, stats("harmless")?)
            }
            Self::Otx => count(&["pulse_info", "count"])?.saturating_mul(10),
        };
        u32::try_from(sure.min(100)).ok()
    }
}

/// How sure engines are of which so many say yes, and so many no.
fn engines(yes: u64, no: u64) -> u64 {
    if yes == 0 {
        return 0;
    }
    let share = yes.saturating_mul(100) / yes.saturating_add(no);
    if yes < AGREED { DOUBT } else { share.max(DOUBT) }
}

/// Checks a provider that is asked about addresses.
///
/// # Errors
/// Why it cannot be.
pub fn is_askable(of: &IPReputationIntegration) -> Result<()> {
    let what = "security_advanced.ip_reputation.integrations";
    if Provider::of(&of.r#type).is_none() {
        return Err(invalid(format!("{what}: {:?} is none of abuseipdb, virustotal and alienvault", of.r#type)));
    }
    if !(0..=100).contains(&of.confidence_threshold) {
        return Err(invalid(format!("{what}: confidence_threshold is a number from 0 to 100, where 0 stands for {ENOUGH}")));
    }
    if of.api_key.len() > 4_096 || of.api_key.trim().contains(char::is_control) {
        return Err(invalid(format!(
            "{what}: the api_key of {:?} is longer than 4096 bytes, or has a line break in it",
            of.name
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_is_asked_in_its_own_way() {
        let (v4, v6) = (IpAddr::from([11, 0, 0, 7]), IpAddr::from([0x2a00, 0, 0, 0, 0, 0, 0, 1]));
        let mapped = IpAddr::from([0, 0, 0, 0, 0, 0xffff, 0x0b00, 7]);
        for (kind, ip, expected) in [
            ("abuseipdb", v4, "/api/v2/check?ipAddress=11.0.0.7&maxAgeInDays=90"),
            ("virustotal", v6, "/api/v3/ip_addresses/2a00::1"),
            ("alienvault", v6, "/api/v1/indicators/IPv6/2a00::1/general"),
            ("alienvault", mapped, "/api/v1/indicators/IPv4/11.0.0.7/general"),
        ] {
            assert_eq!(Provider::of(kind).map(|of| of.path(ip)).as_deref(), Some(expected));
        }
        assert_eq!(Provider::of("other"), None);
    }

    #[test]
    fn who_cannot_be_asked_is_refused() {
        let of = |kind: &str, enough, key: &str| IPReputationIntegration {
            r#type: kind.into(),
            confidence_threshold: enough,
            api_key: key.into(),
            ..IPReputationIntegration::default()
        };
        for (of, is_fine) in [
            (of("abuseipdb", 0, ""), true),
            (of("virustotal", 100, " key\n"), true),
            (of("alienvault", 101, "key"), false),
            (of("alienvault", -1, "key"), false),
            (of("AbuseIPDB", 80, "key"), false),
            (of("abuseipdb", 80, "key\r\nhost: other"), false),
            (of("abuseipdb", 80, &"k".repeat(4_097)), false),
        ] {
            assert_eq!(is_askable(&of).is_ok(), is_fine, "{} {}", of.r#type, of.confidence_threshold);
        }
    }

    #[test]
    fn an_answer_says_how_sure_they_are() {
        let engines = |yes: u32, no: u32| {
            format!(
                r#"{{"data":{{"attributes":{{"last_analysis_stats":{{"malicious":{yes},"harmless":{no},"suspicious":9}}}}}}}}"#
            )
        };
        for (of, answer, expected) in [
            (Provider::AbuseIpDb, r#"{"data":{"abuseConfidenceScore":87}}"#.to_owned(), Some(87)),
            (Provider::AbuseIpDb, r#"{"data":{"abuseConfidenceScore":870}}"#.to_owned(), Some(100)),
            (Provider::AbuseIpDb, r#"{"data":{"abuseConfidenceScore":"87"}}"#.to_owned(), None),
            (Provider::AbuseIpDb, r#"{"errors":[]}"#.to_owned(), None),
            (Provider::AbuseIpDb, "<html>".to_owned(), None),
            (Provider::VirusTotal, engines(0, 60), Some(0)),
            (Provider::VirusTotal, engines(0, 0), Some(0)),
            (Provider::VirusTotal, engines(2, 0), Some(10)),
            (Provider::VirusTotal, engines(3, 60), Some(10)),
            (Provider::VirusTotal, engines(15, 45), Some(25)),
            (Provider::VirusTotal, r#"{"data":{}}"#.to_owned(), None),
            (Provider::Otx, r#"{"pulse_info":{"count":4}}"#.to_owned(), Some(40)),
            (Provider::Otx, r#"{"pulse_info":{"count":50}}"#.to_owned(), Some(100)),
        ] {
            assert_eq!(of.sure(answer.as_bytes()), expected, "{of:?} {answer}");
        }
    }
}
