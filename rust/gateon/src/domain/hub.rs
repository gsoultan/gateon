// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a Wardeon hub is told, and what it may ask for.
//!
//! What is in an event was written by whoever sent the request, so each part
//! of it has an end, and the hub hears how many parts were cut.

use std::net::IpAddr;
use std::time::Duration;

use gateon_proto::v1::WardeonConfig;
use gateon_proto::wardeon::{ActionKind, Event, Field, HostAction, Severity};
use kinetio_http::json::FromJson;

use super::audit;
use super::fail::invalid;
use super::incident::Incident;

/// The longest message, value and name, and the most values.
const LONGEST: (usize, usize, usize) = (2_048, 1_024, 64);
const MOST_VALUES: usize = 32;
/// The most events that are sent together, and their bytes: the hub refuses
/// what is over a megabyte.
pub const TOGETHER: (usize, usize) = (256, 512 * 1024);
/// The most addresses a hub may have blocked here at a time.
pub const MOST_BLOCKS: usize = 2_000;
/// The longest block it may ask for.
const LONGEST_BLOCK: u64 = 31 * 24 * 60 * 60;

/// A hub, as the settings have it.
#[derive(Clone, PartialEq, Eq)]
pub struct Hub {
    /// Where it is, without a slash at the end.
    pub url: String,
    /// What it wants to hear, if anything.
    pub token: String,
    /// What this gateway is called there.
    pub sender: String,
    /// Whether it may have addresses blocked.
    pub may_block: bool,
}

// One of them is a secret.
impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hub").field("url", &self.url).field("sender", &self.sender).finish_non_exhaustive()
    }
}

/// Whether events are to be sent.
pub fn is_on(config: Option<&WardeonConfig>) -> bool {
    config.is_some_and(|config| config.enabled && !config.url.trim().is_empty())
}

impl Hub {
    /// The one that is told, if one is. `host` is what this machine is
    /// called.
    pub fn of(config: Option<&WardeonConfig>, host: &str) -> Option<Self> {
        let config = config.filter(|config| is_on(Some(config)))?;
        let sender = match config.sender.trim() {
            "" if host.is_empty() => "gateon".to_owned(),
            "" => format!("gateon@{host}"),
            named => named.to_owned(),
        };
        let url = config.url.trim().trim_end_matches('/').to_owned();
        Some(Self { url, token: config.token.clone(), sender, may_block: config.may_block && !config.token.is_empty() })
    }
}

/// How bad it is. Some say a warning where others say medium.
fn severity(word: &str) -> Severity {
    match word.trim().to_ascii_lowercase().as_str() {
        "info" | "informational" => Severity::Info,
        "low" => Severity::Low,
        "medium" | "warning" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => Severity::Unspecified,
    }
}

/// An event of the gateway for the hub. A value that is empty is left out.
pub fn event(source: &str, at: i64, grade: &str, message: &str, values: Vec<(&'static str, String)>) -> Event {
    let mut lost = 0_u32;
    let mut cut = |text: &str, most: usize| {
        lost = lost.saturating_add(u32::from(text.len() > most));
        text.get(..text.floor_char_boundary(most)).unwrap_or_default().to_owned()
    };
    let (message, source) = (cut(message, LONGEST.0), cut(source, LONGEST.2));
    let values = values.into_iter().filter(|(_, value)| !value.is_empty());
    let mut fields: Vec<_> =
        values.map(|(name, value)| Field { name: cut(name, LONGEST.2), value: cut(&value, LONGEST.1) }).collect();
    lost = lost.saturating_add(u32::try_from(fields.len().saturating_sub(MOST_VALUES)).unwrap_or(u32::MAX));
    fields.truncate(MOST_VALUES);
    Event { time_unix_nanos: at.saturating_mul(1_000), source, severity: severity(grade), message, fields, lost }
}

/// An incident as an event.
pub fn of_incident(incident: &Incident) -> Event {
    let Incident { id, who, client, print, count, .. } = incident;
    let kinds = incident.kinds.join(",");
    let techniques: Vec<_> = incident.techniques.iter().map(|technique| technique.id).collect();
    let message = format!("{count} requests of {who} belong together: {kinds}");
    let values = vec![
        ("event.id", id.clone()),
        ("source.ip", client.clone()),
        ("source.geo.country_iso_code", incident.countries.join(",")),
        ("threat.technique.id", techniques.join(",")),
        ("event.risk_score", format!("{:.2}", incident.score)),
        ("gateon.source_key", who.clone()),
        ("gateon.signal_count", count.to_string()),
        ("gateon.signal_types", kinds),
        ("gateon.fingerprint", print.clone()),
    ];
    event("gateon.correlation", audit::read(&incident.last).unwrap_or_default(), incident.severity, &message, values)
}

/// Why a hub did not do what it was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trouble {
    /// It does not know who asks.
    Token,
    /// It could not read what it was sent.
    Malformed,
    /// It was sent too much.
    TooLarge,
    /// It is no hub, or an old one.
    NoHub,
    /// Somebody else has the same name there.
    Taken,
    /// It took too long.
    Late,
    /// It is not there.
    Away,
    /// Something else.
    Other,
    /// The gateway's own list of blocks cannot be used.
    NoList,
}

#[derive(FromJson)]
struct Refusal {
    code: String,
}

impl Trouble {
    /// What an answer with this status and this body means. Connect says it
    /// in the body; what is in between says it with the status alone.
    pub fn of(status: u16, body: &[u8]) -> Self {
        let code = kinetio_http::json::from_slice::<Refusal>(body).map(|refusal| refusal.code).unwrap_or_default();
        match (code.as_str(), status) {
            ("unauthenticated" | "permission_denied", _) | ("", 401 | 403) => Self::Token,
            ("invalid_argument", _) => Self::Malformed,
            ("resource_exhausted", _) | ("", 413) => Self::TooLarge,
            // What answers and does not speak as a hub does is none.
            ("unimplemented" | "not_found", _) | ("", 200..300 | 404 | 405 | 415) => Self::NoHub,
            ("already_exists", _) => Self::Taken,
            ("deadline_exceeded", _) | ("", 408 | 504) => Self::Late,
            ("unavailable", _) | ("", 429 | 502 | 503) => Self::Away,
            _ => Self::Other,
        }
    }

    /// Whether events that met it are let go: sent again, they would meet it
    /// again.
    pub fn is_final(self) -> bool {
        matches!(self, Self::Malformed | Self::TooLarge)
    }

    /// Whether asking again soon would change nothing.
    pub fn is_lasting(self) -> bool {
        matches!(self, Self::Token | Self::NoHub | Self::Taken)
    }

    /// For whoever reads why events do not arrive.
    pub fn of_sending(self) -> &'static str {
        match self {
            Self::Token => "The hub refused the token. Check the token on this card and the one the hub expects.",
            Self::Malformed => {
                "The hub refused events as malformed, and they were not sent again. Check that the hub runs a Wardeon \
                 version that accepts this gateway's events."
            }
            Self::TooLarge => "The hub refused an event as too large, and it was not sent again.",
            Self::NoHub => {
                "The URL answered, but not as a Wardeon hub. Check the hub URL. Events are kept while there is room for them."
            }
            Self::Late => "The hub did not answer in time. Events are kept and sent again.",
            Self::Away => "The hub could not be reached. Events are kept and sent again.",
            Self::Taken | Self::Other | Self::NoList => "The hub answered with an error. Events are kept and sent again.",
        }
    }

    /// For whoever reads why the hub's blocks do not arrive.
    pub fn of_asking(self) -> &'static str {
        match self {
            Self::NoList => "The gateway's own block list could not be read or changed. Its log says why.",
            Self::Token => "The hub refused the token. It must be the key the hub gave for this sender name.",
            Self::Taken => {
                "Another gateway or agent asks the hub under the same sender name. Give each one a name and a key of its own."
            }
            Self::NoHub => "The hub does not know how to ask for blocks. Update it, and check the hub URL.",
            Self::Late | Self::Away => {
                "The hub could not be reached. The gateway keeps trying; what is blocked stays so until its time is over."
            }
            Self::Malformed | Self::TooLarge | Self::Other => "The hub answered with an error. The gateway keeps trying.",
        }
    }
}

/// Whom an action is to block, and for how long.
///
/// # Errors
/// Why it cannot be, for whoever asked for it at the hub.
pub fn asked(action: &HostAction) -> beerus::Result<(IpAddr, Duration)> {
    if action.kind != ActionKind::BlockAddress {
        return Err(invalid("a gateway blocks addresses and does nothing else"));
    }
    let ip: IpAddr = action.target.parse().map_err(|_| invalid("that is no address"))?;
    if !(1..=LONGEST_BLOCK).contains(&action.seconds) {
        return Err(invalid("a block here lasts from a second to 31 days"));
    }
    let ip = ip.to_canonical();
    let is_link_local = match ip {
        IpAddr::V4(ip) => ip.is_link_local() || ip.is_broadcast(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    };
    if ip.is_unspecified() || ip.is_multicast() || is_link_local {
        return Err(invalid("that is not the address of one computer that could be blocked"));
    }
    Ok((ip, Duration::from_secs(action.seconds)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(url: &str, sender: &str, token: &str) -> WardeonConfig {
        WardeonConfig { enabled: true, url: url.into(), sender: sender.into(), token: token.into(), may_block: true }
    }

    #[test]
    fn a_hub_has_a_name_for_the_gateway_and_blocks_only_with_a_token() {
        let of = |config: &WardeonConfig, host: &str| Hub::of(Some(config), host);
        let hub = of(&config(" https://hub.example/ ", "", "key"), "gw-1");
        assert!(hub.is_some_and(|hub| hub.url == "https://hub.example" && hub.sender == "gateon@gw-1" && hub.may_block));
        let hub = of(&config("https://hub.example", " edge ", ""), "gw-1");
        assert!(hub.is_some_and(|hub| hub.sender == "edge" && !hub.may_block));
        assert!(of(&config("https://hub.example", "", ""), "").is_some_and(|hub| hub.sender == "gateon"));
        assert_eq!(of(&config(" ", "", ""), ""), None);
        assert_eq!(of(&WardeonConfig { enabled: false, ..config("https://hub.example", "", "") }, ""), None);
        assert!(!format!("{:?}", of(&config("https://hub.example", "", "s3cr3t"), "")).contains("s3cr3t"));
    }

    #[test]
    fn what_is_cut_from_an_event_is_counted() {
        let long = "é".repeat(1_500);
        let mut values = vec![("url.original", long.clone()), ("rule.id", String::new())];
        values.extend((0..MOST_VALUES + 1).map(|_| ("rule.name", "x".to_owned())));
        let event = event("gateon.waf", 1_700_000_000_000_001, "Warning", &long, values);
        assert_eq!((event.message.len(), event.fields.len(), event.lost), (2_048, MOST_VALUES, 4));
        assert!(event.fields.first().is_some_and(|field| field.value.len() == 1_024));
        assert_eq!((event.time_unix_nanos, event.severity), (1_700_000_000_000_001_000, Severity::Medium));
        let whole = super::event("gateon.waf", 0, "high", "m", vec![("rule.id", String::new())]);
        assert_eq!((whole.lost, whole.fields.len(), whole.severity), (0, 0, Severity::High));
    }

    #[test]
    fn an_answer_is_understood_by_its_code_or_else_by_its_status() {
        let code = |code: &str| Trouble::of(500, format!(r#"{{"code":"{code}","message":"x","details":[]}}"#).as_bytes());
        assert_eq!(code("unauthenticated"), Trouble::Token);
        assert_eq!(code("permission_denied"), Trouble::Token);
        assert_eq!(code("invalid_argument"), Trouble::Malformed);
        assert_eq!(code("resource_exhausted"), Trouble::TooLarge);
        assert_eq!(code("already_exists"), Trouble::Taken);
        assert_eq!(code("unimplemented"), Trouble::NoHub);
        assert_eq!(code("internal"), Trouble::Other);
        for (status, trouble) in [
            (401, Trouble::Token),
            (404, Trouble::NoHub),
            (413, Trouble::TooLarge),
            (504, Trouble::Late),
            (503, Trouble::Away),
            (302, Trouble::Other),
        ] {
            assert_eq!(Trouble::of(status, b"<html>"), trouble, "{status}");
        }
        assert!(Trouble::Malformed.is_final() && !Trouble::NoHub.is_final() && !Trouble::Token.is_final());
    }

    #[test]
    fn only_one_computer_is_blocked_and_not_for_ever() {
        let action = |target: &str, seconds| HostAction {
            kind: ActionKind::BlockAddress,
            target: target.into(),
            seconds,
            ..HostAction::default()
        };
        let is = |target: &str, seconds| asked(&action(target, seconds)).ok();
        assert_eq!(is("::ffff:203.0.113.7", 60), Some(([203, 0, 113, 7].into(), Duration::from_secs(60))));
        assert!(is("2001:db8::1", LONGEST_BLOCK).is_some());
        for (target, seconds) in [
            ("203.0.113.0/24", 60),
            ("attacker.example", 60),
            ("fe80::1%eth0", 60),
            ("fe80::1", 60),
            ("169.254.1.1", 60),
            ("255.255.255.255", 60),
            ("224.0.0.1", 60),
            ("ff02::1", 60),
            ("0.0.0.0", 60),
            ("::", 60),
            ("203.0.113.7", 0),
            ("203.0.113.7", LONGEST_BLOCK + 1),
        ] {
            assert_eq!(is(target, seconds), None, "{target} {seconds}");
        }
        assert!(asked(&HostAction { kind: ActionKind::IsolateHost, ..action("203.0.113.7", 60) }).is_err());
    }
}
