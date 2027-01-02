// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Where security events are sent.

use std::time::Duration;

use beerus::Result;

use crate::domain::event::Format;
use crate::domain::fail::invalid;
use crate::domain::policy::duration;
use crate::domain::settings::is_collector;
use crate::domain::syslog::Receiver;

const ENDPOINT: &str = "GATEON_SIEM_ENDPOINT";
/// How many events may wait.
const ROOM: (usize, usize, usize) = (16, 2_048, 65_535);

/// How many events may wait for a Wardeon hub, where the environment says.
fn hub_room(text: &dyn Fn(&str) -> Result<Option<String>>) -> Result<Option<usize>> {
    let name = "GATEON_WARDEON_QUEUE_SIZE";
    let read = |said: String| {
        let number = said.parse().ok().filter(|number| (ROOM.0..=ROOM.2).contains(number));
        number.ok_or_else(|| invalid(format!("{name} is {said:?}; it has to be a number from 16 to 65535")))
    };
    text(name)?.map(read).transpose()
}

/// How they get there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Collector {
    /// A web server takes each as a request.
    Web(String),
    /// A line for each.
    Lines(Receiver),
}

/// What the environment says of a collector of security events.
#[derive(Clone)]
pub struct EventEnv {
    /// Who takes them; nobody is told when there is none.
    pub to: Option<Collector>,
    /// The name of the way, for the dashboard.
    pub way: String,
    /// The form they are in.
    pub format: Format,
    /// What a web server wants to hear.
    pub token: Option<String>,
    /// How many may wait.
    pub room: usize,
    /// How long it may take to send one.
    pub patience: Duration,
    /// Whether it gets every finding, and not only incidents.
    pub has_findings: bool,
    /// How many events may wait for a Wardeon hub, which the settings name,
    /// instead of what the tier has room for.
    pub hub_room: Option<usize>,
}

// One of them is a secret, and the address may have one in it.
impl std::fmt::Debug for EventEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventEnv").field("way", &self.way).field("format", &self.format).finish_non_exhaustive()
    }
}

impl Default for EventEnv {
    fn default() -> Self {
        Self {
            to: None,
            way: String::new(),
            format: Format::Json,
            token: None,
            room: ROOM.1,
            patience: Duration::from_secs(5),
            has_findings: false,
            hub_room: None,
        }
    }
}

pub(super) fn truth(name: &str, text: Option<String>) -> Result<Option<bool>> {
    let read = |text: String| match text.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" => Ok(false),
        _ => Err(invalid(format!("{name} is {text:?}; it has to be true or false"))),
    };
    text.map(read).transpose()
}

impl EventEnv {
    /// Reads it. Whoever asks for events to be sent counts on them, so what
    /// cannot be understood is refused.
    ///
    /// # Errors
    /// When a variable is not what it has to be.
    pub fn from(text: &dyn Fn(&str) -> Result<Option<String>>) -> Result<Self> {
        Ok(Self { hub_room: hub_room(text)?, ..Self::collector(text)? })
    }

    fn collector(text: &dyn Fn(&str) -> Result<Option<String>>) -> Result<Self> {
        let all @ [token, format, way, room, patience] =
            ["GATEON_SIEM_TOKEN", "GATEON_SIEM_FORMAT", "GATEON_SIEM_TRANSPORT", "GATEON_SIEM_QUEUE_SIZE", "GATEON_SIEM_TIMEOUT"];
        let on = |name: &str| truth(name, text(name)?);
        let (is_on, has_findings) = (on("GATEON_SIEM_ENABLED")?, on("GATEON_SIEM_RAW_THREATS")?);
        let said = all.map(text);
        let is_any = said.iter().any(|said| !matches!(said, Ok(None))) || has_findings.is_some();
        let [token_is, format_is, way_is, room_is, patience_is] = said;
        let endpoint = text(ENDPOINT)?;
        if is_on == Some(false) {
            return Ok(Self::default());
        }
        let Some(endpoint) = endpoint else {
            let why = format!("GATEON_SIEM_* is set and {ENDPOINT}, which says where to, is not");
            return if is_any || is_on.is_some() { Err(invalid(why)) } else { Ok(Self::default()) };
        };
        let refused = |name: &str, said: &str, like: &str| invalid(format!("{name} is {said:?}; it has to be {like}"));
        let usual = Self::default();
        let format = format_is?
            .map_or(Ok(usual.format), |said| Format::parse(&said).ok_or_else(|| refused(format, &said, "json, cef or syslog")))?;
        let room = room_is?.map_or(Ok(usual.room), |said| {
            let number = said.parse().ok().filter(|number| (ROOM.0..=ROOM.2).contains(number));
            number.ok_or_else(|| refused(room, &said, "a number from 16 to 65535"))
        })?;
        let patience = patience_is?.map_or(Ok(usual.patience), |said| {
            let time = duration(&said).filter(|time| !time.is_zero() && *time <= Duration::from_secs(60));
            time.ok_or_else(|| refused(patience, &said, "a time such as 5s, and a minute at the most"))
        })?;
        let (token_is, way_is) = (token_is?, way_is?.map_or_else(|| "http".to_owned(), |said| said.to_ascii_lowercase()));
        let to = match way_is.as_str() {
            "http" => {
                is_collector(&endpoint, token_is.is_some())?;
                Collector::Web(endpoint)
            }
            _ if token_is.is_some() => return Err(invalid(format!("{token} is for a collector that is asked over HTTP"))),
            "udp" | "tcp" | "tls" => {
                let named = |e: beerus::Error| invalid(format!("{ENDPOINT}: {}", e.message));
                Collector::Lines(Receiver::parse(&format!("{way_is}://{endpoint}")).map_err(named)?)
            }
            _ => return Err(refused(way, &way_is, "http, tcp, tls or udp")),
        };
        let has_findings = has_findings.unwrap_or(false);
        Ok(Self { to: Some(to), way: way_is, format, token: token_is, room, patience, has_findings, hub_room: None })
    }

    /// Where they go, for people: what follows a question mark may be a
    /// secret.
    pub fn shown(&self) -> String {
        match &self.to {
            None => String::new(),
            Some(Collector::Web(url)) => url.split('?').next().unwrap_or_default().to_owned(),
            Some(Collector::Lines(to)) if to.host.contains(':') => format!("[{}]:{}", to.host, to.port),
            Some(Collector::Lines(to)) => format!("{}:{}", to.host, to.port),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(set: &[(&str, &str)]) -> Result<EventEnv> {
        EventEnv::from(&|name| {
            let name = name.strip_prefix("GATEON_SIEM_").unwrap_or(name);
            Ok(set.iter().find(|(one, _)| *one == name).map(|(_, value)| (*value).to_owned()))
        })
    }

    #[test]
    fn a_collector_is_read_whole_or_not_at_all() -> Result<()> {
        assert_eq!(env(&[])?.to, None);
        assert_eq!(env(&[("ENABLED", "false"), ("ENDPOINT", "https://a.example"), ("TOKEN", "x")])?.to, None);
        let web = env(&[("ENDPOINT", "https://a.example/in?key=s3cr3t"), ("TOKEN", "t0k"), ("TIMEOUT", "500ms")])?;
        assert_eq!((web.shown().as_str(), web.format, web.room), ("https://a.example/in", Format::Json, 2_048));
        assert_eq!((web.patience, web.has_findings), (Duration::from_millis(500), false));
        assert!(!format!("{web:?}").contains("s3cr3t") && !format!("{web:?}").contains("t0k"));
        let lines = env(&[("ENDPOINT", "[2001:db8::1]:514"), ("TRANSPORT", "UDP"), ("FORMAT", "CEF"), ("RAW_THREATS", "1")])?;
        assert_eq!((lines.shown().as_str(), lines.way.as_str(), lines.has_findings), ("[2001:db8::1]:514", "udp", true));
        for bad in [
            &[("TOKEN", "x")][..],
            &[("ENABLED", "true")],
            &[("ENABLED", "maybe"), ("ENDPOINT", "https://a.example")],
            &[("ENDPOINT", "a.example:514")],
            &[("ENDPOINT", "http://a.example"), ("TOKEN", "x")],
            &[("ENDPOINT", "http://a.example/?key=x")],
            &[("ENDPOINT", "http://169.254.169.254/")],
            &[("ENDPOINT", "a.example:514"), ("TRANSPORT", "tcp"), ("TOKEN", "x")],
            &[("ENDPOINT", "a.example:514"), ("TRANSPORT", "amqp")],
            &[("ENDPOINT", "https://a.example"), ("FORMAT", "leef")],
            &[("ENDPOINT", "https://a.example"), ("QUEUE_SIZE", "0")],
            &[("ENDPOINT", "https://a.example"), ("TIMEOUT", "1h")],
        ] {
            assert!(env(bad).is_err(), "{bad:?}");
        }
        let hub = |room: &str| env(&[("GATEON_WARDEON_QUEUE_SIZE", room)]).map(|env| (env.hub_room, env.to)).ok();
        assert_eq!((hub("64"), hub("8"), hub("lots")), (Some((Some(64), None)), None, None));
        assert!(env(&[("ENDPOINT", "http://a.example/in")]).is_ok() && env(&[("ENDPOINT", "http://127.0.0.1/?k=x")]).is_ok());
        Ok(())
    }
}
