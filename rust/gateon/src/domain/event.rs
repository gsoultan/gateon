// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a collector of security events is sent, in the forms they read.

use kinetio_http::json::{Value, to_vec};

use super::audit;
use super::incident::{Incident, technique};
use super::threat::Severity;

/// The form an event is in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Format {
    /// An object in JSON, on a line.
    #[default]
    Json,
    /// The Common Event Format of `ArcSight`.
    Cef,
    /// A message for a system log, as RFC 5424 has it.
    Syslog,
}

/// Something that a collector is told.
#[derive(Clone, Debug, Default)]
pub struct Event {
    /// When it was, in microseconds since 1970.
    pub at: i64,
    /// What it is: a finding or an incident.
    pub sort: &'static str,
    /// What was found.
    pub name: String,
    /// How bad it is.
    pub severity: String,
    /// The client's address.
    pub client: String,
    /// What happened, for a person.
    pub message: String,
    /// What else is known. What is empty is left out.
    pub more: Vec<(&'static str, String)>,
}

impl Event {
    /// One of an incident.
    pub fn of(incident: &Incident) -> Self {
        let Incident { count, who, .. } = incident;
        let kinds = incident.kinds.join(",");
        let techniques: Vec<_> = incident.techniques.iter().map(|technique| technique.id).collect();
        Self {
            at: audit::read(&incident.last).unwrap_or_default(),
            sort: "incident",
            name: "correlated_incident".into(),
            severity: incident.severity.into(),
            client: incident.client.clone(),
            message: format!("{count} requests of {who} belong together: {kinds}"),
            more: vec![
                ("incident_id", incident.id.clone()),
                ("source_key", who.clone()),
                ("signal_count", count.to_string()),
                ("signal_types", kinds),
                ("score", format!("{:.2}", incident.score)),
                ("mitre", techniques.join(",")),
                ("fingerprint", incident.print.clone()),
                ("countries", incident.countries.join(",")),
            ],
        }
    }

    /// One of a finding of this kind, at this time.
    pub fn of_finding(kind: &str, at: i64) -> Self {
        let mitre = technique(kind).map_or("", |technique| technique.id).to_owned();
        Self { at, sort: "threat", name: kind.into(), more: vec![("mitre", mitre)], ..Self::default() }
    }

    fn details(&self) -> impl Iterator<Item = (&'static str, &str)> {
        self.more.iter().map(|(name, value)| (*name, value.as_str())).filter(|(_, value)| !value.is_empty())
    }
}

/// How bad it is: to CEF, and to a system log.
fn grades(severity: &str) -> (u8, u8) {
    let is = |one: Severity| severity == one.name();
    match severity {
        _ if is(Severity::Critical) => (10, 2),
        _ if is(Severity::High) => (8, 3),
        _ if is(Severity::Medium) => (5, 4),
        _ => (2, 5),
    }
}

/// `text` on one line, with a backslash before each of `special`. An event
/// ends where its line does, and most of it was written by whoever sent the
/// request: one of theirs must not become two of ours.
fn escaped(text: &str, special: &[char]) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => out.push(' '),
            c if special.contains(&c) => out.extend(['\\', c]),
            c => out.push(c),
        }
    }
    out
}

fn json(event: &Event) -> String {
    let text = |text: &str| Value::String(text.to_owned());
    let more = event.details().map(|(name, value)| (name.to_owned(), text(value))).collect();
    let all = [
        ("timestamp", text(&audit::written(event.at))),
        ("kind", text(event.sort)),
        ("name", text(&event.name)),
        ("severity", text(&event.severity)),
        ("source_ip", text(&event.client)),
        ("message", text(&event.message)),
        ("fields", Value::Object(more)),
    ];
    let all = Value::Object(all.into_iter().map(|(name, value)| (name.to_owned(), value)).collect());
    String::from_utf8_lossy(&to_vec(&all)).into_owned()
}

fn cef(event: &Event, version: &str) -> String {
    let heading = |text| escaped(text, &['\\', '|']);
    let value = |text| escaped(text, &['\\', '=']);
    let (version, name, grade) = (heading(version), heading(&event.name), grades(&event.severity).0);
    let mut line =
        format!("CEF:0|Gateon|Gateon|{version}|{}|{name}|{grade}|cat={} rt={}", event.sort, event.sort, event.at / 1_000);
    for (name, text) in [("src", &event.client), ("msg", &event.message)] {
        if !text.is_empty() {
            line.extend([" ", name, "=", &value(text)]);
        }
    }
    for (name, text) in event.details() {
        line.extend([" cs_", name, "=", &value(text)]);
    }
    line
}

fn syslog(event: &Event, host: &str) -> String {
    /// "Local use 0".
    const FACILITY: u8 = 16 * 8;
    let value = |text| escaped(text, &['\\', '"', ']']);
    let (priority, at) = (FACILITY + grades(&event.severity).1, audit::written(event.at));
    let mut line = format!("<{priority}>1 {at} {host} gateon - {} [gateon@0", event.sort);
    let own = [("name", event.name.as_str()), ("severity", &event.severity), ("src", &event.client)];
    for (name, text) in own.into_iter().filter(|(_, text)| !text.is_empty()).chain(event.details()) {
        line.extend([" ", name, "=\"", &value(text), "\""]);
    }
    line + "] " + &escaped(&event.message, &[])
}

impl Format {
    /// Reads its name.
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Json, Self::Cef, Self::Syslog].into_iter().find(|one| one.name().eq_ignore_ascii_case(name))
    }

    /// Its name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Cef => "cef",
            Self::Syslog => "syslog",
        }
    }

    /// What a web server is told that it is.
    pub const fn media(self) -> &'static str {
        match self {
            Self::Json => "application/json",
            Self::Cef | Self::Syslog => "text/plain; charset=utf-8",
        }
    }

    /// An event of the gateway `version` on `host`, as a line with its end.
    pub fn write(self, event: &Event, (version, host): (&str, &str)) -> String {
        let line = match self {
            Self::Json => json(event),
            Self::Cef => cef(event, version),
            Self::Syslog => syslog(event, host),
        };
        line + "\n"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> Event {
        Event {
            severity: "high".into(),
            client: "203.0.113.7".into(),
            message: "asked for /.env\n<134>1 a|b=c".into(),
            more: vec![("request_uri", "/a]\"=\\\r\u{1b}".into()), ("country", String::new())],
            ..Event::of_finding("waf_blocked", 1_000_000)
        }
    }

    #[test]
    fn an_event_is_one_line_whatever_is_in_it() {
        let of = |format: Format| format.write(&event(), ("1|2", "gw"));
        assert_eq!(
            of(Format::Json),
            concat!(
                r#"{"timestamp":"1970-01-01T00:00:01.000000Z","kind":"threat","name":"waf_blocked","severity":"high","#,
                r#""source_ip":"203.0.113.7","message":"asked for /.env\n<134>1 a|b=c","#,
                r#""fields":{"request_uri":"/a]\"=\\\r\u001b"}}"#,
                "\n"
            )
        );
        assert_eq!(
            of(Format::Cef),
            concat!(
                r"CEF:0|Gateon|Gateon|1\|2|threat|waf_blocked|8|cat=threat rt=1000 src=203.0.113.7 ",
                r#"msg=asked for /.env\n<134>1 a|b\=c cs_request_uri=/a]"\=\\\r "#,
                "\n"
            )
        );
        assert_eq!(
            of(Format::Syslog),
            concat!(
                r#"<131>1 1970-01-01T00:00:01.000000Z gw gateon - threat [gateon@0 name="waf_blocked" severity="high" "#,
                r#"src="203.0.113.7" request_uri="/a\]\"=\\\r "] asked for /.env\n<134>1 a|b=c"#,
                "\n"
            )
        );
    }

    #[test]
    fn a_format_is_known_by_its_name() {
        assert_eq!(["json", "CEF", "syslog"].map(Format::parse), [Format::Json, Format::Cef, Format::Syslog].map(Some));
        assert_eq!(Format::parse("leef"), None);
    }
}
