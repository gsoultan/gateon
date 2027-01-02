// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What people are told at once, and in which words.
//!
//! Much of an alert is what an attacker wrote. Each service reads some
//! characters as its own markup, such as a mention of everybody, and gets
//! them in the spelling that says they are none.

use gateon_proto::v1::{AlertDispatcher, AlertPlaybook, AlertingConfig, WafConfig};
use kinetio_http::json::{Number, ToJson, Value, to_vec};

use super::threat::Severity;

/// What is told.
#[derive(Clone, Debug, Default, ToJson)]
pub struct Alert {
    /// Its name.
    pub id: String,
    /// What it is, in a word.
    #[json(rename = "type")]
    pub kind: String,
    /// The client's address.
    #[json(rename = "sourceIp")]
    pub source: String,
    /// What the client looks like.
    pub fingerprint: String,
    /// The first half of that.
    pub ja4: String,
    /// The other.
    pub ja4h: String,
    /// How bad it is, from 0 to 100.
    pub score: f64,
    /// What happened, for a person.
    pub details: String,
    /// When.
    pub timestamp: String,
    /// The client's country.
    #[json(rename = "countryCode")]
    pub country: String,
    /// The route it is about.
    #[json(rename = "routeId")]
    pub route: String,
    /// What was asked for.
    #[json(rename = "requestUri")]
    pub uri: String,
    /// The request's method.
    pub method: String,
    /// The request's headers, without credentials.
    #[json(rename = "requestHeaders")]
    pub headers: String,
    /// What the client says to be.
    #[json(rename = "userAgent")]
    pub agent: String,
    /// The family of what it is.
    pub category: String,
    /// How bad it is, in a word.
    pub severity: String,
    /// What was done.
    #[json(rename = "actionTaken")]
    pub outcome: String,
    /// Whether that stopped it.
    pub mitigated: bool,
    /// What to do about it.
    pub recommendation: String,
    /// The rules that matched.
    #[json(rename = "triggeredRules")]
    pub rules: String,
    /// How good the client was, from 0 to 100.
    pub reputation: f64,
}

/// What a playbook does beside telling people.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// Nothing.
    Notify,
    /// The client is turned away for a while.
    Block,
    /// The client has to do some work first.
    Challenge,
}

impl Act {
    /// The one that is called so.
    pub fn named(name: &str) -> Option<Self> {
        Some(match name {
            "" | "notify" => Self::Notify,
            "block" => Self::Block,
            "challenge" => Self::Challenge,
            _ => return None,
        })
    }
}

/// An event without what only differs in spelling: the dashboard writes
/// `wafThreat` and the API says `waf_threat`.
fn plain(name: &str) -> String {
    name.trim().replace('_', "").to_lowercase()
}

/// The least score a playbook asks for. The dashboard lets one choose from 0
/// to 1, which is a share of the 100 there are.
fn least(threshold: f64) -> f64 {
    if threshold <= 1.0 { threshold * 100.0 } else { threshold }
}

/// Whether a playbook is for this.
pub fn is_for(playbook: &AlertPlaybook, alert: &Alert) -> bool {
    let wanted = plain(&playbook.event_type);
    let is_kind = match wanted.as_str() {
        "" | "all" | "highanomaly" => true,
        "wafthreat" => alert.category == "waf" || alert.kind.starts_with("waf_"),
        "authfailure" => {
            matches!(alert.category.as_str(), "auth" | "brute_force")
                || matches!(alert.kind.as_str(), "brute_force_attempt" | "auth_failure")
        }
        other => plain(&alert.kind) == other,
    };
    is_kind && alert.score >= least(playbook.threshold)
}

/// What somebody did with the gateway that others should know at once: it
/// may have been taken over. None for what is done every day.
pub fn weight(action: &str, resource: &str, details: &str) -> Option<Severity> {
    Some(match (action, resource) {
        ("verify_failed", "audit_chain") | (_, "audit_config") | ("update", "alerting_config") => Severity::Critical,
        ("update", "waf_config") if is_weaker(details) => Severity::Critical,
        ("update", "waf_config")
        | ("login_new_source", "auth")
        | ("setup", "system")
        | (_, "user" | "certificate" | "client_authority" | "clamav") => Severity::High,
        (_, "waf_rule") | ("create", "api_token") | ("install_update" | "rollback_update", "global") => Severity::Medium,
        _ => return None,
    })
}

const OFF: &str = "enabled true to false";
const ONLY: &str = "audit only false to true";

fn is_weaker(details: &str) -> bool {
    details.contains(OFF) || details.contains(ONLY)
}

/// What of the firewall's protection changes, if any of it does. The other
/// settings of it shape it and do not switch it off.
pub fn firewall(was: &WafConfig, is: &WafConfig) -> Option<String> {
    let mut all = Vec::new();
    let mut add = |what: &str, was: String, is: String| {
        if was != is {
            all.push(format!("{what} {was} to {is}"));
        }
    };
    add("enabled", was.enabled.to_string(), is.enabled.to_string());
    add("audit only", was.audit_only.to_string(), is.audit_only.to_string());
    add("paranoia", was.paranoia_level.to_string(), is.paranoia_level.to_string());
    if was.categories.clone().unwrap_or_default() != is.categories.clone().unwrap_or_default() {
        all.push("other kinds of attacks".to_owned());
    }
    if was.custom_directives != is.custom_directives {
        all.push("other directives".to_owned());
    }
    (!all.is_empty()).then(|| format!("Changed the firewall: {}", all.join(", ")))
}

/// What of alerting changes, if anything does.
pub fn alerting(was: &AlertingConfig, is: &AlertingConfig) -> Option<String> {
    let (to, when) = (is.dispatchers.len(), is.playbooks.len());
    (was != is).then(|| format!("Changed alerting: enabled {}, {to} destinations, {when} playbooks", is.enabled))
}

/// Something that goes to somebody: to where, and what.
#[derive(Clone, PartialEq, Eq)]
pub struct Letter {
    /// What the destination is called.
    pub to: String,
    /// Where it is. Who knows it can write there.
    pub url: String,
    /// What is sent, as JSON.
    pub body: Vec<u8>,
}

impl std::fmt::Debug for Letter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Letter").field("to", &self.to).finish_non_exhaustive()
    }
}

fn escaped(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// The lines of a message: what each is about between `bold`, and what it
/// says.
fn lines(alert: &Alert, bold: (&str, &str)) -> String {
    let score = format!("{:.2}", alert.score);
    let all = [
        ("Type", &alert.kind),
        ("Severity", &alert.severity),
        ("Source IP", &alert.source),
        ("Score", &score),
        ("Details", &alert.details),
        ("Route", &alert.route),
        ("URI", &alert.uri),
        ("What to do", &alert.recommendation),
    ];
    let told = all.iter().filter(|(_, value)| !value.is_empty());
    told.map(|(name, value)| format!("\n{}{name}:{} {}", bold.0, bold.1, escaped(value))).collect()
}

fn text(text: impl Into<String>) -> Value {
    Value::String(text.into())
}

fn object(fields: Vec<(&str, Value)>) -> Value {
    Value::Object(fields.into_iter().map(|(name, value)| (name.to_owned(), value)).collect())
}

/// The longest value of a field, and text of a message, that the services
/// take.
const LONGEST: (usize, usize) = (1_000, 3_500);

fn cut(text: &str, most: usize) -> &str {
    text.get(..text.floor_char_boundary(most)).unwrap_or_default()
}

fn for_discord(alert: &Alert) -> Value {
    let score = format!("{:.2}", alert.score);
    let fields = [
        ("Severity", &alert.severity, true),
        ("Source IP", &alert.source, true),
        ("Score", &score, true),
        ("Route", &alert.route, true),
        ("Details", &alert.details, false),
        ("URI", &alert.uri, false),
        ("What to do", &alert.recommendation, false),
    ];
    // Discord refuses a message with an empty field, and all of it then.
    let fields = fields.into_iter().filter(|(_, value, _)| !value.is_empty());
    let fields = fields.map(|(name, value, is_inline)| {
        object(vec![("name", text(name)), ("value", text(cut(value, LONGEST.0))), ("inline", Value::Bool(is_inline))])
    });
    let embed = object(vec![
        ("title", text(format!("Threat Detected: {}", alert.kind))),
        ("color", Value::Number(Number::Int(15_158_332))),
        ("fields", Value::Array(fields.collect())),
        ("timestamp", text(alert.timestamp.clone())),
    ]);
    object(vec![
        ("content", text("🚨 **Gateon Security Alert**")),
        ("embeds", Value::Array(vec![embed])),
        // Nobody is called by what a stranger wrote.
        ("allowed_mentions", object(vec![("parse", Value::Array(Vec::new()))])),
    ])
}

/// What `to` is sent; none for a kind of destination that there is not.
pub fn letter(to: &AlertDispatcher, alert: &Alert) -> Option<Letter> {
    let (url, body) = match to.r#type.as_str() {
        "slack" => {
            let said = format!("🚨 *Gateon Security Alert*{}", lines(alert, ("*", "*")));
            let mut fields = vec![("text", text(cut(&said, LONGEST.1)))];
            if !to.slack_channel.is_empty() {
                fields.push(("channel", text(to.slack_channel.clone())));
            }
            (to.webhook_url.clone(), to_vec(&object(fields)))
        }
        "discord" => (to.webhook_url.clone(), to_vec(&for_discord(alert))),
        "webhook" => (to.webhook_url.clone(), to_vec(alert)),
        "telegram" => {
            // Cut in two, its markup would be refused.
            let (details, uri) = (cut(&alert.details, LONGEST.0).to_owned(), cut(&alert.uri, LONGEST.0).to_owned());
            let said = lines(&Alert { details, uri, ..alert.clone() }, ("<b>", "</b>"));
            let body = object(vec![
                ("chat_id", text(to.telegram_chat_id.clone())),
                ("text", text(format!("<b>🚨 Gateon Security Alert</b>{said}"))),
                ("parse_mode", text("HTML")),
            ]);
            (format!("https://api.telegram.org/bot{}/sendMessage", to.telegram_bot_token), to_vec(&body))
        }
        _ => return None,
    };
    let name = if to.name.is_empty() { &to.id } else { &to.name };
    Some(Letter { to: name.clone(), url, body })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(kind: &str, category: &str, score: f64) -> Alert {
        Alert { kind: kind.into(), category: category.into(), score, ..Alert::default() }
    }

    #[test]
    fn a_playbook_is_for_what_the_dashboard_says() {
        let is = |event: &str, threshold, alert: &Alert| {
            is_for(&AlertPlaybook { event_type: event.into(), threshold, ..AlertPlaybook::default() }, alert)
        };
        let (waf, guess) = (alert("waf_blocked", "sqli", 80.0), alert("brute_force_attempt", "brute_force", 30.0));
        for (event, of_waf, of_guess) in [
            ("all", true, true),
            ("", true, true),
            ("highAnomaly", true, true),
            ("wafThreat", true, false),
            ("waf_threat", true, false),
            ("authFailure", false, true),
            ("impossibleTravel", false, false),
            ("waf_blocked", true, false),
        ] {
            assert_eq!((is(event, 0.0, &waf), is(event, 0.0, &guess)), (of_waf, of_guess), "{event}");
        }
        assert!(is("impossible_travel", 0.0, &alert("impossible_travel", "travel", 1.0)));
        // Half of what there is, as the dashboard has it, or a score as such.
        assert_eq!((is("all", 0.5, &waf), is("all", 0.5, &guess)), (true, false));
        assert_eq!((is("all", 1.0, &waf), is("all", 80.0, &waf), is("all", 81.0, &waf)), (false, true, false));
    }

    #[test]
    fn what_weakens_the_gateway_weighs_the_most() {
        let was = WafConfig { enabled: true, ..WafConfig::default() };
        let change = |change: fn(&mut WafConfig)| {
            let mut is = was.clone();
            change(&mut is);
            firewall(&was, &is)
        };
        let weigh = |details: Option<String>| details.and_then(|details| weight("update", "waf_config", &details));
        assert_eq!(weigh(change(|waf| waf.enabled = false)), Some(Severity::Critical));
        assert_eq!(weigh(change(|waf| waf.audit_only = true)), Some(Severity::Critical));
        assert_eq!(weigh(change(|waf| waf.paranoia_level = 1)), Some(Severity::High));
        assert_eq!(weigh(change(|waf| waf.custom_directives = "x".into())), Some(Severity::High));
        assert_eq!(weigh(change(|waf| waf.categories = Some(<_>::default()))), None, "all of them is what there was");
        assert_eq!(weigh(change(|waf| waf.request_body_limit = 9)), None);
        let of = |action, resource| weight(action, resource, "");
        assert_eq!((of("delete", "user"), of("create", "api_token")), (Some(Severity::High), Some(Severity::Medium)));
        assert_eq!((of("login", "auth"), of("update", "route"), of("delete", "api_token")), (None, None, None));
        assert_eq!(of("verify_failed", "audit_chain"), Some(Severity::Critical));
    }

    #[test]
    fn nothing_an_attacker_writes_is_markup() {
        let alert = Alert {
            kind: "waf_blocked".into(),
            source: "203.0.113.7".into(),
            score: 90.0,
            details: "<script> & <!channel>".into(),
            uri: format!("/?q={}", "é<".repeat(4_000)),
            ..Alert::default()
        };
        let sent = |kind: &str| {
            let (webhook_url, telegram_bot_token) = ("https://hooks.example/s3cr3t".into(), "1:s3cr3t".into());
            let to = AlertDispatcher { r#type: kind.into(), webhook_url, telegram_bot_token, ..AlertDispatcher::default() };
            let letter = letter(&to, &alert);
            assert!(!format!("{letter:?}").contains("s3cr3t"));
            letter.map(|one| (one.url, String::from_utf8_lossy(&one.body).into_owned())).unwrap_or_default()
        };
        for kind in ["slack", "telegram"] {
            let (_, body) = sent(kind);
            assert!(body.contains("&lt;script&gt; &amp; &lt;!channel&gt;") && !body.contains("<!channel"), "{kind}: {body}");
            assert!(body.len() < 24_000 && !body.contains("Route"), "{kind}: {}", body.len());
        }
        let (_, body) = sent("discord");
        assert!(body.contains(r#""allowed_mentions":{"parse":[]}"#) && !body.contains(r#""value":"""#), "{body}");
        let (_, body) = sent("webhook");
        assert!(body.contains(r#""sourceIp":"203.0.113.7""#) && body.contains(r#""type":"waf_blocked""#), "{body}");
        assert_eq!(sent("telegram").0, "https://api.telegram.org/bot1:s3cr3t/sendMessage");
        assert_eq!(sent("pigeon"), <_>::default());
    }
}
