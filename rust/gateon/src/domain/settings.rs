// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which settings of the gateway as a whole could be carried out.

use std::collections::BTreeSet;
use std::net::IpAddr;

use beerus::{Code, Error, Result};
use gateon_proto::v1::{
    AIConfig, AlertDispatcher, AnomalyDetectionConfig, GeoIPConfig, GlobalConfig, OtelConfig, UpdateConfig, WardeonConfig,
};

use super::alert::Act;
use super::cron::Cron;
use super::election::Terms;
use super::fail::invalid;
use super::on_demand::Way;
use super::opinion::is_askable;
use super::release::clock;
use super::{boundary, kernel, target};

/// The crawlers of AI companies that can be told from their addresses.
pub const AI_AGENTS: [&str; 12] = [
    "GPTBot",
    "OAI-SearchBot",
    "ChatGPT-User",
    "ClaudeBot",
    "Claude-SearchBot",
    "Claude-User",
    "PerplexityBot",
    "Perplexity-User",
    "CCBot",
    "Bytespider",
    "Amazonbot",
    "meta-externalagent",
];
const MOST_AGENT_LISTS: usize = 32;
/// Where the ClamAV project publishes its images.
const CLAMAV_IMAGES: [&str; 2] = ["clamav/clamav", "clamav/clamav-debian"];

/// What a check has to know of the host.
pub struct Host<'a> {
    /// The image repositories its environment adds for ClamAV.
    pub clamav_images: &'a [String],
    /// Whether these settings find a GeoIP database.
    pub is_geoip: &'a dyn Fn(&GeoIPConfig) -> bool,
    /// Whether the one they find tells where a city is.
    pub is_located: &'a dyn Fn(&GeoIPConfig) -> bool,
    /// Whether a key goes with the traces; none where its environment names
    /// neither a key nor a collector of them.
    pub spans: Option<bool>,
    /// The interface and the priority this gateway has among others, whatever
    /// the settings say.
    pub own_part: (Option<&'a str>, Option<u8>),
}

/// Refuses a change an operator may not make.
///
/// # Errors
/// What it is, by name.
pub fn authorize(stored: &GlobalConfig, proposed: &GlobalConfig) -> Result<()> {
    let changes = boundary::changes(stored, proposed);
    if changes.is_empty() {
        return Ok(());
    }
    Err(Error::new(Code::FORBIDDEN, format!("only an administrator may change {}", changes.join(", "))))
}

/// Refuses settings that could not be carried out. What is stored is not
/// judged again: it would keep every other setting from being saved.
///
/// # Errors
/// Which one, and why.
pub fn check(stored: &GlobalConfig, proposed: &GlobalConfig, host: &Host<'_>) -> Result<()> {
    if proposed.ai != stored.ai {
        proposed.ai.as_ref().map_or(Ok(()), assistant)?;
    }
    if proposed.update != stored.update {
        proposed.update.as_ref().map_or(Ok(()), updates)?;
    }
    if proposed.wardeon != stored.wardeon {
        proposed.wardeon.as_ref().map_or(Ok(()), hub)?;
    }
    if proposed.ebpf != stored.ebpf {
        proposed.ebpf.as_ref().map_or(Ok(()), kernel::check)?;
    }
    if proposed.otel != stored.otel {
        proposed.otel.as_ref().map_or(Ok(()), |of| spans(of, host.spans))?;
    }
    if proposed.ha != stored.ha {
        proposed.ha.as_ref().map_or(Ok(None), |of| Terms::of(of, host.own_part))?;
        proposed.ha.as_ref().map_or(Ok(None), super::gossip::Terms::of)?;
    }
    alerts(stored, proposed)?;
    if proposed.anomaly_detection != stored.anomaly_detection {
        proposed.anomaly_detection.as_ref().map_or(Ok(()), |of| unusual(stored.anomaly_detection.as_ref(), of))?;
    }
    travels(stored, proposed, host.is_located)?;
    challenge(stored, proposed)?;
    image(stored, proposed, host.clamav_images)?;
    schedules(stored, proposed)?;
    if let Some(geoip) = &proposed.geoip {
        countries(stored.geoip.as_ref(), geoip, host.is_geoip)?;
    }
    let advanced = |c: &GlobalConfig| c.security_advanced.clone().unwrap_or_default();
    let binds = |c: &GlobalConfig| advanced(c).tls_binding.is_some_and(|b| b.enabled);
    if binds(proposed) && !binds(stored) {
        return Err(invalid(
            "security_advanced.tls_binding: sessions are bound to a certificate by a tls_binding middleware on the routes \
             that need it; this switch binds none",
        ));
    }
    let feeds = |c: &GlobalConfig| advanced(c).ip_reputation.map(|r| r.feed_urls).unwrap_or_default();
    let known = feeds(stored);
    for feed in feeds(proposed).iter().filter(|f| !known.contains(f)) {
        is_feed(feed)?;
    }
    let asked = |c: &GlobalConfig| advanced(c).ip_reputation.map(|r| r.integrations).unwrap_or_default();
    let known = asked(stored);
    asked(proposed).iter().filter(|one| !known.contains(one)).try_for_each(is_askable)?;
    agents(stored, proposed)
}

/// How closely it is looked for what is unusual.
fn unusual(stored: Option<&AnomalyDetectionConfig>, proposed: &AnomalyDetectionConfig) -> Result<()> {
    if !(0.0..=1.0).contains(&proposed.sensitivity) {
        return Err(invalid("anomaly_detection.sensitivity is between 0, which finds nothing, and 1"));
    }
    if !(0.0..=100.0).contains(&proposed.security_threat_threshold) {
        return Err(invalid("anomaly_detection.security_threat_threshold is between 1 and 100, or 0 for the usual"));
    }
    if proposed.check_interval_seconds != 0 && !(10..=86_400).contains(&proposed.check_interval_seconds) {
        return Err(invalid("anomaly_detection.check_interval_seconds is between 10 and 86400, or 0 for the usual"));
    }
    if proposed.enable_behavioral_fingerprinting && !stored.is_some_and(|known| known.enable_behavioral_fingerprinting) {
        return Err(invalid(
            "anomaly_detection.enable_behavioral_fingerprinting: clients are told apart by their addresses, and who only tries \
             is found without this switch; it would do nothing",
        ));
    }
    Ok(())
}

/// Where somebody is cannot be told without a database that knows it.
fn travels(stored: &GlobalConfig, proposed: &GlobalConfig, is_located: &dyn Fn(&GeoIPConfig) -> bool) -> Result<()> {
    let has = |c: &GlobalConfig| {
        let of = c.security_advanced.as_ref().and_then(|advanced| advanced.behavioral.as_ref());
        of.is_some_and(|of| of.enabled && of.enable_impossible_travel)
    };
    if !has(proposed) || has(stored) || is_located(&proposed.geoip.clone().unwrap_or_default()) {
        return Ok(());
    }
    Err(invalid(
        "security_advanced.behavioral.enable_impossible_travel needs a GeoIP database of cities, such as GeoLite2-City, and there \
         is none: nobody would be found; upload one, or give its path",
    ))
}

/// Whether everybody who is to be told can be, and every playbook can do what
/// it says.
fn alerts(stored: &GlobalConfig, proposed: &GlobalConfig) -> Result<()> {
    let of = |c: &GlobalConfig| c.alerting.clone().unwrap_or_default();
    let has_work = |c: &GlobalConfig| c.security_advanced.as_ref().and_then(|a| a.pow.as_ref()).is_some_and(|pow| pow.enabled);
    let (known, now) = (of(stored), of(proposed));
    if now == known && has_work(proposed) == has_work(stored) {
        return Ok(());
    }
    now.dispatchers.iter().filter(|to| !known.dispatchers.contains(to)).try_for_each(destination)?;
    for playbook in &now.playbooks {
        let refused = |why: &str| Err(invalid(format!("alerting.playbooks: {:?} {why}", playbook.name)));
        let Some(act) = Act::named(&playbook.action) else {
            return refused("has an action that is none of notify, block and challenge");
        };
        if act == Act::Challenge && !has_work(proposed) {
            return refused("asks clients for work, and security_advanced.pow is off: nobody would be asked");
        }
        if !playbook.threshold.is_finite() {
            return refused("has a threshold that is no number");
        }
        if let Some(id) = playbook.dispatcher_ids.iter().find(|id| !now.dispatchers.iter().any(|to| to.id == **id)) {
            return refused(&format!("tells {id:?}, and there is no such destination"));
        }
    }
    Ok(())
}

/// The address of a destination is a secret, and is in no message.
fn destination(to: &AlertDispatcher) -> Result<()> {
    let refused = |why: &str| Err(invalid(format!("alerting.dispatchers: {:?} {why}", to.name)));
    match to.r#type.as_str() {
        "slack" | "discord" | "webhook" if fetched("the address", &to.webhook_url, Near::Private).is_err() => refused(
            "needs a webhook URL that is https://, or http:// at a loopback or private address, and is no cloud's metadata service",
        ),
        "slack" | "discord" | "webhook" => Ok(()),
        "telegram" if to.telegram_chat_id.trim().is_empty() => refused("needs the chat it writes in"),
        "telegram" => {
            let is_plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_');
            let is_token = !to.telegram_bot_token.is_empty() && to.telegram_bot_token.chars().all(is_plain);
            if is_token { Ok(()) } else { refused("needs the token of its bot, which looks like 123456:ABC-DEF") }
        }
        _ => refused("is none of slack, discord, webhook and telegram"),
    }
}

/// Which addresses may be spoken to without TLS: nobody is on the way to
/// change what comes back.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Near {
    Loopback,
    Private,
    /// Nothing secret is sent there.
    Anywhere,
}

/// Checks an address the gateway fetches from on its own account. Whoever
/// can change what it gets decides what the gateway does with it.
fn fetched(what: &str, url: &str, near: Near) -> Result<()> {
    let refused = |why: &str| Err(invalid(format!("{what} {url:?} {why}")));
    let url = url.trim();
    let Some((scheme, rest)) = url.split_once("://") else { return refused("is not a whole URL, such as https://example.com") };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let Some((host, _)) = target::split(authority).filter(|(host, _)| !host.is_empty()) else {
        return refused("names no host, or has a name and a password in it");
    };
    let ip: Option<IpAddr> = host.parse().ok().map(|ip: IpAddr| ip.to_canonical());
    if target::is_metadata_host(host) {
        return refused("is a cloud's metadata service");
    }
    let is_loopback = host.eq_ignore_ascii_case("localhost") || ip.is_some_and(|ip| ip.is_loopback());
    let is_private = ip.is_some_and(|ip| match ip {
        IpAddr::V4(ip) => ip.is_private(),
        IpAddr::V6(ip) => ip.is_unique_local(),
    });
    match scheme.to_ascii_lowercase().as_str() {
        "https" => Ok(()),
        "http" if is_loopback || (near == Near::Private && is_private) => Ok(()),
        "http" if near == Near::Anywhere => Ok(()),
        _ if near == Near::Anywhere => refused("has to be http:// or https://"),
        _ if near == Near::Private => refused("has to be https://, or http:// at a loopback or private address"),
        _ => refused("has to be https://, or http:// at a loopback address"),
    }
}

/// An address that is a base for others.
fn base(what: &str, url: &str, near: Near) -> Result<()> {
    if url.len() > 2048 || url.contains(['?', '#']) || url.contains(char::is_whitespace) {
        return Err(invalid(format!("{what} {url:?} is too long, or has a query or a space in it")));
    }
    fetched(what, url, near)
}

/// Checks where a list of addresses is fetched from. Whoever can change it on
/// the way decides who is turned away.
///
/// # Errors
/// Why it is not fetched from there.
pub fn is_feed(url: &str) -> Result<()> {
    fetched("an IP reputation feed", url, Near::Loopback)
}

/// Checks where security events are sent. What follows a question mark is often
/// a key, and goes only where nobody can read it on the way, as a token does.
///
/// # Errors
/// Why they are not sent there.
pub fn is_collector(url: &str, has_token: bool) -> Result<()> {
    let near = if has_token || url.contains('?') { Near::Loopback } else { Near::Anywhere };
    // The address is not repeated: it may have that key in it.
    fetched("the collector of security events", url, near)
        .map_err(|_| invalid("GATEON_SIEM_ENDPOINT has to be a whole https:// URL without a name and a password in it; http:// does for a loopback address, and elsewhere where neither a token nor a query is sent"))
}

/// Checks where traces are sent. They name clients and what they asked for,
/// without credentials; a key that goes with them is one.
///
/// # Errors
/// Why they are not sent there.
pub fn is_span_collector(what: &str, url: &str, has_key: bool) -> Result<()> {
    base(what, url.trim(), if has_key { Near::Loopback } else { Near::Anywhere })
}

/// The collector of traces. Switched on without one, nothing would be sent.
fn spans(proposed: &OtelConfig, known: Option<bool>) -> Result<()> {
    if !proposed.endpoint.is_empty() {
        is_span_collector("otel.endpoint", &proposed.endpoint, known == Some(true))?;
    } else if proposed.enabled && known.is_none() {
        return Err(invalid(
            "otel.endpoint: tracing is switched on, and nothing says where the traces go, such as http://localhost:4318",
        ));
    }
    if proposed.service_name.chars().count() > 255 || proposed.service_name.contains(char::is_control) {
        return Err(invalid("otel.service_name is longer than 255 characters, or has a control character in it"));
    }
    Ok(())
}

/// Whether what clients ask, and a token, may be sent there.
pub fn is_worker(url: &str) -> bool {
    base("the advisory worker", url, Near::Loopback).is_ok()
}

/// Whether releases can be had from there.
pub fn is_source(url: &str) -> bool {
    base("update.source_url", url, Near::Loopback).is_ok()
}

/// The server that security events go to. A URL is checked also while nothing
/// is sent, so that a typing error shows when it is made.
fn hub(hub: &WardeonConfig) -> Result<()> {
    if hub.sender.len() > 128 || hub.sender.chars().any(|c| c.is_control() || (c.is_whitespace() && c != ' ')) {
        return Err(invalid("wardeon.sender is longer than 128 bytes, or has characters in it that cannot be shown"));
    }
    if hub.token.len() > 4096 || hub.token.contains(|c: char| c.is_control()) {
        return Err(invalid("wardeon.token is not one that could be sent"));
    }
    if hub.enabled && hub.may_block && hub.token.is_empty() {
        // Without one the hub cannot know who asks what it is to block.
        return Err(invalid("wardeon.token is missing: the hub blocks addresses only at a gateway that it gave a key"));
    }
    match hub.url.trim() {
        "" if hub.enabled => Err(invalid("wardeon.url says where the hub is, such as http://127.0.0.1:7880, and is missing")),
        "" => Ok(()),
        url if hub.token.is_empty() => base("wardeon.url", url, Near::Anywhere),
        // Whoever is on the way could read the token.
        url => base("wardeon.url", url, Near::Loopback),
    }
}

fn assistant(ai: &AIConfig) -> Result<()> {
    if !ai.enabled {
        return Ok(());
    }
    let is_own_server = ai.provider == "openai_compatible";
    if !is_own_server && !["anthropic", "openai"].contains(&ai.provider.as_str()) {
        return Err(invalid(format!("ai.provider is {:?}; it is anthropic, openai or openai_compatible", ai.provider)));
    }
    let (model, url) = (ai.model.trim(), ai.base_url.trim());
    if model.len() > 128 || model.contains(char::is_whitespace) || (model.is_empty() && is_own_server) {
        return Err(invalid("ai.model is the name of a model, without spaces, and an own server needs one"));
    }
    if url.is_empty() && is_own_server {
        return Err(invalid("ai.base_url says where the own server is, and is missing"));
    }
    if !url.is_empty() {
        base("ai.base_url", url, Near::Private)?;
    }
    if (ai.api_key.trim().is_empty() && !is_own_server) || ai.api_key.len() > 4096 || ai.api_key.contains(['\r', '\n']) {
        return Err(invalid(format!("ai.api_key is missing, or is not a key {} could take", ai.provider)));
    }
    if ai.timeout_seconds < 0 || ai.max_output_tokens < 0 {
        return Err(invalid("ai.timeout_seconds and ai.max_output_tokens are 0, for the usual, or more"));
    }
    Ok(())
}

fn updates(update: &UpdateConfig) -> Result<()> {
    if !update.source_url.trim().is_empty() {
        base("update.source_url", update.source_url.trim(), Near::Loopback)?;
    }
    let window = (update.auto_install_window_start.trim(), update.auto_install_window_end.trim());
    if window != ("", "") && (clock(window.0).is_none() || clock(window.1).is_none()) {
        return Err(invalid(format!(
            "the update window {:?} to {:?} is not two times such as 02:00 and 04:00",
            window.0, window.1
        )));
    }
    Ok(())
}

/// How a certificate authority is shown that a host is ours. It would not
/// be, in a way there is none of.
fn challenge(stored: &GlobalConfig, proposed: &GlobalConfig) -> Result<()> {
    let of = |c: &GlobalConfig| c.tls.as_ref().and_then(|tls| tls.acme.as_ref()).map(|acme| acme.challenge_type.clone());
    let wanted = of(proposed).unwrap_or_default();
    if Way::named(&wanted).is_some() || Some(&wanted) == of(stored).as_ref() {
        return Ok(());
    }
    Err(invalid(format!(
        "tls.acme.challenge_type {wanted:?} is neither \"http\" nor \"tls-alpn\"; a route on a Cloudflare zone can have a \
         certificate that is shown by DNS"
    )))
}

/// An image's repository, as docker finds it.
fn repository(image: &str) -> &str {
    let image = image.split('@').next().unwrap_or_default();
    let tag = image.rfind(':').filter(|at| image.rfind('/').is_none_or(|slash| slash < *at));
    let image = tag.and_then(|at| image.get(..at)).unwrap_or(image);
    image.strip_prefix("docker.io/").or_else(|| image.strip_prefix("index.docker.io/")).unwrap_or(image)
}

/// When something is done to `ClamAV`. A time nobody can read never comes.
fn schedules(stored: &GlobalConfig, proposed: &GlobalConfig) -> Result<()> {
    let of = |c: &GlobalConfig| {
        let clamav = c.waf.as_ref().and_then(|w| w.clamav.clone()).unwrap_or_default();
        [
            ("full_scan_schedule", clamav.full_scan_schedule),
            ("database_update_schedule", clamav.database_update_schedule),
            ("app_update_schedule", clamav.app_update_schedule),
        ]
    };
    let known = of(stored);
    for (name, schedule) in of(proposed).into_iter().filter(|one| !known.contains(one)) {
        if !schedule.trim().is_empty() && Cron::read(&schedule).is_none() {
            return Err(invalid(format!(
                "waf.clamav.{name} {schedule:?} is not a time such as \"0 2 * * *\", which is every day at two"
            )));
        }
    }
    Ok(())
}

/// The image is an argument to docker on this host, so it is one and from
/// where ClamAV is published.
fn image(stored: &GlobalConfig, proposed: &GlobalConfig, more: &[String]) -> Result<()> {
    let of =
        |c: &GlobalConfig| c.waf.as_ref().and_then(|w| w.clamav.as_ref()).map(|c| c.docker_image.clone()).unwrap_or_default();
    let image = of(proposed);
    if image.is_empty() || image == of(stored) {
        return Ok(());
    }
    let is_image = image.len() <= 255
        && image.starts_with(|c: char| c.is_ascii_alphanumeric())
        && image.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/:@".contains(&b));
    let found = repository(&image);
    if is_image && (CLAMAV_IMAGES.contains(&found) || more.iter().any(|m| repository(m) == found)) {
        return Ok(());
    }
    Err(invalid(format!(
        "waf.clamav.docker_image {image:?} is not an image from {}; a mirror has to be in \
         GATEON_CLAMAV_IMAGE_REPOSITORIES in the gateway's environment",
        CLAMAV_IMAGES.join(" or ")
    )))
}

/// A list of countries needs codes that exist in form, and a database that
/// tells where an address is: without one it blocks nobody, or everybody.
fn countries(stored: Option<&GeoIPConfig>, proposed: &GeoIPConfig, is_geoip: &dyn Fn(&GeoIPConfig) -> bool) -> Result<()> {
    let set = |list: &[String]| list.iter().map(|c| c.trim().to_ascii_uppercase()).collect::<BTreeSet<_>>();
    let of = |g: &GeoIPConfig| (g.enabled, set(&g.blocked_countries), set(&g.allowed_countries));
    let wanted = of(proposed);
    if stored.map(of).unwrap_or_default() == wanted {
        return Ok(());
    }
    let (is_enabled, blocked, allowed) = wanted;
    if let Some(code) = blocked.iter().chain(&allowed).find(|c| c.len() != 2 || !c.bytes().all(|b| b.is_ascii_uppercase())) {
        return Err(invalid(format!("geoip: {code:?} is not a country's two-letter code, and would match nobody")));
    }
    let has_list = !blocked.is_empty() || !allowed.is_empty();
    if is_enabled && has_list && !is_geoip(proposed) {
        return Err(invalid(
            "geoip: a list of countries needs a GeoIP database, and there is none: every client would be from nowhere, which a \
             list of blocked countries lets in and a list of allowed ones keeps out; upload one, or give its path",
        ));
    }
    Ok(())
}

fn agents(stored: &GlobalConfig, proposed: &GlobalConfig) -> Result<()> {
    let of = |c: &GlobalConfig| {
        c.waf.as_ref().and_then(|w| w.bot_management.as_ref()).map(|b| b.ai_agent_ranges.clone()).unwrap_or_default()
    };
    let (known, lists) = (of(stored), of(proposed));
    if lists.len() > MOST_AGENT_LISTS {
        return Err(invalid(format!(
            "waf.bot_management.ai_agent_ranges has {} lists; {MOST_AGENT_LISTS} is the most",
            lists.len()
        )));
    }
    for list in lists.iter().filter(|l| !known.contains(l)) {
        if !AI_AGENTS.contains(&list.agent.trim()) {
            return Err(invalid(format!(
                "the address list {:?} is for {:?}, which is no agent the gateway knows",
                list.url, list.agent
            )));
        }
        fetched(&format!("the address list of {}", list.agent.trim()), &list.url, Near::Loopback)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use gateon_proto::v1::{AIAgentRangeSource, AlertPlaybook, TlsBindingConfig};

    use super::*;

    const HOST: Host<'_> = Host {
        clamav_images: &[],
        is_geoip: &|g| g.db_path == "/geo.mmdb" || g.country_db_path == "/geo.mmdb",
        is_located: &|g| g.db_path == "/geo.mmdb",
        spans: None,
        own_part: (None, None),
    };

    fn refuses(change: impl FnOnce(&mut GlobalConfig)) -> bool {
        let stored = GlobalConfig::default();
        let mut proposed = stored.clone();
        change(&mut proposed);
        // What is stored is not judged again.
        assert!(check(&proposed, &proposed, &HOST).is_ok());
        check(&stored, &proposed, &HOST).is_err()
    }

    #[test]
    fn the_gateway_fetches_only_what_nobody_can_change_on_the_way() {
        for (url, loopback, private) in [
            ("https://example.com/list.txt?key=1", true, true),
            ("http://example.com/", false, false),
            ("http://127.0.0.1:9000/x", true, true),
            ("http://[::1]/x", true, true),
            ("http://localhost/x", true, true),
            ("http://10.0.0.1/v1", false, true),
            ("http://localhost.example.com/", false, false),
            ("https://169.254.169.254/latest", false, false),
            ("https://metadata.google.internal/", false, false),
            ("https://user:pass@example.com/", false, false),
            ("ftp://example.com/", false, false),
            ("https:///x", false, false),
            ("example.com", false, false),
        ] {
            assert_eq!(fetched("x", url, Near::Loopback).is_ok(), loopback, "{url}");
            assert_eq!(fetched("x", url, Near::Private).is_ok(), private, "{url}");
        }
    }

    #[test]
    fn tracing_is_switched_on_only_with_a_place_to_send_to() {
        let of = |endpoint: &str, name: &str| {
            let (endpoint, service_name) = (endpoint.to_owned(), name.to_owned());
            refuses(|c| c.otel = Some(OtelConfig { enabled: true, endpoint, service_name }))
        };
        assert!(!of("http://collector:4318", "edge") && !of("https://a.example/otlp/", "") && of("", "edge"));
        assert!(of("collector:4318", "") && of("http://a.example/?key=1", "") && of("http://169.254.169.254", ""));
        assert!(of("http://a.example", "a\nb") && of("http://a.example", &"a".repeat(256)));
        let plain = OtelConfig { enabled: true, endpoint: "http://collector:4318".into(), ..<_>::default() };
        assert!(spans(&plain, Some(false)).is_ok() && spans(&plain, Some(true)).is_err(), "the key could be read on the way");
        assert!(spans(&OtelConfig { enabled: true, ..<_>::default() }, Some(true)).is_ok(), "the environment says where to");
    }

    #[test]
    fn a_detection_that_would_find_nothing_is_refused() {
        let of = |change: fn(&mut AnomalyDetectionConfig)| refuses(|c| change(c.anomaly_detection.get_or_insert_default()));
        assert!(!of(|c| (c.sensitivity, c.security_threat_threshold, c.check_interval_seconds) = (1.0, 100.0, 10)));
        assert!(!of(|c| c.enabled = true) && of(|c| c.sensitivity = 1.1) && of(|c| c.sensitivity = -0.1));
        assert!(of(|c| c.security_threat_threshold = 101.0) && of(|c| c.security_threat_threshold = -1.0));
        assert!(of(|c| c.check_interval_seconds = 9) && of(|c| c.check_interval_seconds = -1));
        assert!(of(|c| c.enable_behavioral_fingerprinting = true));
        let travel = |path: fn(&mut GeoIPConfig)| {
            refuses(|c| {
                let of = c.security_advanced.get_or_insert_default().behavioral.get_or_insert_default();
                (of.enabled, of.enable_impossible_travel) = (true, true);
                path(c.geoip.get_or_insert_default());
            })
        };
        assert!(travel(|_| ()) && travel(|g| g.country_db_path = "/geo.mmdb".into()));
        assert!(!travel(|g| g.db_path = "/geo.mmdb".into()));
    }

    #[test]
    fn a_schedule_is_one_that_comes() {
        let scan =
            |at: &str| refuses(|c| c.waf.get_or_insert_default().clamav.get_or_insert_default().full_scan_schedule = at.into());
        assert!(scan("at night") && scan("0 25 * * *") && !scan("") && !scan("30 1 * * sun"));
    }

    #[test]
    fn a_hub_is_one_that_can_be_reached_and_knows_who_asks() {
        let hub = |enabled: bool, url: &str, token: &str, sender: &str| {
            let (url, token, sender) = (url.into(), token.into(), sender.into());
            refuses(|c| c.wardeon = Some(WardeonConfig { enabled, url, token, sender, may_block: false }))
        };
        let may_block = |enabled: bool, token: &str| {
            let (url, token) = ("https://hub.example".into(), token.into());
            refuses(|c| c.wardeon = Some(WardeonConfig { enabled, url, token, may_block: true, ..Default::default() }))
        };
        assert!(may_block(true, "") && !may_block(true, "t") && !may_block(false, ""));
        assert!(!hub(false, "", "", "") && !hub(true, "http://hub.example:7880", "", "gateon at the edge"));
        assert!(!hub(true, "https://hub.example", "t", "") && !hub(true, "http://127.0.0.1:7880", "t", ""));
        assert!(hub(true, " ", "", "") && hub(true, "http://hub.example", "t", "") && hub(false, "hub.example", "", ""));
        assert!(hub(true, "ftp://hub.example", "", "") && hub(true, "https://a:b@hub.example", "", ""));
        assert!(hub(true, "https://hub.example?x=1", "", "") && hub(true, "http://169.254.169.254", "", ""));
        assert!(hub(false, "", "", &"x".repeat(129)) && hub(false, "", "", "a\nb") && hub(false, "", "a\r\nb", ""));
    }

    #[test]
    fn what_could_not_be_carried_out_is_refused() {
        let ai = |provider: &str, model: &str, url: &str, key: &str| {
            let (provider, model, base_url, api_key) = (provider.into(), model.into(), url.into(), key.into());
            refuses(|c| c.ai = Some(AIConfig { enabled: true, provider, model, base_url, api_key, ..AIConfig::default() }))
        };
        assert!(!ai("anthropic", "", "", "key") && !ai("openai_compatible", "m", "http://10.0.0.1/v1", ""));
        assert!(ai("other", "", "", "key") && ai("openai", "", "", "") && ai("openai", "a b", "", "key"));
        assert!(ai("openai_compatible", "", "http://10.0.0.1/v1", "") && ai("openai_compatible", "m", "", ""));
        assert!(ai("openai", "", "https://x.example/v1?a=b", "key") && ai("openai", "", "", "k\ney"));

        let window = |from: &str, to: &str| {
            let (from, to) = (from.to_owned(), to.to_owned());
            refuses(|c| {
                let update = c.update.get_or_insert_default();
                (update.auto_install_window_start, update.auto_install_window_end) = (from, to);
            })
        };
        assert!(!window("", "") && !window("23:30", "04:00"));
        assert!(window("2:00", "04:00") && window("02:00", "") && window("24:00", "04:00") && window("02:60", "04:00"));
        assert!(refuses(|c| c.update.get_or_insert_default().source_url = "http://mirror.example".into()));

        let challenge = |name: &str| {
            let name = name.to_owned();
            refuses(|c| c.tls.get_or_insert_default().acme.get_or_insert_default().challenge_type = name)
        };
        assert!(!challenge("") && !challenge("http") && !challenge("tls-alpn") && challenge("dns"));

        let image = |name: &str| {
            let name = name.to_owned();
            refuses(|c| c.waf.get_or_insert_default().clamav.get_or_insert_default().docker_image = name)
        };
        assert!(!image("clamav/clamav:1.4") && !image("docker.io/clamav/clamav-debian@sha256:ab"));
        assert!(
            image("--privileged") && image("evil/clamav") && image("registry:5000/clamav/clamav") && image("clamav/clamav x")
        );

        let agent = |agent: &str, url: &str| {
            let list = AIAgentRangeSource { agent: agent.into(), url: url.into() };
            refuses(|c| c.waf.get_or_insert_default().bot_management.get_or_insert_default().ai_agent_ranges = vec![list])
        };
        assert!(!agent("GPTBot", "https://openai.com/gptbot.json"));
        assert!(agent("Nobody", "https://openai.com/gptbot.json") && agent("GPTBot", "http://openai.com/gptbot.json"));
        assert!(refuses(|c| {
            c.security_advanced.get_or_insert_default().ip_reputation.get_or_insert_default().feed_urls =
                vec!["http://a.b/c".into()];
        }));
        assert!(refuses(|c| {
            let binding = TlsBindingConfig { enabled: true, ..TlsBindingConfig::default() };
            c.security_advanced.get_or_insert_default().tls_binding = Some(binding);
        }));
    }

    #[test]
    fn everybody_who_is_to_be_told_can_be() {
        let to = |change: fn(&mut AlertDispatcher)| {
            let mut to = AlertDispatcher { id: "a".into(), r#type: "slack".into(), ..<_>::default() };
            to.webhook_url = "https://hooks.example/s3cr3t".into();
            change(&mut to);
            refuses(|c| c.alerting.get_or_insert_default().dispatchers = vec![to])
        };
        assert!(!to(|_| ()) && !to(|to| to.webhook_url = "http://10.0.0.7:9000/in".into()));
        assert!(to(|to| to.webhook_url = "http://hooks.example/s3cr3t".into()) && to(|to| to.webhook_url.clear()));
        assert!(to(|to| to.webhook_url = "http://169.254.169.254/latest".into()) && to(|to| to.r#type = "pigeon".into()));
        let telegram = |token: &str, chat: &str| {
            let (id, r#type, telegram_bot_token) = ("a".into(), "telegram".into(), token.into());
            let to = AlertDispatcher { id, r#type, telegram_bot_token, telegram_chat_id: chat.into(), ..<_>::default() };
            refuses(|c| c.alerting.get_or_insert_default().dispatchers = vec![to])
        };
        assert!(!telegram("123:AB-c_d", "-100") && telegram("123:AB-c_d", "") && telegram("", "-100"));
        assert!(telegram("1/../../other", "-100"), "it would lead to another method of the API");
        let book = |change: fn(&mut AlertPlaybook)| {
            let mut book = AlertPlaybook::default();
            change(&mut book);
            refuses(|c| c.alerting.get_or_insert_default().playbooks = vec![book])
        };
        assert!(!book(|_| ()) && !book(|book| book.action = "block".into()));
        assert!(book(|book| book.action = "explode".into()) && book(|book| book.action = "challenge".into()));
        assert!(book(|book| book.dispatcher_ids = vec!["b".into()]));
        let (mut odd, stored) = (GlobalConfig::default(), GlobalConfig::default());
        let book = AlertPlaybook { threshold: f64::NAN, ..AlertPlaybook::default() };
        odd.alerting.get_or_insert_default().playbooks = vec![book];
        assert!(check(&stored, &odd, &HOST).is_err());
    }

    #[test]
    fn a_list_of_countries_needs_to_know_where_clients_are() {
        let geo = |code: &str, path: &str, enabled: bool| {
            let (blocked_countries, db_path) = (vec![code.to_owned()], path.to_owned());
            refuses(|c| c.geoip = Some(GeoIPConfig { enabled, blocked_countries, db_path, ..GeoIPConfig::default() }))
        };
        assert!(!geo("de", "/geo.mmdb", true) && !geo("DE", "", false));
        assert!(geo("DE", "", true) && geo("DE", "/other", true) && geo("Germany", "/geo.mmdb", true));
    }
}
