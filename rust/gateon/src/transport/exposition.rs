// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The numbers of the gateway in the text that Prometheus reads.
//!
//! No label has anything in it that whoever sends a request could make up:
//! what is scraped is kept for every label it ever had.

use std::collections::BTreeMap;
use std::fmt::{Display, Write};

use super::flow::{self, country, rule};
use crate::domain::ranked::Sums;
use crate::domain::tally::{Fate, Read, Tally, WITHIN};
use crate::domain::threat::Outcome;
use crate::usecase::{Control, CopyNumbers, FeedNumbers, Mark, Measures, Memory, VERSION};

/// A label and what it says.
type Said<'a> = (&'a str, &'a str);

/// The text, and the metric it is at.
#[derive(Default)]
struct Page {
    out: String,
    name: &'static str,
    about: Option<(&'static str, &'static str)>,
}

impl Page {
    /// What follows is this metric, which is of this kind and says this. It
    /// is not named when nothing follows.
    fn metric(&mut self, name: &'static str, kind: &'static str, help: &'static str) {
        (self.name, self.about) = (name, Some((kind, help)));
    }

    fn line(&mut self, part: &str, labels: &[Said<'_>], value: impl Display) {
        // A text takes all that is written.
        let name = self.name;
        if let Some((kind, help)) = self.about.take() {
            let _ = writeln!(self.out, "# HELP gateon_{name} {help}\n# TYPE gateon_{name} {kind}");
        }
        let _ = write!(self.out, "gateon_{name}{part}");
        for (at, (label, says)) in labels.iter().enumerate() {
            let says = says.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
            let _ = write!(self.out, "{}{label}=\"{says}\"", if at == 0 { '{' } else { ',' });
        }
        let _ = writeln!(self.out, "{} {value}", if labels.is_empty() { "" } else { "}" });
    }

    fn clock(&mut self, labels: &[Said<'_>], read: &Read) {
        let mut seen = 0;
        let bounds = WITHIN.iter().map(|millis| (f64::from(*millis) / 1_000.0).to_string()).chain(["+Inf".to_owned()]);
        for (count, bound) in read.within.iter().zip(bounds) {
            seen += count;
            self.line("_bucket", &[labels, &[("le", bound.as_str())]].concat(), seen);
        }
        self.line("_sum", labels, std::time::Duration::from_micros(read.micros).as_secs_f64());
        self.line("_count", labels, seen);
    }
}

/// The routes, with the service of each, and what no route took under the
/// name of its entrypoint.
fn rows(of: &Measures) -> Vec<(String, &str, &Tally)> {
    let routes = of.plan.tallies().map(|(route, service, tally)| (route.to_owned(), service, tally));
    let astray = of.plan.entries().map(|entry| (format!("gateon-{}", entry.name), "", &*entry.astray));
    routes.chain(astray).filter(|(_, _, tally)| tally.running() > 0 || tally.methods().next().is_some()).collect()
}

fn requests(page: &mut Page, rows: &[(String, &str, &Tally)]) {
    page.metric("requests_total", "counter", "Requests by route, service, method and status.");
    for (route, service, tally) in rows {
        for (method, of) in tally.methods() {
            for (status, count) in of.statuses() {
                let status = status.to_string();
                page.line("", &[("route", route), ("service", service), ("method", method), ("status_code", &status)], count);
            }
        }
    }
    page.metric("request_duration_seconds", "histogram", "How long requests took.");
    for (route, service, tally) in rows {
        for (method, of) in tally.methods() {
            page.clock(&[("route", route), ("service", service), ("method", method)], &of.took.read());
        }
    }
    page.metric("ttfb_seconds", "histogram", "How long until the answer to a request began.");
    rows.iter().for_each(|(route, _, tally)| page.clock(&[("route", route)], &tally.began.read()));
    page.metric("request_bytes_total", "counter", "Bytes of bodies, by route and direction.");
    for (route, _, tally) in rows {
        page.line("", &[("route", route), ("direction", "in")], tally.taken.get());
        page.line("", &[("route", route), ("direction", "out")], tally.sent.get());
    }
    page.metric("requests_in_flight", "gauge", "Requests that are not over.");
    rows.iter().for_each(|(route, _, tally)| page.line("", &[("route", route)], tally.running()));
    page.metric("request_failures_total", "counter", "Requests that did not get what they asked for, by reason.");
    for (route, _, tally) in rows {
        tally.causes().for_each(|(cause, count)| page.line("", &[("route", route), ("reason", cause.reason())], count));
    }
}

fn entrypoints(page: &mut Page, of: &Measures) {
    let mut entries: Vec<_> = of.plan.entries().collect();
    entries.sort_by(|one, other| one.name.cmp(&other.name));
    page.metric("request_outcomes_total", "counter", "Requests by what became of them, each counted once.");
    for (fate, name) in Fate::ALL {
        page.line("", &[("outcome", name)], entries.iter().map(|entry| entry.all.fate(fate)).sum::<u64>());
    }
    page.metric("requests_by_protocol_total", "counter", "Requests by protocol.");
    flow::protocols(&of.plan).iter().for_each(|one| page.line("", &[("protocol", &one.label)], one.value));
    page.metric("entrypoint_requests_total", "counter", "Requests that came to each entrypoint, by status.");
    for entry in &entries {
        for (status, count) in entry.all.statuses() {
            page.line("", &[("entrypoint", &entry.name), ("status_code", &status.to_string())], count);
        }
    }
    page.metric("entrypoint_request_duration_seconds", "histogram", "How long they took.");
    entries.iter().for_each(|entry| page.clock(&[("entrypoint", &entry.name)], &entry.all.took()));
    page.metric("entrypoint_requests_in_flight", "gauge", "Those that are not over.");
    entries.iter().for_each(|entry| page.line("", &[("entrypoint", &entry.name)], entry.all.running()));
}

/// What each middleware refused, in a metric for each.
fn refusals(page: &mut Page, rows: &[(String, &str, &Tally)]) {
    let mut all: BTreeMap<&'static str, Vec<(&str, Said<'static>, u64)>> = BTreeMap::new();
    for (route, _, tally) in rows {
        for (cause, count) in tally.causes() {
            let Some((name, label, says)) = cause.series() else { continue };
            all.entry(name).or_default().push((route, (label, says), count));
        }
        let vouched = tally.vouched.get();
        if vouched > 0 {
            all.entry("middleware_turnstile_total").or_default().push((route, ("outcome", "pass"), vouched));
        }
    }
    for (name, lines) in all {
        page.metric(name, "counter", "Requests by what this middleware made of them.");
        for (route, said, count) in lines {
            let labels = [("route", route), said];
            page.line("", if said.0.is_empty() { labels.get(..1).unwrap_or_default() } else { &labels }, count);
        }
    }
}

fn middlewares(page: &mut Page, rows: &[(String, &str, &Tally)]) {
    type Of = fn(&Tally) -> u64;
    let all: [(&str, &str, Of); 4] = [
        ("middleware_cache_hits_total", "Requests answered with what was kept.", |of| of.hits.get()),
        ("middleware_cache_misses_total", "Requests whose answer was not kept yet.", |of| of.misses.get()),
        ("middleware_compress_bytes_in_total", "Bytes before they were compressed.", |of| of.unpacked.get()),
        ("middleware_compress_bytes_out_total", "Bytes after that.", |of| of.packed.get()),
    ];
    for (name, help, of) in all {
        page.metric(name, "counter", help);
        rows.iter()
            .filter(|(_, _, tally)| of(tally) > 0)
            .for_each(|(route, _, tally)| page.line("", &[("route", route)], of(tally)));
    }
    page.metric("retries_total", "counter", "Requests that were sent again, by whether they got an answer.");
    for (route, _, tally) in rows {
        for (outcome, count) in [("success", tally.retried.get()), ("failure", tally.gave_up.get())] {
            if count > 0 {
                page.line("", &[("route", route), ("outcome", outcome)], count);
            }
        }
    }
}

/// What was found in requests.
fn findings(page: &mut Page, marks: &[(Mark, u64)]) {
    type Name = fn(&Mark) -> Option<String>;
    let by_route: [(&str, &str, &str, Outcome, Name); 3] = [
        ("middleware_waf_blocked_total", "Requests the firewall refused, by rule.", "rule_id", Outcome::Blocked, rule),
        ("middleware_waf_would_block_total", "Requests it would refuse.", "rule_id", Outcome::Detected, rule),
        ("middleware_geoip_blocked_total", "Requests refused for their country.", "country", Outcome::Blocked, country),
    ];
    for (name, help, label, outcome, of) in by_route {
        let mut sums: BTreeMap<_, u64> = BTreeMap::new();
        for (mark, count) in marks.iter().filter(|(mark, _)| mark.outcome == outcome) {
            of(mark).into_iter().for_each(|says| *sums.entry((&mark.route, says)).or_default() += count);
        }
        page.metric(name, "counter", help);
        sums.iter().for_each(|((route, says), count)| page.line("", &[("route", route), (label, says)], count));
    }
    let mut sums: BTreeMap<_, u64> = BTreeMap::new();
    for (mark, count) in marks {
        *sums.entry((mark.outcome, &*mark.category, mark.severity)).or_default() += count;
    }
    page.metric("mitigated_threats_total", "counter", "What was found and stopped.");
    for ((outcome, category, severity), count) in sums.iter().filter(|((outcome, ..), _)| *outcome != Outcome::Detected) {
        page.line("", &[("category", category), ("severity", severity.name()), ("action", outcome.name())], count);
    }
    page.metric("active_threats_total", "counter", "What was found and let on.");
    for ((_, category, severity), count) in sums.iter().filter(|((outcome, ..), _)| *outcome == Outcome::Detected) {
        page.line("", &[("category", category), ("severity", severity.name())], count);
    }
}

fn backends(page: &mut Page, of: &Measures) {
    page.metric("target_health", "gauge", "Whether a backend gets requests.");
    for (route, aims) in &of.aims {
        aims.iter().for_each(|aim| page.line("", &[("route", route), ("target", &aim.url)], u8::from(aim.is_alive)));
    }
    // One may serve many routes, and has its requests once.
    let aims: BTreeMap<_, _> = of.aims.values().flatten().map(|aim| (&aim.url, aim.open)).collect();
    page.metric("active_connections", "gauge", "Requests each backend is working on.");
    aims.iter().for_each(|(url, open)| page.line("", &[("target", url)], open));
    page.metric("circuit_breaker_state", "gauge", "Which state the breaker of a route is in.");
    for ((route, middleware), link) in of.plan.links() {
        let Memory::Breaker(breaker) = &link.memory else { continue };
        let is_in = breaker.state();
        for state in ["closed", "open", "half-open"] {
            page.line("", &[("route", route), ("middleware", middleware), ("state", state)], u8::from(state == is_in));
        }
    }
    page.metric("tls_certificate_expiry_seconds", "gauge", "When a certificate ends, in seconds since 1970.");
    of.expiries.iter().for_each(|one| page.line("", &[("domain", &one.domain), ("cert_name", &one.name)], one.at));
}

fn machine(page: &mut Page, control: &Control, of: &Measures) {
    let usage = &of.usage;
    let is_update = control.update_status().update_available;
    let whole = |n: u64| n.to_string();
    for (name, help, value) in [
        ("uptime_seconds", "Seconds since the gateway was started.", of.uptime.to_string()),
        ("threads", "Threads of the gateway.", whole(usage.threads)),
        ("memory_alloc_bytes", "Memory the gateway has in use.", whole(usage.resident)),
        ("cpu_usage_percent", "How busy the machine's processors are.", usage.cpu_percent.to_string()),
        ("memory_usage_percent", "How much of the machine's memory is in use.", usage.memory_percent.to_string()),
        ("storage_usage_bytes", "How much of the disk with the gateway's data is taken.", whole(usage.disk_used)),
        ("storage_total_bytes", "The size of that disk.", whole(usage.disk_total)),
        ("update_available", "Whether a newer release is known.", u8::from(is_update).to_string()),
    ] {
        page.metric(name, "gauge", help);
        page.line("", &[], value);
    }
    page.metric("build_info", "gauge", "The release that runs.");
    page.line("", &[("version", VERSION)], 1);
    page.metric("config_reloads_total", "counter", "How often the configuration has changed.");
    page.line("", &[], of.changes);
}

/// From where requests came. There are only so many countries; hosts and
/// clients are not here, for whoever sends a request can make those up.
fn countries(page: &mut Page, of: &[(String, String, Sums)]) {
    page.metric("requests_by_country_total", "counter", "Requests by the country they came from.");
    of.iter().for_each(|(code, _, sums)| page.line("", &[("country", code)], sums.requests));
    page.metric("request_bytes_by_country_total", "counter", "Bytes of bodies, by country and direction.");
    for (code, _, sums) in of {
        page.line("", &[("country", code), ("direction", "in")], sums.taken);
        page.line("", &[("country", code), ("direction", "out")], sums.sent);
    }
}

/// The lists of malicious addresses.
fn feeds(page: &mut Page, of: FeedNumbers) {
    page.metric("ip_feed_entries", "gauge", "Entries of the IP reputation feeds that are in force.");
    page.line("", &[], of.entries);
    page.metric("ip_feed_bytes", "gauge", "Memory they take.");
    page.line("", &[], of.bytes);
    page.metric("ip_feed_entries_refused_total", "counter", "Entries that were not put in force, by reason.");
    of.left.iter().for_each(|(reason, count)| page.line("", &[("reason", reason)], count));
}

/// The copy of the audit trail on another host, when there is to be one.
fn copies(page: &mut Page, of: CopyNumbers) {
    page.metric("audit_forward_sent_total", "counter", "Entries of the audit trail that were sent to the other host.");
    page.line("", &[], of.sent);
    page.metric("audit_forward_dropped_total", "counter", "Entries that were not, for too many waited.");
    page.line("", &[("queue", "account")], of.left_out.0);
    page.line("", &[("queue", "refused")], of.left_out.1);
    page.metric("audit_forward_connected", "gauge", "Whether that host takes them.");
    page.line("", &[], u8::from(of.is_connected));
}

/// The packets that the gateway never saw.
fn drops(page: &mut Page, of: &[(&'static str, u64)]) {
    page.metric("ebpf_dropped_packets_total", "counter", "Packets that the kernel dropped for the gateway, by reason.");
    of.iter().for_each(|(why, packets)| page.line("", &[("reason", why)], packets));
}

/// All of them.
pub fn text(control: &Control) -> String {
    let of = control.measures();
    let (mut page, rows) = (Page::default(), rows(&of));
    machine(&mut page, control, &of);
    requests(&mut page, &rows);
    entrypoints(&mut page, &of);
    refusals(&mut page, &rows);
    middlewares(&mut page, &rows);
    findings(&mut page, &of.marks);
    page.metric("client_internal_headers_stripped_total", "counter", "Headers taken from requests that no client may send.");
    of.taken.iter().filter(|(_, count)| *count > 0).for_each(|(name, count)| page.line("", &[("header", name)], count));
    drops(&mut page, &of.drops);
    backends(&mut page, &of);
    countries(&mut page, &control.countries());
    feeds(&mut page, control.feed_numbers());
    if let Some(of) = control.copy_numbers() {
        copies(&mut page, of);
    }
    page.out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_kernel_dropped_is_there_while_it_has_the_filter() {
        let mut page = Page::default();
        drops(&mut page, &[]);
        assert_eq!(page.out, "");
        drops(&mut page, &[("shunned_ip", 7), ("syn_flood", 0)]);
        let lines: Vec<_> = page.out.lines().filter(|line| !line.starts_with('#')).collect();
        let name = "gateon_ebpf_dropped_packets_total";
        assert_eq!(lines, [format!("{name}{{reason=\"shunned_ip\"}} 7"), format!("{name}{{reason=\"syn_flood\"}} 0")]);
    }

    #[test]
    fn whether_the_trail_is_copied_shows_where_it_is_to_be() -> beerus::Result<()> {
        use crate::domain::syslog::Receiver;
        for (to, is_shown) in [(Some(Receiver::parse("udp://127.0.0.1:514")?), true), (None, false)] {
            let dir = crate::scratch::Dir::new()?;
            let shown = text(&*crate::usecase::object_tests::started_in(&dir, |env| env.copies.to = to)?);
            assert_eq!(shown.contains("\ngateon_audit_forward_connected 0\n"), is_shown);
        }
        let mut page = Page::default();
        copies(&mut page, CopyNumbers { sent: 5, left_out: (1, 2), is_connected: true });
        let lines: Vec<_> = page.out.lines().filter_map(|line| line.strip_prefix("gateon_audit_forward_")).collect();
        let expected =
            ["sent_total 5", "dropped_total{queue=\"account\"} 1", "dropped_total{queue=\"refused\"} 2", "connected 1"];
        assert_eq!(lines, expected);
        Ok(())
    }

    #[test]
    fn requests_are_counted_by_the_country_they_came_from() -> beerus::Result<()> {
        let dir = crate::scratch::Dir::new()?;
        let control = crate::usecase::object_tests::started_in(&dir, |_| ())?;
        std::fs::create_dir_all(control.env().data_dir.join("geoip"))?;
        let file = control.env().data_dir.join("geoip").join("GeoLite2-City.mmdb");
        std::fs::write(file, crate::data::places::tests::jakarta(28))?;
        let clients = vec![([203, 0, 113, 7].into(), Sums { requests: 2, taken: 3, sent: 4, micros: 5 })];
        control.hear(crate::usecase::Counts { clients, ..Default::default() });
        control.tend_throng(true)?;
        let shown = text(&control);
        assert!(shown.contains("\ngateon_requests_by_country_total{country=\"ID\"} 2\n"), "{shown}");
        assert!(shown.contains("\ngateon_request_bytes_by_country_total{country=\"ID\",direction=\"out\"} 4\n"), "{shown}");
        assert!(!shown.contains("203.0.113.7"), "{shown}");
        Ok(())
    }

    #[test]
    fn a_label_says_what_it_is_given_and_ends_where_it_ends() {
        let mut page = Page::default();
        page.metric("nothing", "counter", "Nothing.");
        page.metric("some_total", "counter", "Some.");
        page.line("", &[("route", "a\"} 1\nb\\"), ("x", "y")], 2);
        page.line("", &[], 3);
        assert_eq!(
            page.out,
            "# HELP gateon_some_total Some.\n# TYPE gateon_some_total counter\ngateon_some_total{route=\"a\\\"} 1\\nb\\\\\",x=\"y\"} \
             2\ngateon_some_total 3\n"
        );
    }
}
