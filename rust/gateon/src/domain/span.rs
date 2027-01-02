// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a collector of OpenTelemetry traces is told of a request.
//!
//! It is somebody else's server. Beside what the gateway hides from its own
//! files, it gets no value of any query.

use aws_lc_rs::digest::{SHA256, digest};
use gateon_proto::otlp::{
    AnyValue, ExportTraceServiceRequest, KeyValue, Resource, ResourceSpans, Scope, ScopeSpans, Span, Status, any_value::Value,
};
use gateon_proto::v1::Trace;

use super::audit;

/// What the gateway is called where nobody says; the dashboard suggests it.
pub const SERVICE: &str = "gateon-gateway";
/// The path under a collector's address that takes traces.
const PATH: &str = "/v1/traces";
/// What a server does for somebody else, as the protocol numbers it.
const SERVER: i32 = 2;
/// The status of what went wrong.
const ERROR: i32 = 2;

fn said(key: &str, value: Value) -> KeyValue {
    KeyValue { key: key.to_owned(), value: Some(AnyValue { value: Some(value) }) }
}

/// The name of a text, unless there is none.
fn text(key: &str, value: &str) -> Option<KeyValue> {
    (!value.is_empty()).then(|| said(key, Value::StringValue(value.to_owned())))
}

/// Which trace a request belongs to, and under what in it, as its
/// `traceparent` header has it (W3C Trace Context).
fn parent(header: &str) -> Option<([u8; 16], [u8; 8])> {
    let mut parts = header.trim().split('-');
    let (version, trace, span, flags) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let is_hex = |part: &str, length: usize| part.len() == length && part.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    // A later version may have more to say, and says this first.
    let is_known = version != "ff" && (version != "00" || parts.next().is_none());
    if !is_known || !is_hex(version, 2) || !is_hex(flags, 2) || !is_hex(trace, 32) || !is_hex(span, 16) {
        return None;
    }
    let (trace, span) = (u128::from_str_radix(trace, 16).ok()?, u64::from_str_radix(span, 16).ok()?);
    (trace != 0 && span != 0).then(|| (trace.to_be_bytes(), span.to_be_bytes()))
}

/// A query with the names in it, and none of their values: they are where
/// keys and tokens travel.
fn bare(query: &str) -> String {
    let hide = |pair: &str| pair.split_once('=').map_or_else(|| pair.to_owned(), |(name, _)| format!("{name}=REDACTED"));
    query.split('&').map(hide).collect::<Vec<_>>().join("&")
}

/// The moment a trace says, in nanoseconds.
fn nanos(micros: i64) -> u64 {
    u64::try_from(micros).unwrap_or_default().saturating_mul(1_000)
}

/// A request as one step of a trace.
pub fn of(trace: &Trace) -> Span {
    let began = audit::read(&trace.timestamp).unwrap_or_default();
    let found = trace.request_headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("traceparent"));
    let parent = found.and_then(|(_, value)| parent(value));
    // Two requests can have one name, which is the client's to choose.
    let own = digest(&SHA256, format!("{}\n{}\n{}", trace.id, trace.timestamp, trace.source_ip).as_bytes());
    let (mine, rest) = own.as_ref().split_at_checked(16).unwrap_or_default();
    let status: i64 = trace.status.parse().unwrap_or_default();
    let (address, query) = trace.request_uri.split_once('?').unwrap_or((&trace.request_uri, ""));
    let texts = [
        ("http.request.method", trace.method.as_str()),
        ("url.path", &trace.path),
        ("url.query", &bare(query)),
        ("server.address", address.split('/').next().unwrap_or_default()),
        ("client.address", &trace.source_ip),
        ("user_agent.original", &trace.user_agent),
        ("gateon.request.id", &trace.id),
        ("gateon.route", &trace.service_name),
        ("gateon.client.ja4", &trace.ja4),
    ];
    let numbers = [
        ("gateon.client.reputation", trace.reputation),
        ("gateon.entrypoint.ms", trace.entrypoint_delay_ms),
        ("gateon.route.ms", trace.route_delay_ms),
        ("gateon.middlewares.ms", trace.middleware_delay_ms),
        ("gateon.backend.ms", trace.service_delay_ms),
    ];
    let mut attributes: Vec<_> = texts.into_iter().filter_map(|(key, value)| text(key, value)).collect();
    attributes.push(said("http.response.status_code", Value::IntValue(status)));
    attributes.extend(numbers.map(|(key, value)| said(key, Value::DoubleValue(value))));
    #[expect(clippy::cast_possible_truncation, reason = "no request takes that long")]
    let took = (trace.duration_ms * 1_000.0).round() as i64;
    Span {
        trace_id: parent.map_or_else(|| mine.to_vec(), |(trace, _)| trace.to_vec()),
        span_id: rest.get(..8).unwrap_or_default().to_vec(),
        parent_span_id: parent.map(|(_, span)| span.to_vec()).unwrap_or_default(),
        // Not the path: a client can think of any number of those.
        name: format!("{} {}", trace.method, trace.service_name),
        kind: SERVER,
        start_time_unix_nano: nanos(began),
        end_time_unix_nano: nanos(began.saturating_add(took)),
        attributes,
        // What a client did wrong is no error of the server.
        status: (status >= 500).then_some(Status { code: ERROR }),
    }
}

/// What is sent: these steps, each as it is on the wire, and who they are of.
pub fn letter(service: &str, node: &str, version: &str, spans: Vec<Vec<u8>>) -> ExportTraceServiceRequest {
    let named = [("service.name", service), ("service.version", version), ("service.instance.id", node)];
    let attributes = named.into_iter().filter_map(|(key, value)| text(key, value)).collect();
    let scope = Some(Scope { name: "gateon".to_owned(), version: version.to_owned() });
    let scope_spans = vec![ScopeSpans { scope, spans }];
    ExportTraceServiceRequest { resource_spans: vec![ResourceSpans { resource: Some(Resource { attributes }), scope_spans }] }
}

/// Where traces are sent, of a collector with this address.
pub fn place(endpoint: &str) -> String {
    let endpoint = endpoint.trim().trim_end_matches('/');
    if endpoint.ends_with(PATH) { endpoint.to_owned() } else { format!("{endpoint}{PATH}") }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    fn trace(status: &str, parent: &str) -> Trace {
        Trace {
            id: "abc".into(),
            service_name: "shop".into(),
            method: "GET".into(),
            path: "/a".into(),
            status: status.into(),
            timestamp: audit::written(1_790_431_200_000_000),
            duration_ms: 1.5,
            request_uri: "a.example/a?q=who&key&x=1=2".into(),
            request_headers: std::iter::once(("Traceparent".to_owned(), parent.to_owned())).collect(),
            ..Trace::default()
        }
    }

    fn find(span: &Span, key: &str) -> Option<Value> {
        span.attributes.iter().find(|one| one.key == key)?.value.clone()?.value
    }

    #[test]
    fn a_request_is_a_step_of_the_trace_that_its_client_began() {
        let (ours, theirs) = (of(&trace("200", "")), of(&trace("503", PARENT)));
        assert_eq!((ours.trace_id.len(), ours.span_id.len(), ours.parent_span_id.len()), (16, 8, 0));
        assert_eq!(theirs.trace_id, 0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736_u128.to_be_bytes());
        assert_eq!(theirs.parent_span_id, 0x00f0_67aa_0ba9_02b7_u64.to_be_bytes());
        assert_eq!(ours.name, "GET shop");
        assert_eq!((ours.start_time_unix_nano, ours.end_time_unix_nano), (1_790_431_200_000_000_000, 1_790_431_200_001_500_000));
        assert_eq!((&ours.status, &theirs.status), (&None, &Some(Status { code: ERROR })));
        assert_eq!(of(&trace("404", "")).status, None, "what a client did wrong is no error here");
        assert_eq!(find(&ours, "http.response.status_code"), Some(Value::IntValue(200)));
        assert_eq!(find(&ours, "server.address"), Some(Value::StringValue("a.example".into())));
        // Two with one name are two.
        let later = of(&Trace { timestamp: audit::written(1_790_431_200_000_001), ..trace("200", "") });
        assert!(later.span_id != ours.span_id && later.trace_id != ours.trace_id);
    }

    #[test]
    fn no_value_of_a_query_leaves() {
        let query = find(&of(&trace("200", "")), "url.query");
        assert_eq!(query, Some(Value::StringValue("q=REDACTED&key&x=REDACTED".into())));
    }

    #[test]
    fn what_is_no_traceparent_begins_a_trace_of_its_own() {
        assert!(parent(PARENT).is_some() && parent(&PARENT.replacen("00-", "01-", 1)).is_some());
        assert!(parent(&format!("{}-more", PARENT.replacen("00-", "01-", 1))).is_some());
        for wrong in [
            "",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-more",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "00-+bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        ] {
            assert_eq!(parent(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_collector_is_named_with_the_path_or_without() {
        for named in ["http://a:4318", "http://a:4318/", "http://a:4318/v1/traces", " http://a:4318/v1/traces/"] {
            assert_eq!(place(named), "http://a:4318/v1/traces");
        }
        assert_eq!(place("https://a/otlp"), "https://a/otlp/v1/traces");
    }
}
