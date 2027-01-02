// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! GraphQL queries, wherever in a request a service looks for them.

use std::borrow::Cow;

use beerus::httpx::percent_decode;
use kinetio_http::StatusCode;
use kinetio_http::json::{Value, from_slice};

use super::chain::Passage;
use super::reply::Said;
use crate::domain::claims::Claims;
use crate::domain::graphql::{Refusal, judge};
use crate::domain::json::has_twins;
use crate::domain::multipart::{boundary, is_form, parts};
use crate::domain::policy::Graphql;
use crate::usecase::{Body, Fault, Held};

/// The largest body a query is looked for in.
const LARGEST: u64 = 10 * 1024 * 1024;
/// What a request says beside a query. None of them may be there twice: who
/// takes the first and who takes the last would run different queries.
const NAMES: [&str; 4] = ["query", "operationName", "variables", "extensions"];
/// The most queries in one request.
const MOST: usize = 100;
/// What a query counts for that is refused.
const POINTS: f64 = 2.0;

const INVALID: &str = "Invalid GraphQL request\n";
const TWICE: &str = "Invalid GraphQL request: ambiguous duplicate keys\n";
const AMBIGUOUS: &str = "Invalid GraphQL request: ambiguous query parameters\n";

/// The query among the parameters of an address or a form.
fn in_parameters(text: &str) -> Result<Option<String>, &'static str> {
    let (mut seen, mut query) = ([false; NAMES.len()], None);
    for pair in text.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let (Some(name), Some(value)) = (percent_decode(name, true), percent_decode(value, true)) else {
            return Err(AMBIGUOUS);
        };
        let Some(seen) = NAMES.iter().zip(&mut seen).find(|(of, _)| of.eq_ignore_ascii_case(&name)).map(|(_, seen)| seen) else {
            continue;
        };
        if std::mem::replace(seen, true) {
            return Err(AMBIGUOUS);
        }
        if name.eq_ignore_ascii_case("query") {
            query = Some(Cow::into_owned(value)).filter(|query| !query.is_empty());
        }
    }
    Ok(query)
}

fn in_object(of: &Value) -> Result<Option<String>, &'static str> {
    let Value::Object(members) = of else { return Err(INVALID) };
    if has_twins(members) {
        return Err(TWICE);
    }
    match members.iter().find(|(name, _)| name.eq_ignore_ascii_case("query")).map(|(_, query)| query) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(query)) => Ok(Some(query.clone()).filter(|query| !query.is_empty())),
        Some(_) => Err(INVALID),
    }
}

/// The queries of a JSON body: one, or a list of them.
fn in_json(body: &[u8]) -> Result<Vec<String>, &'static str> {
    let value: Value = from_slice(body).map_err(|_| INVALID)?;
    match value.as_array() {
        Some(all) if all.len() > MOST => Err("Invalid GraphQL request: too many queries at once\n"),
        Some(all) => all.iter().filter_map(|one| in_object(one).transpose()).collect(),
        None => Ok(in_object(&value)?.into_iter().collect()),
    }
}

/// The queries of a body, by what it says to be.
fn in_body(kind: &str, body: &[u8]) -> Result<Vec<String>, &'static str> {
    let bare = kind.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
    match bare.as_str() {
        "application/graphql" => Ok(vec![std::str::from_utf8(body).map_err(|_| INVALID)?.to_owned()]),
        "application/x-www-form-urlencoded" => {
            Ok(in_parameters(std::str::from_utf8(body).map_err(|_| INVALID)?)?.into_iter().collect())
        }
        _ if is_form(kind) => {
            // Files go beside the queries, which are in the field for them.
            let all = boundary(kind).and_then(|boundary| parts(body, &boundary)).ok_or(INVALID)?;
            let mut fields = all.iter().filter(|part| part.name().is_some_and(|name| name.eq_ignore_ascii_case("operations")));
            match (fields.next(), fields.next()) {
                (Some(one), None) => in_json(one.body),
                _ => Err(INVALID),
            }
        }
        _ => in_json(body),
    }
}

impl Passage<'_> {
    /// Passes `graphql_firewall`.
    pub(super) async fn questioned(&mut self, how: &Graphql) -> Result<(), Said> {
        let broken = |why: &'static str| Said::text(StatusCode::BAD_REQUEST, why);
        let mut queries: Vec<String> =
            self.draft.query().map(in_parameters).transpose().map_err(broken)?.flatten().into_iter().collect();
        if self.draft.body != Body::None {
            match self.whole(LARGEST).await? {
                Held::Whole => {}
                Held::TooLarge => return Err(Said::text(StatusCode::PAYLOAD_TOO_LARGE, "Request body too large\n")),
                Held::NoRoom => {
                    return Err(Said::text(StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable\n").with("Retry-After", "2"));
                }
            }
            let (kind, body) = (self.draft.header("content-type").unwrap_or_default().to_owned(), self.body.take());
            let found = if body.is_empty() { Ok(Vec::new()) } else { in_body(&kind, &body) };
            self.body.put(body);
            queries.extend(found.map_err(broken)?);
        }
        let queries: Vec<&str> = queries.iter().map(String::as_str).collect();
        let has = |claim: &str| self.claims.as_ref().is_some_and(|claims: &Claims| claims.has(claim));
        let (status, why) = match judge(how, &queries, &has) {
            Ok(()) => return Ok(()),
            Err(Refusal::Broken(why)) => (StatusCode::BAD_REQUEST, format!("GraphQL parse error: {why}\n")),
            Err(Refusal::Forbidden(why)) => (StatusCode::FORBIDDEN, format!("{why}\n")),
        };
        if status == StatusCode::FORBIDDEN {
            self.traffic.control.fault(self.draft.client, Fault::Query, POINTS);
        }
        Err(Said::text(status, why))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_is_found_wherever_one_is_looked_for() {
        let of = |kind: &str, body: &str| in_body(kind, body.as_bytes()).map(|all| all.join(" & "));
        for (kind, body, found) in [
            ("application/json", r#"{"query":"{a}","variables":{}}"#, "{a}"),
            ("", r#"{"Query":"{a}"}"#, "{a}"),
            ("application/json", r#"[{"query":"{a}"},{"query":"{b}"},{"id":1}]"#, "{a} & {b}"),
            ("application/json", r#"{"extensions":{"persistedQuery":{}}}"#, ""),
            ("Application/GraphQL; charset=utf-8", "{a}", "{a}"),
            ("application/x-www-form-urlencoded", "a=b&query=%7Ba%7D", "{a}"),
            (
                "multipart/form-data; boundary=b",
                "--b\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n{\"query\":\"{a}\"}\r\n--b--",
                "{a}",
            ),
        ] {
            assert_eq!(of(kind, body), Ok(found.to_owned()), "{kind} {body}");
        }
        for (kind, body) in [
            ("application/json", r#"{"query":"{a}","query":"{b}"}"#),
            ("application/json", r#"{"query":"{a}","QUERY":"{b}"}"#),
            ("application/json", r#"{"query":["{a}"]}"#),
            ("application/json", r#"[[{"query":"{a}"}]]"#),
            ("text/plain", "{a}"),
            ("application/x-www-form-urlencoded", "query=a&Query=b"),
            ("multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n1\r\n--b--"),
        ] {
            assert!(of(kind, body).is_err(), "{kind} {body}");
        }
    }
}
