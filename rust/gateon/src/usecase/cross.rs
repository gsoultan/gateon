// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Saying what a page of another site would get of a route, and why.
//!
//! The same code answers the pages themselves, so what is said here is what
//! a browser sees.

use std::collections::HashMap;

use beerus::httpx::percent_decode;
use gateon_proto::v1;

use super::control::Control;
use super::study::{Objects, label};
use crate::domain::entrypoint::address;
use crate::domain::policy::{Cors, Policy, Refusal, Ruling, Shows, Work};
use crate::domain::routing::{in_order, is_on, protocol};
use crate::domain::rule::{Asked, Rule, is_host, is_token};
use crate::domain::target::split;

/// The most routes it is said of why they do not take a request.
const MOST_MISSES: usize = 10;

/// The request that is tried.
struct Trial {
    method: String,
    host: String,
    port: u16,
    path: String,
    headers: HashMap<String, String>,
}

/// Why there is no answer of a route, and what to do.
type Refused = (String, Vec<String>);

fn refused(message: impl Into<String>, advice: &[&str]) -> Refused {
    (message.into(), advice.iter().map(|a| (*a).to_owned()).collect())
}

impl Trial {
    fn read(asked: &v1::ValidateCORSRequest) -> Result<Self, Refused> {
        let url = asked.url.trim();
        if url.is_empty() {
            return Err(refused("URL is required", &[]));
        }
        let Some((scheme, rest)) = url.split_once("://") else {
            let advice = format!("Try changing the URL to: https://{url}");
            return Err(refused("URL is missing a protocol (e.g., http:// or https://)", &[&advice]));
        };
        let usual = match scheme.to_ascii_lowercase().as_str() {
            "http" | "ws" => 80,
            "https" | "wss" => 443,
            _ => return Err(refused(format!("{scheme:?} is not the protocol of a web page"), &["Use http:// or https://."])),
        };
        let whole = rest.split(['?', '#']).next().unwrap_or_default();
        let (authority, path) = whole.find('/').and_then(|at| whole.split_at_checked(at)).unwrap_or((whole, "/"));
        let (Some((host, port)), Some(path)) =
            (split(authority).filter(|(host, _)| !host.is_empty()), percent_decode(path, false))
        else {
            return Err(refused(
                format!("The URL {url:?} names no host and path a browser could ask for"),
                &["Check it for spaces and for a % that is not followed by two hexadecimal digits."],
            ));
        };
        let method = Some(asked.method.trim()).filter(|m| !m.is_empty()).unwrap_or("GET");
        if !is_token(method) {
            return Err(refused(format!("{method:?} is no HTTP method"), &["Use one such as GET, POST or OPTIONS."]));
        }
        let given = asked.headers.iter().map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        let mut headers: HashMap<_, _> = given.collect();
        // Who asks has a field of its own.
        headers.insert("origin".into(), asked.origin.trim().to_owned());
        let token = asked.auth_bearer_token.trim();
        if !token.is_empty() {
            headers.insert("authorization".into(), format!("Bearer {token}"));
        }
        headers.retain(|_, value| !value.is_empty());
        let (host, port) = (host.to_ascii_lowercase(), port.unwrap_or(usual));
        Ok(Self { method: method.to_ascii_uppercase(), host, port, path: path.into_owned(), headers })
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    fn ask<T>(&self, work: impl FnOnce(&Asked<'_>) -> T) -> T {
        let header = |name: &str| self.header(name);
        work(&Asked { method: &self.method, host: &self.host, path: &self.path, header: &header })
    }

    /// The routes it could take: those of the entrypoint on its port, when
    /// there is one. The port of a URL may be that of something in front of
    /// the gateway.
    fn routes<'a>(&self, objects: &'a Objects) -> Vec<(&'a v1::Route, Rule)> {
        let here: Vec<&str> = objects
            .entrypoints
            .values()
            .filter(|e| address(e).is_ok_and(|(_, port)| port == self.port))
            .map(|e| e.id.as_str())
            .collect();
        let all = in_order(objects.routes.values().map(AsRef::as_ref)).into_iter();
        all.filter(|r| !matches!(protocol(r).as_str(), "tcp" | "udp"))
            .filter(|r| here.is_empty() || here.iter().any(|id| is_on(r, id)))
            .filter_map(|r| Some((r, Rule::parse(&r.rule).ok()?)))
            .collect()
    }

    /// Why none of them takes it.
    fn misses(&self, routes: &[(&v1::Route, Rule)]) -> String {
        let mut said = vec!["No route takes this URL".to_owned()];
        for (route, rule) in routes.iter().take(MOST_MISSES) {
            let name = label(&route.name, &route.id);
            said.push(match rule.host() {
                Some(host) if !is_host(host, &self.host) => format!("{name:?} is for the host {host:?}, not {:?}", self.host),
                _ => format!("{name:?} wants something else: {}", route.rule),
            });
        }
        if routes.len() > MOST_MISSES {
            said.push(format!("and {} more routes", routes.len() - MOST_MISSES));
        }
        said.join("\n- ")
    }
}

/// What the gateway would say, check by check, until the one that fails.
struct Said {
    message: String,
    checks: Vec<String>,
    advice: Vec<String>,
}

fn told(cors: &Cors, ruling: &Ruling, trial: &Trial) -> Said {
    let origin = trial.header("origin").unwrap_or_default();
    let wanted = trial.header("access-control-request-method").filter(|_| ruling.is_preflight);
    let method = wanted.unwrap_or(&trial.method);
    let sent = trial.header("access-control-request-headers").filter(|_| ruling.is_preflight);
    let mut checks = Vec::new();
    for (refusal, name, asked, list, whole) in [
        (Refusal::Origin, "Origin", Some(origin), &cors.origins, "Allowed Origins"),
        (Refusal::Method, "Method", Some(method), &cors.methods, "Allowed Methods"),
        (Refusal::Headers, "Headers", sent, &cors.headers, "Allowed Headers"),
    ] {
        if ruling.refusal == Some(refusal) {
            let asked = asked.unwrap_or_default();
            let list = if list.is_empty() { "an empty list".to_owned() } else { list.join(", ") };
            checks.push(format!("{name} check: FAILED ({asked} is not all in {list})"));
            let message = format!("{name} {asked:?} not allowed: a browser keeps the answer from the page");
            return Said { message, checks, advice: vec![format!("Add {asked:?} to {whole} of the CORS middleware.")] };
        }
        checks.push(match asked {
            Some(asked) => format!("{name} check: Allowed ({asked})"),
            None => format!("{name} check: Skipped (the browser did not ask)"),
        });
    }
    let header = |name: &str| ruling.headers.iter().find(|(n, _)| *n == name).map(|(_, value)| value);
    if cors.has_credentials {
        checks.push("Credentials check: Allowed".into());
    }
    checks.extend(header("Access-Control-Expose-Headers").map(|exposed| format!("Exposed Headers: {exposed}")));
    checks.extend(header("Access-Control-Max-Age").map(|age| format!("Max Age: {age} seconds")));
    Said { message: "CORS validation successful".into(), checks, advice: Vec::new() }
}

/// What the request lacks that the route asks for before its backend sees
/// it.
fn lacks(work: &Work, trial: &Trial) -> Option<String> {
    let without = |name: &str| trial.header(&name.to_ascii_lowercase()).is_none();
    match work {
        Work::Auth(auth) => match &auth.shows {
            Shows::ApiKey { header, .. } if without(header) => Some(format!("Add header: {header}")),
            Shows::Basic { .. } if without("authorization") => Some("Add header: Authorization (Basic)".into()),
            Shows::Jwt { .. } | Shows::Paseto { .. } | Shows::Opaque { .. } if without("authorization") => {
                Some("Missing Auth: Consider providing a Bearer Token".into())
            }
            _ => None,
        },
        Work::Forward(_) => Some("Forward Auth active: might need specific headers".into()),
        Work::Signature(signature) if without(&signature.header) => Some(format!("Add header: {}", signature.header)),
        Work::Login(_) => {
            Some("This route sends people without a session to a sign-in page, which a script cannot follow.".into())
        }
        _ => None,
    }
}

impl Control {
    /// Says what a page of another site would get.
    pub fn check_cors(&self, asked: &v1::ValidateCORSRequest) -> v1::ValidateCORSResponse {
        let trial = match Trial::read(asked) {
            Ok(trial) => trial,
            Err((message, suggestions)) => {
                return v1::ValidateCORSResponse { message, suggestions, ..v1::ValidateCORSResponse::default() };
            }
        };
        let objects = self.as_it_is();
        let routes = trial.routes(&objects);
        let Some((route, rule)) = routes.iter().find(|(_, rule)| trial.ask(|asked| rule.is_match(asked))) else {
            return v1::ValidateCORSResponse { message: trial.misses(&routes), ..v1::ValidateCORSResponse::default() };
        };
        let mut answer = self.judged_cors(&trial, route, &objects);
        answer.route_id.clone_from(&route.id);
        label(&route.name, &route.id).clone_into(&mut answer.route_name);
        answer.checks.insert(0, format!("Route matched: {}", answer.route_name));
        if let Some(problem) = self.study().problems.iter().find(|p| p.route == route.id) {
            answer
                .suggestions
                .push(format!("The route answers every request with an error until this is fixed: {}.", problem.reason));
        }
        let missing = rule.headers().into_iter().filter(|name| trial.header(name).is_none());
        answer.suggestions.extend(missing.map(|name| format!("Add header: {name}")));
        let middlewares = route.middlewares.iter().filter_map(|id| objects.middlewares.get(id));
        let works = middlewares.filter_map(|m| Policy::read(m).ok());
        answer.suggestions.extend(works.filter_map(|policy| lacks(&policy.work, &trial)));
        if matches!(trial.method.as_str(), "POST" | "PUT" | "PATCH") && trial.header("content-type").is_none() {
            answer
                .suggestions
                .push("A request that writes says what it sends: add a Content-Type, such as application/json.".into());
        }
        answer
    }

    fn judged_cors(&self, trial: &Trial, route: &v1::Route, objects: &Objects) -> v1::ValidateCORSResponse {
        let middlewares = route.middlewares.iter().filter_map(|id| objects.middlewares.get(id));
        let Some(middleware) = middlewares.into_iter().find(|m| matches!(m.r#type.as_str(), "cors" | "grpcweb")) else {
            return v1::ValidateCORSResponse {
                is_allowed: true,
                message: "No CORS middleware on the matched route. The backend's own CORS headers are used as sent; where the \
                          backend sends none, the gateway allows any origin, without credentials."
                    .into(),
                checks: vec!["CORS middleware: none".into()],
                ..v1::ValidateCORSResponse::default()
            };
        };
        let name = format!("CORS Middleware: {}", label(&middleware.name, &middleware.id));
        let answer = |is_allowed, message: String, check: &str| v1::ValidateCORSResponse {
            is_allowed,
            message,
            checks: vec![name.clone(), check.to_owned()],
            middleware_config: middleware.config.clone(),
            ..v1::ValidateCORSResponse::default()
        };
        let cors = match Policy::read(middleware).map(|policy| policy.work) {
            Ok(Work::Cors(Some(cors)) | Work::GrpcWeb(cors)) => cors,
            Ok(_) => {
                let message = "This route leaves CORS to its backend (preset \"backend\"): the gateway passes the request through \
                               and the backend's own CORS headers decide.";
                return answer(true, message.into(), "CORS policy: the backend's");
            }
            Err(e) => {
                let message = format!("CORS middleware configuration is invalid: {}", e.message);
                return answer(false, message, "Configuration check: FAILED");
            }
        };
        let Some(ruling) = trial.ask(|asked| cors.judge(asked)) else {
            let message = "No Origin header provided. Request treated as same-origin or non-CORS.";
            return answer(true, message.into(), "Origin check: Skipped (no Origin header)");
        };
        let said = told(&cors, &ruling, trial);
        v1::ValidateCORSResponse {
            is_allowed: ruling.refusal.is_none(),
            message: said.message,
            checks: std::iter::once(name).chain(said.checks).collect(),
            suggestions: said.advice,
            is_preflight: ruling.is_preflight,
            response_headers: ruling.headers.into_iter().map(|(name, value)| (name.to_owned(), value)).collect(),
            middleware_config: middleware.config.clone(),
            ..v1::ValidateCORSResponse::default()
        }
    }
}
