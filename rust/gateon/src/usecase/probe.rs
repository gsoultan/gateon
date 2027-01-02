// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Looking at a server that somebody names, from where the gateway is.
//!
//! Who asks can reach less than the gateway can, so where it may connect to
//! is decided here, for the address it connects to and not for the name.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use beerus::{Code, Error, Result};
use gateon_proto::v1::{DiscoverTechResponse, TechRecommendation, TlsClientConfig};
use kinetio_http::Method;
use kinetio_http::codec::h1::Url;
use kinetio_http::protobuf::Message;
use kinetio_http::tls::ClientConfig;

use super::control::Control;
use super::{backend_tls, files::Files};
use crate::config::Management;
use crate::data::line::{Line, Reply, ask};
use crate::domain::fail::invalid;
use crate::domain::target::{Reach, Scheme, Target};

/// How long a server has to answer.
const PATIENCE: Duration = Duration::from_secs(5);
/// How much of a page is looked at.
const MOST: usize = 64 * 1024;
const MOST_REDIRECTS: usize = 3;
/// gRPC's own services, which say nothing of the server.
const PLUMBING: [&str; 3] =
    ["grpc.reflection.v1alpha.ServerReflection", "grpc.reflection.v1.ServerReflection", "grpc.health.v1.Health"];

/// The part of `grpc.reflection.v1` that lists services.
#[derive(Message, Default)]
pub(super) struct Ask {
    #[proto(7)]
    pub list: String,
}

#[derive(Message, Default)]
pub(super) struct Told {
    #[proto(6)]
    pub listed: Option<Listed>,
}

#[derive(Message, Default)]
pub(super) struct Listed {
    #[proto(1)]
    pub service: Vec<Named>,
}

#[derive(Message, Default)]
pub(super) struct Named {
    #[proto(1)]
    pub name: String,
}

async fn in_time<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    let late = |_| Error::new(Code::UNAVAILABLE, format!("the server did not answer within {} seconds", PATIENCE.as_secs()));
    kinetio::time::timeout(PATIENCE, work).await.map_err(late)?
}

/// Whether anybody on the Internet could connect there as well.
fn is_everyones(at: SocketAddr) -> Result<()> {
    match Reach::of(at.ip()) {
        Reach::Public => Ok(()),
        _ => Err(invalid(format!("{} is not an address on the Internet; this looks only at those", at.ip()))),
    }
}

/// The name a server's certificate has to be for.
fn name_of<'a>(tls: Option<&'a TlsClientConfig>, host: &'a str) -> &'a str {
    tls.filter(|tls| tls.enabled && !tls.server_name.is_empty()).map_or(host, |tls| &tls.server_name)
}

/// The URL a redirect leads to, while it stays on one host: the service's
/// certificate is for no other.
fn redirect(from: &Url<'_>, answer: &Reply) -> Option<String> {
    if !matches!(answer.status, 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let to = answer.header("location");
    let scheme = if from.secure { "https" } else { "http" };
    let to = if to.starts_with("//") {
        format!("{scheme}:{to}")
    } else if to.starts_with('/') {
        format!("{scheme}://{}{to}", from.authority())
    } else {
        to.to_owned()
    };
    Url::parse(&to).is_some_and(|url| url.host.eq_ignore_ascii_case(from.host)).then_some(to)
}

impl Control {
    fn own_port(&self) -> Result<u16> {
        Ok(Management::of(self.env(), self.config().management.as_ref())?.addr.port())
    }

    /// Whether a service may be looked at there: on this network it may, and
    /// on this host when its operator said so.
    fn is_service(&self, at: SocketAddr) -> Result<()> {
        let refused = |why: &str| Err(invalid(format!("{} {why}", at.ip())));
        match Reach::of(at.ip()) {
            Reach::Public | Reach::Private => Ok(()),
            Reach::Nowhere => refused("is a metadata service, or no address of a service at all"),
            Reach::Loopback if !self.env().loopback_probes => {
                refused("is this host; set GATEON_ALLOW_LOOPBACK_PROBE=1 if the backend really is on it")
            }
            Reach::Loopback if at.port() == self.own_port()? => refused("is this gateway's own management listener"),
            Reach::Loopback => Ok(()),
        }
    }

    async fn backend_tls(self: &Arc<Self>, tls: Option<TlsClientConfig>, protocol: &'static [u8]) -> Result<ClientConfig> {
        self.run(move |c| backend_tls::client(tls.as_ref(), &Files::of(c.env()), protocol)).await
    }

    /// Asks a server on the Internet as anybody could.
    ///
    /// # Errors
    /// [`Code::INVALID_ARGUMENT`](beerus::Code) for what is not looked at,
    /// or why there was no answer.
    pub async fn test_target(self: &Arc<Self>, url: &str, method: &str) -> Result<Reply> {
        let url = Url::parse(url).ok_or_else(|| invalid("the target is a URL that starts with http:// or https://"))?;
        let method = if method.is_empty() { "GET" } else { method };
        let known = Method::from_bytes(method.to_ascii_uppercase().as_bytes());
        // The others are for proxies, or send the request back.
        let is_usual = |m: &Method| {
            matches!(
                m,
                Method::Get | Method::Head | Method::Post | Method::Put | Method::Patch | Method::Delete | Method::Options
            )
        };
        let method =
            known.filter(is_usual).ok_or_else(|| invalid("the method is GET, HEAD, POST, PUT, PATCH, DELETE or OPTIONS"))?;
        let tls = self.backend_tls(None, b"http/1.1").await?;
        in_time(ask(method, &url, &tls, url.host, &is_everyones, 0)).await
    }

    async fn page(&self, url: &str, tls: &ClientConfig, name: &str) -> Result<Reply> {
        let mut url = url.to_owned();
        for left in (0..=MOST_REDIRECTS).rev() {
            let to = Url::parse(&url).ok_or_else(|| invalid("a service's URL starts with http:// or https://"))?;
            let answer = ask(Method::Get, &to, tls, name, &|at| self.is_service(at), MOST).await?;
            match redirect(&to, &answer) {
                Some(next) if left > 0 => url = next,
                _ => return Ok(answer),
            }
        }
        Err(Error::new(Code::UNAVAILABLE, "the server redirects in a circle"))
    }

    /// Looks at what a service is, to say how it is put behind a route.
    ///
    /// # Errors
    /// As [`Control::test_target`].
    pub async fn discover_tech(self: &Arc<Self>, url: &str, tls: Option<TlsClientConfig>) -> Result<DiscoverTechResponse> {
        if url.trim().is_empty() {
            return Err(invalid("url is required"));
        }
        let url = url.trim();
        let url = if url.contains("://") { url.to_owned() } else { format!("http://{url}") };
        let host = Url::parse(&url).map(|url| url.host.to_owned());
        let host = host.ok_or_else(|| invalid("a service's URL starts with http:// or https://"))?;
        let client = self.backend_tls(tls.clone(), b"http/1.1").await?;
        let name = name_of(tls.as_ref(), &host);
        in_time(async {
            let answer = self.page(&url, &client, name).await?;
            let mut is_synology = has_any(&answer, &["SYNO.SDS", "Synology"]);
            if !is_synology && answer.header("set-cookie").starts_with("id=") {
                let desktop = format!("{}/webman/index.cgi", url.trim_end_matches('/'));
                // One that answers any path with a page is not one of them.
                is_synology = self.page(&desktop, &client, name).await.is_ok_and(|a| has_any(&a, &["SYNO.", "Synology"]));
            }
            Ok(describe(&url, &answer, is_synology))
        })
        .await
    }

    /// Asks a gRPC server which services it has.
    ///
    /// # Errors
    /// As [`Control::test_target`]; also for a server without reflection.
    pub async fn discover_grpc(self: &Arc<Self>, url: &str, tls: Option<TlsClientConfig>) -> Result<Vec<String>> {
        let at = Target::parse(url, Scheme::H2c)?;
        at.check(self.own_port()?, false)?;
        let is_secure = !matches!(at.scheme, Scheme::Http | Scheme::H2c);
        let client = self.backend_tls(tls.clone(), b"h2").await?;
        let host = if at.host.contains(':') { format!("[{}]", at.host) } else { at.host.clone() };
        let (authority, ask) = (format!("{host}:{}", at.port), Ask { list: "*".into() }.encode_to_vec());
        let secured = is_secure.then(|| (&client, name_of(tls.as_ref(), &at.host)));
        in_time(async {
            let mut told = Err(0);
            // The older name is what servers of before 2023 have.
            for version in ["v1", "v1alpha"] {
                let mut line = Line::open(&at.host, at.port, secured, &|at| self.is_service(at)).await?;
                let path = format!("/grpc.reflection.{version}.ServerReflection/ServerReflectionInfo");
                told = line.call(&authority, &path, &ask).await?;
                if told.is_ok() {
                    break;
                }
            }
            services(told)
        })
        .await
    }
}

fn services(told: std::result::Result<Vec<u8>, u32>) -> Result<Vec<String>> {
    let told = told.map_err(|status| {
        let why = match status {
            12 => "the server has no reflection, so it does not say which services it has".to_owned(),
            7 | 16 => "the server tells its services only to whom it knows".to_owned(),
            status => format!("the server answered with gRPC status {status}"),
        };
        Error::new(Code::UNAVAILABLE, why)
    })?;
    let listed = Told::decode(&told).ok().and_then(|told| told.listed);
    let listed = listed.ok_or_else(|| Error::new(Code::UNAVAILABLE, "the server did not list its services"))?;
    Ok(listed.service.into_iter().map(|s| s.name).filter(|name| !PLUMBING.contains(&name.as_str())).collect())
}

fn has_any(answer: &Reply, marks: &[&str]) -> bool {
    let has = |mark: &&str| answer.body.windows(mark.len()).any(|part| part == mark.as_bytes());
    marks.iter().any(has)
}

/// What a service is called, and what to do for it.
fn known(url: &str, answer: &Reply, is_synology: bool) -> (&'static str, Vec<TechRecommendation>) {
    let advice = |title: &str, description: &str, action: &str| TechRecommendation {
        title: title.into(),
        description: description.into(),
        suggested_action: action.into(),
    };
    let powered_by = answer.header("x-powered-by");
    let is_go = powered_by.split(|c: char| !c.is_ascii_alphanumeric()).any(|word| word == "Go");
    let is_pgadmin = has_any(answer, &["pgAdmin"]) || url.contains("pgadmin") || !answer.header("x-pgadmin-version").is_empty();
    if is_pgadmin {
        let path = "pgAdmin 4 has to be told the path it is under when a proxy serves it below one.";
        let sql = "pgAdmin 4 sends the SQL its users write, which looks like an injection.";
        (
            "pgadmin4",
            vec![
                advice(
                    "The path of pgAdmin 4",
                    path,
                    "Add a headers middleware with X-Script-Name (the route's path) and X-Scheme: https.",
                ),
                advice(
                    "The firewall",
                    sql,
                    "Start the route's WAF in audit_only, and add exceptions for the rules its own requests match.",
                ),
            ],
        )
    } else if is_synology {
        let live = "Synology DSM updates its pages over WebSockets.";
        let login = "DSM's sign-in page is open to whoever reaches the route.";
        (
            "synology_dsm",
            vec![
                advice("WebSockets", live, "Nothing to do: an HTTP route carries WebSockets."),
                advice("Who reaches it", login, "Add an ipfilter middleware, or ask for a sign-in before it."),
            ],
        )
    } else if answer.header("content-type").starts_with("application/grpc")
        || answer.header("trailer").eq_ignore_ascii_case("grpc-status")
    {
        let http2 = "gRPC needs HTTP/2 all the way.";
        ("grpc", vec![advice("HTTP/2", http2, "Set the service's backend type to grpc, and its target to h2c:// or h2://.")])
    } else if is_go || has_any(answer, &["Go Programming Language"]) {
        let debug = "Go services often have /debug/pprof or /metrics open.";
        (
            "golang",
            vec![advice("Diagnostics", debug, "Put an auth middleware before those paths, or leave them out of the route.")],
        )
    } else {
        ("generic_http", Vec::new())
    }
}

fn describe(url: &str, answer: &Reply, is_synology: bool) -> DiscoverTechResponse {
    let (tech, recommendations) = known(url, answer, is_synology);
    let status = answer.status.to_string();
    let info = [("status", status.as_str()), ("server", answer.header("server")), ("powered_by", answer.header("x-powered-by"))];
    let detected_info: HashMap<_, _> = info.into_iter().map(|(name, value)| (name.to_owned(), value.to_owned())).collect();
    DiscoverTechResponse { tech: tech.into(), recommendations, detected_info: detected_info.into_iter().collect() }
}
