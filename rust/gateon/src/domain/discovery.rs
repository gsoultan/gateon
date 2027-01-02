// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Backends that somebody else keeps a list of: where a service says that
//! they are looked up, and what the answers say.

use std::collections::HashSet;
use std::net::IpAddr;

use beerus::Result;
use data_encoding::BASE64;
use kinetio_http::json::{Number, Value, from_slice, to_vec};

use super::fail::invalid;
use super::target::{Scheme, Target, split};

/// The most backends a service has. Those after them are left out.
pub const MOST: usize = 1024;
const KNOWN: &str = "dns, consul, etcd, mdns, eureka or zk";

/// Where backends are looked up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    /// The `SRV` records of a name such as `_http._tcp.app.example`.
    Records(String),
    /// Those of `_http._tcp` at a name or, when it has none, its addresses.
    Name(String),
    /// The addresses of a name, each at this port.
    Hosts(String, u16),
    /// A name that hosts on the same network answer for themselves.
    Local(String, Option<u16>),
    /// A service that Consul knows, and its instances that are well.
    Consul(String),
    /// What etcd has under keys that start so.
    Etcd {
        /// Its URL.
        at: String,
        /// How they start.
        prefix: String,
    },
    /// The URL of an application in Eureka.
    Eureka(String),
    /// What the children of a node in `ZooKeeper` hold.
    Zookeeper {
        /// Its servers; any of them will do.
        servers: Vec<(String, u16)>,
        /// The node.
        path: String,
    },
}

/// Whether it can be part of a URL or a name as it is.
fn is_plain(name: &str) -> bool {
    (1..=253).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn host_name(text: &str) -> Option<String> {
    let name = text.trim_end_matches('.');
    (is_plain(name) && name.split('.').all(|label| (1..=63).contains(&label.len()))).then(|| name.to_ascii_lowercase())
}

/// `host` or `host:port`.
fn host(text: &str) -> Option<(String, Option<u16>)> {
    match text.rsplit_once(':') {
        Some((name, port)) => Some((host_name(name)?, Some(port.parse().ok().filter(|port| *port > 0)?))),
        None => Some((host_name(text)?, None)),
    }
}

fn zookeeper(text: &str) -> Option<Place> {
    let (servers, path) = text.split_once('/').unwrap_or((text, ""));
    let server = |at: &str| split(at.trim()).map(|(host, port)| (host.to_owned(), port.unwrap_or(2181)));
    let servers = servers.split(',').map(server).collect::<Option<Vec<_>>>()?;
    let path = path.trim_end_matches('/');
    let is_path = path.len() <= 1024 && !path.contains("//") && !path.contains(char::is_control);
    is_path.then(|| Place::Zookeeper { servers, path: format!("/{path}") })
}

fn etcd(text: &str) -> Option<Place> {
    let (at, prefix) = match text.split_once("://") {
        Some((scheme, rest)) => {
            let at = rest.find('/')?;
            let (server, prefix) = rest.split_at_checked(at)?;
            (format!("{scheme}://{server}"), prefix)
        }
        None => ("http://localhost:2379".to_owned(), text),
    };
    (!prefix.is_empty() && is_url(&at)).then(|| Place::Etcd { at, prefix: prefix.to_owned() })
}

fn is_url(text: &str) -> bool {
    matches!(Target::parse(text, Scheme::Http), Ok(Target { scheme: Scheme::Http | Scheme::Https, .. }))
}

fn eureka(text: &str) -> Option<Place> {
    let is_app = is_plain(text);
    let url = if is_app { format!("http://localhost:8761/eureka/v2/apps/{text}") } else { text.to_owned() };
    (is_app || (text.contains("://") && is_url(text))).then_some(Place::Eureka(url))
}

impl Place {
    /// Reads `kind:name`.
    ///
    /// # Errors
    /// What is wrong with it.
    pub fn parse(text: &str) -> Result<Self> {
        let refused = |why: &str| invalid(format!("discovery URL {text:?} {why}"));
        let unknown = || refused(&format!("is not kind:name, with a kind of {KNOWN}"));
        let (kind, name) = text.trim().split_once(':').ok_or_else(unknown)?;
        // Some write it as they write any other URL.
        let name = name.strip_prefix("//").unwrap_or(name).trim();
        let (read, example) = match kind {
            "dns" if name.starts_with('_') => (host_name(name).map(Self::Records), "dns:_http._tcp.app.example"),
            "dns" => {
                let at = |(name, port)| match port {
                    Some(port) => Self::Hosts(name, port),
                    None => Self::Name(name),
                };
                (host(name).map(at), "dns:app.example or dns:app.example:8080")
            }
            "mdns" => (host(name).map(|(name, port)| Self::Local(name, port)), "mdns:app.local:8080"),
            "consul" => (is_plain(name).then(|| Self::Consul(name.to_owned())), "consul:app"),
            "etcd" => (etcd(name), "etcd:/services/app or etcd:http://etcd.example:2379/services/app"),
            "eureka" => (eureka(name), "eureka:APP or eureka:http://eureka.example:8761/eureka/v2/apps/APP"),
            "zk" => (zookeeper(name), "zk:zk1.example:2181,zk2.example:2181/services/app"),
            _ => return Err(unknown()),
        };
        read.ok_or_else(|| refused(&format!("cannot be read; an example of one is {example}")))
    }

    /// Who is asked, where the operator says who that is.
    pub fn servers(&self) -> Vec<Target> {
        let tcp = |(host, port): &(String, u16)| Target {
            scheme: Scheme::Tcp,
            host: host.to_ascii_lowercase(),
            port: *port,
            base: String::new(),
        };
        match self {
            Self::Etcd { at: url, .. } | Self::Eureka(url) => Target::parse(url, Scheme::Http).into_iter().collect(),
            Self::Zookeeper { servers, .. } => servers.iter().map(tcp).collect(),
            _ => Vec::new(),
        }
    }
}

/// A backend that was found.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Found {
    /// Its address, with a scheme only when that is known.
    pub url: String,
    /// Its weight; zero when it is there for when all others are out.
    pub weight: i32,
}

impl Found {
    fn new(url: String) -> Self {
        Self { url, weight: 1 }
    }

    /// What is at a host, and a port when there is one.
    pub fn at(host: &str, port: Option<u16>) -> Self {
        let host = if host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) { format!("[{host}]") } else { host.to_owned() };
        Self::new(port.map_or(host.clone(), |port| format!("{host}:{port}")))
    }
}

/// Each backend once and no more than there may be, always in the same
/// order: who keeps the list may say it in another one each time.
pub fn settled(mut found: Vec<Found>) -> Vec<Found> {
    found.sort_unstable();
    once(found)
}

fn once(mut found: Vec<Found>) -> Vec<Found> {
    let mut seen = HashSet::new();
    found.retain(|one| seen.insert(one.url.clone()));
    found.truncate(MOST);
    found
}

/// What `SRV` records say, each as `priority weight port host`.
///
/// Whoever has the lowest priority gets all of the requests, as RFC 2782 has
/// it. The others stand by, the next lowest first.
pub fn records(all: &[String]) -> Vec<Found> {
    let read = |text: &String| {
        let mut words = text.split(' ');
        let mut number = || words.next()?.parse::<u16>().ok();
        let (priority, weight, port) = (number()?, number()?, number()?);
        // A dot says that there is no such service here.
        let host = words.next().filter(|host| !host.is_empty())?;
        Some((priority, host.to_owned(), port, weight))
    };
    let mut all: Vec<_> = all.iter().filter_map(read).collect();
    all.sort_unstable();
    let first = all.first().map(|(priority, ..)| *priority);
    let found = all.into_iter().map(|(priority, host, port, weight)| Found {
        // One that weighs nothing beside others is still to be used.
        weight: if Some(priority) == first { i32::from(weight.max(1)) } else { 0 },
        ..Found::at(&host, Some(port))
    });
    once(found.collect())
}

fn read(body: &[u8], who: &str) -> Result<Value> {
    from_slice(body).map_err(|_| invalid(format!("{who} did not answer in JSON")))
}

fn text<'a>(of: &'a Value, name: &str) -> &'a str {
    of.get(name).and_then(Value::as_str).unwrap_or_default()
}

fn port(of: Option<&Value>) -> Option<u16> {
    of.and_then(Value::as_number).and_then(Number::as_u64).and_then(|port| u16::try_from(port).ok()).filter(|port| *port > 0)
}

/// The instances in Consul's answer.
///
/// # Errors
/// When it is not one.
pub fn consul(body: &[u8]) -> Result<Vec<Found>> {
    let all = read(body, "Consul")?;
    let all = all.as_array().ok_or_else(|| invalid("Consul did not answer with a list"))?;
    let one = |entry: &Value| {
        let service = entry.get("Service")?;
        // An instance without an address of its own has its node's.
        let own = Some(text(service, "Address")).filter(|at| !at.is_empty());
        let at = own.or_else(|| entry.get("Node").map(|node| text(node, "Address"))).filter(|at| !at.is_empty())?;
        Some(Found::at(at, port(service.get("Port"))))
    };
    Ok(settled(all.iter().filter_map(one).collect()))
}

/// The instances in Eureka's answer that are up.
///
/// # Errors
/// When it is not one.
pub fn eureka_instances(body: &[u8]) -> Result<Vec<Found>> {
    let all = read(body, "Eureka")?;
    let all = all.get("application").and_then(|app| app.get("instance"));
    let all = all.ok_or_else(|| invalid("Eureka did not answer with an application"))?;
    // It writes a list of one as the one.
    let all = all.as_array().unwrap_or(std::slice::from_ref(all));
    let one = |instance: &Value| {
        let at = Some(text(instance, "ipAddr")).filter(|at| !at.is_empty() && text(instance, "status") == "UP")?;
        // It names both ports, and says which of them are in use.
        let open = |name: &str| instance.get(name).filter(|p| text(p, "@enabled") != "false").and_then(|p| port(p.get("$")));
        let (scheme, port) = open("port").map(|p| ("http", p)).or_else(|| open("securePort").map(|p| ("https", p)))?;
        Some(Found::new(format!("{scheme}://{}", Found::at(at, Some(port)).url)))
    };
    Ok(settled(all.iter().filter_map(one).collect()))
}

/// What a backend wrote of itself: its URL, or an object with that and its
/// weight.
pub fn registered(value: &[u8]) -> Option<Found> {
    let value = std::str::from_utf8(value).ok()?.trim();
    if !value.starts_with('{') {
        return (!value.is_empty()).then(|| Found::new(value.to_owned()));
    }
    let value: Value = from_slice(value.as_bytes()).ok()?;
    let weight =
        value.get("weight").and_then(Value::as_number).and_then(Number::as_u64).and_then(|w| i32::try_from(w).ok()).unwrap_or(1);
    Some(Found { url: text(&value, "url").to_owned(), weight }).filter(|found| !found.url.is_empty())
}

/// What etcd is asked for the keys that start with `prefix`.
pub fn etcd_question(prefix: &str) -> Vec<u8> {
    // Up to the first key that starts otherwise.
    let mut end = prefix.as_bytes().to_vec();
    if let Some(last) = end.last_mut() {
        // No text has a byte of 255.
        *last = last.saturating_add(1);
    }
    let field = |name: &str, value: &[u8]| (name.to_owned(), Value::String(BASE64.encode(value)));
    to_vec(&Value::Object([field("key", prefix.as_bytes()), field("range_end", &end)].into_iter().collect()))
}

/// The backends in etcd's answer.
///
/// # Errors
/// When it is not one.
pub fn etcd_values(body: &[u8]) -> Result<Vec<Found>> {
    let all = read(body, "etcd")?;
    let value = |one: &Value| registered(&BASE64.decode(text(one, "value").as_bytes()).ok()?);
    Ok(settled(all.get("kvs").and_then(Value::as_array).unwrap_or_default().iter().filter_map(value).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(found: &[Found]) -> Vec<(&str, i32)> {
        found.iter().map(|one| (one.url.as_str(), one.weight)).collect()
    }

    #[test]
    fn a_place_is_read_or_refused_with_an_example() {
        let servers = || vec![("a".to_owned(), 2181), ("::1".to_owned(), 9)];
        for (text, place) in [
            ("dns:App.example.", Place::Name("app.example".into())),
            ("dns://app", Place::Name("app".into())),
            ("dns:app.example:8080", Place::Hosts("app.example".into(), 8080)),
            ("dns:_grpc._tcp.app", Place::Records("_grpc._tcp.app".into())),
            ("mdns:app.local", Place::Local("app.local".into(), None)),
            ("consul:auth-svc", Place::Consul("auth-svc".into())),
            ("etcd:/app", Place::Etcd { at: "http://localhost:2379".into(), prefix: "/app".into() }),
            ("etcd:https://e:1/app/", Place::Etcd { at: "https://e:1".into(), prefix: "/app/".into() }),
            ("eureka:APP", Place::Eureka("http://localhost:8761/eureka/v2/apps/APP".into())),
            ("eureka:https://e/apps/APP", Place::Eureka("https://e/apps/APP".into())),
            ("zk:a,[::1]:9/app/", Place::Zookeeper { servers: servers(), path: "/app".into() }),
            ("zk:a,[::1]:9", Place::Zookeeper { servers: servers(), path: "/".into() }),
        ] {
            assert_eq!(Place::parse(text).map_err(|e| e.message), Ok(place), "{text}");
        }
        for text in [
            "app",
            "ftp:app",
            "dns:",
            "dns:a..b",
            "dns:a b",
            "dns:app:0",
            "dns:app:x",
            "consul:a/../b",
            "consul:a?token=x",
            "etcd:",
            "etcd:http://e:1",
            "etcd:ftp://e/x",
            "eureka:file:///etc/passwd",
            "eureka:a/b",
            "zk:/app",
            "zk:a//b//c",
        ] {
            assert!(Place::parse(text).is_err_and(|e| e.message.contains("discovery URL")), "{text}");
        }
    }

    #[test]
    fn the_lowest_priority_serves_and_the_others_stand_by() {
        let all = ["20 7 80 c.example", "10 0 80 b.example", "10 5 81 a.example", "30 1 80 d.example", "0 0 0 ", "strange"];
        let found = records(&all.map(str::to_owned));
        assert_eq!(pairs(&found), [("a.example:81", 5), ("b.example:80", 1), ("c.example:80", 0), ("d.example:80", 0)]);
    }

    #[test]
    fn consul_says_where_its_instances_are() -> Result<()> {
        let body = r#"[{"Node":{"Address":"10.0.0.9"},"Service":{"Address":"","Port":8080}},
            {"Node":{"Address":"10.0.0.9"},"Service":{"Address":"2001:db8::1","Port":80}},
            {"Node":{"Address":"10.0.0.9"},"Service":{"Address":"10.0.0.9","Port":8080}},{"Service":{"Port":1}}]"#;
        assert_eq!(pairs(&consul(body.as_bytes())?), [("10.0.0.9:8080", 1), ("[2001:db8::1]:80", 1)]);
        assert!(consul(b"{}").is_err() && consul(b"<html>").is_err());
        Ok(())
    }

    #[test]
    fn eureka_says_which_instances_are_up_and_which_port_is_in_use() -> Result<()> {
        let instance = |ip: &str, status: &str, is_open: bool| {
            format!(
                r#"{{"ipAddr":"{ip}","status":"{status}","port":{{"$":80,"@enabled":"{is_open}"}},"securePort":{{"$":443,"@enabled":"true"}}}}"#
            )
        };
        let app = |instances: &str| format!(r#"{{"application":{{"name":"APP","instance":{instances}}}}}"#);
        let (one, two, out) =
            (instance("10.0.0.1", "UP", true), instance("10.0.0.2", "UP", false), instance("10.0.0.3", "DOWN", true));
        let all = eureka_instances(app(&format!("[{two},{out},{one}]")).as_bytes())?;
        assert_eq!(pairs(&all), [("http://10.0.0.1:80", 1), ("https://10.0.0.2:443", 1)]);
        assert_eq!(pairs(&eureka_instances(app(&one).as_bytes())?), [("http://10.0.0.1:80", 1)]);
        assert!(eureka_instances(b"{}").is_err());
        Ok(())
    }

    #[test]
    fn etcd_is_asked_for_a_range_and_has_urls_or_objects() -> Result<()> {
        assert_eq!(etcd_question("/app/"), br#"{"key":"L2FwcC8=","range_end":"L2FwcDA="}"#);
        let value = |text: &str| format!(r#"{{"key":"eA==","value":"{}"}}"#, BASE64.encode(text.as_bytes()));
        let all = [" http://b:1\n", r#"{"url":"a:1","weight":3}"#, "", r#"{"weight":3}"#, "{"].map(value).join(",");
        let found = etcd_values(format!(r#"{{"count":"5","kvs":[{all}]}}"#).as_bytes())?;
        assert_eq!(pairs(&found), [("a:1", 3), ("http://b:1", 1)]);
        assert!(etcd_values(br#"{"header":{}}"#)?.is_empty(), "no such keys");
        Ok(())
    }

    #[test]
    fn a_list_is_the_same_in_any_order_and_has_an_end() {
        let many = || (0..2 * MOST).map(|n| Found::new(format!("h{n}:1")));
        let (one, other) = (settled(many().collect()), settled(many().rev().chain(many()).collect()));
        assert!(one == other && one.len() == MOST);
    }
}
