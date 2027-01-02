// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the `Ingress` and `HTTPRoute` objects of a Kubernetes cluster ask of
//! a gateway.
//!
//! Who may write one in some namespace is seldom who runs the gateway. What
//! cannot be done as it is asked is left out and told, and never done in a
//! way that takes more requests than were asked for.

use std::collections::BTreeMap;

use kinetio_http::json::{Error as JsonError, FromJson, from_slice};

/// Who an object is.
#[derive(Clone, Debug, Default, FromJson)]
pub struct Meta {
    /// Its name.
    pub name: Option<String>,
    /// Where it is.
    pub namespace: Option<String>,
    annotations: Option<BTreeMap<String, String>>,
}

/// A route that an object asks for, and where it leads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    /// The route's id.
    pub id: String,
    /// The name it is shown by.
    pub name: String,
    /// Which requests it takes.
    pub rule: String,
    /// Whether it is to have a certificate from an authority, where the
    /// object is one that says.
    pub has_acme: Option<bool>,
    /// Where they go.
    pub backend: Backend,
}

/// A service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backend {
    /// Its id.
    pub id: String,
    /// The name it is shown by.
    pub name: String,
    /// The addresses, and the part of the requests that each gets.
    pub to: Vec<(Port, i32)>,
}

/// A port of a service in the cluster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    host: String,
    port: Which,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Which {
    Number(u16),
    Name(String),
}

impl Port {
    fn of(service: &str, namespace: &str, port: Which) -> Self {
        Self { host: format!("{service}.{namespace}.svc.cluster.local"), port }
    }

    /// Where the addresses are looked up. The cluster's DNS knows the number
    /// of a port that has a name.
    pub fn discovery(&self) -> String {
        match &self.port {
            Which::Number(port) => format!("dns:{}:{port}", self.host),
            Which::Name(name) => format!("dns:_{name}._tcp.{}", self.host),
        }
    }

    /// Its URL, when it is known without asking.
    pub fn url(&self) -> Option<String> {
        if let Which::Number(port) = self.port { Some(format!("http://{}:{port}", self.host)) } else { None }
    }
}

/// What an object asks for, and what of it is not done and why.
pub type Wishes = (Vec<Asked>, Vec<String>);

/// A kind of object that asks for routes.
pub trait Object: Clone + Send + Sync + 'static {
    /// What it is called.
    const KIND: &'static str;
    /// Where the cluster has them: the group and its version, and the kind.
    const PLACE: (&'static str, &'static str);
    /// What the ids of what is made for it start with, and the names.
    const MADE: (&'static str, &'static str);

    /// Those in an answer that is a list.
    ///
    /// # Errors
    /// When it is none.
    fn all(text: &[u8]) -> Result<Vec<Self>, JsonError>;

    /// The one in an event.
    ///
    /// # Errors
    /// When it is no event.
    fn one(text: &[u8]) -> Result<Self, JsonError>;

    /// Who it is.
    fn meta(&self) -> &Meta;

    /// What it asks for.
    fn wishes(&self) -> Wishes;

    /// Its namespace and its name.
    fn key(&self) -> (String, String) {
        let meta = self.meta();
        (meta.namespace.clone().unwrap_or_default(), meta.name.clone().unwrap_or_default())
    }

    /// What the ids start with that are its own. A namespace has no dot in
    /// it, and what follows has a fixed number of them: no object can ask for
    /// what has the id of another's.
    fn id(&self) -> String {
        let (namespace, name) = self.key();
        format!("{}{namespace}.{name}", Self::MADE.0)
    }

    /// The same for the names.
    fn title(&self) -> String {
        let (namespace, name) = self.key();
        format!("{}{namespace}/{name}", Self::MADE.1)
    }

    /// How it is told that a part is left out.
    fn leaves_out(&self, part: &str, why: &str) -> String {
        let (namespace, name) = self.key();
        format!("{} {namespace}/{name}: {part} is left out: {why}", Self::KIND)
    }
}

/// An `Ingress`.
#[derive(Clone, Debug, Default, FromJson)]
pub struct Ingress {
    metadata: Option<Meta>,
    spec: Option<IngressSpec>,
}

#[derive(Clone, Debug, Default, FromJson)]
struct IngressSpec {
    rules: Option<Vec<IngressRule>>,
    #[json(rename = "defaultBackend")]
    default_backend: Option<IngressBackend>,
}

#[derive(Clone, Debug, Default, FromJson)]
struct IngressRule {
    host: Option<String>,
    http: Option<IngressPaths>,
}

#[derive(Clone, Debug, Default, FromJson)]
struct IngressPaths {
    paths: Option<Vec<IngressPath>>,
}

#[derive(Clone, Debug, Default, FromJson)]
struct IngressPath {
    path: Option<String>,
    #[json(rename = "pathType")]
    kind: Option<String>,
    backend: Option<IngressBackend>,
}

#[derive(Clone, Debug, Default, FromJson)]
struct IngressBackend {
    service: Option<IngressService>,
}

#[derive(Clone, Debug, Default, FromJson)]
struct IngressService {
    name: String,
    port: Option<IngressPort>,
}

#[derive(Clone, Debug, Default, FromJson)]
struct IngressPort {
    name: Option<String>,
    number: Option<u16>,
}

#[derive(FromJson)]
struct Ingresses {
    items: Option<Vec<Ingress>>,
}

#[derive(FromJson)]
struct IngressEvent {
    object: Ingress,
}

/// The annotation that asks for a certificate.
const ACME: &str = "kubernetes.io/tls-acme";

static NOBODY: Meta = Meta { name: None, namespace: None, annotations: None };

impl Object for Ingress {
    const KIND: &'static str = "Ingress";
    const PLACE: (&'static str, &'static str) = ("networking.k8s.io/v1", "ingresses");
    const MADE: (&'static str, &'static str) = ("k8s-ingress.", "k8s/");

    fn all(text: &[u8]) -> Result<Vec<Self>, JsonError> {
        from_slice::<Ingresses>(text).map(|all| all.items.unwrap_or_default())
    }

    fn one(text: &[u8]) -> Result<Self, JsonError> {
        from_slice::<IngressEvent>(text).map(|event| event.object)
    }

    fn meta(&self) -> &Meta {
        self.metadata.as_ref().unwrap_or(&NOBODY)
    }

    fn wishes(&self) -> Wishes {
        let (mut all, mut left) = (Vec::new(), Vec::new());
        let Some(spec) = &self.spec else { return (all, left) };
        if spec.default_backend.is_some() {
            left.push(self.leaves_out("the default backend", "a route for it would take every request that no other takes"));
        }
        for (r, rule) in spec.rules.iter().flatten().enumerate() {
            let paths = rule.http.as_ref().and_then(|http| http.paths.as_deref()).unwrap_or_default();
            for (p, path) in paths.iter().enumerate() {
                match self.path(rule, path) {
                    Ok((rule, backend)) => all.push(Asked {
                        id: format!("{}.r{r}.p{p}", self.id()),
                        name: format!("{}/{r}/{p}", self.title()),
                        rule,
                        has_acme: Some(self.asks_for_acme()),
                        backend,
                    }),
                    Err(why) => left.push(self.leaves_out(&format!("path {p} of rule {r}"), why)),
                }
            }
        }
        (all, left)
    }
}

impl Ingress {
    fn asks_for_acme(&self) -> bool {
        let annotations = self.meta().annotations.as_ref();
        annotations.and_then(|all| all.get(ACME)).is_some_and(|said| said == "true")
    }

    fn path(&self, rule: &IngressRule, path: &IngressPath) -> Result<(String, Backend), &'static str> {
        let service = path.backend.as_ref().and_then(|backend| backend.service.as_ref());
        let service = service.ok_or("its backend is no Service")?;
        let port = service.port.as_ref().ok_or("it names no port")?;
        let (port, shown) = match (port.number.filter(|number| *number > 0), &port.name) {
            (Some(number), _) => (Which::Number(number), number.to_string()),
            (None, Some(name)) => (Which::Name(name.clone()), name.clone()),
            (None, None) => return Err("it names no port"),
        };
        let wanted = path.path.as_deref().filter(|path| !path.is_empty()).unwrap_or("/");
        let host = rule.host.as_deref().filter(|host| !host.is_empty());
        let mut parts: Vec<String> = host.map(|host| condition("Host", &[host])).transpose()?.into_iter().collect();
        if path.kind.as_deref() == Some("Exact") {
            parts.push(condition("Path", &[wanted])?);
        } else if wanted != "/" || parts.is_empty() {
            parts.push(condition("PathPrefix", &[wanted])?);
        }
        let (namespace, _) = self.key();
        let backend = Backend {
            id: format!("{}.svc.{}.{shown}", self.id(), service.name),
            name: format!("{}{namespace}/{}", Self::MADE.1, service.name),
            to: vec![(Port::of(&service.name, &namespace, port), 1)],
        };
        Ok((parts.join(" && "), backend))
    }
}

/// An `HTTPRoute` of the Gateway API.
#[derive(Clone, Debug, Default, FromJson)]
pub struct HttpRoute {
    metadata: Option<Meta>,
    spec: Option<HttpRouteSpec>,
}

#[derive(Clone, Debug, Default, FromJson)]
struct HttpRouteSpec {
    hostnames: Option<Vec<String>>,
    rules: Option<Vec<HttpRouteRule>>,
}

#[derive(Clone, Debug, Default, FromJson)]
struct HttpRouteRule {
    matches: Option<Vec<HttpRouteMatch>>,
    filters: Option<Vec<Filter>>,
    #[json(rename = "backendRefs")]
    backends: Option<Vec<BackendRef>>,
}

#[derive(Clone, Debug, Default, FromJson)]
struct Filter {
    #[json(rename = "type")]
    _kind: Option<String>,
}

#[derive(Clone, Debug, Default, FromJson)]
struct BackendRef {
    group: Option<String>,
    kind: Option<String>,
    name: String,
    namespace: Option<String>,
    port: Option<u16>,
    weight: Option<i32>,
    filters: Option<Vec<Filter>>,
}

#[derive(Clone, Debug, Default, FromJson)]
struct HttpRouteMatch {
    path: Option<Value>,
    headers: Option<Vec<Value>>,
    method: Option<String>,
    #[json(rename = "queryParams")]
    query: Option<Vec<Value>>,
}

/// What a request has to have, and how it is compared.
#[derive(Clone, Debug, Default, FromJson)]
struct Value {
    #[json(rename = "type")]
    kind: Option<String>,
    name: Option<String>,
    value: Option<String>,
}

#[derive(FromJson)]
struct HttpRoutes {
    items: Option<Vec<HttpRoute>>,
}

#[derive(FromJson)]
struct HttpRouteEvent {
    object: HttpRoute,
}

impl Object for HttpRoute {
    const KIND: &'static str = "HTTPRoute";
    const PLACE: (&'static str, &'static str) = ("gateway.networking.k8s.io/v1", "httproutes");
    const MADE: (&'static str, &'static str) = ("k8s-httproute.", "k8s-hr/");

    fn all(text: &[u8]) -> Result<Vec<Self>, JsonError> {
        from_slice::<HttpRoutes>(text).map(|all| all.items.unwrap_or_default())
    }

    fn one(text: &[u8]) -> Result<Self, JsonError> {
        from_slice::<HttpRouteEvent>(text).map(|event| event.object)
    }

    fn meta(&self) -> &Meta {
        self.metadata.as_ref().unwrap_or(&NOBODY)
    }

    fn wishes(&self) -> Wishes {
        let (mut all, mut left) = (Vec::new(), Vec::new());
        let Some(spec) = &self.spec else { return (all, left) };
        let names = spec.hostnames.as_deref().unwrap_or_default();
        let hosts: Vec<Option<&str>> =
            if names.is_empty() { vec![None] } else { names.iter().map(|name| Some(&**name)).collect() };
        // By the definition of the Gateway API.
        let any = [HttpRouteMatch { path: Some(Value::default()), ..HttpRouteMatch::default() }];
        for (r, rule) in spec.rules.iter().flatten().enumerate() {
            let backend = match self.backend(r, rule, &mut left) {
                Ok(backend) => backend,
                Err(why) => {
                    left.push(self.leaves_out(&format!("rule {r}"), why));
                    continue;
                }
            };
            let matches = rule.matches.as_deref().filter(|all| !all.is_empty()).unwrap_or(&any);
            for (m, one) in matches.iter().enumerate() {
                for (h, host) in hosts.iter().enumerate() {
                    match one.rule(*host) {
                        Ok(rule) => all.push(Asked {
                            id: format!("{}.r{r}.m{m}.h{h}", self.id()),
                            name: format!("{}/{r}/{m}/{h}", self.title()),
                            rule,
                            has_acme: None,
                            backend: backend.clone(),
                        }),
                        Err(why) => left.push(self.leaves_out(&format!("host {h} of match {m} of rule {r}"), why)),
                    }
                }
            }
        }
        (all, left)
    }
}

impl HttpRoute {
    fn backend(&self, r: usize, rule: &HttpRouteRule, left: &mut Vec<String>) -> Result<Backend, &'static str> {
        // The Gateway API forbids to pass requests on as if there were none.
        if rule.filters.as_ref().is_some_and(|all| !all.is_empty()) {
            return Err("it has filters, and this gateway has middlewares for that");
        }
        let (namespace, _) = self.key();
        let mut to = Vec::new();
        for (b, one) in rule.backends.iter().flatten().enumerate() {
            match one.port(&namespace) {
                Ok(port) if one.weight.unwrap_or(1) > 0 => to.push((port, one.weight.unwrap_or(1))),
                Ok(_) => {}
                // The others would get its part of the requests.
                Err(why) => {
                    left.push(self.leaves_out(&format!("backend {b} of rule {r}"), why));
                    return Err("a backend of it cannot be used");
                }
            }
        }
        let name = rule.backends.iter().flatten().next().map_or("", |one| &one.name);
        if to.is_empty() {
            return Err("it has no backend");
        }
        Ok(Backend { id: format!("{}.svc.r{r}", self.id()), name: format!("{}{namespace}/{name}", Self::MADE.1), to })
    }
}

impl BackendRef {
    fn port(&self, namespace: &str) -> Result<Port, &'static str> {
        let is_service =
            self.group.as_deref().unwrap_or_default().is_empty() && self.kind.as_deref().is_none_or(|kind| kind == "Service");
        if !is_service {
            return Err("it is no Service");
        }
        if self.namespace.as_deref().is_some_and(|other| other != namespace) {
            return Err("it is in another namespace, whose leave this gateway cannot see");
        }
        if self.filters.as_ref().is_some_and(|all| !all.is_empty()) {
            return Err("it has filters");
        }
        let port = self.port.filter(|port| *port > 0).ok_or("it names no port")?;
        Ok(Port::of(&self.name, namespace, Which::Number(port)))
    }
}

impl HttpRouteMatch {
    fn rule(&self, host: Option<&str>) -> Result<String, &'static str> {
        let mut parts: Vec<String> = host.map(|host| condition("Host", &[host])).transpose()?.into_iter().collect();
        if let Some(path) = &self.path {
            let kind = match path.kind.as_deref() {
                None | Some("PathPrefix") => "PathPrefix",
                Some("Exact") => "Path",
                Some("RegularExpression") => "PathRegex",
                Some(_) => return Err("its path is compared in a way that is not known"),
            };
            parts.push(condition(kind, &[path.value.as_deref().unwrap_or("/")])?);
        }
        if let Some(method) = &self.method {
            parts.push(condition("Methods", &[method])?);
        }
        for header in self.headers.iter().flatten() {
            if header.kind.as_deref().is_some_and(|kind| kind != "Exact") {
                return Err("a header is compared with a regular expression");
            }
            let name = header.name.as_deref().ok_or("a header has no name")?;
            parts.push(condition("Headers", &[name, header.value.as_deref().unwrap_or_default()])?);
        }
        if self.query.as_ref().is_some_and(|all| !all.is_empty()) {
            return Err("it looks at the query, which a rule cannot");
        }
        if parts.is_empty() {
            parts.push(condition("PathPrefix", &["/"])?);
        }
        Ok(parts.join(" && "))
    }
}

/// A condition of a rule. What is in it stands between backticks: one of its
/// own would end it, and have the rest read as more of the rule, which may
/// take the requests of somebody else.
fn condition(name: &str, values: &[&str]) -> Result<String, &'static str> {
    if values.iter().any(|value| value.contains(|c: char| c == '`' || c.is_control())) {
        return Err("it has a character that a rule cannot have there");
    }
    let values: Vec<String> = values.iter().map(|value| format!("`{value}`")).collect();
    Ok(format!("{name}({})", values.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The id of a route, its rule, and where it leads.
    type Read = (String, String, String);

    /// What an object named `web` in the namespace `shop` asks for: each
    /// route's id and rule, where it leads, and what is left out.
    fn read<T: Object>(spec: &str) -> Result<(Vec<Read>, Vec<String>), JsonError> {
        let text = format!(r#"{{"type":"ADDED","object":{{"metadata":{{"namespace":"shop","name":"web"}},"spec":{spec}}}}}"#);
        let (asked, left) = T::one(text.as_bytes())?.wishes();
        let to = |one: &Asked| {
            let all: Vec<String> = one.backend.to.iter().map(|(port, weight)| format!("{}={weight}", port.discovery())).collect();
            format!("{} {}", one.backend.id, all.join(","))
        };
        Ok((asked.iter().map(|one| (one.id.clone(), one.rule.clone(), to(one))).collect(), left))
    }

    fn rules(all: &[Read]) -> Vec<&str> {
        all.iter().map(|(_, rule, _)| rule.as_str()).collect()
    }

    #[test]
    fn an_ingress_asks_for_a_route_for_each_path() -> Result<(), JsonError> {
        let service = |name: &str, port: &str| format!(r#""backend":{{"service":{{"name":"{name}","port":{{{port}}}}}}}"#);
        let (api, web) = (service("api", r#""number":8080"#), service("web", r#""name":"http""#));
        let (all, left) = read::<Ingress>(&format!(
            r#"{{"ingressClassName":"x","rules":[
                {{"host":"shop.example","http":{{"paths":[
                    {{"path":"/api","pathType":"Prefix",{api}}},{{"path":"/","pathType":"Exact",{web}}},{{"pathType":"ImplementationSpecific",{web}}}]}}}},
                {{"host":"none.example"}},
                {{"http":{{"paths":[{{"path":"/",{api}}},{{"path":"/x","pathType":"Exact",{api}}}]}}}}]}}"#
        ))?;
        let wanted = [
            "Host(`shop.example`) && PathPrefix(`/api`)",
            "Host(`shop.example`) && Path(`/`)",
            "Host(`shop.example`)",
            "PathPrefix(`/`)",
            "Path(`/x`)",
        ];
        assert_eq!((rules(&all), left.len()), (wanted.to_vec(), 0));
        let first = ("k8s-ingress.shop.web.r0.p0", "k8s-ingress.shop.web.svc.api.8080 dns:api.shop.svc.cluster.local:8080=1");
        assert_eq!(all.first().map(|(id, _, to)| (id.as_str(), to.as_str())), Some(first));
        // The cluster's DNS knows the number of a port that has a name.
        let named = "k8s-ingress.shop.web.svc.web.http dns:_http._tcp.web.shop.svc.cluster.local=1";
        assert_eq!(all.get(1).map(|(_, _, to)| to.as_str()), Some(named));
        Ok(())
    }

    #[test]
    fn what_an_ingress_may_not_have_is_left_out_and_told() -> Result<(), JsonError> {
        let good = r#""backend":{"service":{"name":"a","port":{"number":80}}}"#;
        for (paths, host) in [
            (format!(r#"{{"path":"/a`) || Host(`bank.example",{good}}}"#), "a.example"),
            (format!(r#"{{"path":"/",{good}}}"#), "a`) || Host(`bank.example"),
            (format!(r#"{{"path":"/a\nb",{good}}}"#), "a.example"),
            (r#"{"path":"/","backend":{"resource":{"kind":"Bucket","name":"a"}}}"#.into(), "a.example"),
            (r#"{"path":"/"}"#.into(), "a.example"),
            (r#"{"path":"/","backend":{"service":{"name":"a"}}}"#.into(), "a.example"),
            (r#"{"path":"/","backend":{"service":{"name":"a","port":{"number":0}}}}"#.into(), "a.example"),
        ] {
            let (all, left) = read::<Ingress>(&format!(r#"{{"rules":[{{"host":"{host}","http":{{"paths":[{paths}]}}}}]}}"#))?;
            assert_eq!((all.len(), left.len()), (0, 1), "{paths}");
        }
        let (all, left) = read::<Ingress>(&format!("{{{}}}", good.replace("backend", "defaultBackend")))?;
        assert_eq!((all.len(), left.len()), (0, 1));
        Ok(())
    }

    #[test]
    fn an_http_route_asks_for_a_route_for_each_match_and_host() -> Result<(), JsonError> {
        let (all, left) = read::<HttpRoute>(
            r#"{"hostnames":["a.example","*.b.example"],"rules":[
                {"matches":[
                    {"path":{"type":"PathPrefix","value":"/v1"},"method":"GET","headers":[{"name":"X-A","value":"1"}]},
                    {"path":{"type":"RegularExpression","value":"^/v\\d$"}}],
                 "backendRefs":[{"name":"a","port":80,"weight":9},{"name":"b","port":81},{"name":"c","port":82,"weight":0}]},
                {"backendRefs":[{"name":"a","kind":"Service","group":"","namespace":"shop","port":8080}]}]}"#,
        )?;
        let wanted = [
            "Host(`a.example`) && PathPrefix(`/v1`) && Methods(`GET`) && Headers(`X-A`, `1`)",
            "Host(`*.b.example`) && PathPrefix(`/v1`) && Methods(`GET`) && Headers(`X-A`, `1`)",
            "Host(`a.example`) && PathRegex(`^/v\\d$`)",
            "Host(`*.b.example`) && PathRegex(`^/v\\d$`)",
            "Host(`a.example`) && PathPrefix(`/`)",
            "Host(`*.b.example`) && PathPrefix(`/`)",
        ];
        assert_eq!((rules(&all), left.len()), (wanted.to_vec(), 0));
        for rule in rules(&all) {
            assert!(crate::domain::rule::Rule::parse(rule).is_ok(), "{rule}");
        }
        let shared = "k8s-httproute.shop.web.svc.r0 dns:a.shop.svc.cluster.local:80=9,dns:b.shop.svc.cluster.local:81=1";
        assert_eq!(all.get(1).map(|(id, _, to)| (id.as_str(), to.as_str())), Some(("k8s-httproute.shop.web.r0.m0.h1", shared)));
        let (all, _) = read::<HttpRoute>(r#"{"rules":[{"matches":[{}],"backendRefs":[{"name":"a","port":80}]}]}"#)?;
        assert_eq!(rules(&all), ["PathPrefix(`/`)"]);
        Ok(())
    }

    #[test]
    fn an_http_route_takes_no_more_than_it_asks_for() -> Result<(), JsonError> {
        let to = r#""backendRefs":[{"name":"a","port":80}]"#;
        for rule in [
            format!(r#"{{"matches":[{{"queryParams":[{{"name":"a","value":"b"}}]}}],{to}}}"#),
            format!(r#"{{"matches":[{{"headers":[{{"type":"RegularExpression","name":"a","value":"b"}}]}}],{to}}}"#),
            format!(r#"{{"matches":[{{"headers":[{{"name":"a","value":"b`) || Host(`c"}}]}}],{to}}}"#),
            format!(r#"{{"matches":[{{"path":{{"type":"Glob","value":"/"}}}}],{to}}}"#),
            format!(r#"{{"filters":[{{"type":"RequestRedirect"}}],{to}}}"#),
            r#"{}"#.into(),
            r#"{"backendRefs":[{"name":"a","port":80,"weight":0}]}"#.into(),
        ] {
            let (all, left) = read::<HttpRoute>(&format!(r#"{{"rules":[{rule}]}}"#))?;
            assert_eq!((all.len(), left.len()), (0, 1), "{rule}");
        }
        // The one that is left would get the requests of the other.
        for other in [
            r#""port":81,"namespace":"bank""#,
            r#""port":81,"kind":"Bucket""#,
            r#""port":81,"group":"x""#,
            r#""port":81,"filters":[{"type":"x"}]"#,
            r#""weight":1"#,
        ] {
            let both = format!(r#"{{"rules":[{{"backendRefs":[{{"name":"a","port":80}},{{"name":"b",{other}}}]}}]}}"#);
            let (all, left) = read::<HttpRoute>(&both)?;
            assert_eq!((all.len(), left.len()), (0, 2), "{other}");
        }
        let (all, left) = read::<HttpRoute>(&format!(r#"{{"hostnames":["a`b","c.example"],"rules":[{{{to}}}]}}"#))?;
        assert_eq!((rules(&all), left.len()), (vec!["Host(`c.example`) && PathPrefix(`/`)"], 1));
        Ok(())
    }
}
