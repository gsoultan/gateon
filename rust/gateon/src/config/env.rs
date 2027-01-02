// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The environment the gateway is started in.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use beerus::Result;

use super::events::EventEnv;
use super::given;
use super::spans::SpanEnv;
use super::threats::ThreatEnv;
use super::updates::UpdatesEnv;
use crate::domain::fail::invalid;
use crate::domain::forward::Internal;
use crate::domain::network::Network;
use crate::domain::policy::duration;
use crate::domain::syslog::Receiver;
use crate::domain::target::{Scheme, Target};

/// Everything the gateway reads from its environment, read once.
#[derive(Clone, Debug)]
pub struct Env {
    /// Where the gateway keeps what it writes.
    pub data_dir: PathBuf,
    /// What it says for the start alone.
    pub start: StartEnv,
    /// What is configured in files.
    pub files: Files,
    /// The management port when `global.json` names none.
    pub port: Option<u16>,
    /// What the environment says of the management listener.
    pub management: ManagementEnv,
    /// The proxies that are believed about who the client is.
    pub trusted_proxies: Vec<Network>,
    /// What the nodes know together is there.
    pub redis: RedisEnv,
    /// The traces of requests.
    pub traces: TraceEnv,
    /// The findings that are kept.
    pub threats: ThreatEnv,
    /// Who is never turned away, whatever a block says.
    pub never_blocked: Vec<Network>,
    /// Whether a backend may have a link-local address. All but the clouds'
    /// metadata services, which none may.
    pub link_local_targets: bool,
    /// Whether a service on this host may be looked at.
    pub loopback_probes: bool,
    /// Image repositories ClamAV may be run from, beside its own.
    pub clamav_images: Vec<String>,
    /// The references to secrets a middleware may use.
    pub secret_references: Vec<String>,
    /// Where the host's programs are.
    pub path: OsString,
    /// Whether `ENV` says that this is production.
    pub is_production: bool,
    /// How long and how much traffic may hold.
    pub traffic: TrafficEnv,
    /// What it says of the firewall.
    pub waf: WafEnv,
    /// How long publishing an app may take before it is given up.
    pub publish_patience: Duration,
    /// Where services are looked up.
    pub registries: Registries,
    /// What it says of newer releases.
    pub updates: UpdatesEnv,
    /// Who gets a copy of the audit trail.
    pub copies: CopyEnv,
    /// Who is told of security events.
    pub events: EventEnv,
    /// Whether Cloudflare's headers are believed, whatever the settings say.
    pub trust_cloudflare: bool,
    /// The first-run setup token, instead of a random one.
    pub setup_token: Option<String>,
    /// The tier that is in force whatever the settings say.
    pub profile: Option<String>,
    /// Encrypts the secrets in `global.json`.
    pub encryption_key: Option<String>,
    /// Sign-in requests one client may send in a minute.
    pub sign_ins_per_minute: u32,
    /// How long this gateway believes that an account is as it was last read,
    /// where another one may have changed it.
    pub believed: Duration,
    /// Passwords checked at once.
    pub password_checks: usize,
    /// Cores the management plane runs on.
    pub workers: usize,
}

/// The configuration files. A new database takes its first objects from all
/// but the first.
#[derive(Clone, Debug)]
pub struct Files {
    /// The settings, which stay in their file.
    pub global: PathBuf,
    /// Routes.
    pub routes: PathBuf,
    /// Services.
    pub services: PathBuf,
    /// Entrypoints.
    pub entrypoints: PathBuf,
    /// Middlewares.
    pub middlewares: PathBuf,
    /// TLS options.
    pub tls_options: PathBuf,
}

impl Files {
    /// Finds each by its environment variable and its usual name.
    pub fn find(file: impl Fn(&str, &str) -> PathBuf) -> Self {
        Self {
            global: file("GLOBAL_CONFIG_FILE", "global.json"),
            routes: file("ROUTES_FILE", "routes.json"),
            services: file("SERVICES_FILE", "services.json"),
            entrypoints: file("ENTRYPOINTS_FILE", "entrypoints.json"),
            middlewares: file("MIDDLEWARES_FILE", "middlewares.json"),
            tls_options: file("TLS_OPTIONS_FILE", "tls_options.json"),
        }
    }
}

/// Of how many requests one is written down.
const LINES_ONE_IN: &str = "GATEON_ACCESS_LOG_SAMPLE_RATE";

/// How long a client may take to agree on TLS.
const HANDSHAKE: &str = "GATEON_ENTRYPOINT_HANDSHAKE_TIMEOUT";

/// How many requests one backend works on at once.
const AT_BACKENDS: &str = "GATEON_BACKEND_MAX_INFLIGHT";
/// How long a request waits for its turn at one.
const BACKEND_PATIENCE: &str = "GATEON_BACKEND_QUEUE_TIMEOUT";

/// The environment's limits on the traffic.
#[derive(Clone, Copy, Debug)]
pub struct TrafficEnv {
    /// How long an answer that goes on may, unless it may for ever.
    pub longest_stream: Option<Duration>,
    /// How long nothing may move in an answer that is passed on.
    pub quiet_stream: Option<Duration>,
    /// How long neither side of a connection that is no HTTP may say
    /// anything.
    pub quiet_relay: Option<Duration>,
    /// How long a client may take to agree on TLS.
    pub handshake: Duration,
    /// The packets that one sender may send in a second, where the kernel
    /// counts them.
    pub packets: u32,
    /// The longest head of a request in bytes, and the most requests that a
    /// connection may have open at once.
    pub heads: (Option<usize>, Option<usize>),
    /// The same for a connection that speaks HTTP/3.
    pub quic_streams: Option<usize>,
    /// The most connections one client may have at an entrypoint.
    pub most_of_one: Option<usize>,
    /// The most requests one client may have open at once, if there is a
    /// limit.
    pub at_once: Option<u32>,
    /// How many requests one client may send in a second, and how many of
    /// them at once, if there is a limit.
    pub rate: Option<(u32, u32)>,
    /// The most bytes that a request's body may hold, where no middleware of
    /// its route says so.
    pub most_body: u64,
    /// How many lines of the access log are written in a second; 0 is all.
    pub most_lines: Option<u32>,
    /// Of how many requests one is written in the access log; none for none
    /// at all.
    pub one_line_in: Option<u32>,
    /// How many answers may be compressed with Brotli at once.
    pub most_brotli: Option<usize>,
    /// How many steps an expression of a `policy` may take for one request.
    pub steps: u64,
    /// How many networks the lists of crawlers may have in all.
    pub most_ranges: Option<usize>,
    /// How many uploads are looked through at once, and the largest in
    /// megabytes.
    pub uploads: (Option<usize>, Option<usize>),
    /// The largest body that is held against a schema, in bytes, and how many
    /// large ones at once.
    pub schemas: (Option<usize>, Option<usize>),
    /// How many modules of the operator's run at once that take long.
    pub plugins: Option<usize>,
    /// How many requests one backend works on at once, 0 for any number, and
    /// how long another waits for its turn.
    pub at_backends: (Option<u32>, Duration),
    /// How much the lists of malicious addresses may have.
    pub feeds: FeedsEnv,
    /// The headers clients may send though only a proxy should.
    pub internal: Internal,
}

/// What the environment says of the traces of requests, where the settings do
/// not count then.
#[derive(Clone, Debug, Default)]
pub struct TraceEnv {
    /// Of how many requests that went well one is traced; none for no traces
    /// at all.
    pub one_in: Option<Option<u32>>,
    /// Where they are.
    pub dir: Option<PathBuf>,
    /// The most they take, in megabytes.
    pub megabytes: Option<usize>,
    /// Whether they are archived, and whether everything is that is let go.
    pub is_archived: (Option<bool>, Option<bool>),
    /// Where the archive is.
    pub archive: Option<PathBuf>,
    /// How many days it keeps, and how many megabytes.
    pub archive_keeps: (Option<usize>, Option<usize>),
    /// What this gateway is called in it.
    pub node: Option<String>,
    /// Who else gets them.
    pub spans: SpanEnv,
}

impl TraceEnv {
    fn from(text: &dyn Fn(&str) -> Result<Option<String>>) -> Result<Self> {
        let of = |name: &str| text(name)?.map(|said| number(name, &said, 1 << 30)).transpose();
        let is_on = |name: &str| text(name).map(|said| said.map(|said| is_yes(&said)));
        let path = |name: &str| text(name).map(|said| said.map(PathBuf::from));
        let rate = "GATEON_TRACE_SAMPLE_RATE";
        Ok(Self {
            one_in: text(rate)?.map(|said| one_in(rate, &said)).transpose()?,
            dir: path("GATEON_TRACE_DIR")?,
            megabytes: of("GATEON_TRACE_STORE_MAX_MB")?,
            is_archived: (is_on("GATEON_TRACE_ARCHIVE_ENABLED")?, is_on("GATEON_ARCHIVE_ON_RETENTION")?),
            archive: path("GATEON_TRACE_ARCHIVE_DIR")?,
            archive_keeps: (of("GATEON_TRACE_ARCHIVE_RETENTION_DAYS")?, of("GATEON_TRACE_ARCHIVE_MAX_MB")?),
            node: text("GATEON_NODE_NAME")?,
            spans: SpanEnv::from(text)?,
        })
    }
}

/// Where the audit trail is copied to. Only the environment says so: who has
/// taken over an administrator's session cannot end it from the dashboard.
#[derive(Clone, Debug, Default)]
pub struct CopyEnv {
    /// Who gets the entries.
    pub to: Option<Receiver>,
    /// The file with the authority that vouches for it.
    pub authority: Option<String>,
}

impl CopyEnv {
    fn from(text: &dyn Fn(&str) -> Result<Option<String>>) -> Result<Self> {
        let named = |e: beerus::Error| invalid(format!("GATEON_AUDIT_SYSLOG_ADDR: {}", e.message));
        let to = text("GATEON_AUDIT_SYSLOG_ADDR")?.map(|said| Receiver::parse(&said)).transpose().map_err(named)?;
        Ok(Self { to, authority: text("GATEON_AUDIT_SYSLOG_CA")? })
    }
}

/// What the environment says of the Redis that the nodes share.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RedisEnv {
    /// Where it is. It is used then, whatever the settings say.
    pub addr: Option<String>,
    /// What it wants to hear.
    pub password: Option<String>,
    /// Which of its databases.
    pub db: Option<u32>,
}

impl std::fmt::Debug for RedisEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisEnv").field("addr", &self.addr).field("db", &self.db).finish_non_exhaustive()
    }
}

impl RedisEnv {
    fn from(text: &dyn Fn(&str) -> Result<Option<String>>) -> Result<Self> {
        Ok(Self {
            addr: text("REDIS_ADDR")?,
            password: text("REDIS_PASSWORD")?,
            db: text("REDIS_DB")?.map(|db| zero_or_more("REDIS_DB", &db)).transpose()?,
        })
    }
}

/// How much the lists of malicious addresses may have together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeedsEnv {
    /// How many entries.
    pub entries: Option<usize>,
    /// How many megabytes.
    pub megabytes: Option<usize>,
    /// How much of the Internet, as the length of the one prefix that would
    /// be as much; and of version 6.
    pub v4: Option<u32>,
    /// As above.
    pub v6: Option<u32>,
}

impl FeedsEnv {
    fn from(text: &dyn Fn(&str) -> Result<Option<String>>) -> Result<Self> {
        let of = |name: &str, most: usize| text(name)?.map(|said| number(name, &said, most)).transpose();
        let bits =
            |name: &str, most: usize| -> Result<Option<u32>> { Ok(of(name, most)?.and_then(|bits| u32::try_from(bits).ok())) };
        Ok(Self {
            entries: of("GATEON_IP_FEED_MAX_ENTRIES", 1 << 30)?,
            megabytes: of("GATEON_IP_FEED_MAX_MB", 1 << 16)?,
            v4: bits("GATEON_IP_FEED_COVERAGE_V4", 32)?,
            v6: bits("GATEON_IP_FEED_COVERAGE_V6", 64)?,
        })
    }
}

const INTERNAL: &str = "GATEON_FORWARD_INTERNAL_HEADERS";

fn internal(names: Option<String>) -> Result<Internal> {
    Internal::parse(&names.unwrap_or_default()).map_err(|name| {
        let all: Vec<_> = Internal::names().collect();
        invalid(format!("{INTERNAL}: {name:?} is none of {}", all.join(", ")))
    })
}

const HA_PRIORITY: &str = "GATEON_HA_PRIORITY";
const PACKETS: &str = "GATEON_KERNEL_MAX_PACKETS_PER_SECOND";
/// A client that downloads a gigabit in a second sends about this many to say
/// that it got it, where the card does not put them together; who floods sends many times more.
const MOST_PACKETS: u32 = 50_000;

impl TrafficEnv {
    fn from(text: &dyn Fn(&str) -> Result<Option<String>>) -> Result<Self> {
        let bound = |name: &str, usual: Duration| bound(name, text(name)?, usual);
        let most = |name: &str| text(name)?.map(|most| count(name, &most)).transpose();
        let bytes = |name: &str| text(name)?.map(|most| number(name, &most, 1 << 30)).transpose();
        Ok(Self {
            longest_stream: bound("GATEON_STREAM_MAX_LIFETIME", LONGEST_STREAM)?,
            quiet_stream: bound("GATEON_STREAM_IDLE_TIMEOUT", QUIET_STREAM)?,
            quiet_relay: bound("GATEON_L4_IDLE_TIMEOUT", QUIET_RELAY)?,
            handshake: bound(HANDSHAKE, Duration::from_secs(5))?
                .ok_or_else(|| invalid(format!("{HANDSHAKE} must be more than 0: a client that says nothing would stay")))?,
            packets: text(PACKETS)?.map_or(Ok(MOST_PACKETS), |most| packets(&most))?,
            heads: (bytes("GATEON_MAX_HEADER_BYTES")?, most("GATEON_H2_MAX_CONCURRENT_STREAMS")?),
            quic_streams: most("GATEON_H3_MAX_CONCURRENT_STREAMS")?,
            most_of_one: most("GATEON_ENTRYPOINT_MAX_CONN_PER_ADDR")?,
            at_once: text(AT_ONCE)?.map_or(Ok(Some(100)), |most| one_in(AT_ONCE, &most))?,
            rate: rate(text)?,
            most_body: text(BODY)?.map_or(Ok(MOST_BODY), |most| largest(&most))?,
            most_lines: text("GATEON_ACCESS_LOG_MAX_PER_SECOND")?.map(|most| lines(&most)).transpose()?,
            one_line_in: text(LINES_ONE_IN)?.map_or(Ok(Some(1)), |rate| one_in(LINES_ONE_IN, &rate))?,
            most_brotli: most("GATEON_COMPRESS_MAX_BROTLI_ENCODERS")?,
            steps: bytes("GATEON_POLICY_CEL_COST_LIMIT")?.map_or(STEPS, |steps| steps as u64),
            most_ranges: bytes("GATEON_AI_AGENT_MAX_PREFIXES")?,
            uploads: (most("GATEON_FILE_SCAN_MAX_CONCURRENT")?, most("GATEON_FILE_SCAN_MAX_MB")?),
            schemas: (bytes("GATEON_SCHEMA_VALIDATION_MAX_BODY_BYTES")?, most("GATEON_SCHEMA_VALIDATION_MAX_LARGE_BODIES")?),
            plugins: most("GATEON_WASM_MAX_LONG_RUNS")?,
            feeds: FeedsEnv::from(text)?,
            internal: internal(text(INTERNAL)?)?,
            at_backends: (
                text(AT_BACKENDS)?.map(|most| zero_or_more(AT_BACKENDS, &most)).transpose()?,
                time(BACKEND_PATIENCE, text(BACKEND_PATIENCE)?, Duration::from_secs(2))?,
            ),
        })
    }
}

/// What the environment says of the firewall, where a route's settings and the
/// gateway's do not.
#[derive(Clone, Debug, Default)]
pub struct WafEnv {
    /// Whether pushes of git are let through unread.
    pub has_git: bool,
    /// What happens to an answer that leaks.
    pub leak: Option<String>,
    /// Where the applications are behind it: their paths and fields.
    pub scope: (Vec<String>, Vec<String>),
    /// How many large bodies are looked through at once.
    pub at_once: Option<usize>,
    /// The most bytes that a log of the firewall takes, 0 for any number.
    pub log: Option<u64>,
    /// Whether the messages of a `WebSocket` are read, and the largest in
    /// bytes.
    pub socket: (bool, Option<usize>),
    /// Whether it is learned what the requests of a route look like.
    pub is_learning: bool,
    /// One of how many requests is kept to tune it with, and how many at once.
    pub sample: (Option<u32>, Option<usize>),
    /// How many clients are followed who look for a way through it, and how
    /// many tries make them one.
    pub searches: (Option<usize>, Option<usize>),
    /// Who is asked about what it lets through.
    pub advisor: AdvisorEnv,
}

/// The worker that is asked for a second opinion.
#[derive(Clone, Default)]
pub struct AdvisorEnv {
    /// Where it is.
    pub url: Option<String>,
    /// What it knows the gateway by.
    pub token: Option<String>,
    /// What its opinion does.
    pub mode: Option<String>,
    /// How many requests wait for it at the most.
    pub most: Option<usize>,
    /// Whether it is asked, and about one in how many more, where a firewall
    /// says nothing of it.
    pub usual: (bool, Option<u32>),
}

// The token is a secret, and so may be a part of the address.
impl std::fmt::Debug for AdvisorEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdvisorEnv").field("mode", &self.mode).field("most", &self.most).finish_non_exhaustive()
    }
}

impl WafEnv {
    fn from(text: &dyn Fn(&str) -> Result<Option<String>>) -> Result<Self> {
        let (rate, kept) = ("GATEON_WAF_CORPUS_SAMPLE_RATE", "GATEON_WAF_CORPUS_ENTRIES");
        let largest = "GATEON_WAF_WEBSOCKET_MESSAGE_LIMIT";
        let (every, at_once) = ("GATEON_WAF_ADVISORY_SAMPLE_RATE", "GATEON_WAF_MAX_LARGE_BODY_INSPECTIONS");
        let (clients, tries, samples) = ("GATEON_WAF_BYPASS_SOURCES", "GATEON_WAF_BYPASS_REFUSALS", "GATEON_WAF_ADVISORY_QUEUE");
        Ok(Self {
            has_git: text("GATEON_WAF_GIT_SMART_HTTP")?.is_some_and(|text| is_yes(&text)),
            leak: text("GATEON_WAF_DLP_ACTION")?,
            scope: (list(text("GATEON_WAF_APP_PROFILE_SCOPE_PATHS")?), list(text("GATEON_WAF_APP_PROFILE_SCOPE_FIELDS")?)),
            at_once: text(at_once)?.map(|most| count(at_once, &most)).transpose()?,
            socket: (
                text("GATEON_WAF_WEBSOCKET_INSPECTION")?.is_some_and(|text| is_yes(&text)),
                text(largest)?.map(|most| number(largest, &most, 1 << 30)).transpose()?,
            ),
            is_learning: text("GATEON_WAF_SCHEMA_LEARNING")?.is_some_and(|text| is_yes(&text)),
            sample: (
                text(rate)?.map(|text| one_in(rate, &text)).transpose()?.flatten(),
                text(kept)?.map(|most| number(kept, &most, 1 << 16)).transpose()?,
            ),
            searches: (
                text(clients)?.map(|most| zero_or_more(clients, &most)).transpose()?.map(|most| most.min(1 << 16) as usize),
                text(tries)?.map(|most| number(tries, &most, 32)).transpose()?.map(|tries| tries.max(2)),
            ),
            advisor: AdvisorEnv {
                url: text("GATEON_WAF_ADVISORY_URL")?,
                token: text("GATEON_WAF_ADVISORY_TOKEN")?,
                mode: text("GATEON_WAF_ADVISORY_MODE")?.map(|mode| mode.to_ascii_lowercase()),
                most: text(samples)?.map(|most| count(samples, &most)).transpose()?.map(|most| most.min(4096)),
                usual: (
                    text("GATEON_WAF_ADVISORY_REVIEW")?.is_some_and(|text| is_yes(&text)),
                    text(every)?.map(|text| one_in(every, &text)).transpose()?.flatten(),
                ),
            },
            log: text("GATEON_WAF_AUDIT_LOG_MAX_MB")?.map(|most| megabytes(&most)).transpose()?,
        })
    }
}

/// The registries that have no address in a discovery URL. The names are those
/// that Consul's own programs read.
#[derive(Clone, Debug)]
pub struct Registries {
    /// Consul's URL.
    pub consul: String,
    /// What it is shown; empty for nothing.
    pub consul_token: String,
}

impl Registries {
    fn from(text: &dyn Fn(&str) -> Result<Option<String>>) -> Result<Self> {
        let at = text("CONSUL_HTTP_ADDR")?.unwrap_or_else(|| "127.0.0.1:8500".to_owned());
        let is_secure = text("CONSUL_HTTP_SSL")?.is_some_and(|text| is_yes(&text));
        let scheme = if is_secure { "https" } else { "http" };
        let consul = if at.contains("://") { at } else { format!("{scheme}://{at}") }.trim_end_matches('/').to_owned();
        match Target::parse(&consul, Scheme::Http) {
            Ok(Target { scheme: Scheme::Http | Scheme::Https, .. }) => {}
            _ => return Err(invalid(format!("CONSUL_HTTP_ADDR must be host:port or an http or https URL, not {consul:?}"))),
        }
        Ok(Self { consul, consul_token: text("CONSUL_HTTP_TOKEN")?.unwrap_or_default() })
    }
}

/// The session key before this one.
const PREVIOUS_KEY: &str = "GATEON_PREVIOUS_SESSION_KEY";

/// What counts when the gateway starts, and where nothing else says it.
#[derive(Clone, Default)]
pub struct StartEnv {
    /// A `global.json` to begin with where there is none.
    pub seed: Option<PathBuf>,
    /// The session key before the one in force.
    pub previous_session_key: Option<String>,
    /// The GeoIP databases of cities, of countries and of networks' owners.
    pub geoip: [Option<PathBuf>; 3],
    /// Whether listening sockets stay open from one gateway to the next.
    pub keeps_sockets: bool,
    /// Where the service manager is told, if one started this.
    pub notify: Option<OsString>,
    /// The Kubernetes cluster it runs in, if it does.
    pub cluster: Option<ClusterEnv>,
    /// The network interface of this gateway that has the addresses it shares
    /// with others, and its priority among them: the settings can begin with
    /// the same file on all of them, and these two are not the same.
    pub own_part: (Option<String>, Option<u8>),
    /// Variables of Gateon's that are set and that nobody here has read.
    pub unread: Vec<String>,
}

/// The Kubernetes cluster that the gateway runs in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterEnv {
    /// Where its API is.
    pub url: String,
    /// Where the service account's token and the API's authority are.
    pub account: PathBuf,
    /// The only namespace that is looked at, if it is not all.
    pub namespace: Option<String>,
}

impl ClusterEnv {
    fn from(text: &dyn Fn(&str) -> Result<Option<String>>) -> Result<Option<Self>> {
        let namespace = text("GATEON_K8S_WATCH_NAMESPACE")?;
        let is_name = |name: &String| name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if let Some(other) = namespace.as_ref().filter(|name| !is_name(name)) {
            return Err(invalid(format!("GATEON_K8S_WATCH_NAMESPACE must be a namespace, not {other:?}")));
        }
        // Kubernetes sets both in every container.
        let Some(host) = text("KUBERNETES_SERVICE_HOST")? else { return Ok(None) };
        let port = text("KUBERNETES_SERVICE_PORT")?.unwrap_or_else(|| "443".to_owned());
        let host = if host.contains(':') { format!("[{host}]") } else { host };
        let account = PathBuf::from("/var/run/secrets/kubernetes.io/serviceaccount");
        Ok(Some(Self { url: format!("https://{host}:{port}"), account, namespace }))
    }
}

// One of them is a secret.
impl std::fmt::Debug for StartEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let has_key = self.previous_session_key.is_some();
        f.debug_struct("StartEnv").field("seed", &self.seed).field("has_previous_key", &has_key).finish_non_exhaustive()
    }
}

impl StartEnv {
    fn from(text: &dyn Fn(&str) -> Result<Option<String>>) -> Result<Self> {
        let path = |name: &str| text(name).map(|said| said.map(PathBuf::from));
        let previous = text(PREVIOUS_KEY)?;
        if previous.as_ref().is_some_and(|key| key.len() < 32) {
            return Err(invalid(format!("{PREVIOUS_KEY} must be at least 32 bytes, as every session key is")));
        }
        Ok(Self {
            seed: path("GATEON_GLOBAL_CONFIG_SEED")?,
            previous_session_key: previous,
            geoip: [path("GATEON_GEOIP_DB_PATH")?, path("GATEON_GEOIP_COUNTRY_DB_PATH")?, path("GATEON_GEOIP_ASN_DB_PATH")?],
            keeps_sockets: text("GATEON_SOCKET_HANDOFF")?.is_none_or(|said| is_yes(&said)),
            notify: text("NOTIFY_SOCKET")?.map(OsString::from),
            cluster: ClusterEnv::from(text)?,
            own_part: (text("GATEON_HA_INTERFACE")?, text(HA_PRIORITY)?.map(|said| priority(&said)).transpose()?),
            unread: Vec::new(),
        })
    }
}

/// Those that are read elsewhere than here.
fn is_read_elsewhere(name: &str) -> bool {
    let all = ["GATEON_TOKEN", "GATEON_MIMIR_API_KEY", "GATEON_SESSION_KEY", "GATEON_AUDIT_SIGNATURE_KEY", "GATEON_POW_SECRET"];
    all.contains(&name) || name.starts_with("GATEON_TEST_") || given::names().any(|given| given == name)
}

/// The environment's word on the management listener, which goes before the
/// configuration's.
#[derive(Clone, Debug, Default)]
pub struct ManagementEnv {
    /// The address to listen on.
    pub bind: Option<String>,
    /// The port to listen on.
    pub port: Option<u16>,
    /// The only name the listener answers to.
    pub host: Option<String>,
    /// Who may connect, separated by commas.
    pub allowed_ips: Option<String>,
    /// Other sites that may send changes, separated by commas.
    pub origins: Option<String>,
    /// Whether pages of those sites may send credentials.
    pub has_credentials: bool,
    /// Whether entrypoints answer for the management API too, whatever the
    /// settings say.
    pub is_public: bool,
}

impl ManagementEnv {
    fn from(text: &dyn Fn(&str) -> Result<Option<String>>) -> Result<Self> {
        let port_is = "GATEON_MANAGEMENT_PORT";
        let is_on = |name: &str| text(name).map(|said| said.is_some_and(|said| is_yes(&said)));
        Ok(Self {
            bind: text("GATEON_MANAGEMENT_BIND")?,
            port: port(text(port_is)?.map(|said| count(port_is, &said)).transpose()?),
            host: text("GATEON_MANAGEMENT_HOST")?,
            allowed_ips: text("GATEON_MANAGEMENT_ALLOWED_IPS")?,
            origins: text("GATEON_CORS_ORIGINS")?,
            has_credentials: is_on("GATEON_CORS_ALLOW_CREDENTIALS")?,
            is_public: is_on("GATEON_ALLOW_PUBLIC_MANAGEMENT")?,
        })
    }
}

/// The shortest setup token and encryption key an operator may choose.
const LEAST_SECRET: usize = 16;
/// How long a stream may last when nobody says.
const LONGEST_STREAM: Duration = Duration::from_secs(4 * 60 * 60);
/// How long a connection that is no HTTP is kept when nobody says anything.
const QUIET_RELAY: Duration = Duration::from_secs(60 * 60);
/// How many steps an expression may take.
const STEPS: u64 = 1_000_000;
const QUIET_STREAM: Duration = Duration::from_secs(5 * 60);
/// How many requests a client may have open at once.
const AT_ONCE: &str = "GATEON_MAX_CONN_PER_IP";
/// How large the body of a request may be.
const BODY: &str = "GATEON_MAX_REQUEST_BODY_SIZE";
/// The same when nobody says.
const MOST_BODY: u64 = 10 * 1024 * 1024;

impl Env {
    /// Reads the process's own environment.
    ///
    /// # Errors
    /// Which variable cannot be used, and why: one that is set and not
    /// understood is not a default.
    pub fn read() -> Result<Self> {
        let set = std::env::vars_os().filter(|(_, value)| !value.is_empty());
        Self::of(&set.filter_map(|(name, value)| Some((name.into_string().ok()?, value))).collect(), &|path| {
            Path::new(path).is_dir()
        })
    }

    /// Reads what is `set`, and remembers what it did not ask for: a limit
    /// that somebody believes in and that is not there is worse than none.
    fn of(set: &HashMap<String, OsString>, is_dir: &dyn Fn(&str) -> bool) -> Result<Self> {
        let asked = RefCell::new(HashSet::new());
        let var = |name: &str| {
            asked.borrow_mut().insert(name.to_owned());
            set.get(name).cloned()
        };
        let mut env = Self::from(&var, is_dir)?;
        let asked = asked.borrow();
        let is_unread = |name: &&String| name.starts_with("GATEON_") && !asked.contains(*name) && !is_read_elsewhere(name);
        env.start.unread = set.keys().filter(is_unread).cloned().collect();
        env.start.unread.sort_unstable();
        Ok(env)
    }

    fn from(var: &dyn Fn(&str) -> Option<OsString>, is_dir: &dyn Fn(&str) -> bool) -> Result<Self> {
        let text = |name: &str| text(name, var(name));
        let number = |name: &str, usual: usize| text(name)?.map_or(Ok(usual), |text| count(name, &text));
        let secret = |name: &str| long_enough(name, text(name)?);
        let packaged = |path: &str| PathBuf::from(if cfg!(target_os = "linux") && is_dir(path) { path } else { "." });
        let data = var("GATEON_DATA_DIR").or_else(|| var("GATEON_STATE_DIR"));
        let config_dir = var("GATEON_CONFIG_DIR").map_or_else(|| packaged("/etc/gateon"), PathBuf::from);
        let file = |name: &str, usual: &str| {
            let file = var(name).map_or_else(|| usual.into(), PathBuf::from);
            // A path with directories of its own is where it says.
            if file.components().count() > 1 { file } else { config_dir.join(file) }
        };
        let port = |name: &str| text(name)?.map(|said| count(name, &said)).transpose().map(port);
        let is_on = |name: &str| text(name).map(|text| text.is_some_and(|text| is_yes(&text)));
        Ok(Self {
            start: StartEnv::from(&text)?,
            files: Files::find(file),
            data_dir: data.map_or_else(|| packaged("/var/lib/gateon"), PathBuf::from),
            port: port("PORT")?,
            management: ManagementEnv::from(&text)?,
            trusted_proxies: networks("GATEON_TRUSTED_PROXIES", text("GATEON_TRUSTED_PROXIES")?)?,
            never_blocked: networks("GATEON_MITIGATION_ALLOWLIST", text("GATEON_MITIGATION_ALLOWLIST")?)?,
            redis: RedisEnv::from(&text)?,
            traces: TraceEnv::from(&text)?,
            threats: ThreatEnv::from(&text)?,
            link_local_targets: is_on("GATEON_ALLOW_LINK_LOCAL_TARGETS")?,
            loopback_probes: is_on("GATEON_ALLOW_LOOPBACK_PROBE")?,
            path: var("PATH").unwrap_or_else(|| "/usr/sbin:/usr/bin:/sbin:/bin".into()),
            is_production: text("ENV")?.is_some_and(|env| env == "production"),
            traffic: TrafficEnv::from(&text)?,
            waf: WafEnv::from(&text)?,
            publish_patience: time("GATEON_PUBLISH_TIMEOUT", text("GATEON_PUBLISH_TIMEOUT")?, Duration::from_secs(120))?,
            registries: Registries::from(&text)?,
            copies: CopyEnv::from(&text)?,
            events: EventEnv::from(&text)?,
            updates: UpdatesEnv::from(&text, &UpdatesEnv::is_there)?,
            secret_references: list(text("GATEON_MIDDLEWARE_SECRET_REFS")?),
            trust_cloudflare: is_on("GATEON_TRUST_CLOUDFLARE_HEADERS")?,
            clamav_images: list(text("GATEON_CLAMAV_IMAGE_REPOSITORIES")?),
            setup_token: secret("GATEON_SETUP_TOKEN")?,
            profile: text("GATEON_PROFILE")?,
            encryption_key: secret("GATEON_ENCRYPTION_KEY")?,
            sign_ins_per_minute: u32::try_from(number("GATEON_AUTH_ATTEMPTS_PER_MINUTE", 10)?).unwrap_or(10),
            believed: believed(text(BELIEVED)?)?,
            password_checks: number("GATEON_AUTH_HASH_CONCURRENCY", (cores() / 2).clamp(1, 4))?,
            workers: number("GATEON_WORKERS", cores())?,
        })
    }
}

/// A variable's value as text; an empty one is not set.
impl UpdatesEnv {
    /// What the environment says of them, and nothing else of it: an upgrade
    /// has to be possible where the gateway does not start.
    ///
    /// # Errors
    /// As [`Self::from`].
    pub fn read() -> Result<Self> {
        Self::from(&|name| text(name, std::env::var_os(name)), &Self::is_there)
    }
}

fn text(name: &str, value: Option<OsString>) -> Result<Option<String>> {
    let value = value.map(OsString::into_string).transpose();
    let value = value.map_err(|_| invalid(format!("{name} is not valid UTF-8")))?;
    Ok(value.map(|text| text.trim().to_owned()).filter(|text| !text.is_empty()))
}

const BELIEVED: &str = "GATEON_SESSION_BINDING_TTL";

fn believed(seconds: Option<String>) -> Result<Duration> {
    let seconds = seconds.map_or(Ok(30), |said| number(BELIEVED, &said, 3_600))?;
    Ok(Duration::from_secs(seconds as u64))
}

fn port(number: Option<usize>) -> Option<u16> {
    number.and_then(|number| u16::try_from(number).ok())
}

fn long_enough(name: &str, secret: Option<String>) -> Result<Option<String>> {
    match secret {
        Some(text) if text.len() < LEAST_SECRET => Err(invalid(format!("{name} must be at least {LEAST_SECRET} characters"))),
        other => Ok(other),
    }
}

pub(super) fn time(name: &str, text: Option<String>, usual: Duration) -> Result<Duration> {
    let Some(text) = text else { return Ok(usual) };
    let refused = || invalid(format!("{name} must be a time such as 2m, not {text:?}"));
    duration(&text).filter(|time| !time.is_zero()).ok_or_else(refused)
}

/// A bound on streams: `0` is none.
fn bound(name: &str, text: Option<String>, usual: Duration) -> Result<Option<Duration>> {
    let Some(text) = text else { return Ok(Some(usual)) };
    if text == "0" {
        return Ok(None);
    }
    let bound = duration(&text).ok_or_else(|| invalid(format!("{name} must be a time such as 4h, or 0, not {text:?}")))?;
    Ok(Some(bound).filter(|bound| !bound.is_zero()))
}

fn list(text: Option<String>) -> Vec<String> {
    text.unwrap_or_default().split(',').map(str::trim).filter(|t| !t.is_empty()).map(str::to_owned).collect()
}

fn cores() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZero::get)
}

fn is_yes(text: &str) -> bool {
    ["1", "true", "yes"].contains(&text.to_ascii_lowercase().as_str())
}

fn count(name: &str, text: &str) -> Result<usize> {
    number(name, text, 65_535)
}

fn zero_or_more(name: &str, text: &str) -> Result<u32> {
    text.parse().map_err(|_| invalid(format!("{name} is {text:?}, which is not a number; 0 is for none")))
}

/// How many requests a client may send in a second. Without a burst it may
/// send those of two seconds at once, and ten at the least.
fn rate(text: &dyn Fn(&str) -> Result<Option<String>>) -> Result<Option<(u32, u32)>> {
    let asked = |name: &str| text(name)?.map_or(Ok(None), |most| one_in(name, &most));
    let (most, burst) = (asked("GATEON_ENTRYPOINT_RATE_LIMIT_QPS")?, asked("GATEON_ENTRYPOINT_RATE_LIMIT_BURST")?);
    Ok(most.map(|most| (most, burst.unwrap_or_else(|| most.saturating_mul(2).max(10)))))
}

fn largest(text: &str) -> Result<u64> {
    let most: u64 = text.parse().map_err(|_| invalid(format!("{BODY} is {text:?}, which is not a number; 0 is for no limit")))?;
    Ok(if most == 0 { u64::MAX } else { most })
}

fn one_in(name: &str, text: &str) -> Result<Option<u32>> {
    zero_or_more(name, text).map(|rate| Some(rate).filter(|rate| *rate > 0))
}

fn megabytes(text: &str) -> Result<u64> {
    let refused = || invalid(format!("GATEON_WAF_AUDIT_LOG_MAX_MB is {text:?}, which is not a number; 0 is for no limit"));
    text.parse::<u32>().map(|most| u64::from(most) << 20).map_err(|_| refused())
}

fn priority(text: &str) -> Result<u8> {
    let number = text.parse().ok().filter(|number| *number > 0);
    number.ok_or_else(|| invalid(format!("{HA_PRIORITY} is {text:?}; it has to be a number from 1 to 255")))
}

fn packets(text: &str) -> Result<u32> {
    let number = text.parse().ok().filter(|n| (100..=10_000_000).contains(n));
    number.ok_or_else(|| invalid(format!("{PACKETS} is {text:?}, which is not a number from 100 to 10000000")))
}

pub(super) fn number(name: &str, text: &str, most: usize) -> Result<usize> {
    let number = text.parse().ok().filter(|n| (1..=most).contains(n));
    number.ok_or_else(|| invalid(format!("{name} is {text:?}, which is not a number from 1 to {most}")))
}

fn lines(text: &str) -> Result<u32> {
    let many = |_| invalid(format!("GATEON_ACCESS_LOG_MAX_PER_SECOND is {text:?}, which is not a number; 0 is for no limit"));
    text.parse().map_err(many)
}

fn networks(name: &str, list: Option<String>) -> Result<Vec<Network>> {
    let refused = |p: &str| invalid(format!("{name}: {p:?} is not an address or a network"));
    let list = list.unwrap_or_default();
    list.split(',').map(str::trim).filter(|p| !p.is_empty()).map(|p| Network::parse(p).ok_or_else(|| refused(p))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(set: &[(&str, &str)], dirs: &[&str]) -> Result<Env> {
        let set = set.iter().map(|(name, value)| ((*name).to_owned(), OsString::from(value))).collect();
        Env::of(&set, &|path| dirs.contains(&path))
    }

    #[test]
    fn a_client_has_limits_unless_somebody_says_it_has_none() -> Result<()> {
        let limits =
            |set: &[(&str, &str)]| env(set, &[]).map(|env| (env.traffic.at_once, env.traffic.rate, env.traffic.most_body));
        let (qps, burst) = ("GATEON_ENTRYPOINT_RATE_LIMIT_QPS", "GATEON_ENTRYPOINT_RATE_LIMIT_BURST");
        assert_eq!(limits(&[])?, (Some(100), None, MOST_BODY));
        assert_eq!(limits(&[(AT_ONCE, "0"), (qps, "0"), (burst, "5"), (BODY, "0")])?, (None, None, u64::MAX));
        assert_eq!(limits(&[(AT_ONCE, "7"), (qps, "3"), (BODY, "9")])?, (Some(7), Some((3, 10)), 9));
        assert_eq!(limits(&[(qps, "30")])?.1, Some((30, 60)));
        assert_eq!(limits(&[(qps, "30"), (burst, "4")])?.1, Some((30, 4)));
        for name in [AT_ONCE, qps, burst, BODY] {
            assert!(limits(&[(name, "many")]).is_err() && limits(&[(name, "-1")]).is_err(), "{name}");
        }
        Ok(())
    }

    #[test]
    fn who_may_send_what_and_who_is_believed_is_for_the_operator_to_say() -> Result<()> {
        let (names, believed) = (INTERNAL, BELIEVED);
        let none = env(&[], &[])?;
        assert!(none.traffic.internal.forbids("x-original-url").is_some() && !none.management.has_credentials);
        assert_eq!(none.believed, Duration::from_secs(30));
        let all = env(&[(names, "X-Original-URL"), (believed, "5"), ("GATEON_CORS_ALLOW_CREDENTIALS", "true")], &[])?;
        assert!(all.traffic.internal.forbids("x-original-url").is_none() && all.management.has_credentials);
        assert_eq!(all.believed, Duration::from_secs(5));
        assert!(env(&[(names, "X-Original-URL,Cookie")], &[]).is_err_and(|e| e.message.contains("\"Cookie\" is none of")));
        assert!(env(&[(believed, "0")], &[]).is_err() && env(&[(believed, "forever")], &[]).is_err());
        Ok(())
    }

    #[test]
    fn the_cluster_it_runs_in_is_known_from_what_kubernetes_sets() -> Result<()> {
        let (host, port) = (("KUBERNETES_SERVICE_HOST", "10.0.0.1"), ("KUBERNETES_SERVICE_PORT", "6443"));
        let watched = |name| ("GATEON_K8S_WATCH_NAMESPACE", name);
        let seen = |set: &[(&str, &str)]| env(set, &[]).map(|env| env.start.cluster.map(|one| (one.url, one.namespace)));
        assert_eq!(seen(&[watched("shop")])?, None);
        assert_eq!(seen(&[host, port])?, Some(("https://10.0.0.1:6443".into(), None)));
        let six = ("KUBERNETES_SERVICE_HOST", "fd00::1");
        assert_eq!(seen(&[six, watched("shop-1")])?, Some(("https://[fd00::1]:443".into(), Some("shop-1".into()))));
        assert!(seen(&[host, watched("shop/../bank")]).is_err());
        Ok(())
    }

    #[test]
    fn what_is_set_and_not_read_is_known() -> Result<()> {
        let set = [
            ("GATEON_PPROF_ADDR", "x"),
            ("GATEON_MAX_HEADER_BYTES", "4096"),
            ("GATEON_ENTRYPOINT_HANDSHAKE_TIMEOUT", "3s"),
            ("GATEON_HA_PEERS", "5"),
            ("GATEON_TLS_EMAIL", "a@a.example"),
            ("GATEON_SESSION_KEY", "x"),
            ("HOME", "/"),
        ];
        let env = env(&set, &[])?;
        assert_eq!(env.start.unread, ["GATEON_HA_PEERS", "GATEON_PPROF_ADDR"]);
        // One that did something once says what took its place.
        let has_reason: Vec<_> = env.start.unread.iter().map(|name| super::super::why(name).is_some()).collect();
        assert_eq!(has_reason, [false, true]);
        assert_eq!((env.traffic.heads, env.traffic.handshake), ((Some(4096), None), Duration::from_secs(3)));
        for (time, is_taken) in [("0", false), ("0s", false), ("soon", false), ("1s", true)] {
            assert_eq!(self::env(&[(HANDSHAKE, time)], &[]).is_ok(), is_taken, "{time}");
        }
        Ok(())
    }

    #[test]
    fn files_are_where_the_environment_or_the_package_puts_them() -> Result<()> {
        for (set, dirs, data, global) in [
            (&[][..], &[][..], ".", "./global.json"),
            (&[("GATEON_DATA_DIR", "/d")], &["/var/lib/gateon"], "/d", "./global.json"),
            (&[("GATEON_CONFIG_DIR", "/c"), ("GLOBAL_CONFIG_FILE", "g.json")], &[], ".", "/c/g.json"),
            (&[("GLOBAL_CONFIG_FILE", "/x/g.json")], &[], ".", "/x/g.json"),
        ] {
            let env = env(set, dirs)?;
            assert_eq!((env.data_dir, env.files.global), (data.into(), global.into()), "{set:?}");
        }
        if cfg!(target_os = "linux") {
            let env = env(&[], &["/var/lib/gateon", "/etc/gateon"])?;
            assert_eq!((env.data_dir, env.files.global), ("/var/lib/gateon".into(), "/etc/gateon/global.json".into()));
        }
        Ok(())
    }

    #[test]
    fn one_in_so_many_requests_is_written_down_as_the_environment_says() -> Result<()> {
        for (said, wanted) in [(None, Some(1)), (Some("20"), Some(20)), (Some("0"), None)] {
            let set: Vec<_> = said.map(|rate| (LINES_ONE_IN, rate)).into_iter().collect();
            assert_eq!(env(&set, &[])?.traffic.one_line_in, wanted, "{said:?}");
        }
        assert!(env(&[(LINES_ONE_IN, "often")], &[]).is_err_and(|e| e.message.contains(LINES_ONE_IN)));
        Ok(())
    }

    #[test]
    fn traces_are_where_and_as_many_as_the_environment_says() -> Result<()> {
        let none = env(&[], &[])?.traces;
        assert!(none.one_in.is_none() && none.is_archived == (None, None) && none.dir.is_none());
        let set = [
            ("GATEON_TRACE_SAMPLE_RATE", "0"),
            ("GATEON_TRACE_DIR", "/a"),
            ("GATEON_TRACE_STORE_MAX_MB", "5"),
            ("GATEON_TRACE_ARCHIVE_ENABLED", "false"),
            ("GATEON_ARCHIVE_ON_RETENTION", "true"),
            ("GATEON_TRACE_ARCHIVE_DIR", "/b"),
            ("GATEON_TRACE_ARCHIVE_RETENTION_DAYS", "3"),
            ("GATEON_TRACE_ARCHIVE_MAX_MB", "4"),
            ("GATEON_NODE_NAME", "gw-1"),
        ];
        let all = env(&set, &[])?.traces;
        assert_eq!((all.one_in, all.megabytes, all.is_archived), (Some(None), Some(5), (Some(false), Some(true))));
        assert_eq!((all.dir, all.archive), (Some("/a".into()), Some("/b".into())));
        assert_eq!((all.archive_keeps, all.node.as_deref()), ((Some(3), Some(4)), Some("gw-1")));
        for (name, said) in [("GATEON_TRACE_SAMPLE_RATE", "x"), ("GATEON_TRACE_STORE_MAX_MB", "0")] {
            assert!(env(&[(name, said)], &[]).is_err_and(|e| e.message.contains(name)));
        }
        Ok(())
    }

    #[test]
    fn backends_and_feeds_have_as_much_as_the_environment_says() -> Result<()> {
        let second = Duration::from_secs(1);
        for (set, expected) in [
            (&[][..], (None, second * 2)),
            (&[(AT_BACKENDS, "0"), (BACKEND_PATIENCE, "5s")], (Some(0), second * 5)),
            (&[(AT_BACKENDS, "9")], (Some(9), second * 2)),
        ] {
            assert_eq!(env(set, &[])?.traffic.at_backends, expected);
        }
        let set = [
            ("GATEON_IP_FEED_MAX_ENTRIES", "70"),
            ("GATEON_IP_FEED_MAX_MB", "3"),
            ("GATEON_IP_FEED_COVERAGE_V4", "5"),
            ("GATEON_IP_FEED_COVERAGE_V6", "64"),
        ];
        let feeds = FeedsEnv { entries: Some(70), megabytes: Some(3), v4: Some(5), v6: Some(64) };
        assert_eq!((env(&set, &[])?.traffic.feeds, env(&[], &[])?.traffic.feeds), (feeds, FeedsEnv::default()));
        assert!(env(&[("GATEON_IP_FEED_COVERAGE_V4", "33")], &[]).is_err());
        for (name, value) in [(AT_BACKENDS, "-1"), (BACKEND_PATIENCE, "0"), (BACKEND_PATIENCE, "soon")] {
            assert!(env(&[(name, value)], &[]).is_err_and(|e| e.message.contains(name)), "{name}");
        }
        Ok(())
    }

    #[test]
    fn a_redis_is_where_the_environment_says() -> Result<()> {
        let set = [("REDIS_ADDR", "cache:6379"), ("REDIS_PASSWORD", "s3cret"), ("REDIS_DB", "3")];
        let redis = env(&set, &[])?.redis;
        assert!(!format!("{redis:?}").contains("s3cret"));
        assert_eq!(redis, RedisEnv { addr: Some("cache:6379".into()), password: Some("s3cret".into()), db: Some(3) });
        assert!(env(&[("REDIS_DB", "first")], &[]).is_err_and(|e| e.message.contains("REDIS_DB")));
        Ok(())
    }

    #[test]
    fn a_stream_ends_when_the_environment_says() -> Result<()> {
        for (said, expected) in
            [(None, Some(LONGEST_STREAM)), (Some("90m"), Some(Duration::from_secs(5400))), (Some("0"), None), (Some("0s"), None)]
        {
            let set: Vec<_> = said.map(|said| ("GATEON_STREAM_MAX_LIFETIME", said)).into_iter().collect();
            assert_eq!(env(&set, &[])?.traffic.longest_stream, expected);
        }
        Ok(())
    }

    #[test]
    fn a_log_of_the_firewall_has_the_limit_that_is_said() -> Result<()> {
        for (said, expected) in [("3", 3 << 20), ("0", 0)] {
            assert_eq!(env(&[("GATEON_WAF_AUDIT_LOG_MAX_MB", said)], &[])?.waf.log, Some(expected));
        }
        let said = [("GATEON_WAF_WEBSOCKET_INSPECTION", "true"), ("GATEON_WAF_WEBSOCKET_MESSAGE_LIMIT", "4096")];
        let learning =
            [("GATEON_WAF_SCHEMA_LEARNING", "true"), ("GATEON_WAF_CORPUS_SAMPLE_RATE", "7"), ("GATEON_WAF_CORPUS_ENTRIES", "9")];
        let (on, off) = (env(&learning, &[])?.waf, env(&[("GATEON_WAF_CORPUS_SAMPLE_RATE", "0")], &[])?.waf);
        assert_eq!((on.is_learning, on.sample, off.is_learning, off.sample), (true, (Some(7), Some(9)), false, (None, None)));
        assert_eq!((env(&said, &[])?.waf.socket, env(&[], &[])?.waf.socket), ((true, Some(4096)), (false, None)));
        Ok(())
    }

    #[test]
    fn what_is_done_about_those_let_through_is_as_the_environment_says() -> Result<()> {
        let said = [
            ("GATEON_WAF_BYPASS_SOURCES", "0"),
            ("GATEON_WAF_BYPASS_REFUSALS", "1"),
            ("GATEON_WAF_ADVISORY_URL", "https://worker.example"),
            ("GATEON_WAF_ADVISORY_TOKEN", "s3cr3t"),
            ("GATEON_WAF_ADVISORY_MODE", "Reputation"),
            ("GATEON_WAF_ADVISORY_QUEUE", "9000"),
            ("GATEON_WAF_ADVISORY_REVIEW", "true"),
            ("GATEON_WAF_ADVISORY_SAMPLE_RATE", "50"),
        ];
        let (on, off) = (env(&said, &[])?.waf, env(&[], &[])?.waf);
        assert_eq!((on.searches, off.searches), ((Some(0), Some(2)), (None, None)));
        assert_eq!((on.advisor.mode.as_deref(), on.advisor.most, off.advisor.url), (Some("reputation"), Some(4096), None));
        assert_eq!((on.advisor.usual, off.advisor.usual), ((true, Some(50)), (false, None)));
        assert!(!format!("{on:?}").contains("s3cr3t") && on.advisor.token.as_deref() == Some("s3cr3t"));
        Ok(())
    }

    #[test]
    fn what_is_set_and_not_understood_is_refused() {
        for (name, value) in [
            ("PORT", "http"),
            ("PORT", "70000"),
            ("GATEON_MANAGEMENT_PORT", "0"),
            ("GATEON_TRUSTED_PROXIES", "10.0.0.0/8, lb.internal"),
            ("GATEON_MITIGATION_ALLOWLIST", "10.0.0.0/8 192.0.2.1"),
            ("GATEON_SETUP_TOKEN", "short"),
            ("GATEON_ENCRYPTION_KEY", "short"),
            ("GATEON_PREVIOUS_SESSION_KEY", "sixteen or more, and not enough"),
            ("GATEON_AUTH_ATTEMPTS_PER_MINUTE", "0"),
            ("GATEON_STREAM_MAX_LIFETIME", "long"),
            ("GATEON_PUBLISH_TIMEOUT", "0s"),
            ("GATEON_WAF_AUDIT_LOG_MAX_MB", "-1"),
            ("GATEON_WAF_WEBSOCKET_MESSAGE_LIMIT", "64KB"),
            ("GATEON_WAF_CORPUS_SAMPLE_RATE", "1%"),
            ("GATEON_WAF_CORPUS_ENTRIES", "65537"),
            ("GATEON_WAF_BYPASS_REFUSALS", "33"),
            ("GATEON_WAF_ADVISORY_QUEUE", "0"),
            ("GATEON_AUDIT_SYSLOG_ADDR", "logs.example.com:514"),
        ] {
            let refusal = env(&[(name, value)], &[]).err().map(|e| e.message).unwrap_or_default();
            assert!(refusal.contains(name), "{name}={value}: {refusal}");
        }
    }
}
