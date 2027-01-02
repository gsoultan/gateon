// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Starting, watching and stopping one gateon process.

use std::fs::{self, File};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::Result;
use crate::http::{Request, Target};

const READY: Duration = Duration::from_secs(90);
const LISTENING: Duration = Duration::from_secs(5);
const STOP: Duration = Duration::from_secs(60);

/// The configuration files a gateway starts from.
#[derive(Clone, Debug)]
pub struct Config {
    /// `global.json`, before the fixture adds the database and the listener.
    pub global: Value,
    /// `entrypoints.json`.
    pub entrypoints: Value,
    /// `routes.json`.
    pub routes: Value,
    /// `services.json`.
    pub services: Value,
    /// `middlewares.json`.
    pub middlewares: Value,
    /// `tls_options.json`.
    pub tls_options: Value,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            global: json!({}),
            entrypoints: json!([]),
            routes: json!([]),
            services: json!([]),
            middlewares: json!([]),
            tls_options: json!([]),
        }
    }
}

/// A directory of its own, removed when the value is dropped.
pub struct Workdir(PathBuf);

impl Workdir {
    /// Creates an empty directory under the system's temporary one.
    pub fn new() -> Result<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!("gateon-conformance-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path)?;
        Ok(Self(path))
    }

    /// Where it is.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Workdir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The ports the lanes are made of begin here, below those the system hands
/// out by itself on any system.
const FIRST_PORT: u16 = 20_000;
/// How many ports a lane has.
const LANE: u16 = 250;
/// How many lanes there are.
const LANES: u16 = 50;

/// The ports that are this process's alone while it runs. A port is chosen
/// before the gateway under test listens there, and the gateway lets others
/// share it: two suites that had chosen the same one got each other's answers.
fn lane() -> Result<&'static (File, u16)> {
    static MINE: OnceLock<(File, u16)> = OnceLock::new();
    if let Some(mine) = MINE.get() {
        return Ok(mine);
    }
    let dir = std::env::temp_dir().join("gateon-conformance-ports");
    fs::create_dir_all(&dir)?;
    for lane in 0..LANES {
        let file = File::options().create(true).truncate(false).write(true).open(dir.join(lane.to_string()))?;
        if file.try_lock().is_ok() {
            return Ok(MINE.get_or_init(|| (file, FIRST_PORT + lane * LANE)));
        }
    }
    Err("every lane of ports is taken: too many suites run at once".into())
}

/// Distinct free ports on loopback.
pub fn free_ports<const N: usize>() -> Result<[u16; N]> {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let (_, first) = lane()?;
    let mut ports = [0; N];
    for port in &mut ports {
        let mut tried = (0..LANE).map(|_| first + NEXT.fetch_add(1, Ordering::Relaxed) % LANE);
        let is_free =
            |port: &u16| TcpListener::bind(("127.0.0.1", *port)).is_ok() && UdpSocket::bind(("127.0.0.1", *port)).is_ok();
        *port = tried.find(is_free).ok_or("no port is free")?;
    }
    Ok(ports)
}

/// A certificate for localhost and a client that trusts only its issuer.
pub struct Certificate {
    /// The leaf and the authority, PEM.
    pub chain: String,
    /// The leaf's key, PEM.
    pub key: String,
    /// The client's settings.
    pub client: Arc<rustls::ClientConfig>,
}

impl Certificate {
    /// Issues one.
    pub fn issue() -> Result<Self> {
        let mut authority = rcgen::CertificateParams::new(Vec::new())?;
        authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let issuer_key = rcgen::KeyPair::generate()?;
        let authority_cert = authority.self_signed(&issuer_key)?;
        let issuer = rcgen::Issuer::new(authority, issuer_key);
        let key = rcgen::KeyPair::generate()?;
        let leaf =
            rcgen::CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])?.signed_by(&key, &issuer)?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(authority_cert.der().clone())?;
        // Deprecated for lacking post-quantum key exchange, which a client on
        // loopback in a test does not need.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self { chain: format!("{}{}", leaf.pem(), authority_cert.pem()), key: key.serialize_pem(), client: Arc::new(client) })
    }
}

/// One gateon process and the state it runs on.
pub struct Gateway {
    /// The management listener.
    pub management: Target,
    dir: Workdir,
    child: Option<Child>,
    binary: PathBuf,
    port: u16,
}

impl Gateway {
    /// Writes the configuration to an empty directory and starts the binary
    /// on it. Returns when `/readyz` answers 200.
    pub fn start(binary: &Path, mut config: Config) -> Result<Self> {
        let dir = Workdir::new()?;
        let [port] = free_ports::<1>()?;
        let database = dir.path().join("gateon.db");
        if let Some(global) = config.global.as_object_mut() {
            global.insert("auth".into(), json!({"paseto_secret": "0123456789abcdef0123456789abcdef", "database_url": database}));
            global.insert("management".into(), json!({"bind": "127.0.0.1", "port": port.to_string()}));
            global.entry("log").or_insert_with(|| json!({"level": "info", "format": "text"}));
        }
        let files = dir.path().join("config");
        fs::create_dir(&files)?;
        for (name, value) in [
            ("global", &config.global),
            ("entrypoints", &config.entrypoints),
            ("routes", &config.routes),
            ("services", &config.services),
            ("middlewares", &config.middlewares),
            ("tls_options", &config.tls_options),
        ] {
            fs::write(files.join(format!("{name}.json")), serde_json::to_vec_pretty(value)?)?;
        }
        let mut gateway = Self { management: Target::plain(port), dir, child: None, binary: binary.to_owned(), port };
        gateway.launch()?;
        Ok(gateway)
    }

    /// Waits until a listener accepts. `/readyz` answers for the management
    /// plane; the entrypoints open beside it.
    pub fn wait_listening(&self, port: u16) -> Result<()> {
        let start = Instant::now();
        while start.elapsed() < LISTENING {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err(format!("nothing listened on port {port} within {LISTENING:?}:\n{}", self.log_tail()).into())
    }

    /// The directory holding its configuration, database and log.
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// Stops the process and starts it again on the same state.
    pub fn restart(&mut self) -> Result<()> {
        self.stop()?;
        self.launch()
    }

    fn launch(&mut self) -> Result<()> {
        let dir = self.dir.path();
        let log = File::options().create(true).append(true).open(dir.join("gateon.log"))?;
        let mut command = Command::new(&self.binary);
        // An environment of its own: a GATEON_ variable left in the caller's
        // shell would change what is being recorded.
        command.env_clear().env("PATH", "/usr/local/bin:/usr/bin:/bin").env("HOME", dir).env("GATEON_DATA_DIR", dir);
        // It asks GitHub for a newer release as it starts. What it hears, and
        // when, is not the gateway's doing.
        command.env("GATEON_UPDATE_CHECK", "0");
        // The suite speaks for clients at many addresses through
        // X-Forwarded-For, as a load balancer in front would.
        command.env("GATEON_TRUSTED_PROXIES", "127.0.0.1,::1");
        for (variable, file) in [
            ("GLOBAL_CONFIG_FILE", "global.json"),
            ("ENTRYPOINTS_FILE", "entrypoints.json"),
            ("ROUTES_FILE", "routes.json"),
            ("SERVICES_FILE", "services.json"),
            ("MIDDLEWARES_FILE", "middlewares.json"),
            ("TLS_OPTIONS_FILE", "tls_options.json"),
        ] {
            command.env(variable, dir.join("config").join(file));
        }
        command.current_dir(dir).stdin(Stdio::null()).stdout(log.try_clone()?).stderr(log);
        self.child = Some(command.spawn().map_err(|e| format!("start {}: {e}", self.binary.display()))?);
        self.wait_ready()
    }

    fn wait_ready(&mut self) -> Result<()> {
        let start = Instant::now();
        while start.elapsed() < READY {
            if let Some(status) = self.child.as_mut().map(Child::try_wait).transpose()?.flatten() {
                return Err(format!("gateon exited before it was ready ({status}):\n{}", self.log_tail()).into());
            }
            if Request::new("GET", "/readyz").send(&self.management).is_ok_and(|r| r.status == 200) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(format!("gateon was not ready on port {} within {READY:?}:\n{}", self.port, self.log_tail()).into())
    }

    /// Asks the process to stop, as a service manager would, and waits for a
    /// clean exit.
    pub fn stop(&mut self) -> Result<()> {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        let asked = Command::new("kill").args(["-TERM", &child.id().to_string()]).status()?;
        if !asked.success() {
            return Err("gateon was gone before it was asked to stop".into());
        }
        let start = Instant::now();
        while start.elapsed() < STOP {
            if let Some(status) = child.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(format!("gateon stopped with {status}:\n{}", self.log_tail()).into())
                };
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        child.kill()?;
        child.wait()?;
        Err(format!("gateon did not stop within {STOP:?} of SIGTERM").into())
    }

    /// The end of what the process logged.
    pub fn log_tail(&self) -> String {
        let log = fs::read(self.dir.path().join("gateon.log")).unwrap_or_default();
        String::from_utf8_lossy(log.get(log.len().saturating_sub(4000)..).unwrap_or_default()).into_owned()
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
