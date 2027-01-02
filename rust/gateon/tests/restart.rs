// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A gateway that is restarted while clients come, under what does for it what
//! systemd does.

use std::error::Error;
use std::fs::{self, File};
use std::io::{IoSliceMut, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, IntoRawFd, RawFd};
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};
use serde_json::json;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

/// How soon it is asked again whether it is there. Until the manager has let go
/// of a socket that nobody listens on, a client may wait in that one.
const AGAIN: Duration = Duration::from_millis(500);
/// The longest anything here may take.
const PATIENCE: Duration = Duration::from_secs(60);
const PAUSE: Duration = Duration::from_millis(20);

/// Gives the program the sockets named by their numbers as the third and on,
/// and no other. They go out of the way first: one may be where another goes.
const PASS: &str = r#"
program=$1; shift; at=100
for fd; do eval "exec $at<&$fd"; at=$((at + 1)); done
for fd; do eval "exec $fd<&-"; done
to=3
for ((from = 100; from < at; from++)); do eval "exec $to<&$from $from<&-"; to=$((to + 1)); done
LISTEN_PID=$$ LISTEN_FDS=$# exec "$program"
"#;

/// A service manager with one service.
struct Manager {
    dir: PathBuf,
    told: UnixDatagram,
    held: Vec<(String, RawFd)>,
    /// What it was told, without what came with it.
    heard: Vec<String>,
    child: Option<Child>,
    management: SocketAddr,
}

impl Manager {
    fn new() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("gateon-restart-{}", std::process::id()));
        fs::create_dir(&dir)?;
        let told = UnixDatagram::bind(dir.join("notify"))?;
        told.set_nonblocking(true)?;
        Ok(Self { dir, told, held: Vec::new(), heard: Vec::new(), child: None, management: free()? })
    }

    /// Reads what it was told since.
    fn listen(&mut self) -> Result<()> {
        loop {
            let (mut text, mut rights) = ([0; 512], nix::cmsg_space!([RawFd; 4]));
            let mut data = [IoSliceMut::new(&mut text)];
            let Ok(got) = recvmsg::<()>(self.told.as_raw_fd(), &mut data, Some(&mut rights), MsgFlags::empty()) else {
                return Ok(());
            };
            let (size, mut sockets) = (got.bytes, Vec::new());
            for one in got.cmsgs()? {
                if let ControlMessageOwned::ScmRights(all) = one {
                    sockets.extend(all);
                }
            }
            let text = String::from_utf8_lossy(text.get(..size).unwrap_or_default()).into_owned();
            let name = text.lines().find_map(|line| line.strip_prefix("FDNAME=")).ok_or("it has no name")?.to_owned();
            if text.starts_with("FDSTOREREMOVE=1") {
                self.drop(|held| held == name)?;
            } else {
                assert!(text.starts_with("FDSTORE=1\nFDPOLL=0\n"), "{text}");
                self.held.extend(sockets.into_iter().map(|socket| (name.clone(), socket)));
            }
            self.heard.push(text);
        }
    }

    fn drop(&mut self, which: impl Fn(&str) -> bool) -> Result<()> {
        for (_, socket) in self.held.extract_if(.., |(name, _)| which(name)) {
            nix::unistd::close(socket)?;
        }
        Ok(())
    }

    fn write(&self, entrypoints: [(&str, SocketAddr); 3]) -> Result<()> {
        let all: Vec<_> = entrypoints
            .iter()
            .map(|(kind, at)| {
                // An entrypoint for requests is for TCP, and one with TLS for QUIC beside it.
                let (number, protocols) = match *kind {
                    "udp" => (3, json!([1])),
                    "safe" => (0, json!([0, 1])),
                    _ => (0, json!([0])),
                };
                json!({"id": kind, "name": kind, "address": at, "type": number, "protocols": protocols, "tls": {"enabled": *kind == "safe"}})})
            .collect();
        fs::write(self.dir.join("entrypoints.json"), json!(all).to_string())?;
        let auth = json!({"paseto_secret": "0123456789abcdef0123456789abcdef", "database_url": self.dir.join("gateon.db")});
        let management = json!({"bind": "127.0.0.1", "port": self.management.port().to_string()});
        fs::write(self.dir.join("global.json"), json!({"auth": auth, "management": management}).to_string())?;
        Ok(())
    }

    fn start(&mut self, more: &[(&str, &str)]) -> Result<()> {
        let names: Vec<&str> = self.held.iter().map(|(name, _)| name.as_str()).collect();
        let log = File::options().create(true).append(true).open(self.dir.join("log"))?;
        let mut command = Command::new("bash");
        command.args(["-c", PASS, "bash", env!("CARGO_BIN_EXE_gateon")]);
        command.args(self.held.iter().map(|(_, socket)| socket.to_string()));
        command.env_clear().env("PATH", "/usr/bin:/bin").env("GATEON_UPDATE_CHECK", "0").env("GATEON_WORKERS", "2");
        command.env("GATEON_DATA_DIR", &self.dir).env("GATEON_CONFIG_DIR", &self.dir);
        command.env("NOTIFY_SOCKET", self.dir.join("notify")).env("LISTEN_FDNAMES", names.join(":"));
        command.envs(more.iter().copied()).stdin(Stdio::null()).stdout(log.try_clone()?).stderr(log);
        self.child = Some(command.spawn()?);
        let begun = Instant::now();
        // It is the only thing that says that it is there, and not merely its
        // socket.
        while !ask(self.management, "/readyz", AGAIN).is_ok_and(|said| said.is_some_and(|said| said.contains(" 200 "))) {
            if begun.elapsed() > PATIENCE || self.child.as_mut().is_some_and(|child| !matches!(child.try_wait(), Ok(None))) {
                return Err(format!("it does not start:\n{}", self.log()).into());
            }
            std::thread::sleep(PAUSE);
            self.listen()?;
        }

        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        let Some(mut child) = self.child.take() else { return Ok(()) };
        let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id())?);
        nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM)?;
        assert!(child.wait()?.success(), "{}", self.log());
        Ok(())
    }

    /// Waits until it holds this many.
    fn until(&mut self, held: usize) -> Result<Vec<&str>> {
        let begun = Instant::now();
        while self.held.len() != held {
            if begun.elapsed() > Duration::from_secs(5) {
                return Err(format!("it holds {:?} and not {held}:\n{}", self.held, self.log()).into());
            }
            std::thread::sleep(PAUSE);
            self.listen()?;
        }
        Ok(self.held.iter().map(|(name, _)| name.as_str()).collect())
    }

    fn log(&self) -> String {
        fs::read_to_string(self.dir.join("log")).unwrap_or_default()
    }
}

impl Drop for Manager {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = (child.kill(), child.wait());
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn free() -> Result<SocketAddr> {
    loop {
        let at = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        if UdpSocket::bind(at).is_ok() {
            return Ok(at);
        }
    }
}

/// What is answered, on a connection of its own. That there is none is no
/// error, and one that is not taken is.
fn ask(at: SocketAddr, path: &str, patience: Duration) -> Result<Option<String>> {
    let to = TcpStream::connect(at).map_err(|e| format!("a client at {at} is turned away: {e}"))?;
    Ok(say(to, path, patience).ok().filter(|said| said.starts_with("HTTP/1.1 ")))
}

fn say(mut to: TcpStream, path: &str, patience: Duration) -> std::io::Result<String> {
    to.set_read_timeout(Some(patience))?;
    write!(to, "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", to.peer_addr()?)?;
    let mut said = String::new();
    to.read_to_string(&mut said)?;
    Ok(said)
}

/// Clients that come one after the other at both, while `work` lasts. None of
/// them may be turned away. One that was taken just before a core stopped may
/// be left without an answer: kinetio-http 0.2.8 waits for requests and not for
/// clients that have yet to send their first.
fn under_load(all: &[SocketAddr], work: impl FnOnce(&AtomicUsize) -> Result<()>) -> Result<()> {
    let (is_over, answered) = (AtomicBool::new(false), AtomicUsize::new(0));
    let come = |at: SocketAddr| {
        while !is_over.load(Ordering::Relaxed) {
            if ask(at, "/healthz", PATIENCE)?.is_some() {
                answered.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    };
    std::thread::scope(|scope| {
        let clients: Vec<_> = all.iter().chain(all).map(|at| scope.spawn(|| come(*at))).collect();
        let done = work(&answered);
        is_over.store(true, Ordering::Relaxed);
        for client in clients {
            client.join().map_err(|_| "a client fell over")??;
        }
        done
    })
}

/// Waits until so many more have an answer.
fn more(answered: &AtomicUsize, than: usize) -> Result<()> {
    let (from, begun) = (answered.load(Ordering::Relaxed), Instant::now());
    while answered.load(Ordering::Relaxed) < from + than {
        if begun.elapsed() > Duration::from_secs(10) {
            return Err("nobody is answered any more".into());
        }
        std::thread::sleep(PAUSE);
    }
    Ok(())
}

#[test]
fn a_client_that_comes_while_the_gateway_restarts_waits_and_is_answered() -> Result<()> {
    let mut manager = Manager::new()?;
    let (http, safe, udp) = (free()?, free()?, free()?);
    let management = manager.management;
    manager.write([("http", http), ("safe", safe), ("udp", udp)])?;
    manager.start(&[])?;
    // Two cores, and each has a socket at each place, but for the one that speaks HTTP/3.
    let mut names = manager.until(9)?;
    names.sort_unstable();
    let of = |wire: &str, at: SocketAddr| [0, 1].map(|core| format!("{wire}-127.0.0.1_{}-{core}", at.port()));
    let mut all = [of("tcp", http), of("tcp", management), of("tcp", safe), of("udp", udp)].concat();
    all.push(format!("udp-127.0.0.1_{}-0", safe.port()));
    all.sort_unstable();
    assert_eq!(names, all);

    under_load(&[http, management], |answered| {
        for _ in 0..3 {
            more(answered, 200)?;
            manager.stop()?;
            // Nobody is there, and clients come all the same.
            std::thread::sleep(Duration::from_millis(300));
            let early = [http, management].map(TcpStream::connect);
            manager.start(&[])?;
            for client in early {
                assert!(say(client?, "/healthz", PATIENCE)?.starts_with("HTTP/1.1 "));
            }
        }
        more(answered, 200)
    })?;
    // What it was passed it listens on, and nothing was opened beside it.
    manager.listen()?;
    assert_eq!(manager.heard.len(), 9, "{:?}", manager.heard);
    assert!(!manager.log().contains("cannot be listened at"), "{}", manager.log());

    // A core less, and something that is no socket.
    manager.stop()?;
    manager.held.push(("odd".into(), nix::unistd::dup(File::open("/dev/null")?)?.into_raw_fd()));
    manager.start(&[("GATEON_WORKERS", "1")])?;
    assert_eq!(manager.until(5)?.len(), 5);

    manager.stop()?;
    manager.start(&[("GATEON_SOCKET_HANDOFF", "false")])?;
    assert_eq!(manager.until(0)?, [""; 0]);
    manager.stop()?;
    assert!(TcpStream::connect(management).is_err());
    Ok(())
}
