// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Listening sockets that the service manager holds while no gateway runs.

use std::ffi::{OsStr, OsString};
use std::io::IoSlice;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixDatagram;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use beerus::{Code, Error, Result};
use listenfd::ListenFd;
use nix::sys::socket::{ControlMessage, MsgFlags, UnixAddr, getsockopt, sendmsg, sockopt};

/// The most it is given, as `FileDescriptorStoreMax` of the unit says.
pub const MOST: usize = 64;
/// How long it may take to read what it is told.
const PATIENCE: Duration = Duration::from_secs(1);

/// What a socket is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wire {
    /// Connections.
    Tcp,
    /// Datagrams.
    Udp,
}

/// Where a socket is, and what may be there beside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spot {
    /// What it is for.
    pub wire: Wire,
    /// The address it is bound to.
    pub addr: SocketAddr,
    /// Whether others of this gateway may be at the same address. One that
    /// was opened without that keeps them all away.
    pub is_shared: bool,
}

#[derive(Debug)]
enum Socket {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

impl Socket {
    fn spot(&self) -> Result<Spot> {
        let (wire, addr, is_shared) = match self {
            Self::Tcp(one) if !getsockopt(one, sockopt::AcceptConn).map_err(Error::internal)? => {
                return Err(Error::internal_msg("nobody listens on it"));
            }
            Self::Tcp(one) => (Wire::Tcp, one.local_addr()?, getsockopt(one, sockopt::ReusePort)),
            Self::Udp(one) => (Wire::Udp, one.local_addr()?, getsockopt(one, sockopt::ReusePort)),
        };
        Ok(Spot { wire, addr, is_shared: is_shared.map_err(Error::internal)? })
    }

    /// The runtime waits for sockets that would block, and one that does not
    /// answers it at once that there is nothing.
    fn blocking(self) -> Result<Self> {
        match &self {
            Self::Tcp(one) => one.set_nonblocking(false)?,
            Self::Udp(one) => one.set_nonblocking(false)?,
        }
        Ok(self)
    }
}

/// One of those it holds.
#[derive(Debug)]
struct Held {
    /// What it calls it.
    name: String,
    /// Where it is, if it is one that can be listened on.
    spot: Option<Spot>,
    /// What it passed on, until somebody listens on it.
    socket: Option<Socket>,
}

#[derive(Debug, Default)]
struct State {
    held: Vec<Held>,
    /// How many of them one address gets.
    each: usize,
}

impl State {
    fn at(&self, spot: Spot) -> usize {
        self.held.iter().filter(|one| one.spot == Some(spot)).count()
    }

    fn free_name(&self, spot: Spot) -> String {
        let wire = if spot.wire == Wire::Tcp { "tcp" } else { "udp" };
        // It allows no colon in a name.
        let place = format!("{wire}-{}", spot.addr).replace(':', "_");
        let is_free = |name: &String| self.held.iter().all(|one| one.name != *name);
        (0..=self.held.len()).map(|at| format!("{place}-{at}")).find(is_free).unwrap_or(place)
    }
}

/// The sockets the service manager holds for this gateway: a client that
/// comes while one gateway ends and the next starts waits in them, and is not
/// refused. Without a service manager there are none.
#[derive(Debug, Default)]
pub struct Handed {
    state: Mutex<State>,
    /// Where the service manager is told.
    notify: Option<OsString>,
}

impl Handed {
    /// Takes what the service manager passed to this process. It is told at
    /// `notify` of what is opened later. Goes once, before there is any
    /// other thread.
    pub fn take(notify: Option<&OsStr>) -> Self {
        let state = State { held: passed(), each: MOST };
        let is_place = |at: &&OsStr| at.as_bytes().starts_with(b"/") || at.as_bytes().starts_with(b"@");
        Self { state: Mutex::new(state), notify: notify.filter(is_place).map(OsStr::to_owned) }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Closes what was passed on and is at none of these addresses, or is
    /// more than so many there: clients would be taken in by a socket that
    /// nobody asks for them. Answers with what was closed.
    ///
    /// # Errors
    /// When the service manager cannot be told.
    pub fn expect(&self, wanted: &[(Spot, usize)]) -> Result<Vec<String>> {
        let mut state = self.state();
        state.each = (MOST / wanted.len().max(1)).max(1);
        let mut left: Vec<(Spot, usize)> = wanted.iter().map(|(spot, most)| (*spot, state.each.min(*most))).collect();
        let (kept, gone): (Vec<Held>, Vec<Held>) = std::mem::take(&mut state.held).into_iter().partition(|one| {
            let place = left.iter_mut().find(|(spot, most)| one.spot == Some(*spot) && *most > 0);
            place.map(|(_, most)| *most -= 1).is_some()
        });
        state.held = kept;
        let names: Vec<String> = gone.into_iter().map(|one| one.name).collect();
        for name in &names {
            // It goes by the name, and lets go of all that have it.
            if state.held.iter().all(|one| one.name != *name) {
                self.tell(&removal(name), &[])?;
            }
        }
        Ok(names)
    }

    /// Has the service manager hold none from now on. What it passed on is
    /// here still: until it has read this, it has the sockets open, and nobody
    /// could open others in their place.
    ///
    /// # Errors
    /// When it cannot be told.
    pub fn leave(&mut self) -> Result<()> {
        for one in &self.state().held {
            self.tell(&removal(&one.name), &[])?;
        }
        self.notify = None;
        Ok(())
    }

    /// How many the service manager holds.
    pub fn len(&self) -> usize {
        self.state().held.len()
    }

    /// Whether one is waiting there.
    pub fn has(&self, spot: Spot) -> bool {
        self.state().held.iter().any(|one| one.spot == Some(spot) && one.socket.is_some())
    }

    fn socket(&self, spot: Spot) -> Option<Socket> {
        let mut state = self.state();
        state.held.iter_mut().filter(|one| one.spot == Some(spot)).find_map(|one| one.socket.take())
    }

    /// One for connections that was passed on.
    pub fn tcp(&self, spot: Spot) -> Option<TcpListener> {
        if let Some(Socket::Tcp(one)) = self.socket(spot) { Some(one) } else { None }
    }

    /// One for datagrams that was passed on.
    pub fn udp(&self, spot: Spot) -> Option<UdpSocket> {
        if let Some(Socket::Udp(one)) = self.socket(spot) { Some(one) } else { None }
    }

    /// Gives the service manager one that was opened. Every address has its
    /// part of what it holds: one at each is enough for nobody to be refused.
    ///
    /// # Errors
    /// When it cannot be told, or none at this address has room.
    pub fn keep(&self, spot: Spot, socket: RawFd) -> Result<()> {
        // What is at any port is at another one the next time.
        if self.notify.is_none() || spot.addr.port() == 0 {
            return Ok(());
        }
        let mut state = self.state();
        let here = state.at(spot);
        if here >= state.each || state.held.len() >= MOST {
            let why = format!("the service manager holds {MOST} sockets at the most");
            return if here > 0 { Ok(()) } else { Err(Error::new(Code::UNAVAILABLE, why)) };
        }
        let name = state.free_name(spot);
        // It is to hold it until it is told otherwise, whatever happens on it.
        self.tell(&format!("FDSTORE=1\nFDPOLL=0\nFDNAME={name}"), &[socket])?;
        state.held.push(Held { name, spot: Some(spot), socket: None });
        Ok(())
    }

    fn tell(&self, what: &str, with: &[RawFd]) -> Result<()> {
        let Some(at) = self.notify.as_deref() else { return Ok(()) };
        let to = match at.as_bytes().strip_prefix(b"@") {
            Some(name) => UnixAddr::new_abstract(name),
            None => UnixAddr::new(at),
        };
        let from = UnixDatagram::unbound()?;
        from.set_write_timeout(Some(PATIENCE))?;
        let rights = [ControlMessage::ScmRights(with)];
        let rights = if with.is_empty() { &[][..] } else { &rights[..] };
        let data = [IoSlice::new(what.as_bytes())];
        let sent = sendmsg(from.as_raw_fd(), &data, rights, MsgFlags::MSG_NOSIGNAL, Some(&to.map_err(Error::internal)?));
        sent.map(drop).map_err(|e| Error::new(Code::UNAVAILABLE, format!("the service manager cannot be told: {e}")))
    }
}

fn removal(name: &str) -> String {
    format!("FDSTOREREMOVE=1\nFDNAME={name}")
}

/// What the service manager passed on. What is no socket to listen on has no
/// place, and is closed.
fn passed() -> Vec<Held> {
    // Without a process, it may be meant for the one that started this.
    if std::env::var_os("LISTEN_PID").is_none() {
        return Vec::new();
    }
    let names = std::env::var("LISTEN_FDNAMES").unwrap_or_default();
    let mut names = names.split(':');
    let mut all = ListenFd::from_env();
    let held = (0..all.len()).map(|at| {
        let socket = one(&mut all, at).and_then(|one| one.blocking().ok());
        let spot = socket.as_ref().and_then(|one| one.spot().ok());
        let socket = socket.filter(|_| spot.is_some());
        Held { name: names.next().unwrap_or_default().to_owned(), spot, socket }
    });
    held.collect()
}

fn one(all: &mut ListenFd, at: usize) -> Option<Socket> {
    if let Ok(Some(one)) = all.take_tcp_listener(at) {
        return Some(Socket::Tcp(one));
    }
    if let Ok(Some(one)) = all.take_udp_socket(at) {
        return Some(Socket::Udp(one));
    }
    if let Ok(Some(other)) = all.take_raw_fd(at) {
        // It is not there, if it cannot be closed.
        let _ = nix::unistd::close(other);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch;

    fn handed(held: Vec<Held>, notify: Option<&OsStr>) -> Handed {
        Handed { state: Mutex::new(State { held, each: MOST }), notify: notify.map(OsStr::to_owned) }
    }

    fn held(name: &str, socket: Socket) -> Result<Held> {
        Ok(Held { name: name.into(), spot: Some(socket.spot()?), socket: Some(socket) })
    }

    fn at(port: u16) -> Spot {
        Spot { wire: Wire::Tcp, addr: ([127, 0, 0, 1], port).into(), is_shared: true }
    }

    /// What the service manager was told since.
    fn told(manager: &UnixDatagram) -> Vec<String> {
        let mut data = [0; 256];
        let next =
            || manager.recv(&mut data).ok().map(|size| String::from_utf8_lossy(data.get(..size).unwrap_or_default()).into());
        std::iter::from_fn(next).collect()
    }

    fn manager(dir: &scratch::Dir) -> Result<(UnixDatagram, OsString)> {
        let at = dir.path().join("notify");
        let manager = UnixDatagram::bind(&at)?;
        manager.set_nonblocking(true)?;
        Ok((manager, at.into_os_string()))
    }

    #[test]
    fn what_nobody_listens_on_is_let_go_and_the_rest_is_passed_on_once() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let (manager, notify) = manager(&dir)?;
        let (kept, moved, other) =
            (TcpListener::bind("127.0.0.1:0")?, TcpListener::bind("127.0.0.1:0")?, UdpSocket::bind("127.0.0.1:0")?);
        let more = kept.try_clone()?;
        let (here, gone) = (kept.local_addr()?, moved.local_addr()?);
        let all = vec![
            held("kept", Socket::Tcp(kept))?,
            held("more", Socket::Tcp(more))?,
            held("moved", Socket::Tcp(moved))?,
            held("kept", Socket::Udp(other))?,
        ];
        let mut handed = handed(all, Some(&notify));
        let spot = Spot { is_shared: false, ..at(here.port()) };
        // One where others may be beside it is another one.
        assert!(!handed.has(at(here.port())));
        assert_eq!(handed.expect(&[(spot, 1)])?, ["more", "moved", "kept"]);
        // That name is one's that stays, too.
        assert_eq!(told(&manager), ["FDSTOREREMOVE=1\nFDNAME=more", "FDSTOREREMOVE=1\nFDNAME=moved"]);
        assert!(std::net::TcpStream::connect(gone).is_err());
        assert!(handed.has(spot));
        assert!(handed.udp(Spot { wire: Wire::Udp, ..spot }).is_none());
        assert_eq!(handed.tcp(spot).map(|one| one.local_addr()).transpose()?, Some(here));
        assert!(handed.tcp(spot).is_none() && !handed.has(spot));
        assert_eq!(handed.len(), 1, "it is held all the same");
        handed.leave()?;
        assert_eq!(told(&manager), ["FDSTOREREMOVE=1\nFDNAME=kept"]);
        handed.keep(at(1), manager.as_raw_fd())?;
        assert_eq!(told(&manager), [""; 0]);
        Ok(())
    }

    #[test]
    fn every_address_has_its_part_of_what_is_held() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let (manager, notify) = manager(&dir)?;
        let one = TcpListener::bind("127.0.0.1:0")?;
        let wanted: Vec<(Spot, usize)> = (1..=25).map(|port| (at(port), 8)).collect();
        let handed = handed(Vec::new(), Some(&notify));
        handed.expect(&wanted)?;
        // Few messages wait at a time.
        let keep = |spot: Spot| handed.keep(spot, one.as_raw_fd()).map(|()| told(&manager));
        let mut all = Vec::new();
        for spot in wanted.iter().flat_map(|(spot, cores)| std::iter::repeat_n(*spot, *cores)) {
            all.extend(keep(spot)?);
        }
        assert_eq!(keep(at(0))?, [""; 0]);
        assert_eq!((all.len(), handed.len()), (50, 50));
        assert_eq!(all.get(1).map(String::as_str), Some("FDSTORE=1\nFDPOLL=0\nFDNAME=tcp-127.0.0.1_1-1"));
        // There is an end to it, which is told where an address has none.
        (26..40).try_for_each(|port| keep(at(port)).map(drop))?;
        assert_eq!(keep(at(40)).map_err(|e| e.code), Err(Code::UNAVAILABLE));
        assert_eq!(keep(at(39))?, [""; 0]);
        Ok(())
    }

    #[test]
    fn a_service_manager_that_is_gone_is_an_error_and_none_is_not() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let (manager, notify) = manager(&dir)?;
        let one = TcpListener::bind("127.0.0.1:0")?;
        drop(manager);
        assert_eq!(handed(Vec::new(), Some(&notify)).keep(at(1), one.as_raw_fd()).map_err(|e| e.code), Err(Code::UNAVAILABLE));
        for place in [None, Some("vsock:2:1234"), Some("")] {
            let handed = Handed::take(place.map(OsStr::new));
            handed.keep(at(1), one.as_raw_fd())?;
            assert_eq!(handed.len(), 0);
        }
        // One in no file, as systemd has in a container.
        let name = format!("gateon-test-{}", std::process::id());
        let to = <std::os::unix::net::SocketAddr as std::os::linux::net::SocketAddrExt>::from_abstract_name(&name)?;
        let manager = UnixDatagram::bind_addr(&to)?;
        manager.set_nonblocking(true)?;
        handed(Vec::new(), Some(OsStr::new(&format!("@{name}")))).keep(at(1), one.as_raw_fd())?;
        assert_eq!(told(&manager).len(), 1);
        Ok(())
    }

    #[test]
    fn what_is_passed_on_has_to_be_listened_on() -> Result<()> {
        let quiet = nix::sys::socket::socket(
            nix::sys::socket::AddressFamily::Inet,
            nix::sys::socket::SockType::Stream,
            nix::sys::socket::SockFlag::empty(),
            None,
        );
        assert!(Socket::Tcp(quiet.map_err(Error::internal)?.into()).spot().is_err());
        Ok(())
    }
}
