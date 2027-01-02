// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Giving a network interface an address and taking it away again, and the
//! socket on which gateways tell each other who has it.
//!
//! The kernel is asked directly (rtnetlink): the gateway's image has no `ip`
//! program. It gets each address for a few seconds only, and is asked again
//! while the gateway lives; so a gateway that was killed does not keep what
//! another has by then.

use std::ffi::OsString;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};

use beerus::{Code, Error, Result};
use nix::errno::Errno;
use nix::ifaddrs::getifaddrs;
use nix::net::if_::if_nametoindex;
use nix::sys::socket::{
    AddressFamily, LinkAddr, MsgFlags, SockFlag, SockProtocol, SockType, SockaddrIn, bind, recv, send, setsockopt, socket,
    sockopt,
};

use crate::domain::announce::{Mac, frame};
use crate::domain::election::WORD;

/// Where VRRP speaks, and the port this gateway does on.
const GROUP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 18), 8946);
/// How many packets are read at once: a flood must not keep the gateway.
const MOST: usize = 1_024;

/// What rtnetlink calls them (`linux/rtnetlink.h`, `linux/if_addr.h`).
const ADD: (u16, u16) = (20, 0x1 | 0x4 | 0x100 | 0x400);
const REMOVE: (u16, u16) = (21, 0x1 | 0x4);
const ADDRESS: u16 = 1;
const LOCAL: u16 = 2;
const CACHEINFO: u16 = 6;
const FLAGS: u16 = 8;
/// Nobody is asked whether the address is free: that takes a second, and it
/// was decided already.
const NO_DETECTION: u32 = 0x02;

fn failed(what: &str, interface: &str, e: impl Into<io::Error>) -> Error {
    let e: io::Error = e.into();
    let why = if e.kind() == io::ErrorKind::PermissionDenied {
        "the gateway lacks the capability CAP_NET_ADMIN or CAP_NET_RAW".to_owned()
    } else {
        e.to_string()
    };
    Error::new(Code::UNAVAILABLE, format!("{what} at the interface {interface:?}: {why}"))
}

/// One attribute, in multiples of four bytes.
fn attribute(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend(u16::try_from(value.len() + 4).unwrap_or(u16::MAX).to_ne_bytes());
    out.extend(kind.to_ne_bytes());
    out.extend(value);
    out.resize(out.len().next_multiple_of(4), 0);
}

/// The request for an address, for `lease` seconds.
fn request((kind, flags): (u16, u16), index: u32, (ip, length): (IpAddr, u8), lease: u32) -> Vec<u8> {
    let (family, bytes) = match ip {
        IpAddr::V4(ip) => (AddressFamily::Inet, ip.octets().to_vec()),
        IpAddr::V6(ip) => (AddressFamily::Inet6, ip.octets().to_vec()),
    };
    let mut rest = vec![u8::try_from(family as i32).unwrap_or_default(), length, 0, 0];
    rest.extend(index.to_ne_bytes());
    attribute(&mut rest, LOCAL, &bytes);
    attribute(&mut rest, ADDRESS, &bytes);
    if kind == ADD.0 {
        // For IPv6 no connection of the gateway's own begins at it.
        let preferred = if ip.is_ipv4() { lease } else { 0 };
        attribute(&mut rest, CACHEINFO, &[preferred, lease, 0, 0].map(u32::to_ne_bytes).concat());
        if ip.is_ipv6() {
            attribute(&mut rest, FLAGS, &NO_DETECTION.to_ne_bytes());
        }
    }
    let mut out = u32::try_from(rest.len() + 16).unwrap_or(u32::MAX).to_ne_bytes().to_vec();
    out.extend([kind, flags].map(u16::to_ne_bytes).concat());
    // Its number, and that it is for the kernel.
    out.extend([1_u32, 0].map(u32::to_ne_bytes).concat());
    out.extend(rest);
    out
}

/// Asks the kernel, and waits for what it says, which is there at once.
fn ask(request: &[u8]) -> Result<(), Errno> {
    let flags = SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK;
    let kernel = socket(AddressFamily::Netlink, SockType::Raw, flags, SockProtocol::NetlinkRoute)?;
    send(kernel.as_raw_fd(), request, MsgFlags::empty())?;
    let mut answer = [0; 1_024];
    let length = recv(kernel.as_raw_fd(), &mut answer, MsgFlags::empty())?;
    // After the head it says what went wrong, as a negative number.
    let code = answer.get(16..length.min(20)).and_then(|code| code.try_into().ok()).map(i32::from_ne_bytes);
    match code {
        Some(0) => Ok(()),
        Some(code) => Err(Errno::from_raw(-code)),
        None => Err(Errno::EPROTO),
    }
}

/// Gives the interface an address for `lease` seconds, or for so long again.
///
/// # Errors
/// Why it does not have it.
pub fn hold(interface: &str, address: (IpAddr, u8), lease: u32) -> Result<()> {
    let what = || format!("the shared address {} cannot be held", address.0);
    let index = if_nametoindex(interface).map_err(|e| failed(&what(), interface, e))?;
    ask(&request(ADD, index, address, lease)).map_err(|e| failed(&what(), interface, e))
}

/// Takes an address from the interface. Whether it had it.
///
/// # Errors
/// Why it may still have it.
pub fn release(interface: &str, address: (IpAddr, u8)) -> Result<bool> {
    let what = || format!("the shared address {} cannot be given up", address.0);
    let index = if_nametoindex(interface).map_err(|e| failed(&what(), interface, e))?;
    match ask(&request(REMOVE, index, address, 0)) {
        Ok(()) => Ok(true),
        Err(Errno::EADDRNOTAVAIL) => Ok(false),
        Err(e) => Err(failed(&what(), interface, e)),
    }
}

/// The first IPv4 address an interface has.
pub fn address_of(interface: &str) -> Option<Ipv4Addr> {
    let of_it = getifaddrs().ok()?.filter(|one| one.interface_name == interface);
    of_it.into_iter().find_map(|one| one.address?.as_sockaddr_in().map(SockaddrIn::ip))
}

/// The card of an interface.
fn card(interface: &str) -> Result<LinkAddr> {
    let mut all = getifaddrs().map_err(|e| failed("nothing can be announced", interface, e))?;
    let found = all.find_map(|one| one.address.filter(|_| one.interface_name == interface)?.as_link_addr().copied());
    found.ok_or_else(|| failed("nothing can be announced", interface, Errno::ENODEV))
}

/// Tells the network that the addresses are here now.
///
/// # Errors
/// Why nobody was told.
pub fn announce(interface: &str, addresses: &[(IpAddr, u8)]) -> Result<()> {
    let told = |e| failed("nothing can be announced", interface, e);
    let card = card(interface)?;
    let mac: Mac = card.addr().unwrap_or_default();
    let flags = SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK;
    let wire: OwnedFd = socket(AddressFamily::Packet, SockType::Raw, flags, None).map_err(told)?;
    bind(wire.as_raw_fd(), &card).map_err(told)?;
    for (ip, _) in addresses {
        send(wire.as_raw_fd(), &frame(*ip, mac), MsgFlags::empty()).map_err(told)?;
    }
    Ok(())
}

/// Where the gateways of one network hear each other.
#[derive(Debug)]
pub struct Ether {
    socket: UdpSocket,
    /// The interface, and the number the kernel has for it.
    card: (String, u32),
}

impl Ether {
    /// Listens at the interface.
    ///
    /// # Errors
    /// Why nobody can be heard.
    pub fn open(interface: &str) -> Result<Self> {
        let told = |e: io::Error| failed("no other gateway can be heard", interface, e);
        let index = if_nametoindex(interface).map_err(|e| told(e.into()))?;
        let own = address_of(interface).ok_or_else(|| told(io::Error::other("it has no IPv4 address")))?;
        // It is tied to the interface first: then it is in nobody's way at
        // another one.
        let begin = || -> Result<OwnedFd, Errno> {
            let socket = socket(AddressFamily::Inet, SockType::Datagram, SockFlag::SOCK_CLOEXEC, None)?;
            setsockopt(&socket, sockopt::BindToDevice, &OsString::from(interface))?;
            bind(socket.as_raw_fd(), &SockaddrIn::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, GROUP.port())))?;
            Ok(socket)
        };
        let socket = UdpSocket::from(begin().map_err(|e| told(e.into()))?);
        let ready = || {
            socket.join_multicast_v4(GROUP.ip(), &own)?;
            socket.set_multicast_loop_v4(false)?;
            socket.set_nonblocking(true)
        };
        ready().map_err(told)?;
        Ok(Self { socket, card: (interface.to_owned(), index) })
    }

    /// Whether the interface is still the one it was.
    pub fn is_good(&self) -> bool {
        let (name, index) = &self.card;
        if_nametoindex(name.as_str()).is_ok_and(|now| now == *index)
    }

    /// Says something to all of them.
    ///
    /// # Errors
    /// Why nobody hears it.
    pub fn say(&self, word: &[u8]) -> Result<()> {
        let sent = self.socket.send_to(word, GROUP);
        sent.map(drop).map_err(|e| failed("the other gateways cannot be told", &self.card.0, e))
    }

    /// What was said since, as far as it can be a word.
    pub fn hear(&self) -> Vec<Vec<u8>> {
        let mut all = Vec::new();
        for _ in 0..MOST {
            let mut packet = [0; WORD + 1];
            match self.socket.recv_from(&mut packet) {
                Ok((WORD, _)) => all.extend(packet.get(..WORD).map(<[u8]>::to_vec)),
                Ok(_) => {}
                Err(_) => break,
            }
        }
        all
    }
}
