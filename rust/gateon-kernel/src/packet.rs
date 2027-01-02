// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Reads the headers of a packet.
//!
//! The kernel's proof asks two things of every read: that it was compared with
//! the end of the packet, and, of a loader without the right to read kernel
//! memory, that its distance from the start is a number in the program and not
//! one that the packet says. So each distance that a header can have is a case
//! of its own here.

use core::arch::asm;

/// The bytes of an Ethernet header.
const ETHERNET: usize = 14;
/// The bytes of an IPv4 header without options.
const IPV4: usize = 20;
/// The bytes of an IPv6 header.
const IPV6: usize = 40;
/// The bytes of a packet that hold all the headers that are read.
pub const HEADERS: u32 = 14 + 60 + 20;

/// The header after this one splits a packet into parts.
const FRAGMENT: u8 = 44;
/// The header after this one is for every router.
const HOP_BY_HOP: u8 = 0;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;
/// Nothing follows.
const NOTHING: u8 = 59;

const SYN: u16 = 0x02;
const ACK: u16 = 0x10;
/// In place of flags that could not be read.
const UNREAD: u16 = 0x100;

/// A sender's address.
pub trait Address: Copy {
    /// What one sender has for itself: an IPv4 address, or an IPv6 /64.
    type Net: Copy;
    /// That of this address.
    fn net(&self) -> Self::Net;
}

/// An IPv4 address, as it is in the packet.
pub type V4 = u32;
/// An IPv6 address, as it is in the packet.
pub type V6 = [u64; 2];

impl Address for V4 {
    type Net = u32;
    #[inline(always)]
    fn net(&self) -> u32 {
        *self
    }
}

impl Address for V6 {
    type Net = u64;
    #[inline(always)]
    fn net(&self) -> u64 {
        let [net, _] = *self;
        net
    }
}

/// The bytes that a program was given.
#[derive(Clone, Copy)]
pub struct Packet {
    /// Where they start.
    pub start: usize,
    /// Where they end.
    pub end: usize,
}

/// What is known of the header of TCP or UDP.
#[derive(Clone, Copy)]
pub struct Inner {
    /// Whether it is TCP.
    pub is_tcp: bool,
    /// The port it is for; 0 when it could not be read.
    pub port: u16,
    /// The flags of TCP, or `UNREAD`. An `Option` would leave whatever the
    /// register held before in place of the flags that are not there, and the
    /// kernel refuses to have a pointer handled as if it were one of them.
    flags: u16,
    /// Whether what follows is a header that is not understood here, so that
    /// the port could be any.
    pub is_hidden: bool,
}

impl Inner {
    /// Of a packet whose header is elsewhere, or that has none.
    const NONE: Self = Self { is_tcp: false, port: 0, flags: UNREAD, is_hidden: false };
    const HIDDEN: Self = Self { is_hidden: true, ..Self::NONE };

    /// Whether it opens a connection, where that can be told.
    #[inline(always)]
    pub fn is_opening(&self) -> Option<bool> {
        (self.flags != UNREAD).then_some(self.flags & SYN != 0 && self.flags & ACK == 0)
    }
}

/// An IPv4 packet.
pub struct Ipv4 {
    /// Its sender.
    pub from: V4,
    /// Whether its header has options.
    pub has_options: bool,
    /// What it carries.
    pub inner: Inner,
}

/// An IPv6 packet.
pub struct Ipv6 {
    /// Its sender.
    pub from: V6,
    /// What it carries.
    pub inner: Inner,
}

/// What a packet is.
pub enum Kind {
    /// IPv4.
    V4(Ipv4),
    /// IPv6.
    V6(Ipv6),
    /// Anything else, or too short to be either.
    Other,
}

impl Packet {
    /// Reads `N` bytes that are `AT` bytes from the start, if there are so many.
    #[inline(always)]
    fn bytes<const AT: usize, const N: usize>(self) -> Option<[u8; N]> {
        let mut from = self.start + AT;
        // The compiler would join the cases of a header's length to one sum
        // again, which is what the kernel refuses. It does not look in here.
        // SAFETY: it does nothing.
        unsafe { asm!("/* {0} */", inout(reg) from, options(nomem, nostack, preserves_flags)) };
        if from + N > self.end {
            return None;
        }
        // SAFETY: the bytes from there are in the packet, as was just seen, and
        // an array of bytes may be anywhere.
        Some(unsafe { *(from as *const [u8; N]) })
    }

    /// Reads the header of TCP or UDP, which is `AT` bytes from the start.
    ///
    /// The port and the flags are read each for itself. A first part may be as
    /// short as eight bytes, and a connection split that way is put together
    /// again by the system and would have passed here unseen.
    #[inline(always)]
    fn inner<const AT: usize, const FLAGS: usize>(self, kind: u8) -> Inner {
        let port = match self.bytes::<AT, 4>() {
            Some([_, _, high, low]) => u16::from_be_bytes([high, low]),
            None => 0,
        };
        let is_tcp = kind == TCP;
        let flags = match self.bytes::<FLAGS, 1>() {
            Some([flags]) if is_tcp => u16::from(flags),
            _ => UNREAD,
        };
        Inner { is_tcp, port, flags, is_hidden: false }
    }

    /// What it is, and what it carries.
    #[inline(always)]
    pub fn kind(self) -> Kind {
        match self.bytes::<12, 2>() {
            Some([0x08, 0x00]) => self.ipv4().map_or(Kind::Other, Kind::V4),
            Some([0x86, 0xdd]) => self.ipv6().map_or(Kind::Other, Kind::V6),
            _ => Kind::Other,
        }
    }

    #[inline(always)]
    fn ipv4(self) -> Option<Ipv4> {
        let [first, _, _, _, _, _, high, low, _, kind] = self.bytes::<ETHERNET, 10>()?;
        self.bytes::<ETHERNET, IPV4>()?;
        let from = u32::from_ne_bytes(self.bytes::<{ ETHERNET + 12 }, 4>()?);
        let words = first & 0x0f;
        // Only the first part of a packet has the header that follows.
        let is_later = u16::from_be_bytes([high, low]) & 0x1fff != 0;
        let inner = if is_later { Inner { is_tcp: kind == TCP, ..Inner::NONE } } else { self.after(words, kind) };
        Some(Ipv4 { from, has_options: words > 5, inner })
    }

    /// What follows an IPv4 header of so many words.
    #[inline(always)]
    fn after(self, words: u8, kind: u8) -> Inner {
        macro_rules! at {
            ($bytes:literal) => {
                self.inner::<{ ETHERNET + $bytes }, { ETHERNET + $bytes + 13 }>(kind)
            };
        }
        match words {
            5 => at!(20),
            6 => at!(24),
            7 => at!(28),
            8 => at!(32),
            9 => at!(36),
            10 => at!(40),
            11 => at!(44),
            12 => at!(48),
            13 => at!(52),
            14 => at!(56),
            15 => at!(60),
            _ => Inner { is_tcp: kind == TCP, ..Inner::NONE },
        }
    }

    #[inline(always)]
    fn ipv6(self) -> Option<Ipv6> {
        let [_, _, _, _, _, _, next, _] = self.bytes::<ETHERNET, 8>()?;
        let net = u64::from_ne_bytes(self.bytes::<{ ETHERNET + 8 }, 8>()?);
        let rest = u64::from_ne_bytes(self.bytes::<{ ETHERNET + 16 }, 8>()?);
        self.bytes::<{ ETHERNET + 24 }, 16>()?;
        Some(Ipv6 { from: [net, rest], inner: self.beyond(next) })
    }

    /// What follows an IPv6 header: at once, after one header of a part, or
    /// after one header for routers of the least length. The last is how a
    /// machine says which groups it listens to, and a switch that does not hear
    /// it stops passing on what neighbours find each other by.
    #[inline(always)]
    fn beyond(self, next: u8) -> Inner {
        if next != FRAGMENT && next != HOP_BY_HOP {
            return self.last::<{ ETHERNET + IPV6 }, { ETHERNET + IPV6 + 13 }>(next);
        }
        let Some([inner, length, high, low, ..]) = self.bytes::<{ ETHERNET + IPV6 }, 8>() else {
            return Inner::HIDDEN;
        };
        if next == FRAGMENT {
            if u16::from_be_bytes([high, low]) & 0xfff8 != 0 {
                return Inner::NONE;
            }
        } else if length != 0 {
            return Inner::HIDDEN;
        }
        self.last::<{ ETHERNET + IPV6 + 8 }, { ETHERNET + IPV6 + 8 + 13 }>(inner)
    }

    #[inline(always)]
    fn last<const AT: usize, const FLAGS: usize>(self, kind: u8) -> Inner {
        match kind {
            TCP | UDP => self.inner::<AT, FLAGS>(kind),
            ICMPV6 | NOTHING => Inner::NONE,
            _ => Inner::HIDDEN,
        }
    }
}
