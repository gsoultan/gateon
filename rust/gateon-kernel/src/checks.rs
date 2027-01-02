// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whether a packet is dropped.

use crate::knock::{is_knock, is_opened};
use crate::limit::is_over;
use crate::packet::{Inner, Ipv4, Kind, Packet};
use crate::tables::{
    Reason, Sender, Settings, dropped, is_blocked, is_listed, is_served, is_spared, opened, opening, seen, settings,
};

/// The connections that a sender may open without finishing one. A browser
/// opens six at once; a flood opens thousands.
const UNFINISHED: u32 = 64;

/// Whether a packet is to be dropped.
#[inline(always)]
pub fn is_dropped(packet: Packet) -> bool {
    match packet.kind() {
        Kind::V4(packet) => is_bad(&packet.from, &packet.inner, is_harmful(&packet)),
        Kind::V6(packet) => is_bad(&packet.from, &packet.inner, false),
        Kind::Other => false,
    }
}

/// Whether a packet opens a connection and has IP options, which brings about
/// CVE-2026-98432: the kernel answers such a packet, sent twice, from memory
/// that it has freed. That is before the gateway hears of the connection.
///
/// No honest sender does this, and most routers drop it. Any option will do for
/// the fault, so none is let through. Where the flags cannot be read, a packet
/// was split before them, and the system would put it together again.
#[inline(always)]
fn is_harmful(packet: &Ipv4) -> bool {
    packet.has_options && packet.inner.is_tcp && packet.inner.is_opening().unwrap_or(true)
}

#[inline(always)]
fn is_bad<S: Sender>(from: &S, inner: &Inner, is_harmful: bool) -> bool {
    seen(from);
    // Before all lists: a fault of the kernel is no lockout, and an address on
    // a list can be written into a packet by anybody.
    if is_harmful {
        return drop_for(Reason::Options);
    }
    let Some(settings) = settings() else { return false };
    if let Some(answer) = at_the_gate(from, inner, settings) {
        return answer;
    }
    if is_spared(from) {
        return false;
    }
    let net = from.net();
    if is_blocked::<S>(&net) {
        return drop_for(Reason::Blocked);
    }
    if is_flood(from, inner) {
        return drop_for(Reason::Flood);
    }
    // What comes back from a backend is for a port of no entrypoint, and there
    // may be much of it.
    is_served(inner.port) && is_over::<S>(&net, settings) && drop_for(Reason::Limited)
}

/// Whether the port of the dashboard is shut to a packet, or nothing when the
/// packet has nothing to do with it. Who may come in there is not blocked or
/// limited there, so that nobody can lock themselves out.
///
/// A packet whose port is hidden could be for that port, so it goes on only
/// from who may come in.
#[inline(always)]
fn at_the_gate<S: Sender>(from: &S, inner: &Inner, settings: &Settings) -> Option<bool> {
    let is_knocking = settings.is_knocking != 0;
    if settings.port == 0 || !(is_knocking || settings.is_listed != 0) {
        return None;
    }
    let is_for_it = inner.is_tcp && u32::from(inner.port) == settings.port;
    if is_for_it || inner.is_hidden {
        if is_listed(from) || (is_knocking && is_opened(from, settings.unused)) {
            return is_for_it.then_some(false);
        }
        return Some(drop_for(Reason::Closed));
    }
    (is_knocking && inner.is_tcp && is_knock(from, inner.port)).then_some(true)
}

/// Whether a sender opens connections and finishes none.
#[inline(always)]
fn is_flood<S: Sender>(from: &S, inner: &Inner) -> bool {
    match inner.is_opening() {
        Some(true) => opening(from, UNFINISHED) >= UNFINISHED,
        Some(false) => {
            opened(from);
            false
        }
        None => false,
    }
}

/// Counts a packet and says that it is dropped.
#[inline(always)]
fn drop_for(why: Reason) -> bool {
    dropped(why);
    true
}
