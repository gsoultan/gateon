// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the gateway tells the programs, and what they tell the gateway.
//!
//! An IPv6 client is given a whole /64 and can send from any address in it, so
//! blocks and limits are by the /64. All else is by the address.
//!
//! A table that the packets fill forgets what it has not seen for longest: with
//! invented senders it would be full in no time, and would then take nobody
//! new. A table that the gateway fills does not forget.

use core::arch::asm;

use aya_ebpf::bindings::BPF_F_NO_PREALLOC;
use aya_ebpf::macros::map;
use aya_ebpf::maps::lpm_trie::{Key, LpmTrie};
use aya_ebpf::maps::{Array, HashMap, LruHashMap, PerCpuArray};

use crate::packet::{Address, V4, V6};

/// The steps of the longest knock.
pub const STEPS: u32 = 8;

/// What the gateway set.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Settings {
    /// The time between two packets that a sender has to keep in the long run,
    /// in nanoseconds, or 0 when nobody is limited.
    pub every: u64,
    /// How long the port stays open to who knocked and does not use it, in
    /// nanoseconds.
    pub unused: u64,
    /// The packets that it may send at once.
    pub burst: u32,
    /// The port of the dashboard, or 0.
    pub port: u32,
    /// Whether that port opens to those who knock.
    pub is_knocking: u32,
    /// Whether that port is open to those on the list alone.
    pub is_listed: u32,
}

/// What a sender may still send.
#[repr(C)]
pub struct Bucket {
    /// When it was last filled up, in nanoseconds.
    pub filled: u64,
    /// The packets left in it.
    pub left: u64,
}

/// How far a sender has knocked.
#[repr(C)]
pub struct Knocking {
    /// The step that is next.
    pub step: u32,
    /// Nothing: the kernel wants no byte left unsaid.
    pub unused: u32,
    /// When the last one was, in nanoseconds.
    pub at: u64,
}

/// Why a packet was dropped: the place where it is counted.
#[derive(Clone, Copy)]
pub enum Reason {
    /// The sender is blocked.
    Blocked = 0,
    /// The port of the dashboard is not open to the sender.
    Closed = 1,
    /// The sender sends too much.
    Limited = 2,
    /// The sender opens connections and finishes none.
    Flood = 3,
    /// It opens a connection and carries IP options.
    Options = 4,
}

#[map(name = "blocked")]
static BLOCKED: HashMap<V4, u8> = HashMap::with_max_entries(65_536, BPF_F_NO_PREALLOC);
#[map(name = "blocked6")]
static BLOCKED6: HashMap<u64, u8> = HashMap::with_max_entries(16_384, BPF_F_NO_PREALLOC);
#[map(name = "spared")]
static SPARED: LpmTrie<V4, u8> = LpmTrie::with_max_entries(1_024, BPF_F_NO_PREALLOC);
#[map(name = "spared6")]
static SPARED6: LpmTrie<V6, u8> = LpmTrie::with_max_entries(1_024, BPF_F_NO_PREALLOC);
#[map(name = "listed")]
static LISTED: LpmTrie<V4, u8> = LpmTrie::with_max_entries(1_024, BPF_F_NO_PREALLOC);
#[map(name = "listed6")]
static LISTED6: LpmTrie<V6, u8> = LpmTrie::with_max_entries(1_024, BPF_F_NO_PREALLOC);
#[map(name = "knocks")]
static KNOCKS: LruHashMap<V4, Knocking> = LruHashMap::with_max_entries(1_024, 0);
#[map(name = "knocks6")]
static KNOCKS6: LruHashMap<V6, Knocking> = LruHashMap::with_max_entries(1_024, 0);
#[map(name = "opened")]
static OPENED: LruHashMap<V4, u64> = LruHashMap::with_max_entries(1_024, 0);
#[map(name = "opened6")]
static OPENED6: LruHashMap<V6, u64> = LruHashMap::with_max_entries(1_024, 0);
#[map(name = "buckets")]
static BUCKETS: LruHashMap<V4, Bucket> = LruHashMap::with_max_entries(10_240, 0);
#[map(name = "buckets6")]
static BUCKETS6: LruHashMap<u64, Bucket> = LruHashMap::with_max_entries(10_240, 0);
#[map(name = "opening")]
static OPENING: LruHashMap<V4, u32> = LruHashMap::with_max_entries(65_536, 0);
#[map(name = "opening6")]
static OPENING6: LruHashMap<V6, u32> = LruHashMap::with_max_entries(16_384, 0);
#[map(name = "seen")]
static SEEN: LruHashMap<V4, u64> = LruHashMap::with_max_entries(10_240, 0);
#[map(name = "seen6")]
static SEEN6: LruHashMap<V6, u64> = LruHashMap::with_max_entries(10_240, 0);
#[map(name = "sequence")]
static SEQUENCE: Array<u32> = Array::with_max_entries(STEPS, 0);
#[map(name = "served")]
static SERVED: Array<u64> = Array::with_max_entries(1_024, 0);
#[map(name = "settings")]
static SETTINGS: Array<Settings> = Array::with_max_entries(1, 0);
#[map(name = "drops")]
static DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(8, 0);

/// The tables of one kind of address.
pub trait Sender: Address + 'static {
    /// The bits of an address.
    const BITS: u32;
    /// Whom the gateway blocked.
    const BLOCKED: &'static HashMap<Self::Net, u8>;
    /// The networks that are never blocked nor limited.
    const SPARED: &'static LpmTrie<Self, u8>;
    /// The networks that the port of the dashboard is open to.
    const LISTED: &'static LpmTrie<Self, u8>;
    /// How far each has knocked.
    const KNOCKS: &'static LruHashMap<Self, Knocking>;
    /// When each that knocked rightly last used the port of the dashboard.
    const OPENED: &'static LruHashMap<Self, u64>;
    /// What each may still send.
    const BUCKETS: &'static LruHashMap<Self::Net, Bucket>;
    /// The connections each opened since it last sent anything else.
    const OPENING: &'static LruHashMap<Self, u32>;
    /// The packets of each.
    const SEEN: &'static LruHashMap<Self, u64>;
}

impl Sender for V4 {
    const BITS: u32 = 32;
    const BLOCKED: &'static HashMap<Self::Net, u8> = &BLOCKED;
    const SPARED: &'static LpmTrie<Self, u8> = &SPARED;
    const LISTED: &'static LpmTrie<Self, u8> = &LISTED;
    const KNOCKS: &'static LruHashMap<Self, Knocking> = &KNOCKS;
    const OPENED: &'static LruHashMap<Self, u64> = &OPENED;
    const BUCKETS: &'static LruHashMap<Self::Net, Bucket> = &BUCKETS;
    const OPENING: &'static LruHashMap<Self, u32> = &OPENING;
    const SEEN: &'static LruHashMap<Self, u64> = &SEEN;
}

impl Sender for V6 {
    const BITS: u32 = 128;
    const BLOCKED: &'static HashMap<Self::Net, u8> = &BLOCKED6;
    const SPARED: &'static LpmTrie<Self, u8> = &SPARED6;
    const LISTED: &'static LpmTrie<Self, u8> = &LISTED6;
    const KNOCKS: &'static LruHashMap<Self, Knocking> = &KNOCKS6;
    const OPENED: &'static LruHashMap<Self, u64> = &OPENED6;
    const BUCKETS: &'static LruHashMap<Self::Net, Bucket> = &BUCKETS6;
    const OPENING: &'static LruHashMap<Self, u32> = &OPENING6;
    const SEEN: &'static LruHashMap<Self, u64> = &SEEN6;
}

/// What the gateway set.
#[inline(always)]
pub fn settings() -> Option<&'static Settings> {
    SETTINGS.get(0)
}

/// The port that a step of the knock is at.
#[inline(always)]
pub fn step(at: u32) -> Option<u32> {
    SEQUENCE.get(at).copied().filter(|port| *port != 0)
}

/// Counts a packet that is dropped.
#[inline(always)]
pub fn dropped(why: Reason) {
    if let Some(count) = DROPS.get_ptr_mut(why as u32) {
        // SAFETY: the table gave it, and each processor has a count of its own.
        unsafe { *count += 1 };
    }
}

/// Counts a packet of a sender.
#[inline(always)]
pub fn seen<S: Sender>(from: &S) {
    match S::SEEN.get_ptr_mut(from) {
        Some(count) => {
            // SAFETY: the table gave it, aligned, and it stays while the program
            // runs. The sum is made in one step, whatever other processors do.
            unsafe { asm!("lock *(u64 *)({0} + 0) += {1}", in(reg) count, in(reg) 1_u64, options(nostack)) };
        }
        // It fails when the table is busy; then one packet is not counted.
        None => drop(S::SEEN.insert(from, &1, 0)),
    }
}

/// Whether the gateway blocked a sender.
#[inline(always)]
pub fn is_blocked<S: Sender>(net: &S::Net) -> bool {
    S::BLOCKED.get_ptr(net).is_some()
}

/// Whether a sender is never blocked nor limited.
#[inline(always)]
pub fn is_spared<S: Sender>(from: &S) -> bool {
    S::SPARED.get(&Key::new(S::BITS, *from)).is_some()
}

/// Whether a sender is on the list for the port of the dashboard.
#[inline(always)]
pub fn is_listed<S: Sender>(from: &S) -> bool {
    S::LISTED.get(&Key::new(S::BITS, *from)).is_some()
}

/// Whether the gateway listens at a port.
#[inline(always)]
pub fn is_served(port: u16) -> bool {
    SERVED.get(u32::from(port >> 6)).is_some_and(|ports| ports >> (port & 63) & 1 == 1)
}

/// The connections that a sender opened since it last sent anything else,
/// before this one, which is counted unless there were `most`.
#[inline(always)]
pub fn opening<S: Sender>(from: &S, most: u32) -> u32 {
    let Some(count) = S::OPENING.get_ptr_mut(from) else {
        let _ = S::OPENING.insert(from, &1, 0);
        return 0;
    };
    // SAFETY: the table gave it, aligned, and it stays while the program runs.
    let before = unsafe { count.read_volatile() };
    if before < most {
        // SAFETY: as above, and the sum is made in one step.
        unsafe { asm!("lock *(u32 *)({0} + 0) += {1}", in(reg) count, in(reg) 1_u64, options(nostack)) };
    }
    before
}

/// Forgets the connections that a sender opened.
#[inline(always)]
pub fn opened<S: Sender>(from: &S) {
    // It fails when there were none.
    let _ = S::OPENING.remove(from);
}
