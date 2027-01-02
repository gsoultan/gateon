// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How much of a request is held to be looked through, by what the host has.

use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use super::control::Control;
use super::holding::Share;
use crate::domain::feed;

const MEGABYTE: u64 = 1024 * 1024;

/// What one request may take, and all of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Room {
    /// The largest body, in bytes.
    pub largest: u64,
    /// How many are looked through at once.
    pub at_once: usize,
    /// What all may take together that are held.
    pub total: u64,
}

impl Control {
    /// For uploads.
    pub fn room_for_uploads(&self) -> Room {
        let (at_once, largest) = match self.tier().as_str() {
            "minimal" => (2, 16),
            "enterprise" => (8, 64),
            _ => (4, 64),
        };
        let (set_at_once, set_largest) = self.env().traffic.uploads;
        let largest = set_largest.map_or(largest, |most| most as u64) * MEGABYTE;
        let at_once = set_at_once.unwrap_or(at_once).max(1);
        Room { largest, at_once, total: largest.saturating_mul(at_once as u64) }
    }

    /// For bodies that are held against a schema.
    pub fn room_for_schemas(&self) -> Room {
        let (at_once, largest) = match self.tier().as_str() {
            "minimal" => (2, MEGABYTE),
            "enterprise" => (16, 4 * MEGABYTE),
            _ => (8, MEGABYTE),
        };
        let (set_largest, set_at_once) = self.env().traffic.schemas;
        let (largest, at_once) = (set_largest.map_or(largest, |most| most as u64), set_at_once.unwrap_or(at_once).max(1));
        Room { largest, at_once, total: self.room_for_uploads().total }
    }

    /// How many of the operator's modules run at once that take long.
    pub fn long_runs(&self) -> usize {
        let usual = match self.tier().as_str() {
            "minimal" => 2,
            "enterprise" => 8,
            _ => 4,
        };
        self.env().traffic.plugins.unwrap_or(usual).max(1)
    }

    /// How many large bodies the firewall looks through, and how many it may
    /// at once.
    pub fn room_for_rules(&self) -> (&AtomicUsize, usize) {
        let usual = match self.tier().as_str() {
            "minimal" => 4,
            "enterprise" => 64,
            _ => 16,
        };
        (&self.walls, self.env().waf.at_once.unwrap_or(usual).max(1))
    }

    /// How many requests one backend works on at once, if there is a limit,
    /// and how long another waits for its turn.
    pub fn room_at_backends(&self) -> (Option<u32>, Duration) {
        let usual = match self.tier().as_str() {
            "minimal" => 256,
            "enterprise" => 8192,
            _ => 1024,
        };
        let (set, patience) = self.env().traffic.at_backends;
        (Some(set.unwrap_or(usual)).filter(|most| *most > 0), patience)
    }

    /// How much the lists of malicious addresses may have together: of the
    /// Internet a sixteenth, and of version 6 what a registry gives one
    /// network.
    pub fn room_for_feeds(&self) -> feed::Room {
        let (entries, megabytes) = match self.tier().as_str() {
            "minimal" => (250_000, 8),
            "enterprise" => (4_000_000, 128),
            _ => (1_000_000, 32),
        };
        let set = self.env().traffic.feeds;
        feed::Room {
            entries: set.entries.map_or(entries, |most| most as u64),
            bytes: set.megabytes.map_or(megabytes, |most| most as u64) * MEGABYTE,
            v4: 1 << (32 - set.v4.unwrap_or(4)),
            v6: 1 << (64 - set.v6.unwrap_or(32)),
        }
    }

    /// What a request has of the memory for bodies: nothing yet.
    pub fn share(&self) -> Share<'_> {
        self.holding.share()
    }
}
