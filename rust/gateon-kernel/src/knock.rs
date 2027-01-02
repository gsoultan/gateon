// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Opens the port of the dashboard to who knocks at the right ports in turn.

use aya_ebpf::helpers::bpf_ktime_get_ns;

use crate::tables::{Knocking, STEPS, Sender, step};

/// The time in which the next knock has to come, in nanoseconds.
const PATIENCE: u64 = 10_000_000_000;

/// Whether a sender has knocked rightly, and was not away for so long since.
#[inline(always)]
pub fn is_opened<S: Sender>(from: &S, unused: u64) -> bool {
    let Some(used) = S::OPENED.get_ptr_mut(from) else { return false };
    // SAFETY: it asks the time and has no conditions.
    let now = unsafe { bpf_ktime_get_ns() };
    // SAFETY: the table gave it, and it stays while the program runs.
    let used = unsafe { &mut *used };
    if now.saturating_sub(*used) > unused {
        return false;
    }
    *used = now;
    true
}

/// Whether a packet for this port is a knock. Who knocks is never answered,
/// whether the knock was the right one or not.
#[inline(always)]
pub fn is_knock<S: Sender>(from: &S, port: u16) -> bool {
    for at in 0..STEPS {
        let Some(expected) = step(at) else { return false };
        if expected == u32::from(port) {
            heard(from, at);
            return true;
        }
    }
    false
}

/// A sender knocked at the port of this step.
#[inline(always)]
fn heard<S: Sender>(from: &S, at: u32) {
    // SAFETY: it asks the time and has no conditions.
    let now = unsafe { bpf_ktime_get_ns() };
    let before = S::KNOCKS.get_ptr_mut(from);
    // SAFETY: the table gave it, and it stays while the program runs.
    let before = before.map(|before| unsafe { &mut *before });
    let next = match before {
        Some(before) if now.saturating_sub(before.at) <= PATIENCE => {
            if before.step != at {
                let _ = S::KNOCKS.remove(from);
                return;
            }
            at + 1
        }
        _ if at == 0 => 1,
        _ => {
            let _ = S::KNOCKS.remove(from);
            return;
        }
    };
    if next < STEPS && step(next).is_some() {
        // Where it fails, the sender has to start again.
        let _ = S::KNOCKS.insert(from, &Knocking { step: next, unused: 0, at: now }, 0);
        return;
    }
    let _ = S::OPENED.insert(from, &now, 0);
    let _ = S::KNOCKS.remove(from);
}
