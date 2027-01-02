// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Holds a sender to a number of packets in a time.

use aya_ebpf::helpers::bpf_ktime_get_ns;

use crate::tables::{Bucket, Sender, Settings};

/// Whether a sender has sent too much. This packet is counted if not.
#[inline(always)]
pub fn is_over<S: Sender>(net: &S::Net, settings: &Settings) -> bool {
    let (every, burst) = (settings.every, u64::from(settings.burst));
    if every == 0 || burst == 0 {
        return false;
    }
    // SAFETY: it asks the time and has no conditions.
    let now = unsafe { bpf_ktime_get_ns() };
    let Some(bucket) = S::BUCKETS.get_ptr_mut(net) else {
        // It fails when the table is busy; the next packet starts the count.
        let _ = S::BUCKETS.insert(net, &Bucket { filled: now, left: burst - 1 }, 0);
        return false;
    };
    // SAFETY: the table gave it. Two processors may change it at once, and then
    // a packet too many or too few passes; each number stays whole.
    let bucket = unsafe { &mut *bucket };
    let more = now.saturating_sub(bucket.filled).checked_div(every).unwrap_or(0);
    if more > 0 {
        bucket.left = bucket.left.saturating_add(more).min(burst);
        // What is left of the time counts for the next.
        bucket.filled = bucket.filled.wrapping_add(more.wrapping_mul(every));
    }
    if bucket.left == 0 {
        return true;
    }
    bucket.left -= 1;
    false
}
