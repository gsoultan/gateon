// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The program in the traffic control of the kernel, for the cards whose
//! driver cannot run the other one.

use aya_ebpf::bindings::{TC_ACT_OK, TC_ACT_SHOT};
use aya_ebpf::macros::classifier;
use aya_ebpf::programs::TcContext;

use crate::checks::is_dropped;
use crate::packet::{HEADERS, Packet};

/// Sees every packet that the system receives from a network card.
#[classifier]
pub fn gateon_ingress(ctx: TcContext) -> i32 {
    // A driver may leave all but the first few bytes of a packet elsewhere, and
    // what is there cannot be read until the kernel has brought it over.
    // Without that, such a packet would pass unseen.
    if ctx.data() + HEADERS as usize > ctx.data_end() {
        // It fails when there is no memory, and then the packet is as it was.
        let _ = ctx.pull_data(ctx.len().min(HEADERS));
    }
    if is_dropped(Packet { start: ctx.data(), end: ctx.data_end() }) { TC_ACT_SHOT } else { TC_ACT_OK }
}
