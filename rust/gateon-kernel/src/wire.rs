// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The program in the network driver.

use aya_ebpf::bindings::xdp_action::{XDP_DROP, XDP_PASS};
use aya_ebpf::macros::xdp;
use aya_ebpf::programs::XdpContext;

use crate::checks::is_dropped;
use crate::packet::Packet;

/// Sees every packet that a network card receives.
#[xdp]
pub fn gateon_wire(ctx: XdpContext) -> u32 {
    if is_dropped(Packet { start: ctx.data(), end: ctx.data_end() }) { XDP_DROP } else { XDP_PASS }
}
