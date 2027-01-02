// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The gateway's filter inside the kernel: it drops what comes from a blocked
//! address before the system spends anything on it.
//!
//! There are two programs that do the same. `gateon_wire` sees a packet first of
//! all, in the network driver. `gateon_ingress` sees it a little later, and is
//! for the machines whose driver cannot run the first. The gateway attaches one
//! of them, and tells it what to do through the tables.
//!
//! The kernel proves that a program ends and reads nothing but the packet
//! before it loads it. It is strictest with a loader that may not read the
//! kernel's memory, and the gateway asks for no such right. That is why every
//! header is read at a distance known when this is compiled; see `packet`.

#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]

mod checks;
mod ingress;
mod knock;
mod limit;
mod packet;
mod tables;
mod wire;

/// The kernel shares some of its functions only with programs under its own
/// license. None of those is used; this says what the program is under.
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

/// Nothing here panics. The compiler wants to know what would happen.
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
