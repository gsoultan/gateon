// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What toolchains expect of an operating system (`wasi_snapshot_preview1`).
//! There is none: no files, no network, no environment. There are the time
//! and random numbers, and what is printed goes nowhere.

use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand;
use wasmi::{Caller, Error, ExternType, Linker, Module, Val};

use super::Guest;
use super::host::{charge, part};

const NAME: &str = "wasi_snapshot_preview1";
/// The numbers of what goes wrong: no such file, a wrong argument, no such
/// function.
const NO_FILE: i32 = 8;
const WRONG: i32 = 28;
const NO_SUCH: i32 = 52;

fn put(caller: &mut Caller<'_, Guest>, at: u32, bytes: &[u8]) -> Result<(), Error> {
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    part(caller, at, length)?.copy_from_slice(bytes);
    Ok(())
}

/// There are none, and they take no room.
fn none(mut caller: Caller<'_, Guest>, count: u32, size: u32) -> Result<i32, Error> {
    charge(&mut caller, 0)?;
    put(&mut caller, count, &[0; 4])?;
    put(&mut caller, size, &[0; 4])?;
    Ok(0)
}

fn time(mut caller: Caller<'_, Guest>, clock: i32, _: i64, to: u32) -> Result<i32, Error> {
    static BEGAN: OnceLock<Instant> = OnceLock::new();
    charge(&mut caller, 0)?;
    let now = match clock {
        0 => SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default(),
        1 => BEGAN.get_or_init(Instant::now).elapsed(),
        _ => return Ok(WRONG),
    };
    put(&mut caller, to, &u64::try_from(now.as_nanos()).unwrap_or(u64::MAX).to_le_bytes())?;
    Ok(0)
}

fn random(mut caller: Caller<'_, Guest>, to: u32, length: u32) -> Result<i32, Error> {
    // A byte of these takes much longer than one that is copied.
    charge(&mut caller, (length as usize).saturating_mul(8))?;
    rand::fill(part(&mut caller, to, length)?).map_err(|_| Error::new("there are no random numbers"))?;
    Ok(0)
}

/// Says that all of it was written.
fn write(mut caller: Caller<'_, Guest>, file: i32, parts: u32, count: u32, written: u32) -> Result<i32, Error> {
    charge(&mut caller, (count as usize).saturating_mul(8))?;
    if !(1..=2).contains(&file) {
        return Ok(NO_FILE);
    }
    let all = part(&mut caller, parts, count.saturating_mul(8))?;
    let lengths = all.as_chunks::<8>().0.iter().map(|[.., a, b, c, d]| u32::from_le_bytes([*a, *b, *c, *d]));
    let length = lengths.fold(0, u32::saturating_add);
    put(&mut caller, written, &length.to_le_bytes())?;
    Ok(0)
}

/// Answers whatever else a module asks for that there is no such thing. Most
/// of them never call it.
fn refuse(linker: &mut Linker<Guest>, module: &Module) {
    for import in module.imports().filter(|import| import.module() == NAME) {
        let ExternType::Func(of) = import.ty() else { continue };
        let why = if import.name().starts_with("fd_") { NO_FILE } else { NO_SUCH };
        // One of that name that is there already stays.
        let _ = linker.func_new(NAME, import.name(), of.clone(), move |mut caller, _, left| {
            charge(&mut caller, 0)?;
            left.iter_mut().for_each(|one| *one = Val::I32(why));
            Ok(())
        });
    }
}

pub(super) fn define(linker: &mut Linker<Guest>, module: &Module) -> Result<(), Error> {
    linker.func_wrap(NAME, "args_sizes_get", none)?;
    linker.func_wrap(NAME, "environ_sizes_get", none)?;
    linker.func_wrap(NAME, "args_get", |_: u32, _: u32| 0)?;
    linker.func_wrap(NAME, "environ_get", |_: u32, _: u32| 0)?;
    linker.func_wrap(NAME, "sched_yield", || 0)?;
    linker.func_wrap(NAME, "clock_time_get", time)?;
    linker.func_wrap(NAME, "random_get", random)?;
    linker.func_wrap(NAME, "fd_write", write)?;
    linker.func_wrap(NAME, "proc_exit", |code: i32| -> Result<(), Error> { Err(Error::i32_exit(code)) })?;
    refuse(linker, module);
    Ok(())
}
