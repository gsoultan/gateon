// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the gateway offers a module, under the names the Go gateway had.

use wasmi::{Caller, Error, Linker, TrapCode};

use super::{Finding, Guest};
use crate::domain::forward::is_vouched;
use crate::domain::policy::{is_framing, is_token};

/// How much text it may leave behind, and in how many pieces.
const MOST: usize = 64 * 1024;
const PIECES: usize = 64;
/// What a call of the gateway costs at least, in steps.
const CALL: u64 = 100;

/// Takes the steps for so many bytes. What the gateway does for a module is
/// not free because the module does not do it itself.
pub(super) fn charge(caller: &mut Caller<'_, Guest>, bytes: usize) -> Result<(), Error> {
    let left = caller.get_fuel()?.checked_sub(CALL + bytes as u64 / 8);
    caller.set_fuel(left.ok_or(TrapCode::OutOfFuel)?)
}

/// A part of its memory.
pub(super) fn part<'a>(caller: &'a mut Caller<'_, Guest>, at: u32, length: u32) -> Result<&'a mut [u8], Error> {
    let memory = caller.get_export("memory").and_then(wasmi::Extern::into_memory);
    let all = memory.ok_or_else(|| Error::new("it has no memory of that name"))?.data_mut(caller);
    let (from, length) = (at as usize, length as usize);
    all.get_mut(from..from.saturating_add(length)).ok_or_else(|| TrapCode::MemoryOutOfBounds.into())
}

fn text(caller: &mut Caller<'_, Guest>, at: u32, length: u32) -> Result<String, Error> {
    if length as usize > MOST {
        return Err(Error::new("a text is too long"));
    }
    charge(caller, length as usize)?;
    part(caller, at, length).map(|bytes| String::from_utf8_lossy(bytes).into_owned())
}

/// Gives it a text, or nothing if it has not enough room. Either way it
/// learns how long the text is.
fn give(caller: &mut Caller<'_, Guest>, at: u32, room: u32, text: &str) -> Result<u32, Error> {
    let length = u32::try_from(text.len()).unwrap_or(u32::MAX);
    charge(caller, if length <= room { text.len() } else { 0 })?;
    if length <= room {
        part(caller, at, length)?.copy_from_slice(text.as_bytes());
    }
    Ok(length)
}

/// Makes room for what it leaves behind.
fn keep(caller: &mut Caller<'_, Guest>, length: usize) -> Result<(), Error> {
    let wish = &mut caller.data_mut().wish;
    wish.size += length;
    if wish.size > MOST || wish.headers.len() + wish.notes.len() + wish.findings.len() >= PIECES {
        return Err(Error::new("it leaves too much behind"));
    }
    Ok(())
}

fn set_header(mut caller: Caller<'_, Guest>, name: u32, name_length: u32, value: u32, length: u32) -> Result<(), Error> {
    let name = text(&mut caller, name, name_length)?;
    let value = text(&mut caller, value, length)?;
    if !is_token(&name) || value.contains(|c: char| c.is_control() && c != '\t') {
        return Err(Error::new(format!("{name:?} or its value cannot be a header")));
    }
    if is_framing(&name) || name.eq_ignore_ascii_case("host") || is_vouched(&name) {
        return Err(Error::new(format!("the gateway itself decides about {name}")));
    }
    keep(&mut caller, name.len() + value.len())?;
    let headers = &mut caller.data_mut().wish.headers;
    headers.retain(|(of, _)| !of.eq_ignore_ascii_case(&name));
    headers.push((name, value.trim().to_owned()));
    Ok(())
}

fn get_header(mut caller: Caller<'_, Guest>, name: u32, name_length: u32, to: u32, room: u32) -> Result<u32, Error> {
    let name = text(&mut caller, name, name_length)?;
    let guest = caller.data();
    let seen = guest.seen.clone();
    // It sees what it has set itself.
    let mut all = guest.wish.headers.iter().chain(&seen.headers);
    let value = all.find(|(of, _)| of.eq_ignore_ascii_case(&name)).map(|(_, value)| value.clone()).unwrap_or_default();
    charge(&mut caller, seen.headers.len() * 32)?;
    give(&mut caller, to, room, &value)
}

fn log(mut caller: Caller<'_, Guest>, at: u32, length: u32) -> Result<(), Error> {
    let note = text(&mut caller, at, length)?;
    keep(&mut caller, note.len())?;
    caller.data_mut().wish.notes.push(note);
    Ok(())
}

fn record_threat(
    mut caller: Caller<'_, Guest>,
    kind: u32,
    kind_length: u32,
    details: u32,
    length: u32,
    score: f64,
) -> Result<(), Error> {
    let kind = text(&mut caller, kind, kind_length)?;
    let details = text(&mut caller, details, length)?;
    keep(&mut caller, kind.len() + details.len())?;
    // What is no number is not the worst there is.
    let score = if score.is_nan() { 0.0 } else { score.clamp(0.0, 100.0) };
    caller.data_mut().wish.findings.push(Finding { kind, details, score });
    Ok(())
}

pub(super) fn define(linker: &mut Linker<Guest>) -> Result<(), Error> {
    linker.func_wrap("env", "set_header", set_header)?;
    linker.func_wrap("env", "get_header", get_header)?;
    linker.func_wrap("env", "get_method", |mut caller: Caller<'_, Guest>, to: u32, room: u32| {
        let seen = caller.data().seen.clone();
        give(&mut caller, to, room, &seen.method)
    })?;
    linker.func_wrap("env", "get_url", |mut caller: Caller<'_, Guest>, to: u32, room: u32| {
        let seen = caller.data().seen.clone();
        give(&mut caller, to, room, &seen.url)
    })?;
    linker.func_wrap("env", "log", log)?;
    linker.func_wrap("env", "record_threat", record_threat)?;
    Ok(())
}
