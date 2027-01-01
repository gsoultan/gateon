// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The operator's own modules, in WebAssembly: what they see of a request,
//! and what they may do with it.
//!
//! A module runs anew for every request and keeps nothing between two. How
//! many steps it takes and how much memory are bounded, and it reaches
//! nothing but what is here. It works on a copy: what it wants is done when
//! it has ended well, and only then.

mod host;
mod system;
#[cfg(test)]
pub(crate) mod tests;

use std::fmt;
use std::sync::Arc;

use beerus::Result;
use wasmi::{
    CompilationMode, Config, EnforcedLimits, Engine, Instance, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, TrapCode,
};

use super::fail::invalid;

/// The most memory one has while it runs.
pub const MEMORY: usize = 16 * 1024 * 1024;
/// The most entries in its tables.
const TABLE: usize = 100_000;
/// The largest one.
const LARGEST: usize = 16 * 1024 * 1024;

/// A request as a module sees it.
#[derive(Debug, Default)]
pub struct Seen {
    /// Its method.
    pub method: String,
    /// Its path and query.
    pub url: String,
    /// Its headers.
    pub headers: Vec<(String, String)>,
}

/// What a module found.
#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    /// What it calls it.
    pub kind: String,
    /// What it says of it.
    pub details: String,
    /// How bad that is, up to 100.
    pub score: f64,
}

/// What a module wants.
#[derive(Debug, Default, PartialEq)]
pub struct Wish {
    /// Headers the request gets.
    pub headers: Vec<(String, String)>,
    /// What it wrote down.
    pub notes: Vec<String>,
    /// What it found.
    pub findings: Vec<Finding>,
    /// How much text that is.
    size: usize,
}

/// Why there is nothing of it.
#[derive(Debug, PartialEq, Eq)]
pub enum Stopped {
    /// It took all the steps it had.
    Tired,
    /// It broke off.
    Failed(String),
}

/// What a module has while it runs.
struct Guest {
    seen: Arc<Seen>,
    wish: Wish,
    limits: StoreLimits,
}

/// A module that can run.
pub struct Plugin {
    module: Module,
    linker: Linker<Guest>,
}

impl fmt::Debug for Plugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Plugin")
    }
}

fn engine(mode: CompilationMode) -> Engine {
    let mut config = Config::default();
    config.consume_fuel(true).compilation_mode(mode).ignore_custom_sections(true);
    let limits = EnforcedLimits::strict();
    config.enforced_limits(limits);
    Engine::new(&config)
}

fn read(blob: &[u8], mode: CompilationMode) -> Result<Plugin> {
    let about = |why: String| invalid(format!("wasmBlob: {why}"));
    if blob.len() > LARGEST {
        return Err(about("the module is larger than 16 megabytes".into()));
    }
    let engine = engine(mode);
    let module = Module::new(&engine, blob).map_err(|e| about(format!("this is no module that can be used: {e}")))?;
    let mut linker = Linker::new(&engine);
    host::define(&mut linker).and_then(|()| system::define(&mut linker, &module)).map_err(|e| about(e.to_string()))?;
    let plugin = Plugin { module, linker };
    // Whether all it asks for is there shows when it is put together, which
    // runs nothing but what it starts with itself.
    match plugin.instance(&mut plugin.store(Arc::default(), 0)) {
        Err(e) if e.as_trap_code() != Some(TrapCode::OutOfFuel) => Err(about(format!("the module cannot be started: {e}"))),
        _ => Ok(plugin),
    }
}

/// Checks a module that is not run yet.
///
/// # Errors
/// Why it could not.
pub fn check(blob: &[u8]) -> Result<()> {
    read(blob, CompilationMode::LazyTranslation).map(drop)
}

impl Plugin {
    /// Makes one of a module.
    ///
    /// # Errors
    /// Why it could not run.
    pub fn new(blob: &[u8]) -> Result<Self> {
        read(blob, CompilationMode::Eager)
    }

    fn store(&self, seen: Arc<Seen>, steps: u64) -> Store<Guest> {
        let limits = StoreLimitsBuilder::new().memory_size(MEMORY).table_elements(TABLE).build();
        let mut store = Store::new(self.module.engine(), Guest { seen, wish: Wish::default(), limits });
        store.limiter(|guest| &mut guest.limits);
        // Fails only where steps are not counted, and then none is given.
        let _ = store.set_fuel(steps);
        store
    }

    fn instance(&self, store: &mut Store<Guest>) -> Result<Instance, wasmi::Error> {
        self.linker.instantiate_and_start(store, &self.module)
    }

    fn go(&self, store: &mut Store<Guest>) -> Result<(), wasmi::Error> {
        let instance = self.instance(store)?;
        // One of the two gets what a toolchain needs ready.
        for name in ["_initialize", "_start"] {
            if let Some(first) = instance.get_func(&mut *store, name) {
                match first.typed::<(), ()>(&mut *store)?.call(&mut *store, ()) {
                    Err(e) if e.i32_exit_status() != Some(0) => return Err(e),
                    _ => break,
                }
            }
        }
        let Some(handle) = instance.get_func(&mut *store, "handle") else { return Ok(()) };
        // What it returns is for nobody, and may be anything.
        let mut left = vec![wasmi::Val::I32(0); handle.ty(&mut *store).results().len()];
        match handle.call(&mut *store, &[], &mut left) {
            Err(e) if e.i32_exit_status() != Some(0) => Err(e),
            _ => Ok(()),
        }
    }

    /// Runs it for a request.
    ///
    /// # Errors
    /// When it did not end well.
    pub fn run(&self, seen: &Arc<Seen>, steps: u64) -> Result<Wish, Stopped> {
        let mut store = self.store(seen.clone(), steps);
        match self.go(&mut store) {
            Ok(()) => Ok(store.into_data().wish),
            Err(e) if e.as_trap_code() == Some(TrapCode::OutOfFuel) => Err(Stopped::Tired),
            Err(e) => Err(Stopped::Failed(e.to_string())),
        }
    }
}
