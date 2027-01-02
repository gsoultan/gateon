// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Lists the files of the dashboard `bun run build` made, so that the binary
//! holds them, and takes in the program for the kernel. Without them it builds
//! all the same, and says at `/` that it has no dashboard.

use std::collections::BTreeMap;
use std::collections::hash_map::DefaultHasher;
use std::fmt::Write;
use std::hash::{Hash, Hasher};
use std::io::{Error, Result};
use std::path::{Path, PathBuf};
use std::{env, fs};

const DIST: &str = "../../ui/dist";
/// What `make rust-kernel` made.
const KERNEL: &str = "../target/kernel/gateon-kernel";

fn collect(root: &Path, dir: &Path, files: &mut BTreeMap<String, PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect(root, &path, files)?;
        } else if let Ok(name) = path.strip_prefix(root) {
            files.insert(name.to_string_lossy().replace('\\', "/"), path.clone());
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed={DIST}");
    let mut files = BTreeMap::new();
    match Path::new(DIST).canonicalize() {
        Ok(root) => collect(&root, &root, &mut files)?,
        Err(_) => println!("cargo::warning=ui/dist is not there: this gateon has no dashboard (make ui-assets)"),
    }
    let mut out = String::from("&[\n");
    for (name, path) in &files {
        let is_variant = [".br", ".gz"].iter().any(|s| name.strip_suffix(s).is_some_and(|plain| files.contains_key(plain)));
        if is_variant {
            continue;
        }
        let mut hasher = DefaultHasher::new();
        fs::read(path)?.hash(&mut hasher);
        let variant = |suffix: &str| match files.get(&format!("{name}{suffix}")) {
            Some(path) => format!("Some(include_bytes!({path:?}))"),
            None => "None".into(),
        };
        writeln!(
            out,
            "File {{ name: {name:?}, tag: \"\\\"{:016x}\\\"\", plain: include_bytes!({path:?}), br: {}, gzip: {} }},",
            hasher.finish(),
            variant(".br"),
            variant(".gz"),
        )
        .map_err(Error::other)?;
    }
    out.push_str("]\n");
    let dir = env::var_os("OUT_DIR").ok_or_else(|| Error::other("cargo sets OUT_DIR"))?;
    fs::write(Path::new(&dir).join("dashboard.rs"), out)?;
    println!("cargo::rerun-if-changed={KERNEL}");
    let kernel = fs::read(KERNEL).unwrap_or_default();
    if kernel.is_empty() {
        println!("cargo::warning=this gateon has no program for the kernel, so it can block nobody there (make rust-kernel)");
    }
    fs::write(Path::new(&dir).join("kernel"), kernel)
}
