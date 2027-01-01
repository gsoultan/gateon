// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! `gateon-conformance --binary <gateon> [--only <suite>] [--bless | --differences <file>]`

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use gateon_conformance::Result;
use gateon_conformance::golden::Meant;
use gateon_conformance::suites::{ALL, Run, Suite};

const USAGE: &str =
    "usage: gateon-conformance --binary <gateon> [--only <suite>]... [--golden <dir>] [--bless | --differences <file>]";

struct Options {
    binary: PathBuf,
    only: Vec<String>,
    golden: PathBuf,
    bless: bool,
    /// Where the gateway is meant to answer otherwise.
    differences: Option<PathBuf>,
}

fn options() -> Result<Options> {
    let mut binary = None;
    let mut out = Options {
        binary: PathBuf::new(),
        only: Vec::new(),
        golden: Path::new(env!("CARGO_MANIFEST_DIR")).join("golden"),
        bless: false,
        differences: None,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value\n{USAGE}"));
        match arg.as_str() {
            "--binary" => binary = Some(PathBuf::from(value()?)),
            "--only" => out.only.push(value()?),
            "--golden" => out.golden = PathBuf::from(value()?),
            "--differences" => out.differences = Some(PathBuf::from(value()?)),
            "--bless" => out.bless = true,
            _ => return Err(format!("{arg}: unknown\n{USAGE}").into()),
        }
    }
    if out.bless && out.differences.is_some() {
        return Err("the record is blessed from the gateway that has no differences".into());
    }
    // The gateway runs in a directory of its own, so a relative path would
    // not find it there.
    out.binary = binary.ok_or(USAGE)?.canonicalize()?;
    if let Some(unknown) = out.only.iter().find(|n| ALL.iter().all(|s| s.name != n.as_str())) {
        return Err(format!("no suite is named {unknown}").into());
    }
    Ok(out)
}

/// Runs one suite and says whether it passed.
fn run(suite: &Suite, options: &Options) -> Result<bool> {
    let start = Instant::now();
    let mut run = Run::new(&options.binary);
    let finished = (suite.body)(&mut run);
    let mut failures = std::mem::take(&mut run.failures);
    if let Err(e) = &finished {
        failures.push(format!("could not finish: {e}"));
    }
    let file = options.golden.join(format!("{}.json", suite.name));
    if finished.is_ok() && !run.records.is_empty() {
        if options.bless {
            run.records.bless(&file)?;
        } else {
            let meant = options.differences.as_deref().map(|file| Meant::read(file, suite.name)).transpose()?.unwrap_or_default();
            failures.extend(run.records.compare(&file, &meant)?);
        }
    }
    let verdict = if failures.is_empty() { "ok" } else { "FAIL" };
    println!(
        "{verdict:4} {:<14} {} claims, {} records, {:.1}s",
        suite.name,
        run.claims,
        run.records.len(),
        start.elapsed().as_secs_f32()
    );
    for failure in &failures {
        println!("  - {failure}");
    }
    Ok(failures.is_empty())
}

fn main() -> ExitCode {
    let all = || -> Result<bool> {
        let options = options()?;
        let mut passed = true;
        for suite in ALL.iter().filter(|s| options.only.is_empty() || options.only.iter().any(|n| n == s.name)) {
            passed &= run(suite, &options)?;
        }
        Ok(passed)
    };
    match all() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}
