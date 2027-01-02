// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! `gateon install` and `gateon uninstall`, for a host without a package.

use beerus::Result;

use super::Words;
use super::upgrade::{is_possible, program, systemd};
use crate::domain::fail::invalid;
use crate::usecase::Service;

fn service() -> Result<Service> {
    // What the programs say is in a file without a name, for a moment.
    Ok(Service { root: "/".into(), program: program()?, systemd: systemd(&std::env::temp_dir()) })
}

fn nothing_else(words: &[String]) -> Result<()> {
    Words::read(words, &[], &[])?.only()?.map_or(Ok(()), |word| Err(invalid(format!("{word:?} is one word too many"))))
}

/// Makes this program a service of the host.
pub fn install(words: &[String]) -> Result<()> {
    nothing_else(words)?;
    is_possible("install")?;
    let account = |name: &str| {
        let user = nix::unistd::User::from_name(name).ok()??;
        Some((user.uid.as_raw(), user.gid.as_raw()))
    };
    kinetio::block_on(service()?.install(&account))?;
    print!(
        "gateon is a service of this host, and runs.\n\n  settings  /etc/gateon\n  data      /var/lib/gateon\n  \
         state     systemctl status gateon\n  log       journalctl -u gateon -f\n  \
         upgrade   sudo gateon upgrade, or Settings > Updates in the dashboard\n"
    );
    Ok(())
}

/// Undoes it. The settings and the data stay.
pub fn uninstall(words: &[String]) -> Result<()> {
    nothing_else(words)?;
    is_possible("uninstall")?;
    kinetio::block_on(service()?.uninstall())?;
    println!("gateon is no longer a service of this host. /etc/gateon and /var/lib/gateon are still there.");
    Ok(())
}
