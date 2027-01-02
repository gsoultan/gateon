// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Asking the service manager.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use beerus::{Code, Error, Result};

use super::program::Run;

/// The gateway's own unit.
pub const GATEWAY: &str = "gateon.service";
/// The one that waits for what a gateway asks of root.
pub const WATCHER: &str = "gateon-upgrade.path";
/// How long it may take to answer, and to end a gateway, which waits for
/// what it has in hand, and start it again.
pub const PATIENCE: (Duration, Duration) = (Duration::from_secs(20), Duration::from_secs(4 * 60));

/// The systemd of this host.
#[derive(Clone, Debug)]
pub struct Systemd {
    /// Where programs are.
    pub path: OsString,
    /// A directory of our own, for what they say.
    pub dir: PathBuf,
}

impl Systemd {
    /// Runs one of the programs of the host. Answers with what it said.
    ///
    /// # Errors
    /// When it is not there, takes too long, or says that it went wrong.
    pub async fn run(&self, program: &str, args: &[&str], patience: Duration) -> Result<String> {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        let run = Run { path: &self.path, program, args: &args, input: None, patience, dir: &self.dir, told: &[] };
        let ended = run.wait(&|| false).await?;
        match ended.status {
            Some(0) => Ok(ended.said),
            _ => Err(Error::new(Code::UNAVAILABLE, format!("{program} {}: {}", args.join(" "), ended.said))),
        }
    }

    /// Asks it for something that is quickly done.
    ///
    /// # Errors
    /// As [`Self::run`].
    pub async fn ask(&self, args: &[&str]) -> Result<String> {
        self.run("systemctl", args, PATIENCE.0).await
    }

    /// Ends the gateway and starts it again.
    ///
    /// # Errors
    /// As [`Self::run`].
    pub async fn restart(&self) -> Result<()> {
        // What was counted before is not about this start, and a unit that
        // failed too often is not started at all.
        let _ = self.ask(&["reset-failed", GATEWAY]).await;
        self.run("systemctl", &["restart", GATEWAY], PATIENCE.1).await.map(drop)
    }

    /// How often it started the gateway again by itself since then.
    pub async fn starts(&self) -> u32 {
        let said = self.ask(&["show", "--property=NRestarts", "--value", GATEWAY]).await;
        said.ok().and_then(|said| said.parse().ok()).unwrap_or(0)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::data::program::tests::script;
    use crate::scratch;

    /// A host whose `systemctl` and `useradd` write down what they are asked.
    pub fn host(dir: &scratch::Dir, systemctl: &str) -> Result<Systemd> {
        let asked = dir.path().join("asked");
        let (note, at) = (format!("echo \"${{0##*/}} $*\" >> {}", asked.display()), dir.path());
        script(at, "systemctl", &format!("{note}\n{systemctl}"))?;
        script(at, "useradd", &note)?;
        Ok(Systemd { path: at.into(), dir: at.into() })
    }

    #[test]
    fn the_gateway_is_started_again_even_after_it_failed_too_often() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let systemd = host(&dir, "case $1 in reset-failed) exit 1;; show) echo 4;; esac")?;
        kinetio::block_on(async {
            systemd.restart().await?;
            assert_eq!(systemd.starts().await, 4);
            Ok::<_, Error>(())
        })?;
        let asked = std::fs::read_to_string(dir.path().join("asked"))?;
        let wanted = "systemctl reset-failed gateon.service\nsystemctl restart gateon.service\n\
                      systemctl show --property=NRestarts --value gateon.service\n";
        assert_eq!(asked, wanted);
        let broken = host(&dir, "echo no such unit >&2; exit 5")?;
        kinetio::block_on(async {
            assert!(broken.restart().await.is_err_and(|e| e.message.contains("no such unit")));
            assert_eq!(broken.starts().await, 0);
        });
        Ok(())
    }
}
