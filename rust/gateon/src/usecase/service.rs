// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Making the gateway a service of a host, and undoing that. Root does it.
//!
//! The units are the ones of the packages, with another path to the program:
//! there is one description of how the gateway is kept in bounds.

use std::fs::{self, Permissions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use beerus::{Code, Error, Result};

use crate::data::folder::{Folder, PUBLIC};
use crate::data::systemd::{GATEWAY, PATIENCE, Systemd, WATCHER};

/// The units, by name.
const UNITS: [(&str, &str); 3] = [
    (GATEWAY, include_str!("../../../../packaging/gateon.service")),
    ("gateon-upgrade.service", include_str!("../../../../packaging/gateon-upgrade.service")),
    (WATCHER, include_str!("../../../../packaging/gateon-upgrade.path")),
];
/// Where the packages put the program, and what the one that replaces it may
/// write in.
const PACKAGED: (&str, &str) = ("/usr/bin/gateon", "ReadWritePaths=/usr/bin ");
/// Where the units are.
const DIR: &str = "lib/systemd/system";
/// The account the gateway has, which holds nothing else.
const ACCOUNT: &str = "gateon";
/// The directories it has. The settings have passwords in them, and only who
/// is of the gateway's group may look at them.
pub const DIRS: [(&str, u32); 2] = [("etc/gateon", 0o750), ("var/lib/gateon", 0o700)];
/// Who has an account of this name: its user and its group.
pub type Accounts<'a> = &'a dyn Fn(&str) -> Option<(u32, u32)>;

/// Where it is installed.
#[derive(Debug)]
pub struct Service {
    /// What the paths begin at, which is `/`.
    pub root: PathBuf,
    /// The program.
    pub program: PathBuf,
    /// Who keeps it running.
    pub systemd: Systemd,
}

fn refused(why: impl Into<String>) -> Error {
    Error::new(Code::CONFLICT, why)
}

fn failed(at: &Path) -> impl Fn(io::Error) -> Error {
    move |e| refused(format!("{}: {e}", at.display()))
}

/// The unit for a program that is here.
fn unit(text: &str, program: &str, dir: &str) -> String {
    text.replace(PACKAGED.1, &format!("ReadWritePaths={dir} ")).replace(PACKAGED.0, program)
}

impl Service {
    /// The program and its directory, as they can be in a unit: it has words
    /// with spaces between them, and signs that mean something.
    fn named(&self) -> Result<(&str, &str)> {
        let is_plain = |c: char| c.is_ascii_alphanumeric() || "/._+-".contains(c);
        let program = self.program.to_str().filter(|path| path.starts_with('/') && path.chars().all(is_plain));
        let program = program.ok_or_else(|| refused("the path of this program has signs in it that a unit cannot have"))?;
        if ["/home/", "/root/", "/run/user/", "/tmp/", "/var/tmp/"].iter().any(|at| program.starts_with(at)) {
            let why = format!("the service could not see {program}; put the program in /usr/local/bin first");
            return Err(refused(why));
        }
        Ok((program, program.rsplit_once('/').map_or("/", |(dir, _)| dir)))
    }

    /// Installs it, and starts it. Done again it only changes what differs.
    ///
    /// # Errors
    /// What could not be done. What was done before that stays.
    pub async fn install(&self, accounts: Accounts<'_>) -> Result<()> {
        let (program, dir) = self.named()?;
        let (user, group) = self.account(accounts).await?;
        for (name, mode) in DIRS {
            self.hand(name, mode, (user, group))?;
        }
        let units = self.root.join(DIR);
        fs::create_dir_all(&units).map_err(failed(&units))?;
        let units = Folder::open(&units)?;
        for (name, text) in UNITS {
            let text = unit(text, program, dir);
            units.put(name, PUBLIC, |file| io::Write::write_all(file, text.as_bytes())).map_err(failed(Path::new(name)))?;
        }
        self.systemd.ask(&["daemon-reload"]).await?;
        self.systemd.ask(&["enable", GATEWAY]).await?;
        self.systemd.restart().await?;
        // Last, so that a host where this cannot be done has a gateway.
        let watched = self.systemd.ask(&["enable", "--now", WATCHER]).await;
        watched
            .map(drop)
            .map_err(|e| refused(format!("the gateway runs, but it cannot be upgraded from its dashboard: {}", e.message)))
    }

    async fn account(&self, accounts: Accounts<'_>) -> Result<(u32, u32)> {
        if let Some(account) = accounts(ACCOUNT) {
            return Ok(account);
        }
        let shells = ["/usr/sbin/nologin", "/sbin/nologin"];
        let shell = shells.into_iter().find(|shell| Path::new(shell).exists()).unwrap_or("/bin/false");
        let args = ["--system", "--user-group", "--no-create-home", "--home-dir", "/var/lib/gateon", "--shell", shell, ACCOUNT];
        self.systemd.run("useradd", &args, PATIENCE.0).await?;
        accounts(ACCOUNT).ok_or_else(|| refused(format!("the account {ACCOUNT} was made and is not there")))
    }

    /// Makes a directory the gateway's, with all that is in it: it may be
    /// from when the gateway was root, or somebody else's who could still
    /// read it.
    fn hand(&self, name: &str, mode: u32, to: (u32, u32)) -> Result<()> {
        let dir = self.root.join(name);
        fs::create_dir_all(&dir).map_err(failed(&dir))?;
        fs::set_permissions(&dir, Permissions::from_mode(mode)).map_err(failed(&dir))?;
        Folder::open(&dir).and_then(|dir| dir.give(to)).map_err(failed(&dir))
    }

    /// Stops it, and removes the units. What the gateway wrote stays.
    ///
    /// # Errors
    /// What could not be done.
    pub async fn uninstall(&self) -> Result<()> {
        // One that is not there, or does not run, is what was wanted.
        let _ = self.systemd.ask(&["disable", "--now", WATCHER]).await;
        let _ = self.systemd.run("systemctl", &["disable", "--now", GATEWAY], PATIENCE.1).await;
        match Folder::open(&self.root.join(DIR)) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            units => {
                let units = units?;
                for (name, _) in UNITS {
                    units.remove(name).map_err(failed(Path::new(name)))?;
                }
            }
        }
        self.systemd.ask(&["daemon-reload"]).await.map(drop)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::os::unix::fs::{MetadataExt, symlink};

    use super::*;
    use crate::data::systemd::tests::host;
    use crate::scratch;

    fn service(dir: &scratch::Dir, program: &str, systemctl: &str) -> Result<Service> {
        Ok(Service { root: dir.path().join("root"), program: program.into(), systemd: host(dir, systemctl)? })
    }

    /// Who these tests are, since nobody else may be given anything.
    fn me(dir: &scratch::Dir) -> Result<(u32, u32)> {
        let about = fs::metadata(dir.path())?;
        Ok((about.uid(), about.gid()))
    }

    #[test]
    fn a_host_gets_the_service_and_loses_it() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let (me, service) = (me(&dir)?, service(&dir, "/opt/it/gateon", "")?);
        let asked = Cell::new(0);
        let accounts = |name: &str| {
            asked.set(asked.get() + 1);
            (name == "gateon" && asked.get() > 1).then_some(me)
        };
        kinetio::block_on(service.install(&accounts))?;
        let units = service.root.join("lib/systemd/system");
        let text = |name: &str| fs::read_to_string(units.join(name));
        assert!(text(GATEWAY)?.contains("\nExecStart=/opt/it/gateon\n") && !text(GATEWAY)?.contains("/usr/bin/gateon"));
        let helper = text("gateon-upgrade.service")?;
        assert!(helper.contains("\nExecStart=/opt/it/gateon upgrade-helper --data-dir /var/lib/gateon\n"), "{helper}");
        assert!(helper.contains("\nReadWritePaths=/opt/it -/var/lib/gateon\n"), "{helper}");
        for (name, mode) in DIRS {
            assert_eq!(fs::metadata(service.root.join(name))?.mode() & 0o7777, mode, "{name}");
        }
        let said = fs::read_to_string(dir.path().join("asked"))?;
        let done: Vec<&str> = said.lines().collect();
        let [made, rest @ ..] = done.as_slice() else { return Err(Error::internal_msg(said)) };
        assert!(made.starts_with("useradd --system ") && made.ends_with(" gateon"), "{made}");
        assert_eq!(
            rest,
            [
                "systemctl daemon-reload",
                "systemctl enable gateon.service",
                "systemctl reset-failed gateon.service",
                "systemctl restart gateon.service",
                "systemctl enable --now gateon-upgrade.path",
            ]
        );
        fs::write(service.root.join("var/lib/gateon/gateon.db"), "x")?;
        for _ in 0..2 {
            kinetio::block_on(service.uninstall())?;
            assert_eq!(fs::read_dir(&units)?.count(), 0);
        }
        assert!(service.root.join("var/lib/gateon/gateon.db").exists());
        Ok(())
    }

    #[test]
    fn what_went_wrong_is_said() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let me = me(&dir)?;
        for (program, systemctl, why) in [
            ("/opt/a b/gateon", "", "signs"),
            ("/opt/%h/gateon", "", "signs"),
            ("/home/ann/gateon", "", "/usr/local/bin"),
            ("/opt/gateon", "[ $1 != restart ] || { echo it fell; exit 1; }", "it fell"),
            ("/opt/gateon", "[ \"$2\" != --now ] || { echo no path; exit 1; }", "the gateway runs, but"),
        ] {
            let done = kinetio::block_on(service(&dir, program, systemctl)?.install(&|_| Some(me)));
            assert!(done.as_ref().is_err_and(|e| e.message.contains(why)), "{program}: {done:?}");
        }
        let done = kinetio::block_on(service(&dir, "/opt/gateon", "")?.install(&|_| None));
        assert!(done.is_err_and(|e| e.message.contains("is not there")));
        Ok(())
    }

    #[test]
    fn what_a_link_leads_to_is_not_given_away() -> Result<()> {
        let dir = scratch::Dir::new()?;
        if !nix::unistd::geteuid().is_root() {
            // Nobody else may give anything away at all.
            return Ok(());
        }
        let service = service(&dir, "/opt/gateon", "")?;
        let (state, theirs) = (service.root.join("var/lib/gateon"), dir.path().join("theirs"));
        fs::create_dir_all(state.join("a/b"))?;
        fs::create_dir(&theirs)?;
        fs::write(theirs.join("file"), "x")?;
        fs::write(state.join("a/b/mine"), "x")?;
        symlink(&theirs, state.join("a/away"))?;
        kinetio::block_on(service.install(&|_| Some((4321, 4322))))?;
        let owner = |path: PathBuf| fs::symlink_metadata(path).map(|about| (about.uid(), about.gid()));
        for name in ["", "a", "a/b", "a/b/mine", "a/away"] {
            assert_eq!(owner(state.join(name))?, (4321, 4322), "{name}");
        }
        assert_eq!((owner(theirs.clone())?, owner(theirs.join("file"))?), (me(&dir)?, me(&dir)?));
        Ok(())
    }
}
