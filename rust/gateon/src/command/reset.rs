// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! `gateon admin reset`: a way back in for who has the host and not the
//! dashboard.

use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, lchown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use beerus::{Code, Error, Result};

use super::Words;
use crate::config::Env;
use crate::domain::fail::invalid;
use crate::usecase::{Control, Recovered, database_files};

/// Where the packaged unit has the gateway's environment from.
const ENVIRONMENT: &str = "/etc/default/gateon";
/// The packaged unit.
const UNIT: &str = "gateon";

fn refused(why: impl Into<String>) -> Error {
    Error::new(Code::CONFLICT, why)
}

/// Gives an account back.
pub fn run(words: &[String]) -> Result<()> {
    let read = Words::read(words, &["--create"], &["--env-file"])?;
    let username = read.only()?.map(str::trim).filter(|name| !name.is_empty()).ok_or_else(|| invalid("whose account?"))?;
    // It hands an administrator's account to whoever runs it.
    if !nix::unistd::geteuid().is_root() {
        return Err(refused("run it as root"));
    }
    take_environment(read.option("--env-file"))?;
    if is_running() {
        return Err(refused(format!("the gateway is running; stop it first (systemctl stop {UNIT})")));
    }
    let env = Env::read()?;
    if !env.files.global.exists() {
        let at = env.files.global.display();
        return Err(refused(format!("there is no gateway: {at} is not there (GATEON_CONFIG_DIR says where it is)")));
    }
    let recovered = reset(env, username, read.option("--create").is_some())?;
    print!("{}", shown(username, &recovered));
    Ok(())
}

/// Recovers the account in the gateway that `env` describes, and leaves its
/// files to whose they were.
fn reset(env: Env, username: &str, may_create: bool) -> Result<Recovered> {
    // Asked before anything is opened: that makes what is not there.
    let mut files = database_files(&env)?;
    files.push(env.data_dir.join("setup-token"));
    let owners = owners(&files);
    // The journals beside a database go when it is closed, which comes first.
    let recovered = Control::open(env).and_then(|control| control.recover(username, may_create));
    let kept = give_back(&owners);
    let recovered = recovered?;
    if let Err(e) = kept {
        eprintln!("gateon admin: a file of the database may belong to root now, and the gateway could not use it: {e}");
    }
    Ok(recovered)
}

/// Starts the program once more with the variables of `file` that are not
/// set, as the unit would.
pub(super) fn take_environment(file: Option<&str>) -> Result<()> {
    let text = match std::fs::read_to_string(file.unwrap_or(ENVIRONMENT)) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound && file.is_none() => return Ok(()),
        Err(e) => return Err(refused(format!("{}: {e}", file.unwrap_or(ENVIRONMENT)))),
    };
    let missing = missing(&text, |name| std::env::var_os(name).is_some());
    if missing.is_empty() {
        return Ok(());
    }
    // It comes back only when it could not be started.
    Err(Command::new(std::env::current_exe()?).args(std::env::args_os().skip(1)).envs(missing).exec().into())
}

fn missing(text: &str, is_set: impl Fn(&str) -> bool) -> Vec<(&str, &str)> {
    text.lines().filter_map(variable).filter(|(name, _)| !is_set(name)).collect()
}

/// A line of an environment file.
fn variable(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    if line.starts_with(['#', ';']) {
        return None;
    }
    let (name, value) = line.strip_prefix("export ").unwrap_or(line).split_once('=')?;
    let (name, value) = (name.trim(), value.trim());
    let inner = |quote: char| value.strip_prefix(quote)?.strip_suffix(quote);
    let is_name = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    is_name.then(|| (name, inner('"').or_else(|| inner('\'')).unwrap_or(value)))
}

/// Whether systemd says that the gateway runs. Without systemd there is
/// nobody to ask, and whoever is root is believed.
fn is_running() -> bool {
    let mut asked = Command::new("systemctl");
    asked.args(["is-active", "--quiet", UNIT]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    asked.status().is_ok_and(|status| status.success())
}

/// A file with its user and group.
type Owned = (PathBuf, u32, u32);

/// Whose each is. One that is not there yet will be theirs who have the
/// directory.
fn owners(files: &[PathBuf]) -> Vec<Owned> {
    let of = |file: &PathBuf| {
        let about = std::fs::symlink_metadata(file).or_else(|_| std::fs::metadata(file.parent().unwrap_or(file))).ok()?;
        Some((file.clone(), about.uid(), about.gid()))
    };
    files.iter().filter_map(of).collect()
}

/// Gives each database, and the files beside it, to who had the database. A
/// link is given and not what it leads to: the gateway's own account can put
/// one there.
fn give_back(owners: &[Owned]) -> std::io::Result<()> {
    for (file, user, group) in owners {
        for end in ["", "-wal", "-shm", "-journal"] {
            let mut name = file.clone().into_os_string();
            name.push(end);
            match lchown(Path::new(&name), Some(*user), Some(*group)) {
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
    }
    Ok(())
}

fn shown(username: &str, of: &Recovered) -> String {
    let verb = if of.is_new { "created" } else { "reset" };
    format!(
        "Administrator {username:?} {verb}. The sessions of {} accounts were ended.\n\n  Password: {}\n\n\
         It is shown once. Start the gateway, sign in with it, set up the second factor it asks for, and\n\
         change the password. Then follow doc/incident-compromise.md: look through every account and API\n\
         token, rotate the session key, and read the audit trail from your copy on another host.\n",
        of.ended, of.password
    )
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::scratch;
    use crate::usecase::first_run_tests;

    const KEY: &str = "0123456789abcdef0123456789abcdef";
    /// Nobody's.
    const USER: u32 = 54_321;

    #[test]
    fn a_variable_is_read_as_systemd_reads_it() {
        let text = "# A=1\n; B=2\n\nC=3\n export D = 'four words' \nE=\"a=b\"\nF\nG H=1\nI='\nK=";
        let all = [("C", "3"), ("D", "four words"), ("E", "a=b"), ("I", "'"), ("K", "")];
        assert_eq!(missing(text, |_| false), all);
        assert_eq!(missing(text, |name| name != "E"), [("E", "a=b")]);
    }

    #[test]
    fn the_account_is_back_and_the_files_are_still_the_gateways() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let env = || first_run_tests::env(dir.path());
        let settings =
            format!(r#"{{"auth": {{"paseto_secret": "{KEY}"}}, "audit": {{"enabled": true, "database_url": "trail.db"}}}}"#);
        fs::write(dir.path().join("global.json"), settings)?;
        let is_root = nix::unistd::geteuid().is_root();
        let user = if is_root { USER } else { nix::unistd::geteuid().as_raw() };
        // The database is not there yet: then it is theirs who have the directory.
        if is_root {
            lchown(dir.path(), Some(USER), Some(USER))?;
        }
        assert!(reset(env()?, "ann", false).is_err_and(|e| e.code == Code::NOT_FOUND));
        let recovered = reset(env()?, "ann", true)?;
        assert!(recovered.is_new && recovered.ended == 1);
        let again = reset(env()?, "ann", false)?;
        assert!(!again.is_new && again.password != recovered.password);
        for file in fs::read_dir(dir.path())? {
            let file = file?;
            let name = file.file_name();
            assert!(name == "global.json" || file.metadata()?.uid() == user, "{}", name.display());
        }
        assert!(dir.path().join("gateon.db").exists() && dir.path().join("trail.db").exists());
        let (trail, _) = Control::open(env()?)?.entries(0, 10, "admin_reset")?;
        let said = String::from_utf8_lossy(&kinetio_http::json::to_vec(&trail)).into_owned();
        assert!(said.contains("Created administrator ann") && said.contains("Reset administrator ann"), "{said}");
        assert!(!said.contains(&again.password) && !said.contains(&recovered.password));
        assert!(shown("ann", &again).contains(&again.password));
        Ok(())
    }

    #[test]
    fn what_a_link_leads_to_is_not_given_away() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let (database, secret) = (dir.path().join("gateon.db"), dir.path().join("shadow"));
        fs::write(&database, "")?;
        fs::write(&secret, "")?;
        std::os::unix::fs::symlink(&secret, dir.path().join("gateon.db-wal"))?;
        let own = fs::metadata(&secret)?.uid();
        let user = if nix::unistd::geteuid().is_root() { USER } else { own };
        give_back(&[(database.clone(), user, fs::metadata(&database)?.gid())])?;
        assert_eq!((fs::metadata(&database)?.uid(), fs::metadata(&secret)?.uid()), (user, own));
        Ok(())
    }
}
