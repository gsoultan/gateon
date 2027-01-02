// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is run on the host to have `ClamAV` on it, and to look for malware.

use gateon_proto::v1::{ClamavConfig, clamav_config::InstallationMode};

/// The container, where it is one.
pub const CONTAINER: &str = "gateon-clamav";
const IMAGE: &str = "clamav/clamav:latest";
/// Only this host talks to it: whoever can, can also stop it, and have it
/// read files.
const PORT: &str = "127.0.0.1:3310:3310";
/// Where its settings can be.
pub const SETTINGS: [&str; 3] = ["/etc/clamav/clamd.conf", "/etc/clamd.d/scan.conf", "/usr/local/etc/clamd.conf"];
/// What it knows malware by.
pub const SIGNATURES: [&str; 4] = [
    "/var/lib/clamav/main.cvd",
    "/var/lib/clamav/main.cld",
    "/usr/local/share/clamav/main.cvd",
    "/usr/local/share/clamav/main.cld",
];

/// What the host has.
#[derive(Clone, Copy)]
pub struct Host<'a> {
    /// Whether there is a program of this name.
    pub has: &'a dyn Fn(&str) -> bool,
    /// Whether the gateway is root.
    pub is_root: bool,
    /// The password with which `sudo` makes it root, if somebody gave it.
    pub password: Option<&'a str>,
}

/// A program to run.
#[derive(Clone, Debug, PartialEq)]
pub struct Step {
    /// Its name.
    pub program: String,
    /// What it is told.
    pub args: Vec<String>,
    /// What it reads.
    pub input: Option<String>,
    /// Whether the next is run when this one fails.
    pub may_fail: bool,
    /// Whether nothing more is to do when this one does not.
    pub is_enough: bool,
}

fn step(program: &str, args: &[&str]) -> Step {
    let args = args.iter().map(|arg| (*arg).to_owned()).collect();
    Step { program: program.into(), args, input: None, may_fail: false, is_enough: false }
}

fn docker(args: &[&str]) -> Step {
    step("docker", args)
}

/// Something only root can do. `sudo` lets no variable through, so they are
/// set behind it.
fn as_root(host: &Host<'_>, program: &str, args: &[&str]) -> Step {
    let all = [&["DEBIAN_FRONTEND=noninteractive", program][..], args].concat();
    match host.password.filter(|_| !host.is_root) {
        None => step("env", &all),
        Some(password) => {
            Step { input: Some(format!("{password}\n")), ..step("sudo", &[&["-S", "-p", "", "env"][..], &all].concat()) }
        }
    }
}

fn optional(step: Step) -> Step {
    Step { may_fail: true, ..step }
}

/// A program that installs others, and what the packages are called there.
struct Manager {
    program: &'static str,
    update: Option<&'static [&'static str]>,
    install: &'static [&'static str],
    upgrade: &'static [&'static str],
    remove: &'static [&'static str],
    packages: &'static [&'static str],
}

const MANAGERS: [Manager; 4] = [
    Manager {
        program: "apt-get",
        update: Some(&["update"]),
        install: &["install", "-y"],
        upgrade: &["install", "--only-upgrade", "-y"],
        remove: &["remove", "--purge", "-y"],
        packages: &["clamav-daemon", "clamav-freshclam", "clamav"],
    },
    Manager {
        program: "dnf",
        update: None,
        install: &["install", "-y"],
        upgrade: &["upgrade", "-y"],
        remove: &["remove", "-y"],
        packages: &["clamav", "clamd", "clamav-update"],
    },
    Manager {
        program: "yum",
        update: None,
        install: &["install", "-y"],
        upgrade: &["update", "-y"],
        remove: &["remove", "-y"],
        packages: &["clamav", "clamd", "clamav-update"],
    },
    Manager {
        program: "apk",
        update: Some(&["update"]),
        install: &["add"],
        upgrade: &["add", "--upgrade"],
        remove: &["del"],
        packages: &["clamav", "clamav-daemon", "freshclam"],
    },
];

/// The programs of `ClamAV`, each of which means it is there.
const ITS_OWN: [&str; 3] = ["clamd", "clamscan", "clamdscan"];
const SERVICES: [&str; 2] = ["clamav-daemon", "clamav-freshclam"];

/// Whether the host has it, other than in a container.
pub fn is_local(host: &Host<'_>) -> bool {
    ITS_OWN.iter().any(|program| (host.has)(program))
}

fn manager(host: &Host<'_>) -> Result<&'static Manager, String> {
    let found = MANAGERS.iter().find(|m| (host.has)(m.program)).ok_or(
        "no supported package manager was found (apt, dnf, yum, apk); install ClamAV yourself, or choose Docker".to_owned(),
    )?;
    if host.is_root || (host.password.is_some() && (host.has)("sudo")) {
        Ok(found)
    } else if host.password.is_some() {
        Err(format!("{} needs root, and there is no sudo here", found.program))
    } else {
        Err(format!("{} needs root; enter the sudo password", found.program))
    }
}

fn has_docker(host: &Host<'_>) -> Result<(), String> {
    if (host.has)("docker") { Ok(()) } else { Err("docker was not found; install it, or choose the local installation".into()) }
}

fn run(config: &ClamavConfig) -> Step {
    let image = Some(config.docker_image.trim()).filter(|image| !image.is_empty()).unwrap_or(IMAGE);
    let limits: &[&str] = if config.low_resource_mode { &["--memory=1536m", "--cpus=0.5"] } else { &[] };
    docker(&[&["run", "-d", "--restart=unless-stopped", "--name", CONTAINER, "-p", PORT], limits, &[image]].concat())
}

/// What is done to `ClamAV`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Work {
    /// It is put on the host.
    Install,
    /// It is taken off it.
    Remove,
    /// It gets a newer version.
    Upgrade,
    /// It learns of newer malware.
    Learn,
}

/// How that is done here.
///
/// # Errors
/// What the host lacks for it, in words for who asked.
pub fn steps(work: Work, config: &ClamavConfig, host: &Host<'_>) -> Result<Vec<Step>, String> {
    match config.installation_mode {
        InstallationMode::Docker => {
            has_docker(host)?;
            let remove = docker(&["rm", "-f", CONTAINER]);
            Ok(match work {
                // One that is there and stopped is started again.
                Work::Install => vec![Step { is_enough: true, ..optional(docker(&["start", CONTAINER])) }, run(config)],
                Work::Remove => vec![optional(remove)],
                Work::Upgrade => {
                    let image = run(config).args.pop().unwrap_or_default();
                    vec![docker(&["pull", &image]), optional(remove), run(config)]
                }
                Work::Learn => vec![docker(&["exec", CONTAINER, "freshclam"])],
            })
        }
        InstallationMode::Local => local(work, host),
        InstallationMode::Unspecified => Err("choose how ClamAV is installed: locally, or with Docker".into()),
    }
}

fn local(work: Work, host: &Host<'_>) -> Result<Vec<Step>, String> {
    let is_there = is_local(host);
    if (work == Work::Install) == is_there && matches!(work, Work::Install | Work::Remove) {
        return Ok(Vec::new());
    }
    if work == Work::Learn {
        if !(host.has)("freshclam") {
            return Err("freshclam was not found, so ClamAV cannot learn of newer malware".into());
        }
        return Ok(vec![as_root(host, "freshclam", &[])]);
    }
    let manager = manager(host)?;
    let service = |what: &[&str]| -> Vec<Step> {
        let all = SERVICES.iter().filter(|_| (host.has)("systemctl"));
        all.map(|name| optional(as_root(host, "systemctl", &[what, &[name]].concat()))).collect()
    };
    let with = |what: &[&str]| as_root(host, manager.program, &[what, manager.packages].concat());
    let update = manager.update.map(|update| optional(as_root(host, manager.program, update)));
    Ok(match work {
        Work::Remove => [service(&["disable", "--now"]), vec![with(manager.remove)]].concat(),
        Work::Upgrade => update.into_iter().chain([with(manager.upgrade)]).chain(service(&["restart"])).collect(),
        _ => update.into_iter().chain([with(manager.install)]).chain(service(&["enable", "--now"])).collect(),
    })
}

/// How the files in `places` are looked through, best way first: by the
/// service, which has what it knows in memory already, or by a program of its
/// own. The second is for when the first answers with an error.
///
/// # Errors
/// As [`steps`].
pub fn scan(config: &ClamavConfig, places: &[String], host: &Host<'_>) -> Result<Vec<Step>, String> {
    if config.installation_mode == InstallationMode::Docker {
        return Err("ClamAV in a container sees no files of this host; a full scan needs the local installation".into());
    }
    let idle: &[(&str, &[&str])] =
        if config.low_resource_mode { &[("ionice", &["-c", "3"]), ("nice", &["-n", "19"])] } else { &[] };
    let before: Vec<&str> =
        idle.iter().filter(|(name, _)| (host.has)(name)).flat_map(|(name, args)| [&[*name][..], args].concat()).collect();
    let ways: [&[&str]; 2] =
        [&["clamdscan", "--fdpass", "--infected", "--no-summary"], &["clamscan", "-r", "--infected", "--no-summary"]];
    let ways = ways.iter().filter(|way| way.first().is_some_and(|name| (host.has)(name)));
    let steps = ways.filter_map(|way| {
        let places = places.iter().map(String::as_str);
        let all: Vec<&str> = before.iter().chain(*way).copied().chain(places).collect();
        all.split_first().map(|(program, args)| step(program, args))
    });
    let steps: Vec<Step> = steps.collect();
    if steps.is_empty() { Err("ClamAV is not installed".into()) } else { Ok(steps) }
}

/// What of `ClamAV`'s settings keeps it small.
const SMALL: [(&str, &str); 4] = [
    // It otherwise has what it knows in memory twice while it learns.
    ("ConcurrentDatabaseReload", "no"),
    ("MaxThreads", "2"),
    ("MaxConnectionQueueLength", "5"),
    ("OnAccessMaxFileSize", "5M"),
];

/// Its settings with those in them.
pub fn small(settings: &str) -> String {
    let is_kept = |line: &&str| {
        let name = line.split_whitespace().next().unwrap_or_default();
        !SMALL.iter().any(|(small, _)| *small == name)
    };
    let kept = settings.lines().filter(is_kept).map(str::to_owned);
    kept.chain(SMALL.iter().map(|(name, value)| format!("{name} {value}"))).fold(String::new(), |all, line| all + &line + "\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(mode: InstallationMode) -> ClamavConfig {
        ClamavConfig { installation_mode: mode, ..ClamavConfig::default() }
    }

    fn told(steps: &Result<Vec<Step>, String>) -> Vec<String> {
        let all = steps.iter().flatten();
        all.map(|s| format!("{} {}", s.program, s.args.join(" ")).trim_end().to_owned()).collect()
    }

    fn on<T>(programs: &[&str], is_root: bool, password: Option<&str>, of: impl FnOnce(&Host<'_>) -> T) -> T {
        of(&Host { has: &|name| programs.contains(&name), is_root, password })
    }

    #[test]
    fn the_container_listens_to_this_host_alone() {
        let small = ClamavConfig {
            low_resource_mode: true,
            docker_image: "clamav/clamav:1.4".into(),
            ..config(InstallationMode::Docker)
        };
        let steps = on(&["docker"], false, None, |host| steps(Work::Install, &small, host));
        assert!(steps.as_ref().is_ok_and(|s| s.first().is_some_and(|s| s.may_fail && s.is_enough)));
        let run = "docker run -d --restart=unless-stopped --name gateon-clamav -p 127.0.0.1:3310:3310 --memory=1536m --cpus=0.5 clamav/clamav:1.4";
        assert_eq!(told(&steps), ["docker start gateon-clamav", run]);
        let upgrade = on(&["docker"], false, None, |host| super::steps(Work::Upgrade, &config(InstallationMode::Docker), host));
        assert_eq!(told(&upgrade).first().map(String::as_str), Some("docker pull clamav/clamav:latest"));
        assert!(
            on(&["apt-get"], true, None, |host| super::steps(Work::Install, &small, host)).is_err_and(|e| e.contains("docker"))
        );
    }

    #[test]
    fn packages_are_installed_as_root() {
        let config = config(InstallationMode::Local);
        let all = ["apt-get", "systemctl", "sudo"];
        let root = on(&all, true, Some("ignored"), |host| steps(Work::Install, &config, host));
        assert_eq!(
            told(&root),
            [
                "env DEBIAN_FRONTEND=noninteractive apt-get update",
                "env DEBIAN_FRONTEND=noninteractive apt-get install -y clamav-daemon clamav-freshclam clamav",
                "env DEBIAN_FRONTEND=noninteractive systemctl enable --now clamav-daemon",
                "env DEBIAN_FRONTEND=noninteractive systemctl enable --now clamav-freshclam",
            ]
        );
        assert_eq!(root.iter().flatten().map(|s| s.may_fail).collect::<Vec<_>>(), [true, false, true, true]);
        let sudo = on(&all, false, Some("pw"), |host| steps(Work::Install, &config, host)).unwrap_or_default();
        assert!(sudo.iter().all(|s| s.program == "sudo" && s.input.as_deref() == Some("pw\n")));
        // The password is nowhere others on the host can read it.
        assert!(!sudo.is_empty() && sudo.iter().all(|s| !s.args.iter().any(|arg| arg.contains("pw"))));
        let missing = |programs: &[&str], password| on(programs, false, password, |host| steps(Work::Install, &config, host));
        assert!(missing(&["apk"], None).is_err_and(|e| e.contains("sudo password")));
        assert!(missing(&["apk"], Some("pw")).is_err_and(|e| e.contains("no sudo")));
        assert!(missing(&["sudo"], Some("pw")).is_err_and(|e| e.contains("package manager")));
        assert!(on(&["docker"], true, None, |host| steps(Work::Install, &ClamavConfig::default(), host)).is_err());
    }

    #[test]
    fn what_is_done_already_is_not_done_again() {
        let config = config(InstallationMode::Local);
        assert_eq!(on(&["clamscan"], false, None, |host| steps(Work::Install, &config, host)), Ok(Vec::new()));
        assert_eq!(on(&[], false, None, |host| steps(Work::Remove, &config, host)), Ok(Vec::new()));
        let removed = on(&["clamd", "apk"], true, None, |host| steps(Work::Remove, &config, host));
        assert_eq!(told(&removed), ["env DEBIAN_FRONTEND=noninteractive apk del clamav clamav-daemon freshclam"]);
    }

    #[test]
    fn a_scan_leaves_the_host_to_others() {
        let config = ClamavConfig { low_resource_mode: true, ..config(InstallationMode::Local) };
        let places = ["/etc".to_owned(), "/home".to_owned()];
        let steps = on(&["clamscan", "clamdscan", "nice", "ionice"], false, None, |host| scan(&config, &places, host));
        assert_eq!(
            told(&steps),
            [
                "ionice -c 3 nice -n 19 clamdscan --fdpass --infected --no-summary /etc /home",
                "ionice -c 3 nice -n 19 clamscan -r --infected --no-summary /etc /home",
            ]
        );
        assert!(on(&[], true, None, |host| scan(&config, &places, host)).is_err_and(|e| e.contains("not installed")));
        let contained = ClamavConfig { installation_mode: InstallationMode::Docker, ..config };
        assert!(on(&["clamscan"], true, None, |host| scan(&contained, &places, host)).is_err_and(|e| e.contains("container")));
    }

    #[test]
    fn small_settings_take_the_place_of_others() {
        let made = small("# MaxThreads 9\nMaxThreads 12\nMaxThreadsX 1\nUser clamav\n");
        assert_eq!(
            made,
            "# MaxThreads 9\nMaxThreadsX 1\nUser clamav\nConcurrentDatabaseReload no\nMaxThreads 2\nMaxConnectionQueueLength 5\nOnAccessMaxFileSize 5M\n"
        );
        assert_eq!(small(&made), made);
    }
}
