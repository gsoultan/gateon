// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

use std::net::{IpAddr, Ipv4Addr};

use super::*;
use crate::data::program::tests::script;
use crate::scratch;
use crate::usecase::first_run_tests::env;

/// A docker that writes down what it is told, and has a container once it
/// ran one.
const DOCKER: &str = r#"
here=$(dirname "$0")
echo "$*" >> "$here/told"
case "$1" in
  ps) cat "$here/container" 2>/dev/null; exit 0;;
  start) [ -e "$here/container" ];;
  run) echo gateon-clamav > "$here/container";;
  rm) : > "$here/container";;
  exec) exit 0;;
  *) echo "no such command" >&2; exit 1;;
esac
"#;

fn note() -> Note {
    Note {
        who: "root".into(),
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        action: "install",
        resource: "clamav",
        details: String::new(),
    }
}

/// A gateway on a host with only the programs in `dir/bin`, and a shell.
fn on(dir: &Path, clamav: &str) -> Result<Arc<Control>> {
    fs::create_dir_all(dir.join("bin"))?;
    fs::write(dir.join("global.json"), format!(r#"{{"waf":{{"clamav":{{{clamav}}}}}}}"#))?;
    let mut env = env(dir)?;
    env.path = dir.join("bin").into();
    Control::open(env)
}

fn tend(control: &Arc<Control>) -> Vec<Told> {
    kinetio::block_on(control.tend_clamav())
}

#[test]
fn it_is_installed_and_removed_when_somebody_says_so() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = on(dir.path(), r#""autoInstall":true"#)?;
    assert!(
        control.install_clamav(InstallationMode::Docker, "", note()).is_err_and(|e| e.message.contains("docker was not found"))
    );
    assert_eq!(control.clamav().installation_mode, InstallationMode::Unspecified);
    script(&dir.path().join("bin"), "docker", &format!("PATH=/usr/bin:/bin\n{DOCKER}"))?;
    control.install_clamav(InstallationMode::Docker, "", note())?;
    assert_eq!(control.clamav().installation_mode, InstallationMode::Docker);
    let again = control.install_clamav(InstallationMode::Docker, "", note());
    assert!(again.is_err_and(|e| e.code == *BUSY) && !control.is_clamav_there());
    assert_eq!(tend(&control), [good("ClamAV is installed")]);
    assert!(control.is_clamav_there());
    assert!(control.scan_host(note()).is_err_and(|e| e.message.contains("container")));
    control.remove_clamav("", note())?;
    assert!(!control.clamav().auto_install);
    assert_eq!(tend(&control), [good("ClamAV is removed")]);
    assert!(!control.is_clamav_there() && tend(&control).is_empty());
    let told = fs::read_to_string(dir.path().join("bin/told"))?;
    assert!(
        told.contains("\nrun -d ") && told.contains("rm -f gateon-clamav\n") && told.starts_with("start gateon-clamav\n"),
        "{told}"
    );
    Ok(())
}

#[test]
fn it_is_installed_by_itself_once_when_that_is_wanted() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = on(dir.path(), r#""autoInstall":true,"installationMode":"INSTALLATION_MODE_DOCKER""#)?;
    script(&dir.path().join("bin"), "docker", "echo no daemon; exit 1")?;
    // First it is looked whether it is there.
    assert!(tend(&control).is_empty());
    let told = tend(&control);
    assert!(matches!(&told[..], [one] if one.is_bad && one.what.contains("status 1: no daemon")), "{told:?}");
    assert!(tend(&control).is_empty());
    Ok(())
}

#[test]
fn a_scan_tells_what_it_found() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = on(dir.path(), r#""installationMode":"INSTALLATION_MODE_LOCAL""#)?;
    assert!(control.scan_host(note()).is_err_and(|e| e.message.contains("not installed")));
    let bin = dir.path().join("bin");
    script(&bin, "clamdscan", "echo no service; exit 2")?;
    for (text, result, is_error) in [
        ("echo '/x: Eicar FOUND'; exit 1", "Threats found", false),
        ("exit 0", "Clean", false),
        ("echo out of memory; exit 2", "Error occurred", true),
    ] {
        script(&bin, "clamscan", text)?;
        assert!(control.scan_host(note())?.is_running && control.scan_host(note())?.is_running);
        let (told, status) = (tend(&control), control.scan_status());
        if status.last_result == "Skipped (High Load)" {
            return Ok(());
        }
        assert_eq!((status.last_result.as_str(), status.is_running, status.last_error.is_empty()), (result, false, !is_error));
        assert!(!status.last_scan.is_empty() && told.iter().any(|t| t.is_bad) == (result != "Clean"), "{told:?}");
    }
    Ok(())
}

#[test]
fn a_host_that_is_busy_is_left_alone() {
    assert!(is_overloaded("8.01 1.0 1.0 1/100 5\n", 4) && !is_overloaded("7.99 9.0 9.0 1/100 5\n", 4) && !is_overloaded("", 4));
}

#[test]
fn only_files_of_the_host_are_looked_through() -> Result<()> {
    let dir = scratch::Dir::new()?;
    for name in ["proc", "etc", "home"] {
        fs::create_dir(dir.path().join(name))?;
    }
    fs::write(dir.path().join("file"), "")?;
    std::os::unix::fs::symlink("home", dir.path().join("link"))?;
    let found = places(dir.path());
    assert_eq!(found, ["etc", "home"].map(|name| dir.path().join(name).display().to_string()));
    Ok(())
}

#[test]
fn the_schedules_are_of_where_the_gateway_is() {
    let config = ClamavConfig {
        full_scan_schedule: "0 2 * * *".into(),
        database_update_schedule: "30 2 * * *".into(),
        ..ClamavConfig::default()
    };
    // 2027-01-01 00:00 UTC, in minutes.
    let begin = 1_798_761_600_i64 / 60;
    let jakarta = TimeZone::fixed(jiff::tz::offset(7));
    let at = |zone: &TimeZone, last: i64, now: i64| due(&config, begin + last, begin + now, zone);
    assert_eq!(at(&TimeZone::UTC, 119, 120), Some(Task::Scan));
    assert_eq!(at(&TimeZone::UTC, 120, 121), None);
    assert_eq!(at(&jakarta, 119, 120), None);
    assert_eq!(at(&jakarta, 19 * 60 - 1, 19 * 60), Some(Task::Scan));
    // What came while something else was done is done after it, but not what
    // came long before.
    assert_eq!(at(&TimeZone::UTC, 145, 155), Some(Task::Do(Work::Learn, None)));
    assert_eq!(at(&TimeZone::UTC, 100, 600), None);
}

#[test]
fn a_password_is_in_no_log() {
    let task = Task::Do(Work::Install, Some("hunter2".into()));
    assert!(!format!("{task:?}").contains("hunter2"));
}
