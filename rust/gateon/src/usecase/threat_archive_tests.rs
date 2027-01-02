// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The findings that left the database for the archive.

use std::time::Duration;

use beerus::{Code, Error, Result};
use gateon_proto::v1;

use super::Note;
use super::object_tests::{started, started_in};
use super::rule_tests::on_each_database;
use super::threat_archive::Attic;
use super::threat_tests::{finding, see};
use super::{Control, Threat};
use crate::data::Archive;
use crate::data::threats::{Asked, Threats};
use crate::domain::audit::{now, read};
use crate::domain::threat::Outcome;
use crate::scratch;

const DAY: i64 = 86_400_000_000;

fn old(n: usize) -> Threat {
    let at = read("2026-10-11T00:00:00Z").unwrap_or_default() + i64::try_from(n).unwrap_or(0) * 1_000_000;
    Threat {
        id: format!("t{n:05}"),
        at,
        last_at: at,
        hits: 2,
        kind: "waf_blocked".into(),
        client: format!("203.0.113.{}", n % 200),
        details: "first line\nsecond \"line\"".into(),
        ..Threat::default()
    }
}

fn logs(control: &Control, change: impl FnOnce(&mut v1::LogConfig)) -> Result<()> {
    let mut log = control.config().log.clone().unwrap_or_default();
    change(&mut log);
    let note = Note {
        who: "root".into(),
        ip: std::net::IpAddr::from([127, 0, 0, 1]),
        action: "update",
        resource: "settings",
        details: String::new(),
    };
    control.save_settings(v1::GlobalConfig { log: Some(log), ..v1::GlobalConfig::default() }, true, note)
}

fn listed(control: &Control, limit: i32, offset: i32) -> Result<(Vec<v1::SecurityThreatArchive>, i32)> {
    let told = control.threat_archives(&v1::ListSecurityThreatArchivesRequest { limit, offset })?;
    Ok((told.archives, told.total_count))
}

fn opened(control: &Control, name: &str, search: &str, limit: i32, offset: i32) -> Result<(Vec<String>, i32)> {
    let asked = v1::GetSecurityThreatArchiveRequest { filename: name.into(), search: search.into(), limit, offset };
    let told = control.archived_threats(&asked)?;
    assert!(told.threats.iter().all(|one| one.occurrences == 2 && one.description.contains("line\nsecond \"")));
    Ok((told.threats.into_iter().map(|one| one.id).collect(), told.total_count))
}

fn left(threats: &Threats) -> Result<i64> {
    threats.page(&Asked { size: 1, ..Asked::default() }).map(|(_, all)| all)
}

#[test]
fn a_finding_is_in_a_file_before_it_is_gone() -> Result<()> {
    on_each_database(|control| {
        logs(control, |log| (log.security_threat_archive_enabled, log.security_threat_retention_days) = (true, 7))?;
        let threats = Threats::new(control.database()?);
        let mut rows: Vec<_> = (0..1_100).map(old).collect();
        rows.push(Threat { id: "new".into(), at: now() - 6 * DAY, ..old(0) });
        threats.add(&mut rows, &[])?;
        control.tend_threats()?;
        assert!(left(&threats)? == 1 && threats.one("new")?.is_some());

        let (files, count) = listed(control, 0, 0)?;
        let times: Vec<_> = files.iter().map(|file| (file.first_at.as_str(), file.last_at.as_str())).collect();
        let day = |time: &str| format!("2026-10-11T{time}Z");
        let whole = [("00:16:40", "00:18:19"), ("00:08:20", "00:16:39"), ("00:00:00", "00:08:19")].map(|(a, b)| (day(a), day(b)));
        assert_eq!(times, whole.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect::<Vec<_>>());
        assert!(count == 3 && files.iter().all(|file| file.size > 0 && read(&file.created_at).is_some()));
        assert_eq!(listed(control, 1, 1)?, (files.get(1..2).unwrap_or_default().to_vec(), 3));

        let name = files.last().map(|file| file.filename.as_str()).unwrap_or_default();
        assert!(name.starts_with("threats_20261011T000000Z_20261011T000819Z_") && name.ends_with(".ndjson.gz"), "{name}");
        let (ids, count) = opened(control, name, "", 0, 0)?;
        assert!(count == 500 && ids.len() == 50 && ids.first().is_some_and(|id| id == "t00000"), "{ids:?}");
        assert_eq!(opened(control, name, " 203.0.113.199 ", 2, 1)?, (vec!["t00399".into()], 2));
        assert_eq!(opened(control, name, "WAF_", 9_999, 0)?.0.len(), 500);
        assert_eq!(opened(control, name, "nothing like it", 0, 0)?, (Vec::new(), 0));
        Ok(())
    })
}

#[test]
fn without_an_archive_they_only_go() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    let threats = Threats::new(control.database()?);
    threats.add(&mut [old(1)], &[])?;
    control.tend_threats()?;
    assert_eq!((left(&threats)?, listed(&control, 0, 0)?), (0, (Vec::new(), 0)));
    Ok(())
}

#[test]
fn the_environment_goes_before_the_settings() -> Result<()> {
    let is_archived = |one, all, settings: fn(&mut v1::LogConfig)| {
        let dir = scratch::Dir::new()?;
        let control = started_in(&dir, |env| (env.threats.is_archived, env.traces.is_archived.1) = (one, all))?;
        logs(&control, settings)?;
        Threats::new(control.database()?).add(&mut [old(1)], &[])?;
        control.tend_threats()?;
        Ok::<_, Error>(listed(&control, 0, 0)?.1 == 1)
    };
    assert!(is_archived(None, None, |log| log.archive_on_retention = true)?);
    assert!(is_archived(Some(true), None, |_| ())?);
    assert!(is_archived(None, Some(true), |_| ())?);
    assert!(!is_archived(None, Some(false), |log| log.archive_on_retention = true)?);
    assert!(!is_archived(Some(false), Some(true), |log| log.security_threat_archive_enabled = true)?);
    Ok(())
}

#[test]
fn the_oldest_files_make_room_and_no_others() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let archive = Archive::of_lines(dir.path().to_owned());
    std::fs::write(dir.path().join("mine.ndjson.gz"), "x")?;
    let attic = |most| Attic { is_on: true, files: archive.clone(), most };
    for n in [3, 1, 2] {
        attic(1 << 20).put(&[old(n)])?;
    }
    let sizes: Vec<_> = attic(0).all()?.iter().map(|(file, _)| file.size).collect();
    let most = sizes.iter().sum::<u64>() + 20;
    attic(most).put(&[old(4)])?;
    let spans = |attic: Attic| Ok::<_, Error>(attic.all()?.into_iter().map(|(_, (first, _))| first).collect::<Vec<_>>());
    assert_eq!(spans(attic(0))?, ["2026-10-11T00:00:04Z", "2026-10-11T00:00:03Z", "2026-10-11T00:00:02Z"]);
    // The one that was just written stays, whatever its size and its time.
    attic(1).put(&[old(0)])?;
    assert_eq!(spans(attic(0))?, ["2026-10-11T00:00:00Z"]);
    assert!(dir.path().join("mine.ndjson.gz").exists());
    Ok(())
}

#[test]
fn what_cannot_be_archived_stays_up_to_a_bound() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let no_directory = dir.path().join("file");
    std::fs::write(&no_directory, "x")?;
    let control = started_in(&dir, |env| {
        (env.threats.is_archived, env.threats.archive) = (Some(true), Some(no_directory));
    })?;
    let threats = Threats::new(control.database()?);
    threats.add(&mut (0..9).map(old).collect::<Vec<_>>(), &[])?;
    control.retire_threats(&threats, now(), 5)?;
    assert_eq!(left(&threats)?, 9);
    control.retire_threats(&threats, now(), 3)?;
    assert!(left(&threats)? == 6 && threats.one("t00002")?.is_none() && threats.one("t00003")?.is_some());
    Ok(())
}

#[test]
fn nothing_but_these_files_can_be_opened() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    let code = |name: &str| opened(&control, name, "", 0, 0).err().map(|e| e.code);
    let absent = "threats_20261011T000000Z_20261011T000819Z_0123abcd.ndjson.gz";
    assert_eq!(code(absent), Some(Code::NOT_FOUND));
    for name in ["", "../global.json", "threats_x_y_z.ndjson.gz", "threats_20261011T000000Z_20261011T000819Z"] {
        assert_eq!(code(name), Some(Code::INVALID), "{name:?}");
    }
    let sly = "threats_20261011T000000Z_20261011T000819Z_/../../../global.json";
    assert_eq!(code(sly), Some(Code::NOT_FOUND));
    Ok(())
}

#[test]
fn the_environment_says_how_long_and_how_many_are_counted_together() -> Result<()> {
    let found = |folds, open| {
        let dir = scratch::Dir::new()?;
        let control = started_in(&dir, |env| (env.threats.folds, env.threats.open) = (folds, open))?;
        for client in [1, 1, 2, 3, 4] {
            see(&control, finding("waf_blocked", Outcome::Blocked), [203, 0, 113, client], "r");
            control.tend_threats()?;
        }
        left(&Threats::new(control.database()?))
    };
    assert_eq!(found(None, None)?, 4);
    assert_eq!(found(Some(Duration::ZERO), None)?, 5);
    assert_eq!(found(None, Some(2))?, 3);
    Ok(())
}
