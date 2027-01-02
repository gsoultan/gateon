// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The findings whose time is over, in files: one for each step that took
//! them out of the database, a finding a line, the oldest first.
//!
//! Who reads them asks the files and never the database.

use std::path::PathBuf;

use beerus::{Error, Level, Result};
use gateon_proto::{json, v1};

use super::control::Control;
use crate::data::threats::{Threat, Threats};
use crate::data::{Archive, Filed};
use crate::domain::audit::written;
use crate::domain::fail::invalid;
use crate::domain::threat::short;

/// How many findings one file holds. What all of them can come to, written
/// out in the longest way, is half of what may be read back.
const STEP: u32 = 500;
/// How many files one turn writes: more than is found between two turns.
const STEPS: usize = 40;
/// What one page lists when nobody says, and the most it does.
const PAGE: (usize, usize) = (50, 500);

/// How the archive is kept.
#[derive(Debug)]
pub(super) struct Attic {
    pub(super) is_on: bool,
    pub(super) files: Archive,
    /// The most it takes, in bytes.
    pub(super) most: u64,
}

/// `2026-10-11T01:30:00.5Z` as it is in a file's name.
fn stamp(at: i64) -> String {
    let digits: String = written(at).chars().take(19).filter(|c| !matches!(c, '-' | ':')).collect();
    digits + "Z"
}

/// The time a stamp is.
fn unstamped(stamp: &str) -> Option<String> {
    let (day, time) = stamp.strip_suffix('Z')?.split_once('T')?;
    let is_all = |text: &str, length| text.len() == length && text.bytes().all(|b| b.is_ascii_digit());
    if !is_all(day, 8) || !is_all(time, 6) {
        return None;
    }
    let part = |text: &str, from, to| text.get(from..to).unwrap_or_default().to_owned();
    let (day, time) =
        ([part(day, 0, 4), part(day, 4, 6), part(day, 6, 8)], [part(time, 0, 2), part(time, 2, 4), part(time, 4, 6)]);
    Some(format!("{}T{}Z", day.join("-"), time.join(":")))
}

/// When the oldest and the newest finding in the file of this name were;
/// nothing when it is none of these files.
fn span(name: &str) -> Option<(String, String)> {
    let mut parts = name.strip_prefix("threats_")?.split('_');
    let (first, last) = (unstamped(parts.next()?)?, unstamped(parts.next()?)?);
    parts.next().is_some().then_some((first, last))
}

/// Which part of `count` is asked for: how many are passed over, and how many
/// are told.
fn page(limit: i32, offset: i32) -> (usize, usize) {
    let size = usize::try_from(limit).ok().filter(|n| *n > 0).unwrap_or(PAGE.0).min(PAGE.1);
    (usize::try_from(offset).unwrap_or(0), size)
}

fn count(of: usize) -> i32 {
    i32::try_from(of).unwrap_or(i32::MAX)
}

fn has(one: &v1::Anomaly, search: &str) -> bool {
    let all = [&one.source, &one.ja4plus, &one.r#type, &one.category, &one.request_uri, &one.description];
    search.is_empty() || all.iter().any(|text| text.to_lowercase().contains(search))
}

impl Attic {
    /// Writes a file of `old`, and makes room for it.
    pub(super) fn put(&self, old: &[Threat]) -> Result<()> {
        let mut lines = Vec::new();
        for one in old {
            lines.extend(
                json::encode(&one.told(false)).map_err(|e| Error::internal_msg(format!("a finding has no form: {e:?}")))?,
            );
            lines.push(b'\n');
        }
        let of = |one: Option<&Threat>| stamp(one.map_or(0, |one| one.at));
        let name = self.files.write(&format!("threats_{}_{}", of(old.first()), of(old.last())), &lines)?;
        let mut all = self.all()?;
        let mut size: u64 = all.iter().map(|(file, _)| file.size).sum();
        while size > self.most {
            let Some((oldest, _)) = all.pop() else { break };
            if oldest.name != name {
                self.files.remove(&oldest.name)?;
                size = size.saturating_sub(oldest.size);
            }
        }
        Ok(())
    }

    /// The files with when the first and the last in each were; those of the
    /// newest findings first.
    pub(super) fn all(&self) -> Result<Vec<(Filed, (String, String))>> {
        let files = self.files.list()?.into_iter();
        let mut all: Vec<_> = files.filter_map(|file| span(&file.name).map(|span| (file, span))).collect();
        all.sort_by(|(a, x), (b, y)| (&y.1, &b.name).cmp(&(&x.1, &a.name)));
        Ok(all)
    }
}

impl Control {
    /// Whether everything is archived that is let go: the environment goes
    /// before the settings.
    pub(super) fn archives_all(&self) -> bool {
        let of_all = self.env.traces.is_archived.1;
        of_all.unwrap_or_else(|| self.config().log.as_ref().is_some_and(|log| log.archive_on_retention))
    }

    fn attic(&self) -> Attic {
        let (env, log) = (&self.env.threats, self.config().log.clone().unwrap_or_default());
        let usual = match self.tier().as_str() {
            "minimal" => 256,
            "enterprise" => 10 << 10,
            _ => 1 << 10,
        };
        let stored = usize::try_from(log.security_threat_archive_max_size_mb).ok().filter(|most| *most > 0);
        let dir = || -> PathBuf { self.env.data_dir.join("security").join("archives") };
        Attic {
            is_on: env.is_archived.unwrap_or_else(|| log.security_threat_archive_enabled || self.archives_all()),
            files: Archive::of_lines(env.archive.clone().unwrap_or_else(dir)),
            most: (env.archive_keeps.or(stored).unwrap_or(usual) as u64) << 20,
        }
    }

    /// Lets go of the findings from before `cutoff` and of the oldest where
    /// there are more than `kept`, into the archive if there is one.
    ///
    /// What cannot be archived stays, until there are twice as many as should
    /// be: whoever fills the disk must not fill the database too.
    pub(super) fn retire_threats(&self, threats: &Threats, cutoff: i64, kept: u32) -> Result<()> {
        let attic = self.attic();
        if !attic.is_on {
            return threats.retire(cutoff, kept).map(drop);
        }
        for _ in 0..STEPS {
            let old = threats.expired(cutoff, kept, STEP)?;
            if old.is_empty() {
                break;
            }
            if let Err(e) = attic.put(&old) {
                self.log(Level::Error, "what was found could not be archived, and is kept for now", &[("error", &e)]);
                let gone = threats.retire(i64::MIN, kept.saturating_mul(2))?;
                if gone > 0 {
                    self.log(Level::Error, "there were too many findings to keep without an archive", &[("lost", &gone)]);
                }
                break;
            }
            threats.forget(&old)?;
            if old.len() < STEP as usize {
                break;
            }
        }
        Ok(())
    }

    /// The files of the archive that are asked for.
    ///
    /// # Errors
    /// When they cannot be read.
    pub fn threat_archives(
        &self,
        asked: &v1::ListSecurityThreatArchivesRequest,
    ) -> Result<v1::ListSecurityThreatArchivesResponse> {
        let all = self.attic().all()?;
        let (skip, size) = page(asked.limit, asked.offset);
        let told = |(file, (first_at, last_at)): &(Filed, (String, String))| v1::SecurityThreatArchive {
            filename: file.name.clone(),
            size: i64::try_from(file.size).unwrap_or(i64::MAX),
            created_at: written(file.at),
            first_at: first_at.clone(),
            last_at: last_at.clone(),
        };
        Ok(v1::ListSecurityThreatArchivesResponse {
            total_count: count(all.len()),
            archives: all.iter().skip(skip).take(size).map(told).collect(),
        })
    }

    /// The findings in one file that are asked for.
    ///
    /// # Errors
    /// [`beerus::Code::INVALID`] when that is no name of such a file,
    /// [`beerus::Code::NOT_FOUND`], or when it is damaged.
    pub fn archived_threats(&self, asked: &v1::GetSecurityThreatArchiveRequest) -> Result<v1::GetSecurityThreatArchiveResponse> {
        if span(&asked.filename).is_none() {
            return Err(invalid("that is not a file of the security threat archive"));
        }
        let mut lines = self.attic().files.read(&asked.filename)?;
        // A line break is in no text of JSON, so the lines are the array's
        // items once they have commas between them.
        while lines.pop_if(|last| *last == b'\n').is_some() {}
        lines.iter_mut().filter(|byte| **byte == b'\n').for_each(|byte| *byte = b',');
        lines.insert(0, b'[');
        lines.push(b']');
        let all = json::decode_list::<v1::Anomaly>(&lines);
        let mut all = all.map_err(|e| Error::internal_msg(format!("the archive {} is damaged: {e:?}", asked.filename)))?;
        let search = short(&asked.search, 256).trim().to_lowercase();
        all.retain(|one| has(one, &search));
        let (skip, size) = page(asked.limit, asked.offset);
        let total_count = count(all.len());
        Ok(v1::GetSecurityThreatArchiveResponse { threats: all.into_iter().skip(skip).take(size).collect(), total_count })
    }
}
