// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Newer GeoIP databases, from MaxMind.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use beerus::{Code, Error, Result};

use super::control::Control;
use super::system::GEOIP;
use crate::data::package;
use crate::data::remote::fetch;
use crate::domain::fail::{self, invalid};
use crate::domain::form::encoded;
use crate::domain::withheld::PLACEHOLDER;

const MAXMIND: &str = "https://download.maxmind.com/app/geoip_download";
/// The first has to be had; the others are for what the first does not say.
const EDITIONS: [&str; 3] = ["GeoLite2-City", "GeoLite2-ASN", "GeoLite2-Country"];
/// The largest archive, and the largest database in one.
const MOST: (usize, u64) = (96 * 1024 * 1024, 256 * 1024 * 1024);
const PATIENCE: Duration = Duration::from_secs(10 * 60);
/// How soon it is tried again after it failed.
const AGAIN: Duration = Duration::from_secs(6 * 60 * 60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// Where a database is while it arrives. However that ends, it is not left
/// there, and the next one may begin.
#[derive(Debug)]
pub struct Arriving {
    control: Arc<Control>,
    path: PathBuf,
}

impl Arriving {
    /// Begins, unless one is on its way: together they could fill the disk.
    ///
    /// # Errors
    /// When one is.
    pub fn begin(control: &Arc<Control>) -> Result<Self> {
        if control.receiving.swap(true, Ordering::AcqRel) {
            return Err(Error::new(*fail::BUSY, "another database is on its way; try again when it is done"));
        }
        let path = control.env().data_dir.join(GEOIP).join(".upload.partial");
        Ok(Self { control: control.clone(), path })
    }

    /// The file it is written to.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Arriving {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        self.control.receiving.store(false, Ordering::Release);
    }
}

fn no_archive(why: impl std::fmt::Display) -> Error {
    Error::new(Code::UNAVAILABLE, format!("what was downloaded is no archive with a database in it: {why}"))
}

/// Writes the database in an archive to `path`.
fn unpack(archive: &[u8], path: &Path) -> Result<()> {
    path.parent().map_or(Ok(()), fs::create_dir_all)?;
    let mut file = File::create(path)?;
    package::unpack(archive, |name| name.ends_with(b".mmdb"), MOST.1, &mut file).map_err(no_archive)?;
    Ok(file.sync_all()?)
}

/// When it was last tried by itself.
#[derive(Debug, Default)]
pub(super) struct Tried(Mutex<Option<Instant>>);

impl Control {
    async fn download_geoip(self: &Arc<Self>, from: &str, key: &str) -> Result<Vec<String>> {
        let mut kept = Vec::new();
        for edition in EDITIONS {
            let arriving = Arriving::begin(self)?;
            let url = format!("{from}?edition_id={edition}&license_key={}&suffix=tar.gz", encoded(key));
            let done = match fetch(&url, MOST.0, PATIENCE).await {
                Ok(archive) => {
                    let path = arriving.path().to_owned();
                    self.run(move |control| unpack(&archive, &path).and_then(|()| control.keep_geoip(&path))).await
                }
                Err(e) => Err(e),
            };
            match done {
                Ok(name) => kept.push(name),
                Err(e) if kept.is_empty() => {
                    return Err(Error::new(Code::UNAVAILABLE, format!("{edition} could not be had from MaxMind: {}", e.message)));
                }
                Err(_) => {}
            }
        }
        Ok(kept)
    }

    /// Downloads the databases with the key somebody typed, or the saved one
    /// when that is empty or stands for it. Answers which there are now.
    ///
    /// # Errors
    /// When there is no key, or the first of them cannot be had.
    pub async fn update_geoip(self: &Arc<Self>, typed: &str) -> Result<Vec<String>> {
        let saved = || self.config().geoip.as_ref().map(|g| g.maxmind_license_key.clone()).unwrap_or_default();
        let key = if typed.is_empty() || typed == PLACEHOLDER { saved() } else { typed.to_owned() };
        if key.trim().is_empty() {
            return Err(invalid("there is no MaxMind license key; enter one in the GeoIP settings"));
        }
        self.download_geoip(MAXMIND, key.trim()).await
    }

    /// Whether the settings want newer databases now.
    fn is_geoip_due(&self) -> bool {
        let config = self.config();
        let Some(geoip) = config.geoip.as_ref().filter(|g| g.enabled && g.auto_update && !g.maxmind_license_key.is_empty())
        else {
            return false;
        };
        let days = u32::try_from(geoip.update_interval_days).ok().filter(|days| *days > 0).unwrap_or(30);
        let file = self.env().data_dir.join(GEOIP).join("GeoLite2-City.mmdb");
        let written = fs::metadata(file).and_then(|file| file.modified());
        let age = written.ok().map(|at| SystemTime::now().duration_since(at).unwrap_or_default());
        if age.is_some_and(|age| age < DAY * days) {
            return false;
        }
        let mut tried = self.geoip_tried.0.lock().unwrap_or_else(PoisonError::into_inner);
        let is_due = tried.is_none_or(|at| at.elapsed() >= AGAIN);
        if is_due {
            *tried = Some(Instant::now());
        }
        is_due
    }

    /// Downloads them when they are due. Answers which, if any.
    ///
    /// # Errors
    /// When they are and cannot be had.
    pub async fn renew_geoip(self: &Arc<Self>) -> Result<Option<Vec<String>>> {
        if self.run(|c| Ok(c.is_geoip_due())).await? { self.update_geoip("").await.map(Some) } else { Ok(None) }
    }
}

#[cfg(test)]
mod tests {
    use gateon_proto::v1::{GeoIPConfig, GlobalConfig};

    use super::*;
    use crate::data::package::tests::packed;
    use crate::scratch;
    use crate::usecase::first_run_tests::env;

    #[test]
    fn the_database_in_an_archive_is_found() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let path = dir.path().join("geoip/new");
        let (file, long) = (b'0', vec![7; 1500]);
        let good =
            [(b'5', "G_1/", &b""[..]), (file, "G_1/LICENSE.txt", &[1; 513]), (file, "../../G_1/GeoLite2-City.mmdb", &long)];
        unpack(&packed(&good)?, &path)?;
        assert_eq!(fs::read(&path)?, long);
        for bad in [b"no gzip".to_vec(), packed(&[(file, "LICENSE.txt", b"x")])?] {
            assert!(unpack(&bad, &path).is_err_and(|e| e.code == Code::UNAVAILABLE));
        }
        Ok(())
    }

    #[test]
    fn one_arrives_at_a_time_and_nothing_of_it_stays() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let control = Control::open(env(dir.path())?)?;
        let first = Arriving::begin(&control)?;
        fs::create_dir_all(dir.path().join(GEOIP))?;
        fs::write(first.path(), "half of it")?;
        assert!(Arriving::begin(&control).is_err());
        let path = first.path().to_owned();
        drop(first);
        assert!(!path.exists() && Arriving::begin(&control).is_ok());
        Ok(())
    }

    #[test]
    fn the_key_is_in_no_refusal_and_none_is_a_refusal() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let control = Control::open(env(dir.path())?)?;
        for typed in ["", PLACEHOLDER, "  "] {
            assert!(kinetio::block_on(control.update_geoip(typed)).is_err_and(|e| e.code == Code::INVALID), "{typed}");
        }
        let (addr, talk) = super::super::probe_tests::server(&[super::super::probe_tests::page("", "x")])?;
        let done = kinetio::block_on(control.download_geoip(&format!("http://{addr}/x"), "s3 cr&t"));
        assert!(done.is_err_and(|e| !e.message.contains("s3") && e.message.contains("GeoLite2-City")));
        let asked = super::super::probe_tests::asked(&talk).concat();
        assert!(asked.starts_with("GET /x?edition_id=GeoLite2-City&license_key=s3%20cr%26t&suffix=tar.gz "), "{asked}");
        assert!(Arriving::begin(&control).is_ok());
        Ok(())
    }

    #[test]
    fn they_are_renewed_when_they_are_old_and_it_is_wanted() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let geoip = GeoIPConfig { enabled: true, auto_update: true, maxmind_license_key: "k".into(), ..GeoIPConfig::default() };
        let due = |geoip: &GeoIPConfig| -> Result<(bool, bool)> {
            let config = GlobalConfig { geoip: Some(geoip.clone()), ..GlobalConfig::default() };
            let text = gateon_proto::json::encode(&config).map_err(Error::internal)?;
            fs::write(dir.path().join("global.json"), text)?;
            let control = Control::open(env(dir.path())?)?;
            Ok((control.is_geoip_due(), control.is_geoip_due()))
        };
        // It is not tried again at once.
        assert_eq!(due(&geoip)?, (true, false));
        let changes: [fn(&mut GeoIPConfig); 3] =
            [|g| g.enabled = false, |g| g.auto_update = false, |g| g.maxmind_license_key.clear()];
        for change in changes {
            let mut geoip = geoip.clone();
            change(&mut geoip);
            assert_eq!(due(&geoip)?, (false, false));
        }
        fs::create_dir_all(dir.path().join(GEOIP))?;
        let file = File::create(dir.path().join(GEOIP).join("GeoLite2-City.mmdb"))?;
        assert_eq!(due(&geoip)?, (false, false));
        file.set_modified(SystemTime::now() - DAY * 31)?;
        assert_eq!(due(&geoip)?, (true, false));
        assert_eq!(due(&GeoIPConfig { update_interval_days: 60, ..geoip })?, (false, false));
        Ok(())
    }
}
