// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whether there is a newer release of the gateway.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use beerus::{Code, Error, Result};
use gateon_proto::v1::{
    InstallKind, UpdateCheckState, UpdateConfig, UpdateFailure, UpdateSignature, UpdateStatus, UpgradeBlocker, UpgradeStatus,
};

use super::VERSION;
use super::accounts::now;
use super::control::Control;
use crate::data::remote::fetch;
use crate::domain::fail::NOT_READY;
use crate::domain::release::{Automatic, MOST_LIST, MOST_SIGNATURE, Version, is_signed, keys, listed, written};
use crate::domain::settings::is_source;

/// Where the releases are.
const SOURCE: &str = "https://github.com/gsoultan/gateon/releases";
const PATIENCE: Duration = Duration::from_secs(20);
/// How long after the start it is first asked, and how soon after a question
/// the next one may be, whoever wants it.
const SOONEST: (Duration, Duration) = (Duration::from_secs(60), Duration::from_secs(30));

/// What was last found out.
#[derive(Clone, Debug)]
struct Found {
    source: String,
    at: i64,
    failure: UpdateFailure,
    latest: Option<(Version, UpdateSignature)>,
}

/// What is known of newer releases.
#[derive(Debug, Default)]
pub(super) struct Updates(Mutex<(Option<Instant>, Option<Found>)>);

impl Updates {
    fn with<T>(&self, of: impl FnOnce(&mut Option<Instant>, &mut Option<Found>) -> T) -> T {
        let mut known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (asked, found) = &mut *known;
        of(asked, found)
    }

    /// What is known of the releases at `source`.
    fn of(&self, source: &str) -> Option<Found> {
        self.with(|_, found| found.clone()).filter(|found| found.source == source)
    }

    /// Keeps what was found out. A server that only did not answer does not
    /// make what it said before untrue.
    fn keep(&self, mut new: Found) {
        self.with(|_, found| {
            let before = found.take().filter(|f| f.source == new.source && new.failure == UpdateFailure::Unreachable);
            new.latest = new.latest.or(before.and_then(|f| f.latest));
            *found = Some(new);
        });
    }
}

/// Asks for the newest release at `source`.
async fn look(source: &str, keys: &[Vec<u8>]) -> Result<(Version, UpdateSignature), UpdateFailure> {
    if !is_source(source) {
        return Err(UpdateFailure::Source);
    }
    let file = async |name: &str, most| fetch(&format!("{source}/latest/download/{name}"), most, PATIENCE).await;
    let list = file("checksums.txt", MOST_LIST).await.map_err(|_| UpdateFailure::Unreachable)?;
    let mut signature = UpdateSignature::NoKey;
    if !keys.is_empty() {
        let signed = file("checksums.txt.sig", MOST_SIGNATURE).await.map_err(|e| {
            // A list nobody signed is no list; a server that is down is down.
            if e.code == Code::NOT_FOUND { UpdateFailure::Signature } else { UpdateFailure::Unreachable }
        })?;
        if !is_signed(keys, &list, &signed) {
            return Err(UpdateFailure::Signature);
        }
        signature = UpdateSignature::Verified;
    }
    listed(&list).map(|version| (version, signature)).map_err(|_| UpdateFailure::Malformed)
}

impl Control {
    fn update_settings(&self) -> (UpdateConfig, String) {
        let config = self.config().update.clone().unwrap_or_default();
        let named = Some(config.source_url.trim()).filter(|url| !url.is_empty());
        let source = named.or(self.env().updates.source.as_deref()).unwrap_or(SOURCE);
        let source = source.trim_end_matches('/').to_owned();
        (config, source)
    }

    /// Asks now, unless that is switched off or was just done. Answers with
    /// the release that is newer and was not known of.
    pub async fn check_for_update(&self) -> Option<String> {
        let (config, source) = self.update_settings();
        let before = self.updates.of(&source);
        let is_due = self.updates.with(|asked, _| {
            let was_just_done = before.is_some() && asked.is_some_and(|at| at.elapsed() < SOONEST.1);
            let is_due = !self.env().updates.is_off && !config.check_disabled && !was_just_done;
            if is_due {
                *asked = Some(Instant::now());
            }
            is_due
        });
        if !is_due {
            return None;
        }
        let (latest, failure) = match look(&source, &keys()).await {
            Ok(latest) => (Some(latest), UpdateFailure::Unspecified),
            Err(failure) => (None, failure),
        };
        self.updates.keep(Found { source: source.clone(), at: now(), failure, latest });
        let was = before.and_then(|found| found.latest).map(|(version, _)| version.to_string());
        let status = self.update_status();
        Some(status.latest_version).filter(|latest| status.update_available && was.as_ref() != Some(latest))
    }

    /// Asks when it is time to. Answers as [`Self::check_for_update`].
    pub async fn check_when_due(&self) -> Option<String> {
        let (_, source) = self.update_settings();
        let is_known = self.updates.of(&source).is_some();
        let wait = self.env().updates.every;
        let is_due = self.updates.with(|asked, _| match asked {
            None => self.started.elapsed() >= SOONEST.0,
            // Somebody names another source: what is known is not of it.
            Some(at) => at.elapsed() >= if is_known { wait } else { SOONEST.1 },
        });
        if is_due { self.check_for_update().await } else { None }
    }

    /// Why this gateway cannot install a release by itself.
    fn blocker(&self) -> UpgradeBlocker {
        if self.env().updates.install != InstallKind::Systemd {
            UpgradeBlocker::Orchestrated
        } else if Version::read(VERSION).is_none() {
            UpgradeBlocker::DevelopmentBuild
        } else if keys().is_empty() {
            UpgradeBlocker::NoKey
        } else {
            // The program that does it, as root, is not written yet.
            UpgradeBlocker::NoHelper
        }
    }

    /// What is known. Nobody is asked for it.
    pub fn update_status(&self) -> UpdateStatus {
        let (config, source) = self.update_settings();
        let env = &self.env().updates;
        let automatic = Automatic::of(&config, env.automatic);
        let running = Version::read(VERSION);
        let mut status = UpdateStatus {
            current_version: VERSION.into(),
            state: UpdateCheckState::Pending,
            install_kind: env.install,
            disabled_by_env: env.is_off,
            release_build: running.is_some(),
            upgrade: Some(UpgradeStatus {
                blocker: self.blocker(),
                auto_install: automatic.is_on,
                auto_install_by_env: automatic.is_pinned,
                auto_install_scope: automatic.scope,
                window_start: written(automatic.window.0),
                window_end: written(automatic.window.1),
                ..UpgradeStatus::default()
            }),
            ..UpdateStatus::default()
        };
        if env.is_off || config.check_disabled {
            status.state = UpdateCheckState::Disabled;
        } else if let Some(found) = self.updates.of(&source) {
            let is_good = found.failure == UpdateFailure::Unspecified;
            status.state = if is_good { UpdateCheckState::Ok } else { UpdateCheckState::Failed };
            (status.failure, status.checked_at) = (found.failure, found.at);
            if let Some((latest, signature)) = found.latest {
                (status.latest_version, status.signature) = (latest.to_string(), signature);
                status.update_available = running.is_some_and(|running| latest > running);
                status.release_notes_url = format!("{source}/tag/v{latest}");
            }
        }
        status.source_url = source;
        status
    }

    /// Installs a release, or puts the one before it back.
    ///
    /// # Errors
    /// Always, until there is a program that does it.
    pub fn replace_release(&self) -> Result<UpdateStatus> {
        Err(Error::new(*NOT_READY, "this gateway cannot install a release itself; install it the way the gateway was installed"))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::domain::release::tests::{list, signed};
    use crate::scratch;
    use crate::usecase::first_run_tests::env;
    use crate::usecase::probe_tests::{asked, page, server};

    fn look_at(pages: &[String], keys: &[Vec<u8>]) -> Result<Result<(String, UpdateSignature), UpdateFailure>> {
        let (addr, _) = server(pages)?;
        let found = kinetio::block_on(look(&format!("http://{addr}/r"), keys));
        Ok(found.map(|(version, signature)| (version.to_string(), signature)))
    }

    #[test]
    fn a_release_counts_when_its_list_is_signed() -> Result<()> {
        let list = list("9.8.7");
        let (key, signature) = signed(list.as_bytes())?;
        let (good, signature) = (page("", &list), page("", &String::from_utf8_lossy(&signature)));
        let none = page("", "no").replace("200 OK", "404 Not Found");
        let broken = page("", "no").replace("200 OK", "500 Broken");
        let keys = [key];
        let verified = Ok(("9.8.7".to_owned(), UpdateSignature::Verified));
        assert_eq!(look_at(&[good.clone(), signature.clone()], &keys)?, verified);
        assert_eq!(look_at(std::slice::from_ref(&good), &[])?, Ok(("9.8.7".to_owned(), UpdateSignature::NoKey)));
        assert_eq!(look_at(&[good.clone(), none.clone()], &keys)?, Err(UpdateFailure::Signature));
        assert_eq!(look_at(&[good.clone(), broken], &keys)?, Err(UpdateFailure::Unreachable));
        assert_eq!(look_at(&[page("", &list.replace("sbom", "x")), signature], &keys)?, Err(UpdateFailure::Signature));
        assert_eq!(look_at(&[none], &keys)?, Err(UpdateFailure::Unreachable));
        assert_eq!(look_at(&[page("", "<html>")], &[])?, Err(UpdateFailure::Malformed));
        let found = kinetio::block_on(look("http://mirror.example/r", &[]));
        assert_eq!(found, Err(UpdateFailure::Source));
        Ok(())
    }

    #[test]
    fn what_is_known_is_of_the_source_that_is_set() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let broken = page("", "no").replace("200 OK", "500 Broken");
        let (addr, talk) = server(&[page("", &list("9.8.7")), broken])?;
        let source = format!("http://{addr}/r");
        fs::write(dir.path().join("global.json"), format!(r#"{{"update":{{"sourceUrl":"{source}/"}}}}"#))?;
        let control = Control::open(env(dir.path())?)?;
        assert_eq!(control.update_status().state, UpdateCheckState::Pending);
        // Not before the gateway has settled.
        assert_eq!(kinetio::block_on(control.check_when_due()), None);
        // This build is no release, so none is newer.
        assert_eq!(kinetio::block_on(control.check_for_update()), None);
        let status = control.update_status();
        assert_eq!((status.state, status.latest_version.as_str()), (UpdateCheckState::Ok, "9.8.7"));
        assert_eq!(status.update_available, Version::read(VERSION).is_some());
        assert_eq!(status.release_notes_url, format!("{source}/tag/v9.8.7"));
        // Asked again at once, nobody is.
        kinetio::block_on(control.check_for_update());
        assert_eq!(control.update_status(), status);
        // A server that is down takes nothing back.
        control.updates.with(|asked, _| *asked = None);
        kinetio::block_on(control.check_for_update());
        let status = control.update_status();
        assert_eq!((status.failure, status.latest_version.as_str()), (UpdateFailure::Unreachable, "9.8.7"));
        assert_eq!(asked(&talk).len(), 2);
        Ok(())
    }

    #[test]
    fn nobody_is_asked_where_that_is_switched_off() -> Result<()> {
        for by_env in [true, false] {
            let dir = scratch::Dir::new()?;
            fs::write(dir.path().join("global.json"), format!(r#"{{"update":{{"checkDisabled":{}}}}}"#, !by_env))?;
            let mut env = env(dir.path())?;
            env.updates.is_off = by_env;
            let control = Control::open(env)?;
            kinetio::block_on(control.check_for_update());
            assert!(control.updates.with(|asked, _| asked.is_none()));
            let status = control.update_status();
            assert_eq!((status.state, status.disabled_by_env, status.checked_at), (UpdateCheckState::Disabled, by_env, 0));
        }
        Ok(())
    }
}
