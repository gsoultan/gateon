// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Releases of the gateway: the signed list of a release's files, and when
//! one may be installed without anybody asking.

use std::fmt;

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use beerus::Result;
use data_encoding::{BASE64, HEXLOWER_PERMISSIVE};
use gateon_proto::v1::{UpdateConfig, UpdateScope};

use super::fail::invalid;

/// The largest list that is read.
pub const MOST_LIST: usize = 256 * 1024;
const MOST_FILES: usize = 512;
/// The largest file with a signature in it.
pub const MOST_SIGNATURE: usize = 1024;
/// Signed in front of the list, so that no signature of anything else the
/// key signs is one of a list.
const CONTEXT: &[u8] = b"gateon-release-checksums-v1\n";
/// The public keys releases are signed with, one in a line.
const KEYS: &str = include_str!("../../../../internal/selfupdate/release_keys.txt");
/// When updates may be installed, unless somebody says otherwise.
const NIGHT: (u32, u32) = (2 * 60, 4 * 60);

/// Which release it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version([u32; 3]);

impl Version {
    /// Reads one such as `1.8.3`, with a `v` in front or not.
    pub fn read(text: &str) -> Option<Self> {
        let mut parts = text.strip_prefix('v').unwrap_or(text).split('.').map(|part| {
            let is_number = (1..=6).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit());
            let is_plain = part == "0" || !part.starts_with('0');
            part.parse().ok().filter(|_: &u32| is_number && is_plain)
        });
        let version = [parts.next()??, parts.next()??, parts.next()??];
        parts.next().is_none().then_some(Self(version))
    }

    /// What it has in common with all of the same major version.
    pub fn major(self) -> u32 {
        let Self([major, ..]) = self;
        major
    }

    /// What it has in common with those that only mend it.
    pub fn minor(self) -> [u32; 2] {
        let Self([major, minor, _]) = self;
        [major, minor]
    }

    /// The archive of it for this kind of machine.
    pub fn archive(self, machine: &str) -> String {
        format!("gateon_{self}_linux_{machine}.tar.gz")
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self([major, minor, patch]) = self;
        write!(f, "{major}.{minor}.{patch}")
    }
}

/// The keys this build believes.
pub fn keys() -> Vec<Vec<u8>> {
    read_keys(KEYS)
}

fn read_keys(text: &str) -> Vec<Vec<u8>> {
    let lines = text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#'));
    lines.filter_map(|line| BASE64.decode(line.as_bytes()).ok()).filter(|key| key.len() == 32).collect()
}

/// Whether `signature` is one of the list by one of the keys.
pub fn is_signed(keys: &[Vec<u8>], list: &[u8], signature: &[u8]) -> bool {
    let Ok(signature) = BASE64.decode(signature.trim_ascii()) else { return false };
    let signed = [CONTEXT, list].concat();
    keys.iter().any(|key| UnparsedPublicKey::new(&ED25519, key).verify(&signed, &signature).is_ok())
}

/// The release that a list of `<sha256>  <file>` is of: the one its archives
/// are called for.
///
/// # Errors
/// When it is no such list, or is of no release or of two.
pub fn listed(list: &[u8]) -> Result<Version> {
    let refused = |why: &str| Err(invalid(format!("the list of the release's files {why}")));
    let Ok(text) = std::str::from_utf8(list) else { return refused("is not text") };
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|line| !line.is_empty()).take(MOST_FILES + 1).collect();
    if lines.len() > MOST_FILES {
        return refused("is too long");
    }
    let mut found = None;
    for line in lines {
        let (sum, name) = line.split_once(' ').unwrap_or_default();
        let name = name.trim_start();
        let name = name.strip_prefix('*').unwrap_or(name);
        let is_sum = HEXLOWER_PERMISSIVE.decode(sum.as_bytes()).is_ok_and(|sum| sum.len() == 32);
        if !is_sum || name.is_empty() || name.contains([' ', '\t', '/', '\\']) {
            return refused("has a line that is not a sum and the name of a file");
        }
        let archive = name.strip_prefix("gateon_").and_then(|name| name.strip_suffix(".tar.gz"));
        let Some((version, _)) = archive.and_then(|name| name.split_once("_linux_")) else { continue };
        match Version::read(version).filter(|_| !version.starts_with('v')) {
            Some(version) if found.is_none_or(|found| found == version) => found = Some(version),
            _ => return refused("names archives of more than one release"),
        }
    }
    found.map_or_else(|| refused("names no archive of the gateway"), Ok)
}

/// The sum that a list, which is one, gives for a file. A file that is on it
/// twice has none.
pub fn sum_of(list: &[u8], file: &str) -> Option<Vec<u8>> {
    let lines = std::str::from_utf8(list).ok()?.lines();
    let mut sums = lines.filter_map(|line| {
        let (sum, name) = line.trim().split_once(' ')?;
        let name = name.trim_start();
        (name.strip_prefix('*').unwrap_or(name) == file).then_some(sum)
    });
    let sum = sums.next().filter(|_| sums.next().is_none())?;
    HEXLOWER_PERMISSIVE.decode(sum.as_bytes()).ok()
}

/// A time of day, in minutes.
pub fn clock(text: &str) -> Option<u32> {
    let (hours, minutes) = text.split_once(':')?;
    let number = |t: &str, most: u32| {
        let is_two = t.len() == 2 && t.bytes().all(|b| b.is_ascii_digit());
        t.parse::<u32>().ok().filter(|n| is_two && *n <= most)
    };
    Some(number(hours, 23)? * 60 + number(minutes, 59)?)
}

/// A time of day as people write it.
pub fn written(minutes: u32) -> String {
    format!("{:02}:{:02}", minutes / 60, minutes % 60)
}

/// A part of every day, such as `02:00-04:00`.
pub fn window(text: &str) -> Option<(u32, u32)> {
    let (from, to) = text.split_once('-')?;
    Some((clock(from.trim())?, clock(to.trim())?))
}

/// What of the releases may be installed when nobody asks.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Automatic {
    /// Whether any may.
    pub is_on: bool,
    /// Whether the environment says so, and no setting can change it.
    pub is_pinned: bool,
    /// How far from the one that runs.
    pub scope: UpdateScope,
    /// When, in minutes of the day.
    pub window: (u32, u32),
}

/// What the environment says of it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Pinned {
    /// Whether any may be.
    pub is_on: Option<bool>,
    /// How far, where the settings do not say.
    pub scope: Option<UpdateScope>,
    /// When, where the settings do not say.
    pub window: Option<(u32, u32)>,
}

impl Automatic {
    /// What the settings say together with the environment.
    pub fn of(config: &UpdateConfig, env: Pinned) -> Self {
        let named = Some(config.auto_install_scope).filter(|scope| *scope != UpdateScope::Unspecified);
        let window = clock(config.auto_install_window_start.trim()).zip(clock(config.auto_install_window_end.trim()));
        Self {
            is_on: env.is_on.unwrap_or(config.auto_install),
            is_pinned: env.is_on.is_some(),
            scope: named.or(env.scope).unwrap_or(UpdateScope::Patch),
            window: window.or(env.window).unwrap_or(NIGHT),
        }
    }
}

#[cfg(test)]
pub mod tests {
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use beerus::Error;

    use super::*;

    /// A key, and the signature by it of what is given.
    pub fn signed(list: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).map_err(Error::internal)?;
        let signature = pair.sign(&[CONTEXT, list].concat());
        Ok((pair.public_key().as_ref().to_vec(), BASE64.encode(signature.as_ref()).into_bytes()))
    }

    /// A list with the archives of a release.
    pub fn list(version: &str) -> String {
        let sum = "ab".repeat(32);
        format!("{sum}  gateon_{version}_linux_amd64.tar.gz\n{sum} *gateon_{version}_linux_arm64.tar.gz\n\n{sum}  sbom.json\n")
    }

    #[test]
    fn a_later_release_is_later() {
        let read = Version::read;
        assert!(read("v1.10.0") > read("1.9.9") && read("2.0.0") > read("1.99.99") && read("1.2.3") == read("v1.2.3"));
        for bad in ["", "1.2", "1.2.3.4", "1.2.03", "1.2.3-rc1", "1.2.+3", "1.2.1234567", "dev", "1..3", "vv1.2.3"] {
            assert_eq!(read(bad), None, "{bad}");
        }
    }

    #[test]
    fn only_the_signature_of_this_list_by_a_known_key_counts() -> Result<()> {
        let list = list("1.2.3");
        let (key, signature) = signed(list.as_bytes())?;
        let known = [vec![1; 32], key];
        assert!(is_signed(&known, list.as_bytes(), &[&signature[..], b"\n"].concat()));
        assert!(!is_signed(&[], list.as_bytes(), &signature) && !is_signed(&[vec![1; 32]], list.as_bytes(), &signature));
        assert!(!is_signed(&known, b"another", &signature) && !is_signed(&known, list.as_bytes(), b"bm8="));
        let bare = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).map_err(Error::internal)?.sign(list.as_bytes());
        assert!(!is_signed(&known, list.as_bytes(), BASE64.encode(bare.as_ref()).as_bytes()));
        Ok(())
    }

    #[test]
    fn a_key_is_a_line_of_its_own() {
        let key = BASE64.encode(&[3; 32]);
        assert_eq!(read_keys(&format!("# one\n\n {key} \nbm8=\n")), [vec![3; 32]]);
        // Every line of the real file that should be a key is one.
        let lines = KEYS.lines().filter(|line| !line.trim().is_empty() && !line.starts_with('#'));
        assert_eq!(keys().len(), lines.count());
    }

    #[test]
    fn a_list_is_of_one_release() {
        let sum = "ab".repeat(32);
        assert_eq!(listed(list("1.2.3").as_bytes()).ok(), Version::read("1.2.3"));
        for bad in [
            String::new(),
            "<html>not found</html>".into(),
            format!("{sum}  sbom.json"),
            list("1.2.3") + &list("1.2.4"),
            list("v1.2.3"),
            list("1.2.3") + "abcd  x",
            list("1.2.3") + &format!("{sum}  ../x"),
            list("1.2.3").repeat(300),
        ] {
            assert!(listed(bad.as_bytes()).is_err(), "{bad:.200}");
        }
    }

    #[test]
    fn a_file_has_the_sum_the_list_gives_it() {
        let list = list("1.2.3");
        let sum_of = |file: &str| sum_of(list.as_bytes(), file);
        let archive = |machine| Version::read("1.2.3").unwrap_or_default().archive(machine);
        assert_eq!((sum_of(&archive("amd64")), sum_of(&archive("arm64"))), (Some(vec![0xab; 32]), Some(vec![0xab; 32])));
        assert_eq!((sum_of(&archive("riscv64")), sum_of("")), (None, None));
        let twice = list.clone() + &list;
        assert_eq!(super::sum_of(twice.as_bytes(), "sbom.json"), None);
    }

    #[test]
    fn the_settings_say_when_unless_the_environment_does() {
        let config = UpdateConfig {
            auto_install: true,
            auto_install_scope: UpdateScope::Major,
            auto_install_window_start: "22:30".into(),
            auto_install_window_end: "01:00".into(),
            ..UpdateConfig::default()
        };
        let env = Pinned { is_on: Some(false), scope: Some(UpdateScope::Minor), window: window("03:00-05:00") };
        let set = Automatic { is_on: true, is_pinned: false, scope: UpdateScope::Major, window: (1350, 60) };
        assert_eq!(Automatic::of(&config, Pinned::default()), set);
        assert_eq!(Automatic::of(&config, env), Automatic { is_on: false, is_pinned: true, ..set });
        let usual = Automatic { is_on: false, is_pinned: false, scope: UpdateScope::Patch, window: NIGHT };
        assert_eq!(Automatic::of(&UpdateConfig::default(), Pinned::default()), usual);
        let said = Automatic { scope: UpdateScope::Minor, window: (180, 300), is_pinned: true, ..usual };
        assert_eq!(Automatic::of(&UpdateConfig::default(), env), said);
        assert_eq!(written(1350), "22:30");
    }
}
