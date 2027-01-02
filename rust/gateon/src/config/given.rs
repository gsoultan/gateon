// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the environment says of TLS, where the file says nothing.
//!
//! It is in force and shown like any other setting, and is not written to the
//! file as long as nobody changes it there: a deployment that changes the
//! variable changes the setting.

use gateon_proto::v1::{AcmeConfig, Certificate, GlobalConfig, TlsConfig};

use super::sealed::Var;

/// Where a text is in the settings.
type Text = fn(&mut TlsConfig) -> &mut String;
/// Where a list is.
type List = fn(&mut TlsConfig) -> &mut Vec<String>;

const TEXTS: [(&str, Text); 7] = [
    ("GATEON_TLS_EMAIL", |tls| &mut tls.email),
    ("GATEON_TLS_MIN_VERSION", |tls| &mut tls.min_tls_version),
    ("GATEON_TLS_MAX_VERSION", |tls| &mut tls.max_tls_version),
    ("GATEON_TLS_CLIENT_AUTH_TYPE", |tls| &mut tls.client_auth_type),
    ("GATEON_ACME_EMAIL", |tls| &mut acme(tls).email),
    ("GATEON_ACME_CA_SERVER", |tls| &mut acme(tls).ca_server),
    ("GATEON_ACME_CHALLENGE_TYPE", |tls| &mut acme(tls).challenge_type),
];
const LISTS: [(&str, List); 2] =
    [("GATEON_TLS_DOMAINS", |tls| &mut tls.domains), ("GATEON_TLS_CIPHER_SUITES", |tls| &mut tls.cipher_suites)];
/// Whether the gateway asks an authority for certificates of its domains. A
/// file cannot say "no" apart from saying nothing, so the variable's "true"
/// stands at every start; "false" keeps an address from saying it.
const ACME: &str = "GATEON_ACME_ENABLED";
/// Certificates: their file, that of the key and maybe that of the authority,
/// with commas between them and semicolons between certificates.
const CERTIFICATES: &str = "GATEON_TLS_CERTS";

/// The variables that are read here.
pub fn names() -> impl Iterator<Item = &'static str> {
    TEXTS.iter().map(|(name, _)| *name).chain(LISTS.iter().map(|(name, _)| *name)).chain([ACME, CERTIFICATES])
}

fn acme(tls: &mut TlsConfig) -> &mut AcmeConfig {
    tls.acme.get_or_insert_default()
}

/// What was taken from the environment.
#[derive(Clone, Debug, Default)]
pub struct Given {
    texts: Vec<(Text, String)>,
    lists: Vec<(List, Vec<String>)>,
    certificates: Vec<Certificate>,
    has_acme: bool,
}

fn listed(text: &str) -> Vec<String> {
    text.split([',', ' ']).map(str::trim).filter(|one| !one.is_empty()).map(str::to_owned).collect()
}

fn certificates(text: &str) -> Vec<Certificate> {
    let read = |one: &str| {
        let mut files = one.split(',').map(|file| file.trim().to_owned());
        let (cert_file, key_file) = (files.next()?, files.next()?);
        let (name, ca_file) = (cert_file.clone(), files.next().unwrap_or_default());
        Some(Certificate { id: name.clone(), name, cert_file, key_file, ca_file, ..Certificate::default() })
    };
    text.split(';').filter_map(read).collect()
}

/// Puts what the environment says where `config` has nothing.
pub fn fill(config: &mut GlobalConfig, var: Var<'_>) -> Given {
    let mut given = Given::default();
    let tls = config.tls.get_or_insert_default();
    let had_acme = tls.acme.is_some();
    for (name, place) in TEXTS {
        if let Some(text) = var(name).map(|text| text.trim().to_owned()).filter(|text| !text.is_empty() && place(tls).is_empty())
        {
            place(tls).clone_from(&text);
            given.texts.push((place, text));
        }
    }
    for (name, place) in LISTS {
        if let Some(list) = var(name).map(|text| listed(&text)).filter(|list| !list.is_empty() && place(tls).is_empty()) {
            place(tls).clone_from(&list);
            given.lists.push((place, list));
        }
    }
    let has_address = var("GATEON_ACME_EMAIL").is_some_and(|email| !email.trim().is_empty());
    let wants = var(ACME).map_or(has_address, |text| text.trim().eq_ignore_ascii_case("true"));
    if wants && !acme(tls).enabled {
        acme(tls).enabled = true;
        given.has_acme = true;
    }
    for one in certificates(&var(CERTIFICATES).unwrap_or_default()) {
        if tls.certificates.iter().all(|known| known.cert_file != one.cert_file) {
            tls.certificates.push(one.clone());
            given.certificates.push(one);
        }
    }
    // To look whether there is a setting makes its section.
    if !had_acme && tls.acme.as_ref().is_some_and(|acme| *acme == AcmeConfig::default()) {
        tls.acme = None;
    }
    given
}

impl Given {
    /// Takes out of `config`, which is to be written to the file, what is
    /// still as the environment has it.
    pub fn take_out(&self, config: &mut GlobalConfig) {
        let Some(tls) = &mut config.tls else { return };
        for (place, text) in &self.texts {
            if place(tls) == text {
                place(tls).clear();
            }
        }
        for (place, list) in &self.lists {
            if place(tls) == list {
                place(tls).clear();
            }
        }
        if let Some(acme) = tls.acme.as_mut().filter(|_| self.has_acme) {
            acme.enabled = false;
        }
        tls.certificates.retain(|one| !self.certificates.contains(one));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_environment_fills_what_the_file_leaves_open_and_stays_out_of_it() {
        let var = |name: &str| {
            let all = [
                ("GATEON_TLS_EMAIL", "a@a.example"),
                ("GATEON_TLS_MIN_VERSION", "TLS1.3"),
                ("GATEON_TLS_CIPHER_SUITES", "THEIRS"),
                ("GATEON_TLS_DOMAINS", "a.example, b.example c.example"),
                ("GATEON_ACME_CA_SERVER", " https://ca.example/directory "),
                ("GATEON_TLS_CERTS", "/a.crt,/a.key;/b.crt, /b.key, /ca.crt;broken"),
            ];
            all.iter().find(|(of, _)| *of == name).map(|(_, text)| (*text).to_owned())
        };
        let own =
            Certificate { id: "own".into(), cert_file: "/a.crt".into(), key_file: "/own.key".into(), ..Certificate::default() };
        let of_file = TlsConfig {
            min_tls_version: "TLS1.2".into(),
            cipher_suites: vec!["OWN".into()],
            certificates: vec![own.clone()],
            ..TlsConfig::default()
        };
        let of_file = GlobalConfig { tls: Some(of_file), ..GlobalConfig::default() };
        let mut config = of_file.clone();
        let given = fill(&mut config, &var);
        let tls = config.tls.clone().unwrap_or_default();
        assert_eq!((tls.email.as_str(), tls.min_tls_version.as_str()), ("a@a.example", "TLS1.2"));
        assert_eq!(tls.cipher_suites, ["OWN"]);
        assert_eq!(tls.domains, ["a.example", "b.example", "c.example"]);
        assert_eq!(tls.acme.map(|acme| acme.ca_server).as_deref(), Some("https://ca.example/directory"));
        let files: Vec<_> = tls.certificates.iter().map(|one| [&*one.cert_file, &*one.key_file, &*one.ca_file]).collect();
        assert_eq!(files, [["/a.crt", "/own.key", ""], ["/b.crt", "/b.key", "/ca.crt"]]);

        let mut written = config.clone();
        given.take_out(&mut written);
        let tls = written.tls.unwrap_or_default();
        assert_eq!((tls.email.as_str(), tls.min_tls_version.as_str(), tls.domains.len()), ("", "TLS1.2", 0));
        assert_eq!(tls.certificates, [own]);
        assert_eq!(tls.acme.unwrap_or_default(), AcmeConfig::default());

        // What somebody has changed is theirs.
        config.tls.get_or_insert_default().email = "b@b.example".into();
        given.take_out(&mut config);
        assert_eq!(config.tls.unwrap_or_default().email, "b@b.example");

        let mut config = of_file.clone();
        fill(&mut config, &|_| None);
        assert_eq!(config, of_file);
    }

    #[test]
    fn certificates_are_asked_for_when_the_environment_says_so() {
        let (on, off, address) = ((ACME, "true"), (ACME, "false"), ("GATEON_ACME_EMAIL", "a@a.example"));
        let cases: [(&[(&str, &str)], bool); 5] = [
            (&[], false),
            (&[on], true),
            (&[off, address], false),
            (&[address], true),
            (&[("GATEON_TLS_EMAIL", "a@a.example")], false),
        ];
        for (set, wanted) in cases {
            let var = |name: &str| set.iter().find(|(of, _)| *of == name).map(|(_, text)| (*text).to_owned());
            let mut config = GlobalConfig::default();
            let given = fill(&mut config, &var);
            let is_on =
                |config: &GlobalConfig| config.tls.as_ref().and_then(|tls| tls.acme.as_ref()).is_some_and(|acme| acme.enabled);
            assert_eq!(is_on(&config), wanted, "{set:?}");
            given.take_out(&mut config);
            assert!(!is_on(&config), "{set:?}: it is written to the file");
        }
        let own = AcmeConfig { enabled: true, ..AcmeConfig::default() };
        let mut config =
            GlobalConfig { tls: Some(TlsConfig { acme: Some(own), ..TlsConfig::default() }), ..GlobalConfig::default() };
        let given = fill(&mut config, &|name| (name == ACME).then(|| "true".to_owned()));
        given.take_out(&mut config);
        assert!(config.tls.and_then(|tls| tls.acme).is_some_and(|acme| acme.enabled), "the file's own word is taken out");
    }
}
