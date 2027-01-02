// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is asked of the program at a terminal. Without a word it is the
//! gateway.

mod ask;
mod install;
mod judge;
mod reset;
mod upgrade;

use std::process::ExitCode;

use beerus::{Code, Error, Result};

use crate::domain::fail::invalid;
use crate::usecase::VERSION;

const USAGE: &str = "usage: gateon [command]

Without a command, gateon runs the gateway.

  version                          the release this is
  top [URL] [--token TOKEN]        the traffic of each route, as it goes
  export-waf-corpus [URL] [--token TOKEN]
                                   the requests the firewall has kept, for gwaf tune
  export-waf-features --attacks FILE --clean FILE [--paranoia LEVEL]
          [--per-template COUNT]
                                   rows that a model on a mimir-server is
                                   taught on; a file can be that of
                                   export-waf-corpus, and there can be more
  advisory-worker [--listen ADDRESS] [--cert FILE --key FILE]
          [--paranoia LEVEL] [--judge mimir --mimir-url URL
          --mimir-model MODEL [--threshold SCORE]]
                                   judge what gateways on other hosts let
                                   through, by every rule there is or by a
                                   model
  admin reset USERNAME [--create] [--env-file PATH]
                                   give an administrator's account back to
                                   whoever has the host; run it as root while
                                   the gateway is stopped
  install                          make this program a service of the host; root
  uninstall                        undo that; the settings and the data stay
  upgrade [--version VERSION] [--source URL] [--data-dir DIR]
          [--allow-downgrade] [--yes]
                                   install the newest release, or the named
                                   one, and start it; root
  upgrade --rollback [--restore-database] [--yes]
                                   put back the release that the last upgrade
                                   replaced; root
  help                             this

URL is where the management API of a running gateway is, http://localhost:8080
unless the environment names another port. TOKEN may be in GATEON_TOKEN.
The advisory worker listens at 127.0.0.1:8787 unless told otherwise, reads the
token it shares with the gateway from GATEON_WAF_ADVISORY_TOKEN, and the key of
the mimir-server from GATEON_MIMIR_API_KEY.
";

/// The words of a command: the plain ones, and what the options say.
struct Words<'a> {
    plain: Vec<&'a str>,
    options: Vec<(&'a str, &'a str)>,
}

impl<'a> Words<'a> {
    /// Reads them. `flags` stand alone, `options` have a value after them or
    /// after a `=`.
    fn read(words: &'a [String], flags: &[&str], options: &[&str]) -> Result<Self> {
        let mut read = Self { plain: Vec::new(), options: Vec::new() };
        let mut words = words.iter().map(String::as_str);
        while let Some(word) = words.next() {
            if !word.starts_with('-') {
                read.plain.push(word);
                continue;
            }
            let (name, value) = word.split_once('=').map_or((word, None), |(name, value)| (name, Some(value)));
            let value = match value {
                None if flags.contains(&name) => Some(""),
                None if options.contains(&name) => words.next(),
                Some(value) if options.contains(&name) => Some(value),
                _ => return Err(invalid(format!("there is no option {word} here"))),
            };
            read.options.push((name, value.ok_or_else(|| invalid(format!("{name} says nothing")))?));
        }
        Ok(read)
    }

    fn option(&self, name: &str) -> Option<&'a str> {
        self.options.iter().rev().find(|(given, _)| *given == name).map(|(_, value)| *value)
    }

    /// The only plain word, if there is one.
    fn only(&self) -> Result<Option<&'a str>> {
        match self.plain.as_slice() {
            [] => Ok(None),
            [one] => Ok(Some(one)),
            [_, more, ..] => Err(invalid(format!("{more:?} is one word too many"))),
        }
    }
}

fn done(words: &[String]) -> Result<()> {
    let (command, rest) = words.split_first().ok_or_else(|| invalid("no command"))?;
    match command.as_str() {
        "version" | "--version" => {
            println!("{VERSION}");
            Ok(())
        }
        "help" | "--help" | "-h" => {
            print!("{USAGE}");
            Ok(())
        }
        "top" => ask::top(rest),
        "export-waf-corpus" => ask::sample(rest),
        "export-waf-features" => judge::export(rest),
        "advisory-worker" => judge::judge(rest),
        "install" => install::install(rest),
        "uninstall" => install::uninstall(rest),
        "upgrade" => upgrade::run(rest),
        // What systemd starts, and nobody has to type.
        "upgrade-helper" => upgrade::help(rest),
        "admin" => match rest.split_first() {
            Some((verb, rest)) if verb == "reset" => reset::run(rest),
            _ => Err(invalid("admin reset USERNAME is what there is")),
        },
        // Never the gateway: whoever mistypes a command does not want
        // another one on the same database.
        _ => Err(invalid(format!("there is no command {command:?}"))),
    }
}

/// Does what the words say.
pub fn run(words: &[String]) -> ExitCode {
    let Err(e) = done(words) else { return ExitCode::SUCCESS };
    told(words, &e)
}

fn told(words: &[String], e: &Error) -> ExitCode {
    let command = words.first().map_or("", String::as_str);
    match &e.cause {
        // Who is at this terminal has the host, and nothing to hide from.
        Some(cause) => eprintln!("gateon {command}: {cause}"),
        None => eprintln!("gateon {command}: {}", e.message),
    }
    if e.code == Code::INVALID {
        eprintln!("\n{USAGE}");
        return ExitCode::from(2);
    }
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(said: &str) -> Vec<String> {
        said.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn options_are_read_wherever_they_are() -> Result<()> {
        for said in ["ann --create --env-file /e", "--env-file=/e --create ann", "--env-file /x ann --env-file /e --create"] {
            let said = words(said);
            let read = Words::read(&said, &["--create"], &["--env-file"])?;
            assert_eq!((read.only()?, read.option("--env-file"), read.option("--create")), (Some("ann"), Some("/e"), Some("")));
        }
        for said in ["--created", "--create=yes", "--env-file", "-x"] {
            assert!(Words::read(&words(said), &["--create"], &["--env-file"]).is_err(), "{said}");
        }
        assert!(Words::read(&words("ann bob"), &[], &[])?.only().is_err());
        assert_eq!(Words::read(&[], &[], &[])?.only()?, None);
        Ok(())
    }

    #[test]
    fn a_word_that_is_no_command_does_not_start_a_gateway() {
        for said in [
            "upgrad",
            "--ui-path=x",
            "admin",
            "admin set ann",
            "admin reset",
            "top a b",
            "top --tok x",
            "install now",
            "uninstall --all",
            "upgrade 2",
        ] {
            assert!(done(&words(said)).is_err_and(|e| e.code == Code::INVALID), "{said}");
        }
        for said in ["version", "--version", "help", "-h"] {
            assert!(done(&words(said)).is_ok(), "{said}");
        }
    }
}
