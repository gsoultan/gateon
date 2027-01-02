// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Copies of a database from before a newer gateway changes it.

use std::ffi::OsString;
use std::fs::{self, File, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use beerus::httpx::percent_decode;
use beerus::{Code, Error, Result};
use stormbreaker::Executor;
use stormbreaker::value::Value;

use super::db::{Db, failed, on};
use super::place::Place;
use super::program::Run;

/// How long the dump of a database on a server may take. It is less than a
/// gateway that says so is waited for, so one that hangs is refused before
/// the release before is back.
const PATIENCE: Duration = Duration::from_secs(12 * 60);
/// What of the URL of a server its programs take from their environment.
const SETTINGS: [(&str, &str); 6] = [
    ("sslmode", "PGSSLMODE"),
    ("sslrootcert", "PGSSLROOTCERT"),
    ("sslcert", "PGSSLCERT"),
    ("sslkey", "PGSSLKEY"),
    ("connect_timeout", "PGCONNECT_TIMEOUT"),
    ("options", "PGOPTIONS"),
];

fn with_end(path: &Path, end: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(end);
    name.into()
}

fn gone(path: &Path) -> std::io::Result<()> {
    fs::remove_file(path).or_else(|e| if e.kind() == ErrorKind::NotFound { Ok(()) } else { Err(e) })
}

fn no_copy(why: impl std::fmt::Display) -> Error {
    Error::new(Code::UNAVAILABLE, format!("no copy could be made of the database: {why}"))
}

/// Where the copy of a database is. There is one of each: that of the next
/// upgrade takes its place.
///
/// # Errors
/// When the server does not say which database it is.
pub fn place_of_copy(db: &Db, place: &Place, dir: &Path) -> Result<PathBuf> {
    match place {
        Place::Sqlite(path) => Ok(with_end(path, ".pre-upgrade.bak")),
        Place::Postgres(_) => {
            let (database, schema) = named(db)?;
            let safe = |name: &str| -> String {
                name.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') { c } else { '_' }).collect()
            };
            Ok(dir.join(format!("postgres-{}-{}.pre-upgrade.dump", safe(&database), safe(&schema))))
        }
    }
}

/// The database and the schema that is open.
fn named(db: &Db) -> Result<(String, String)> {
    let rows = on!(db, db => db.query("SELECT current_database()::text, current_schema()::text", &[])).map_err(failed)?;
    match rows.first().map(Vec::as_slice) {
        Some([Value::Text(database), Value::Text(schema)]) => Ok((database.clone(), schema.clone())),
        _ => Err(no_copy("the server does not say which it is")),
    }
}

/// Copies the database to `copy`, for the gateway alone. Only all of it takes
/// the place of an older copy.
///
/// # Errors
/// When there is no copy.
pub fn copy_aside(db: &Db, place: &Place, copy: &Path, path: &OsString) -> Result<()> {
    let partial = with_end(copy, ".partial");
    gone(&partial)?;
    let done = match place {
        Place::Sqlite(_) => {
            // What is still in the journal comes with it.
            let to = Value::Text(partial.to_string_lossy().into_owned());
            on!(db, db => db.execute("VACUUM INTO ?", &[to])).map(drop).map_err(no_copy)
        }
        Place::Postgres(url) => dump(db, url, &partial, path),
    };
    let kept = done.and_then(|()| {
        fs::set_permissions(&partial, Permissions::from_mode(0o600))?;
        File::open(&partial)?.sync_all()?;
        Ok(fs::rename(&partial, copy)?)
    });
    kept.inspect_err(|_| drop(gone(&partial)))
}

/// Writes what the gateway has on a server to a file `pg_restore` reads.
fn dump(db: &Db, url: &str, to: &Path, path: &OsString) -> Result<()> {
    let (_, schema) = named(db)?;
    // For nobody else, whatever the program makes it.
    fs::write(to, "")?;
    fs::set_permissions(to, Permissions::from_mode(0o600))?;
    // Where the server is, and the password, is not in the arguments: those
    // everybody on the host can read.
    let args = [
        "--format=custom".to_owned(),
        "--no-owner".into(),
        "--no-privileges".into(),
        "--no-password".into(),
        format!("--schema=\"{}\"", schema.replace('"', "\"\"")),
        format!("--file={}", to.display()),
    ];
    let told = server(url).ok_or_else(|| no_copy("its URL names no server"))?;
    let dir = to.parent().unwrap_or(Path::new("."));
    let run = Run { path, program: "pg_dump", args: &args, input: None, patience: PATIENCE, dir, told: &told };
    let ended = kinetio::block_on(run.wait(&|| false)).map_err(|e| no_copy(e.message))?;
    if ended.status == Some(0) { Ok(()) } else { Err(no_copy(format_args!("pg_dump: {}", ended.said))) }
}

/// What the programs of a server are told of one that is at `url`.
fn server(url: &str) -> Option<Vec<(&'static str, String)>> {
    let plain = |text: &str| percent_decode(text, false).map(|text| text.to_string());
    let rest = url.split_once("://")?.1;
    let (rest, settings) = rest.split_once('?').unwrap_or((rest, ""));
    let (at, database) = rest.split_once('/').unwrap_or((rest, ""));
    let (who, at) = at.rsplit_once('@').unwrap_or(("", at));
    let (user, password) = who.split_once(':').unwrap_or((who, ""));
    let (host, port) = match at.strip_prefix('[') {
        Some(rest) => rest.split_once(']').map(|(host, port)| (host, port.strip_prefix(':').unwrap_or_default()))?,
        None => at.split_once(':').unwrap_or((at, "")),
    };
    let mut told = vec![
        ("PGHOST", plain(host)?),
        ("PGPORT", port.to_owned()),
        ("PGDATABASE", plain(database)?),
        ("PGUSER", plain(user)?),
        ("PGPASSWORD", plain(password)?),
    ];
    for (name, value) in settings.split('&').filter_map(|one| one.split_once('=')) {
        if let Some((_, variable)) = SETTINGS.iter().find(|(known, _)| *known == name) {
            told.push((variable, plain(value)?));
        }
    }
    told.retain(|(_, value)| !value.is_empty());
    told.first().is_some_and(|(name, _)| *name == "PGHOST").then_some(told)
}

/// Puts the copy of a database in a file in its place. What was written since
/// the copy is set aside. Whoever is stopped on the way does it again.
///
/// # Errors
/// When it cannot be.
pub fn put_back(database: &Path, copy: &Path) -> Result<()> {
    let partial = with_end(database, ".restoring");
    gone(&partial)?;
    fs::copy(copy, &partial)?;
    fs::set_permissions(&partial, Permissions::from_mode(0o600))?;
    File::open(&partial)?.sync_all()?;
    let aside = with_end(database, ".failed-upgrade");
    // The journals belong to the one that goes: left behind, they would be
    // read into the one that comes.
    for end in ["-wal", "-shm", ""] {
        match fs::rename(with_end(database, end), with_end(&aside, end)) {
            Err(e) if e.kind() == ErrorKind::NotFound => gone(&with_end(&aside, end)).unwrap_or_default(),
            moved => moved?,
        }
    }
    Ok(fs::rename(&partial, database)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch;

    fn run(db: &Db, statement: &str) -> Result<()> {
        on!(db, db => db.execute(statement, &[])).map(drop).map_err(failed)
    }

    fn count(db: &Db) -> Result<usize> {
        on!(db, db => db.query("SELECT * FROM kept", &[])).map(|rows| rows.len()).map_err(failed)
    }

    #[test]
    fn the_copy_has_what_was_written_and_comes_back() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let path = dir.path().join("a b.db");
        let place = Place::Sqlite(path.clone());
        let db = Db::connect(&place)?;
        run(&db, "CREATE TABLE kept (n INTEGER)")?;
        run(&db, "INSERT INTO kept VALUES (1)")?;
        let copy = place_of_copy(&db, &place, dir.path())?;
        // Twice: one takes the place of the one before.
        for _ in 0..2 {
            copy_aside(&db, &place, &copy, &OsString::new())?;
        }
        assert_eq!(fs::metadata(&copy)?.permissions().mode() & 0o777, 0o600);
        run(&db, "INSERT INTO kept VALUES (2)")?;
        // It is not closed in order, so there are journals.
        assert!(with_end(&path, "-wal").exists());
        put_back(&path, &copy)?;
        assert_eq!(count(&Db::connect(&place)?)?, 1);
        let aside = with_end(&path, ".failed-upgrade");
        assert_eq!(count(&Db::connect(&Place::Sqlite(aside))?)?, 2);
        drop(db);
        // Stopped halfway, it is done again.
        put_back(&path, &copy)?;
        assert_eq!(count(&Db::connect(&place)?)?, 1);
        assert!(!with_end(&copy, ".partial").exists() && !with_end(&path, ".restoring").exists());
        Ok(())
    }

    #[test]
    fn a_server_is_dumped_with_its_own_program() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let programs = dir.path().join("bin");
        fs::create_dir(&programs)?;
        for place in scratch::databases(dir.path())?.into_iter().filter(|place| matches!(place, Place::Postgres(_))) {
            let db = Db::connect(&place)?;
            let copy = place_of_copy(&db, &place, dir.path())?;
            let path = programs.clone().into_os_string();
            assert!(copy_aside(&db, &place, &copy, &path).is_err_and(|e| e.message.contains("pg_dump")));
            let says = |ends: &str| -> Result<()> {
                let program = format!(
                    "#!/bin/sh\nfor a; do case $a in --file=*) echo \"$PGHOST $*\" > \"${{a#--file=}}\";; esac; done\n{ends}\n"
                );
                fs::write(programs.join("pg_dump"), program)?;
                Ok(fs::set_permissions(programs.join("pg_dump"), Permissions::from_mode(0o700))?)
            };
            says("echo no such role; exit 1")?;
            assert!(copy_aside(&db, &place, &copy, &path).is_err_and(|e| e.message.contains("no such role")));
            assert!(!copy.exists() && !with_end(&copy, ".partial").exists());
            says("")?;
            copy_aside(&db, &place, &copy, &path)?;
            let told = fs::read_to_string(&copy)?;
            // The server has another name on another machine.
            let Place::Postgres(url) = &place else { continue };
            let settings = server(url).unwrap_or_default();
            let host = settings.first().map(|(_, host)| host.as_str()).unwrap_or_default();
            assert!(
                !host.is_empty() && told.starts_with(&format!("{host} --format=custom")) && told.contains("--schema=\"gateon_"),
                "{told}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_program_is_told_of_the_server_and_of_no_more() {
        let told = server("postgres://an%40n:p%3Ass@[::1]:5433/my%20db?sslmode=require&pool=3&options=-csearch_path%3Dx");
        let all = [
            ("PGHOST", "::1"),
            ("PGPORT", "5433"),
            ("PGDATABASE", "my db"),
            ("PGUSER", "an@n"),
            ("PGPASSWORD", "p:ss"),
            ("PGSSLMODE", "require"),
            ("PGOPTIONS", "-csearch_path=x"),
        ];
        assert_eq!(told, Some(all.map(|(name, value)| (name, value.to_owned())).to_vec()));
        assert_eq!(server("postgresql://db"), Some(vec![("PGHOST", "db".to_owned())]));
        assert!(server("postgres:///x").is_none() && server("x").is_none());
    }
}
