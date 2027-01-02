// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the traffic was about, on each database.

use std::net::IpAddr;

use beerus::Result;
use stormbreaker::Executor as _;

use super::Control;
use super::accounts::now;
use super::rule_tests::on_each_database;
use super::throng::Counts;
use crate::data::Db;
use crate::data::places::tests::jakarta;
use crate::data::traffic::{HOSTS, PATHS, Share, Traffic};
use crate::domain::ranked::Sums;

const DAY: i64 = 86_400;

fn did(requests: u64) -> Sums {
    Sums { requests, taken: 10 * requests, sent: 100 * requests, micros: 1_000 * requests }
}

fn hear(control: &Control, places: &[(&str, &str, u64)]) {
    let places = places.iter().map(|(host, path, n)| (((*host).to_owned(), (*path).to_owned()), did(*n))).collect();
    control.hear(Counts { places, clients: vec![(IpAddr::from([203, 0, 113, 7]), did(1))], strangers: did(1), ills: Vec::new() });
}

/// How many requests each had.
type Named = Vec<(String, u64)>;

/// The requests of each host, and of each path, and of today.
fn told(control: &Control) -> Result<(Named, Named, u64)> {
    let crowd = control.crowd();
    let hosts = crowd.hosts_lately.iter().map(|(host, sums)| (host.clone(), sums.requests)).collect();
    let paths = control.paths(0)?.into_iter().map(|((host, path), sums)| (host + &path, sums.requests)).collect();
    assert_eq!(crowd.hours.iter().map(|(_, sums)| sums.requests).sum::<u64>(), crowd.today.requests);
    Ok((hosts, paths, crowd.today.requests))
}

fn named<const N: usize>(all: [(&str, u64); N]) -> Named {
    all.map(|(name, n)| (name.to_owned(), n)).to_vec()
}

#[test]
fn what_waits_and_what_was_written_is_one_number() -> Result<()> {
    on_each_database(|control| {
        // A day that ends in the middle would be two.
        hear(
            control,
            &[("a.example", "/a", 5), ("a.example", "/b", 1), ("b.example", "/a", 2), ("b.example", "", 1), ("", "", 4)],
        );
        let first = (
            named([("a.example", 6), ("b.example", 3), ("(other)", 4)]),
            named([("a.example/a", 5), ("b.example/a", 2), ("a.example/b", 1), ("(other)(other)", 5)]),
            13,
        );
        assert_eq!(told(control)?, first);
        for _ in 0..2 {
            control.tend_throng(true)?;
            assert_eq!(told(control)?, first);
        }
        hear(control, &[("b.example", "/a", 7)]);
        let second = (
            named([("b.example", 10), ("a.example", 6), ("(other)", 4)]),
            named([("b.example/a", 9), ("a.example/a", 5), ("a.example/b", 1), ("(other)(other)", 5)]),
            20,
        );
        assert_eq!(told(control)?, second);
        control.tend_throng(true)?;
        assert_eq!(told(control)?, second);
        let crowd = control.crowd();
        assert_eq!(crowd.clients, [(IpAddr::from([203, 0, 113, 7]), did(2))]);
        assert_eq!(crowd.hosts.first(), Some(&("b.example".to_owned(), did(10))));
        assert_eq!(crowd.today, did(20));
        Ok(())
    })
}

#[test]
fn it_is_kept_as_long_as_the_settings_say() -> Result<()> {
    on_each_database(|control| {
        let today = now() - now().rem_euclid(DAY);
        let traffic = Traffic::new(control.database()?);
        for days in 0..10 {
            let at = today - days * DAY;
            traffic.add(&[Share::new((PATHS, at), ("a", "/"), did(1)), Share::new((HOSTS, at), ("a", ""), did(1))])?;
        }
        control.globals.update(|config| {
            config.log.get_or_insert_default().path_stats_retention_days = 3;
            Ok(())
        })?;
        control.tend_throng(true)?;
        let paths = |days| Ok::<_, beerus::Error>(control.paths(days)?.first().map(|(_, sums)| sums.requests));
        assert_eq!((paths(0)?, paths(1)?, paths(2)?, paths(99)?), (Some(3), Some(1), Some(2), Some(3)));
        assert_eq!((traffic.hours(0)?.len(), control.crowd().hours.len(), control.crowd().today.requests), (3, 3, 1));
        Ok(())
    })
}

#[test]
fn a_flood_of_paths_leaves_few_rows_and_every_request_counted() -> Result<()> {
    on_each_database(|control| {
        let traffic = Traffic::new(control.database()?);
        let flood = |from: usize| -> Vec<Share> {
            (from..from + 3_000).map(|n| Share::new((PATHS, 0), ("a", &format!("/{n}")), did(1))).collect()
        };
        traffic.add(&[Share::new((PATHS, 0), ("a", "/busy"), did(50))])?;
        for round in 0..3 {
            traffic.add(&flood(round * 3_000))?;
            let (top, all) = traffic.top(PATHS, 0, 100_000)?;
            assert!(top.len() <= 4_096, "{}", top.len());
            assert_eq!(top.first().map(|((_, path), sums)| (path.as_str(), *sums)), Some(("/busy", did(50))));
            assert_eq!(all, did(50 + 3_000 * (round as u64 + 1)));
        }
        Ok(())
    })
}

#[test]
fn what_the_database_does_not_take_waits() -> Result<()> {
    on_each_database(|control| {
        hear(control, &[("a.example", "/a", 5)]);
        let run = |statement: &str| {
            match control.database()? {
                Db::Sqlite(db) => db.execute(statement, &[]),
                Db::Postgres(db) => db.execute(statement, &[]),
            }
            .map_err(|e| beerus::Error::internal_msg(e.to_string()))
        };
        run("ALTER TABLE traffic RENAME TO elsewhere")?;
        assert!(control.tend_throng(true).is_err());
        assert_eq!(control.crowd().today, did(5));
        run("ALTER TABLE elsewhere RENAME TO traffic")?;
        control.tend_throng(true)?;
        assert_eq!(told(control)?.1, named([("a.example/a", 5)]));
        Ok(())
    })
}

#[test]
fn countries_have_what_came_from_their_clients() -> Result<()> {
    on_each_database(|control| {
        let dir = control.env().data_dir.join("geoip");
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("GeoLite2-City.mmdb"), jakarta(28))?;
        for clients in [vec![([203, 0, 113, 7], 2), ([203, 0, 113, 8], 3), ([10, 0, 0, 1], 9)], vec![([203, 0, 113, 7], 1)]] {
            let clients = clients.into_iter().map(|(ip, n)| (IpAddr::from(ip), did(n))).collect();
            control.hear(Counts { clients, ..Counts::default() });
            control.tend_throng(false)?;
        }
        assert_eq!(control.crowd().countries, [("ID".to_owned(), "Indonesia".to_owned(), did(6))]);
        Ok(())
    })
}
