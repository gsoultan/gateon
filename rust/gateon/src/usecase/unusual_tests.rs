// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is found when many requests are looked at together.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use beerus::Result;
use gateon_proto::v1::GlobalConfig;

use super::control::Control;
use super::rule_tests::on_each_database;
use super::settings_tests::note;
use super::throng::Counts;
use crate::data::places::tests::paris_and_jakarta;
use crate::domain::ranked::Sums;
use crate::domain::unusual::Ills;

const CLIENT: [u8; 4] = [203, 0, 113, 7];
const ROUND: Duration = Duration::from_secs(60);

fn save(control: &Control, change: impl FnOnce(&mut GlobalConfig)) -> Result<()> {
    let mut config = control.show_settings(true);
    change(&mut config);
    control.save_settings(config, true, note())
}

/// `requests` of a client, and what of them got it nowhere.
fn hear(control: &Control, client: impl Into<IpAddr>, requests: u64, ills: Ills) {
    let client = client.into();
    let clients = vec![(client, Sums { requests, ..Sums::default() })];
    control.hear(Counts { clients, ills: vec![(client, ills)], ..Counts::default() });
}

/// What was found, and about whom.
fn found(control: &Control) -> Result<Vec<(String, String, String)>> {
    control.tend_threats()?;
    let (all, _) = control.found_since(0);
    Ok(all.iter().map(|one| (one.kind.clone(), one.client.clone(), one.outcome.clone())).collect())
}

fn is_away(control: &Control, client: [u8; 4]) -> bool {
    control.is_barred(client.into(), || None)
}

fn guesses(refused: u32) -> Ills {
    Ills { refused, paths: vec![1], ..Ills::default() }
}

#[test]
fn who_guesses_passwords_is_turned_away_once_that_is_looked_for() -> Result<()> {
    on_each_database(|control| {
        let start = Instant::now();
        let round = |n: u32| control.tend_unusual(start + ROUND * n);
        round(0);
        hear(control, CLIENT, 40, guesses(40));
        round(1);
        assert_eq!(found(control)?, [], "nobody has asked for it");

        save(control, |config| {
            let of = config.anomaly_detection.get_or_insert_default();
            (of.enabled, of.enable_brute_force_detection) = (true, true);
        })?;
        round(2);
        hear(control, CLIENT, 20, guesses(20));
        hear(control, CLIENT, 20, guesses(20));
        // Somebody in an office, and somebody who is at home.
        hear(control, [203, 0, 113, 8], 200, guesses(20));
        hear(control, [10, 0, 0, 1], 40, guesses(40));
        round(2);
        assert_eq!(found(control)?, [], "the round is not over");
        round(3);
        let mut all = found(control)?;
        all.sort();
        let of = |client: &str, outcome: &str| ("brute_force_attempt".to_owned(), client.to_owned(), outcome.to_owned());
        assert_eq!(all, [of("10.0.0.1", "detected"), of("203.0.113.7", "blocked")]);
        assert!(is_away(control, CLIENT) && !is_away(control, [10, 0, 0, 1]) && !is_away(control, [203, 0, 113, 8]));
        assert!(control.threat([10, 0, 0, 1].into()) > 20.0);
        round(4);
        assert_eq!(found(control)?.len(), 2, "each round is looked at once");
        Ok(())
    })
}

#[test]
fn several_who_go_the_same_way_and_get_nowhere_belong_together() -> Result<()> {
    on_each_database(|control| {
        save(control, |config| {
            let of = config.security_advanced.get_or_insert_default().behavioral.get_or_insert_default();
            (of.enabled, of.enable_sequence_validation) = (true, true);
        })?;
        let start = Instant::now();
        let round = |n: u32| control.tend_unusual(start + ROUND * n);
        let way = |paths: std::ops::Range<u64>| Ills { lost: 5, paths: paths.collect(), ..Ills::default() };
        round(0);
        for n in 1..=3 {
            // In two parts: nobody is in a hurry.
            hear(control, [203, 0, 113, n], 3, way(0..3));
            hear(control, [203, 0, 113, n], 5, way(0..5));
            // Visitors of a page that has lost its pictures.
            hear(control, [198, 51, 100, n], 90, way(10..15));
            hear(control, [198, 51, 100, n + 3], 90, way(10..15));
            // Others who get nowhere, each in another way.
            hear(control, [192, 0, 2, n], 5, way(u64::from(n) * 100..u64::from(n) * 100 + 5));
        }
        round(1);
        assert_eq!(found(control)?, [], "three are no band");
        hear(control, [203, 0, 113, 4], 5, way(0..5));
        round(2);
        let all = control.tend_threats().map(|()| control.found_since(0).0)?;
        let told: Vec<_> = all.iter().map(|one| (one.kind.as_str(), one.client.as_str())).collect();
        assert_eq!(told, [("coordinated_attack", "")]);
        assert!(all.iter().all(|one| one.details.contains("4 clients") && one.details.contains("203.0.113.1, 203.0.113.2")));
        hear(control, [203, 0, 113, 5], 5, way(0..5));
        round(3);
        assert_eq!(found(control)?.len(), 1, "it is told once");
        Ok(())
    })
}

#[test]
fn nobody_signs_in_where_they_cannot_have_come_to() -> Result<()> {
    on_each_database(|control| {
        const HOUR: i64 = 3_600;
        let (jakarta, paris) = (IpAddr::from([203, 0, 113, 7]), IpAddr::from([81, 2, 69, 142]));
        let arrive = |ip, at| control.arrive_at(|| "ann".into(), ip, at).is_ok();
        assert!(arrive(jakarta, 0) && arrive(paris, 1), "nobody has asked for it");
        let dir = control.env().data_dir.join("geoip");
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("GeoLite2-City.mmdb"), paris_and_jakarta())?;
        save(control, |config| {
            let of = config.security_advanced.get_or_insert_default().behavioral.get_or_insert_default();
            (of.enabled, of.enable_impossible_travel) = (true, true);
        })?;
        assert!(arrive(jakarta, 0) && !arrive(paris, HOUR) && !arrive(paris, 2 * HOUR));
        assert!(control.arrive_at(|| "bob".into(), paris, HOUR).is_ok(), "each has places of their own");
        assert!(arrive([10, 0, 0, 1].into(), HOUR), "an own network is nowhere");
        assert!(arrive(jakarta, 2 * HOUR) && !arrive(paris, 13 * HOUR) && arrive(paris, 14 * HOUR));
        // Both are theirs now.
        assert!(arrive(jakarta, 14 * HOUR + 1) && arrive(paris, 14 * HOUR + 2));

        assert!(control.let_in("1", jakarta).is_ok());
        assert!(control.let_in("1", paris).is_err_and(|e| e.code == beerus::Code::FORBIDDEN));
        let of = ("impossible_travel".to_owned(), paris.to_string(), "blocked".to_owned());
        assert_eq!(found(control)?, [of]);
        Ok(())
    })
}
