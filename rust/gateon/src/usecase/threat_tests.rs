// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is found out about requests, on each database.

use std::net::IpAddr;

use beerus::Result;
use gateon_proto::v1;

use super::Control;
use super::rule_tests::on_each_database;
use crate::data::places::tests::owned;
use crate::domain::audit;
use crate::domain::threat::{Finding, Outcome, Severity, Sighting};

pub(crate) const PRINT: &str = "ge11nn0100_494aa2c544e1";

pub(crate) fn finding(kind: &'static str, outcome: Outcome) -> Finding {
    Finding {
        kind: kind.into(),
        category: "sqli".into(),
        severity: Severity::High,
        score: 70.0,
        details: "SQL with password=hunter22 in it".into(),
        advice: "Nothing.".into(),
        rules: vec![1, 2],
        outcome,
        is_of_backend: false,
        place: None,
        country: None,
    }
}

/// One that is the doing of a backend.
pub(crate) fn of_backend() -> Finding {
    Finding { is_of_backend: true, ..finding("waf_blocked", Outcome::Blocked) }
}

pub(crate) fn see(control: &Control, finding: Finding, client: [u8; 4], route: &str) {
    see_as(control, finding, (client, PRINT), route);
}

/// The same of a client that looks so.
pub(crate) fn see_as(control: &Control, finding: Finding, (client, print): ([u8; 4], &str), route: &str) {
    let client = Some(IpAddr::from(client));
    control.witness(finding, (client, route), |finding| Sighting {
        finding,
        client,
        print: print.into(),
        route: route.into(),
        method: "GET".into(),
        uri: "/a?token=s3cr3t&q=100%25_\0".into(),
        agent: "curl".into(),
        headers: "Host: a.example\nCookie: session=s3cr3t\nAccept: */*\n".into(),
        reputation: 50.0,
        at: audit::now(),
    });
}

fn listed(control: &Control, change: impl FnOnce(&mut v1::ListSecurityThreatsRequest)) -> Result<(Vec<v1::Anomaly>, i32)> {
    let mut asked = v1::ListSecurityThreatsRequest::default();
    change(&mut asked);
    control.findings(&asked).map(|list| (list.threats, list.total_count))
}

#[test]
fn what_is_found_again_is_counted_and_found_later() -> Result<()> {
    on_each_database(|control| {
        for _ in 0..5 {
            see(control, finding("waf_blocked", Outcome::Blocked), [203, 0, 113, 7], "r");
        }
        see(control, finding("waf_blocked", Outcome::Blocked), [203, 0, 113, 8], "r");
        see(control, finding("waf_detected", Outcome::Detected), [203, 0, 113, 9], "other");
        let begun = control.latest_found();
        control.tend_threats()?;
        let (new, latest) = control.found_since(begun);
        assert_eq!((new.len(), latest - begun), (3, 3));
        let (all, total) = listed(control, |_| ())?;
        assert_eq!((all.len(), total), (3, 3));
        let of = |client: &str| all.iter().find(|one| one.source == client).cloned().unwrap_or_default();
        let many = of("203.0.113.7");
        assert_eq!((many.occurrences, many.mitigated, many.action_taken.as_str()), (5, true, "blocked"));
        assert_eq!((many.triggered_rules.as_str(), many.severity.as_str(), many.route_id.as_str()), ("[1,2]", "high", "r"));
        assert_eq!(control.finding(&many.id)?, many);
        assert!(control.finding("none").is_err_and(|e| e.code == beerus::Code::NOT_FOUND));
        // No credential is kept.
        let text = format!("{many:?}");
        assert!(!text.contains("s3cr3t") && !text.contains("hunter22") && text.contains("a.example"), "{text}");
        for (search, count) in [("113.7", 1), ("SQL WITH", 3), ("100%25_", 3), ("1__%25", 0), ("other", 1), (PRINT, 3)] {
            assert_eq!(listed(control, |asked| asked.search = search.into())?.1, count, "{search}");
        }
        assert_eq!(listed(control, |asked| asked.category = "SQLi".into())?.1, 3);
        assert_eq!(listed(control, |asked| asked.category = "xss".into())?.1, 0);
        let (page, total) = listed(control, |asked| (asked.limit, asked.offset) = (2, 2))?;
        assert_eq!((page.len(), total), (1, 3));
        Ok(())
    })
}

#[test]
fn what_is_done_about_it_is_no_open_matter() -> Result<()> {
    on_each_database(|control| {
        for n in [7, 9] {
            see(control, finding("waf_detected", Outcome::Detected), [203, 0, n, 9], "r");
        }
        see(control, finding("waf_blocked", Outcome::Blocked), [203, 0, 113, 7], "r");
        control.tend_threats()?;
        let open = || listed(control, |asked| asked.status = "detected".into());
        assert_eq!(open()?.1, 2);
        let block = |source: &str| {
            control.block(&v1::MitigateThreatRequest { source: source.into(), ..Default::default() }).map(|done| done.success)
        };
        assert!(block("203.0.7.9")?);
        let (left, count) = open()?;
        assert!(count == 1 && left.iter().all(|one| one.source == "203.0.9.9" && !one.mitigated), "{left:?}");
        assert!(listed(control, |_| ())?.0.iter().any(|one| one.source == "203.0.7.9" && one.mitigated));
        assert!(block(&format!("{PRINT}|203.0.9.200"))?);
        assert_eq!(open()?.1, 0);
        Ok(())
    })
}

#[test]
fn the_numbers_are_those_of_all_requests() -> Result<()> {
    on_each_database(|control| {
        assert_eq!(control.threat_numbers().totals.all, 0);
        for n in 0..7 {
            see(control, finding("waf_blocked", Outcome::Blocked), [203, 0, 113, n % 2], "r");
        }
        see(control, finding("waf_detected", Outcome::Detected), [203, 0, 113, 0], "r");
        control.tend_threats()?;
        control.forget_numbers();
        let dir = control.env().data_dir.join("geoip");
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("GeoLite2-ASN.mmdb"), owned())?;
        let numbers = control.threat_numbers();
        assert_eq!(numbers.owners, ["AS65538 Example, Inc."; 2]);
        let totals = &numbers.totals;
        assert_eq!((totals.all, totals.since, numbers.newest.len()), (8, (1, 7), 3));
        assert!((totals.score - 560.0).abs() < f64::EPSILON, "{totals:?}");
        assert_eq!(totals.clients, [("203.0.113.0".to_owned(), 5), ("203.0.113.1".to_owned(), 3)]);
        assert_eq!(totals.kinds, [("waf_blocked".to_owned(), 7), ("waf_detected".to_owned(), 1)]);
        let now = audit::now() / 1_000_000;
        let counted: i64 = totals.hours.iter().map(|(_, hits)| hits).sum();
        assert!(counted == 8 && totals.hours.iter().all(|(at, _)| at % 3_600 == 0 && now - at < 7_200), "{totals:?}");
        Ok(())
    })
}

#[test]
fn a_flood_from_everywhere_takes_no_more_than_its_room() -> Result<()> {
    on_each_database(|control| {
        for n in 0..6_000_u16 {
            let [a, b] = n.to_be_bytes();
            see(control, finding("waf_blocked", Outcome::Blocked), [198, 18, a, b], "r");
        }
        control.tend_threats()?;
        control.forget_numbers();
        let (all, total) = listed(control, |asked| asked.search = "many addresses".into())?;
        assert!(total == 1 && all.iter().all(|one| one.source.is_empty() && one.occurrences == 6_000 - 4_096), "{all:?}");
        assert_eq!(listed(control, |_| ())?.1, 4_097);
        assert_eq!(control.threat_numbers().totals.all, 6_000);
        Ok(())
    })
}

#[test]
fn a_finding_goes_when_its_time_has_come() -> Result<()> {
    on_each_database(|control| {
        let row = |id: &str, at| crate::data::threats::Threat { id: id.into(), at, hits: 1, ..Default::default() };
        let threats = crate::data::threats::Threats::new(control.database()?);
        let mut rows: Vec<_> = (1..=9).map(|n| row(&n.to_string(), n)).collect();
        threats.add(&mut rows, &[("9".into(), 3, 20)])?;
        assert!(threats.one("9")?.is_some_and(|nine| (nine.hits, nine.last_at) == (3, 20)));
        assert_eq!(threats.retire(3, 100)?, 2);
        assert_eq!(threats.retire(0, 4)?, 3);
        assert_eq!((threats.retire(0, 4)?, threats.one("5")?.is_some(), threats.one("6")?.is_some()), (0, false, true));
        // And it is done without being asked.
        control.tend_threats()?;
        assert_eq!(listed(control, |_| ())?.1, 0);
        Ok(())
    })
}
