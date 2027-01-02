// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whom the gateway turns away by itself, on each database.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use beerus::{Error, Result};
use gateon_proto::v1;

use super::Control;
use super::accounts::now;
use super::object_tests::started_in;
use super::rule_tests::on_each_database;
use super::threat_tests::{PRINT, finding, see_as};
use crate::config::Env;
use crate::data::{Block, Kind, Terms};
use crate::domain::threat::{Finding, Outcome, Severity};
use crate::scratch;

const TERMS: Terms = Terms { first: 900, most: 3_600 };
const DAY: i64 = 24 * 60 * 60;

fn attack() -> Finding {
    finding("waf_blocked", Outcome::Blocked)
}

/// Attacks of a build, each on another route, and what follows from them.
fn attacked(control: &Control, client: [u8; 4], print: &str, times: usize) -> Result<()> {
    let route = control.latest_found();
    (0..times).for_each(|n| see_as(control, attack(), (client, print), &format!("{route}-{n}")));
    control.tend_threats()
}

fn held(control: &Control) -> Result<Vec<Block>> {
    control.blocks()?.page(Kind::Any, now(), 0, 100).map(|(held, _)| held)
}

/// Who is turned away, and for how many minutes.
fn away(control: &Control) -> Result<Vec<(String, i64)>> {
    let mut all: Vec<_> = held(control)?.into_iter().map(|b| (b.source, (b.ends_at - b.began_at) / 60)).collect();
    all.sort();
    Ok(all)
}

/// A build on the network of an address.
fn on(print: &str, network: &str) -> String {
    let source = format!("{print}|{network}");
    crate::domain::source::Source::parse(&source).map_or(source, |source| source.key())
}

fn with(change: impl FnOnce(&mut Env)) -> Result<(scratch::Dir, Arc<Control>)> {
    let dir = scratch::Dir::new()?;
    let control = started_in(&dir, change)?;
    Ok((dir, control))
}

#[test]
fn a_build_that_attacks_again_and_again_is_turned_away_on_its_network() -> Result<()> {
    on_each_database(|control| {
        attacked(control, [203, 0, 113, 7], PRINT, 1)?;
        attacked(control, [203, 0, 113, 7], PRINT, 1)?;
        assert_eq!(away(control)?, []);
        attacked(control, [203, 0, 113, 8], PRINT, 1)?;
        let source = on(PRINT, "203.0.113.1");
        assert_eq!(away(control)?, [(source.clone(), 60)]);
        let is_barred = |ip: [u8; 4]| control.is_barred(IpAddr::from(ip), || Some(PRINT.to_owned()));
        assert!(is_barred([203, 0, 113, 99]) && !is_barred([198, 51, 100, 7]), "it is in force at once");

        // Who is let back in by a person stays in, whatever they do.
        let asked = v1::RemoveMitigatedThreatRequest { source, ..Default::default() };
        assert!(control.lift_block(&asked)?.success && !is_barred([203, 0, 113, 99]));
        attacked(control, [203, 0, 113, 7], PRINT, 9)?;
        assert_eq!(away(control)?, []);
        Ok(())
    })
}

#[test]
fn what_is_no_attack_turns_nobody_away() -> Result<()> {
    let (_dir, control) = with(|_| ())?;
    for (n, one) in [
        finding("rate_limit", Outcome::Blocked),
        finding("waf_detected", Outcome::Detected),
        finding("waf_reputation_block", Outcome::Blocked),
        super::threat_tests::of_backend(),
    ]
    .into_iter()
    .enumerate()
    {
        let client = [203, 0, u8::try_from(n).unwrap_or_default(), 7];
        (0..9).for_each(|_| see_as(&control, one.clone(), (client, PRINT), "r"));
    }
    // Nobody knows what these look like, and these are the gateway's own.
    attacked(&control, [203, 0, 113, 7], "", 9)?;
    for own in [[127, 0, 0, 1], [10, 0, 0, 7], [192, 168, 1, 7], [100, 64, 0, 7]] {
        attacked(&control, own, PRINT, 9)?;
    }
    assert_eq!(away(&control)?, []);
    Ok(())
}

#[test]
fn the_operator_says_how_much_is_enough_and_whether_at_all() -> Result<()> {
    let (_dir, control) = with(|env| env.threats.acts = false)?;
    attacked(&control, [203, 0, 113, 7], PRINT, 9)?;
    assert_eq!(away(&control)?, []);
    let (_dir, control) = with(|env| {
        env.threats.enough = (Some(5), Some(1));
        env.threats.build = Duration::from_secs(1_200);
    })?;
    attacked(&control, [203, 0, 113, 7], PRINT, 4)?;
    assert_eq!(away(&control)?, []);
    attacked(&control, [203, 0, 113, 7], PRINT, 1)?;
    assert_eq!(away(&control)?, [(on(PRINT, "203.0.113.1"), 20)]);
    attacked(&control, [198, 51, 100, 7], PRINT, 4)?;
    attacked(&control, [198, 51, 100, 8], PRINT, 4)?;
    assert_eq!(away(&control)?.len(), 1, "two addresses are more than the one that may be");
    Ok(())
}

#[test]
fn an_address_with_one_build_after_another_is_turned_away() -> Result<()> {
    let (_dir, control) = with(|_| ())?;
    for n in 0..5 {
        assert_eq!(away(&control)?, []);
        attacked(&control, [203, 0, 113, 7], &format!("t13d151{n}h2_8daaf6152771_b0da82dd1658"), 1)?;
    }
    assert_eq!(away(&control)?, [("203.0.113.7".to_owned(), 15)]);
    assert!(control.is_barred(IpAddr::from([203, 0, 113, 7]), || None));
    Ok(())
}

#[test]
fn each_time_is_longer_and_who_was_let_in_stays_in_for_a_day() -> Result<()> {
    const START: i64 = 1_800_000_000;
    on_each_database(|control| {
        let blocks = control.blocks()?;
        let put = |source: &str, class: &str, at: i64| {
            let block = Block { source: source.into(), class: class.into(), began_at: START + at, ..Block::default() };
            blocks.put_by_itself(block, TERMS)
        };
        assert_eq!((put("203.0.113.7", "", 0)?, put("203.0.113.7", "", 899)?), (Some(900), None));
        assert_eq!((put("203.0.113.7", "", 900)?, put("203.0.113.8", "", 900)?), (Some(1_800), Some(900)));
        assert_eq!((put("203.0.113.7", "", 2_700)?, put("203.0.113.7", "", 6_300)?), (Some(3_600), Some(3_600)));
        let over = 9_900 + DAY;
        assert_eq!(put("203.0.113.7", "", over)?, Some(900), "a day without one is a new start");

        assert!(blocks.lift("203.0.113.7", START + over + 1)? && !blocks.lift("203.0.113.7", START + over + 1)?);
        assert_eq!((put("203.0.113.7", "", over + DAY)?, put("203.0.113.7", "", over + 1 + DAY)?), (None, Some(900)));

        // A build that is let in everywhere is let in where it was not yet.
        assert_eq!(put("b|203.0.113.0/24", "b", over)?, Some(900));
        assert!(blocks.lift_class("b", START + over + 1)?);
        assert_eq!((put("b|198.51.100.0/24", "b", over + 2)?, put("c|198.51.100.0/24", "c", over + 2)?), (None, Some(900)));
        Ok(())
    })
}

#[test]
fn what_belongs_together_costs_reputation_and_if_wanted_access() -> Result<()> {
    for acts_on_incidents in [false, true] {
        let (_dir, control) = with(|env| env.threats.acts_on_incidents = acts_on_incidents)?;
        let threat = || control.threat(IpAddr::from([203, 0, 113, 7]));
        // Limits are no attacks: nobody is turned away for these alone.
        let see = |kind, severity, client| {
            see_as(&control, Finding { severity, ..finding(kind, Outcome::Blocked) }, (client, PRINT), "r");
            control.tend_threats()
        };
        (0..3).try_for_each(|_| see("rate_limit", Severity::Critical, [203, 0, 113, 8]))?;
        see("rate_limit", Severity::High, [203, 0, 113, 7])?;
        see("waf_evasion_suspected", Severity::High, [203, 0, 113, 7])?;
        let before = threat();
        see("geoip_block", Severity::Critical, [203, 0, 113, 7])?;
        let after = threat();
        assert!(after - before > 50.0, "{before} and {after}");
        see("geoip_block", Severity::Critical, [203, 0, 113, 7])?;
        assert!((after - threat()).abs() < 1.0, "an incident is paid for once");
        let wanted: &[(String, i64)] = if acts_on_incidents { &[("203.0.113.7".to_owned(), 15)] } else { &[] };
        assert_eq!(away(&control)?, wanted);
    }
    Ok(())
}

#[test]
fn why_somebody_is_turned_away_is_told() -> Result<()> {
    let (_dir, control) = with(|_| ())?;
    control.attacked(IpAddr::from([203, 0, 113, 7]), PRINT, "sqli", (9, 0));
    control.turn_away_attackers();
    let held = held(&control)?;
    let one = held.first().ok_or_else(|| Error::internal_msg("nobody is turned away"))?;
    assert_eq!((one.category.as_str(), one.asked_by.as_str()), ("sqli", ""));
    assert!(one.reason.starts_with("3 attacks or more came from this build"), "{}", one.reason);
    Ok(())
}

#[test]
fn the_same_attack_again_is_another() -> Result<()> {
    let (_dir, control) = with(|_| ())?;
    let again = || {
        see_as(&control, attack(), ([203, 0, 113, 7], PRINT), "r");
        control.age_findings();
        control.tend_threats()
    };
    (0..2).try_for_each(|_| again())?;
    assert_eq!(away(&control)?, []);
    again()?;
    assert_eq!(away(&control)?.len(), 1);
    Ok(())
}
