// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Writing rules for the firewall, on each database.

use beerus::{Code, Result};
use gateon_proto::v1;

use super::first_run_tests::{KEY, env};
use super::object_tests::{route, service};
use super::{Control, Wanted};
use crate::data::Place;
use crate::scratch;

/// Runs `check` on a gateway for each kind of database.
pub(super) fn on_each_database(check: impl Fn(&Control) -> Result<()>) -> Result<()> {
    let dir = scratch::Dir::new()?;
    for (i, place) in scratch::databases(dir.path())?.into_iter().enumerate() {
        let home = dir.path().join(i.to_string());
        std::fs::create_dir_all(&home)?;
        let url = match place {
            Place::Sqlite(_) => "rules.db".to_owned(),
            Place::Postgres(url) => url,
        };
        std::fs::write(
            home.join("global.json"),
            format!(r#"{{"auth": {{"paseto_secret": "{KEY}", "database_url": "{url}"}}}}"#),
        )?;
        check(&*Control::open(env(&home)?)?)?;
    }
    Ok(())
}

fn rule(id: &str, name: &str) -> v1::WafRule {
    let definition = r#"{"targets":["args"],"operator":{"kind":"contains","pattern":"evil"},"severity":"critical","confidence":"high","msg":"m"}"#;
    v1::WafRule { id: id.into(), name: name.into(), directive: definition.into(), enabled: true, ..v1::WafRule::default() }
}

#[test]
fn a_rule_is_kept_as_it_was_written_and_found_again() -> Result<()> {
    on_each_database(|control| {
        let code = |r: Result<()>| r.err().map(|e| e.code);
        for id in ["10000000", "2000000", "no-evil"] {
            assert_eq!(control.add_waf_rule(Some(&rule(id, "Evil")))?.id, id);
        }
        let named = control.add_waf_rule(Some(&rule("", "Worse")))?;
        assert!(!named.id.is_empty() && named.category == "custom" && named.paranoia_level == 1 && named.created_at.len() == 19);
        let list = |wanted: Wanted| control.waf_rules(&wanted);
        let all = list(Wanted::default())?;
        let ids: Vec<&str> = all.rules.iter().map(|r| r.id.as_str()).take(2).collect();
        assert_eq!((ids, all.total), (vec!["2000000", "10000000"], 4));
        let second = list(Wanted { limit: 1, offset: 1, ..Wanted::default() })?;
        assert_eq!((second.rules.first().map(|r| r.id.as_str()), second.rules.len(), second.total), (Some("10000000"), 1, 4));
        assert_eq!(list(Wanted { search: " WORSE ".into(), ..Wanted::default() })?.total, 1);
        assert_eq!(list(Wanted { category: "sqli".into(), ..Wanted::default() })?.total, 0);

        let again = control.add_waf_rule(Some(&rule("no-evil", "Evil")));
        assert_eq!(code(again.map(drop)), Some(Code::CONFLICT));
        let other = v1::WafRule { enabled: false, paranoia_level: 2, ..rule("no-evil", "Less") };
        control.change_waf_rule(Some(&other))?;
        let found = list(Wanted { search: "less".into(), ..Wanted::default() })?;
        assert!(found.rules.iter().all(|r| !r.enabled && r.paranoia_level == 2) && found.total == 1);
        control.remove_waf_rule("no-evil")?;
        assert_eq!(code(control.remove_waf_rule("no-evil")), Some(Code::NOT_FOUND));
        assert_eq!(code(control.change_waf_rule(Some(&other))), Some(Code::NOT_FOUND));
        for bad in [
            None,
            Some(rule("942100", "The engine's")),
            Some(rule("1910001", "The gateway's")),
            Some(rule("a b", "Evil")),
            Some(rule("", " ")),
            Some(v1::WafRule { paranoia_level: 5, ..rule("", "Evil") }),
            Some(v1::WafRule { directive: "SecRule ARGS evil".into(), ..rule("", "Evil") }),
        ] {
            assert_eq!(code(control.add_waf_rule(bad.as_ref()).map(drop)), Some(Code::INVALID), "{bad:?}");
        }
        assert_eq!(list(Wanted::default())?.total, 3);
        Ok(())
    })
}

#[test]
fn the_gateways_own_rules_are_listed_as_they_run() -> Result<()> {
    on_each_database(|control| {
        let all = control.builtin_waf_rules(&Wanted { limit: 1_000, ..Wanted::default() })?;
        assert!(all.total == 108 && all.rules.len() == 108 && all.categories.contains(&"SQLi".to_owned()));
        let leaks =
            control.builtin_waf_rules(&Wanted { category: "dlp".into(), search: "1131000".into(), ..Wanted::default() })?;
        let leaks: Vec<_> = leaks.rules.iter().map(|r| (r.action.as_str(), r.source.as_str(), r.source_rule_id)).collect();
        assert_eq!(leaks, [("log", "gwaf", 111_001)]);
        Ok(())
    })
}

#[test]
fn what_runs_is_what_the_settings_come_to() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let file = |waf: &str| format!(r#"{{"profile": "minimal", "auth": {{"paseto_secret": "{KEY}"}}, "waf": {{{waf}}}}}"#);
    std::fs::write(dir.path().join("global.json"), file(r#""enabled": true, "audit_only": true"#))?;
    let control = Control::open(env(dir.path())?)?;
    let waf = |kind: &str, sqli: &str| v1::Middleware {
        name: kind.into(),
        r#type: kind.into(),
        config: [("sqli".to_owned(), sqli.to_owned())].into_iter().collect(),
        ..v1::Middleware::default()
    };
    control.save_object(waf("waf", "false"), true)?;
    let (gateway, routes) = control.running_wafs();
    assert!(gateway.is_some_and(|g| g.is_audit_only && g.is_on("sqli") && !g.is_on("rce")));
    let routes: Vec<_> = routes.iter().map(|r| (r.name.as_str(), r.switches.is_audit_only, r.switches.is_on("sqli"))).collect();
    assert_eq!(routes, [("waf", true, false)]);
    Ok(())
}

/// Both are on one database, each with its own settings and memory.
#[test]
fn what_one_gateway_changes_is_in_force_at_the_other() -> Result<()> {
    on_each_database(|one| {
        let home = one.env().files.global.with_file_name("other");
        std::fs::create_dir_all(&home)?;
        let text = std::fs::read_to_string(&one.env().files.global)?;
        let place = one.env().data_dir.join("rules.db");
        std::fs::write(home.join("global.json"), text.replace("rules.db", &place.display().to_string()))?;
        let other = Control::open(env(&home)?)?;
        let routes = |control: &Control| control.objects.all::<v1::Route>().keys().cloned().collect::<Vec<_>>();

        one.save_object(service("s", "http://127.0.0.1:9"), true)?;
        one.save_object(route("a", "s", &[]), true)?;
        assert!(routes(&other).is_empty());
        other.tend_objects()?;
        assert_eq!(routes(&other), ["a"]);

        // What is known already is not read again.
        let (before, plan) = (other.objects.changes(), other.plan());
        other.tend_objects()?;
        other.save_object(route("b", "s", &[]), true)?;
        assert_eq!(other.objects.changes(), before + 1);
        other.tend_objects()?;
        assert!(other.objects.changes() == before + 1 && !other.is_current(&plan));

        // One that changes something itself still learns of what it missed.
        one.save_object(route("c", "s", &[]), true)?;
        assert_eq!(routes(one), ["a", "c"]);
        one.tend_objects()?;
        assert_eq!(routes(one), ["a", "b", "c"]);

        // A rule is no object, and the traffic is served by it all the same.
        other.tend_objects()?;
        let plan = other.plan();
        one.add_waf_rule(Some(&rule("10000000", "Evil")))?;
        assert!(other.is_current(&plan));
        other.tend_objects()?;
        assert!(!other.is_current(&plan));
        one.delete_object::<v1::Route>("a")?;
        other.tend_objects()?;
        assert_eq!(routes(&other), ["b", "c"]);
        Ok(())
    })
}
