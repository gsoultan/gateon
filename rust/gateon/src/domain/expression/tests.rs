// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

use kinetio_http::json::from_slice;

use super::*;

const STEPS: u64 = 1_000_000;

fn headers() -> Vec<(String, String)> {
    [("User-Agent", "curl/8"), ("X-Team", "a"), ("x-team", "b")].map(|(n, v)| (n.to_owned(), v.to_owned())).to_vec()
}

fn asked(text: &str, steps: u64) -> Result<Option<bool>, String> {
    let claims = br#"{"sub": "ann", "roles": ["dev", "ops"], "level": 3, "team": {"id": 7}, "score": 2.5, "none": null}"#;
    let claims = Claims::of(from_slice(claims).map_err(|e| e.to_string())?);
    let mut sight = Sight::new("GET", "/a/b c", &headers);
    (sight.host, sight.query, sight.auth) = ("shop.example:8080", "q=1&q=a%20b&bad=%zz&e", Some(&claims));
    Expression::read(text)?.is_met(&sight, steps).map_err(str::to_owned)
}

#[test]
fn an_expression_says_what_it_says() {
    for text in [
        "request.method == 'GET' && request.path.startsWith(\"/a/\")",
        "request['method'] in ['GET', 'HEAD'] // and nothing else",
        "request.host.matches('^shop\\\\.') && matches(request.host, r'\\.example')",
        "request.host.matches('^' + 'shop')",
        "request.header['User-Agent'][0].contains('curl') && 'user-agent' in request.header",
        "request.header['X-Team'] == ['a', 'b'] && size(request.header) == 2",
        "request.query['q'] == ['1', 'a b'] && request.query.bad[0] == '%zz' && request.query.e == ['']",
        "!('Q' in request.query) && !has(request.query.z) && request.size() == 5 && 'path' in request",
        "'ops' in auth.roles && auth.level >= 3 && auth.level == 3.0 && auth.team.id == 7 && auth.score > 2",
        "has(auth.none) && auth.none == null && !has(auth.admin)",
        "auth.roles.exists(r, r == 'dev') && auth.roles.all(r, r.size() == 3) && auth.roles.exists_one(r, r == 'ops')",
        "auth.roles.filter(r, r != 'dev') == ['ops'] && auth.roles.map(r, r + '!')[1] == 'ops!'",
        "[1, 2, 3].map(n, n > 1, n * n) == [4, 9] && {'a': 1, 2: 'b'}[2] == 'b' && {'a': 1} == {'a': 1.0}",
        "[[1, 2], [3]].exists(row, row.exists(n, n == 3 && size(row) == 1))",
        "1 + 2 * 3 == 7 && (1 + 2) * 3 == 9 && 7 / 2 == 3 && -7 % 4 == -3 && 10 - 2 - 3 == 5 && 0x1F == 31",
        "auth.level > 5 ? false : auth.level > 2 ? true : false",
        "-9223372036854775808 < 0 && 9223372036854775807 != 9223372036854775807.0 && 1.5e1 == 15.0 && 2u == 2",
        "int('42') == 42 && string(7) + 'x' == '7x' && double('1.5') == 1.5 && bool('true') && int(2.9) == 2",
        "'\\x41\\u00e9\\101\\n' == \"A\u{e9}A\\n\" && '''it's''' == \"it's\" && size('\u{e9}') == 1",
        // What settles it does, also when something else fails.
        "auth.missing == 1 || true",
        "!(auth.missing == 1 && false)",
        "['x', 1].exists(v, v > 0)",
        "1 != 'a' && 'a' < 'b' && false < true",
    ] {
        assert_eq!(asked(text, STEPS), Ok(Some(true)), "{text}");
    }
}

#[test]
fn what_cannot_be_worked_out_is_neither() {
    for text in [
        "auth.missing == 1",
        "auth.missing == 1 || false",
        "request.nothing == ''",
        "auth.roles[2] == ''",
        "auth.roles[-1] == ''",
        "1 / 0 == 1",
        "9223372036854775807 + 1 > 0",
        "1 + 1.0 == 2.0",
        "'a' < 1",
        "!auth.sub",
        "auth.sub && true",
        "{'a': 1, 'a': 2}.size() == 2",
        "request.host.matches(auth.sub + '(')",
        "auth.level.contains('3')",
    ] {
        assert!(asked(text, STEPS).is_err(), "{text}");
    }
    assert_eq!(asked("auth.level", STEPS), Ok(None));
}

#[test]
fn what_could_never_work_is_not_read() {
    let deep = ["(".repeat(5000), "true".into(), ")".repeat(5000)].concat();
    let long = ["1", &"+1".repeat(5000), " == 1"].concat();
    let not = ["!".repeat(5000), "true".into()].concat();
    let fields = ["auth", &".a".repeat(5000)].concat();
    for text in [
        "",
        "request.method ==",
        "user.name == 'a'",
        "request.method = 'GET'",
        "true true",
        "(true",
        "'a",
        "'a\n'",
        "'\\q'",
        "size(1, 2) == 1",
        "shout('a')",
        "'a'.startsWith()",
        "b'a' == b'a'",
        "has(auth)",
        "has('a')",
        "1",
        "'GET'",
        "[true]",
        "1 + 2",
        "auth.roles.map(r, r)",
        "auth.roles.all(r)",
        "auth.roles.all(r, r == 'a', true, 1)",
        "'a'.matches('(')",
        "99999999999999999999 > 1",
        "9223372036854775808 > 1",
        "true ? 1 : 2",
        "timestamp('x') > 1",
        "r == 1",
        "#",
        "1 == 2;",
        &deep,
        &long,
        &not,
        &fields,
    ] {
        assert!(Expression::read(text).is_err(), "{text:.60}");
    }
}

#[test]
fn an_expression_costs_no_more_than_it_may() {
    let heavy = "[1,2,3,4,5,6,7,8,9,10]";
    let text = ["a", "b", "c", "d", "e", "f"]
        .iter()
        .rev()
        .fold("a + b == 0".to_owned(), |inner, name| format!("{heavy}.exists({name}, {inner})"));
    assert_eq!(asked(&text, STEPS), Err("it takes too many steps".into()));
    // Texts that double.
    let text = ["['aaaaaaaa']", &".map(t, t + t)".repeat(30), ".size() == 1"].concat();
    assert_eq!(asked(&text, STEPS), Err("it takes too many steps".into()));
    assert!(asked("request.method == 'GET'", 3).is_err() && asked("request.method == 'GET'", 4).is_ok());
}

/// Whatever is written, reading it and working it out end.
#[test]
fn nothing_that_is_written_breaks_it() {
    let parts = [
        "request", "auth", ".", "roles", "[", "]", "(", ")", "'a'", "1", "-", "!", "&&", "||", "?", ":", "in", "==", "+", "all",
        ",", "x", "{", "}", "has", "size", "map", "0x", "1e", "\\", "\"", "\u{e9}", " ",
    ];
    let mut at = 7_u64;
    for _ in 0..20_000 {
        let mut text = String::new();
        for _ in 0..at % 12 {
            at = at.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
            text.push_str(parts.get(usize::try_from(at >> 40).unwrap_or(0) % parts.len()).copied().unwrap_or_default());
        }
        at = at.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1) >> 1;
        let _ = asked(&text, 1000);
    }
}
