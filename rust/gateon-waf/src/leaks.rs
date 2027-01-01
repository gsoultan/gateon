// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What must not leave: which rules look for it, and how an answer is sent
//! without it.

use gwaf::{EvalContext, Phase, RuleId, TargetKind};

use crate::builtin::{BuiltIn, built_in, built_ins};

/// What stands where something was taken out.
const MARK: &[u8] = b"[REDACTED]";
/// The most that is taken out of one answer.
const MOST: usize = 512;

fn is_leak(rule: &BuiltIn) -> bool {
    rule.category == "DLP" && rule.rule.phase == Phase::ResponseBody
}

fn is_break_in(rule: &BuiltIn) -> bool {
    rule.rule.tags.iter().any(|tag| tag == "compromise")
}

/// Whether a rule looks for what must not leave.
pub fn is_of_leak(id: RuleId) -> bool {
    built_in(id.0).is_some_and(is_leak)
}

/// Whether there is anything in it that must not leave.
pub fn has_any(body: &[u8], level: u8) -> bool {
    let context = EvalContext::new(TargetKind::ResponseBody);
    let is_in = |rule: &&BuiltIn| rule.rule.op.eval(&context, body).is_some();
    built_ins().is_ok_and(|all| all.iter().filter(|rule| is_leak(rule) && rule.level <= level).any(|rule| is_in(&rule)))
}

/// An answer without what must not leave. `None` when it cannot be had: what
/// was found is not found again, there is too much of it, or it is what somebody
/// gets who has broken in, and then the rest is no better.
pub fn redacted(body: &[u8], level: u8) -> Option<Vec<u8>> {
    let context = EvalContext::new(TargetKind::ResponseBody);
    let mut found = Vec::new();
    for rule in built_ins().ok()?.iter().filter(|rule| is_leak(rule) && rule.level <= level) {
        let mut from = 0;
        while let Some(span) = body.get(from..).and_then(|rest| rule.rule.op.eval(&context, rest)) {
            if span.len == 0 {
                break;
            }
            if is_break_in(rule) || found.len() == MOST {
                return None;
            }
            let start = from + span.off as usize;
            from = start + span.len as usize;
            found.push(start..from);
        }
    }
    if found.is_empty() {
        return None;
    }
    found.sort_by_key(|range| range.start);
    let (mut out, mut done) = (Vec::with_capacity(body.len()), 0);
    for range in found {
        // Two rules can find the same, or one a part of the other's.
        if range.start >= done {
            out.extend_from_slice(body.get(done..range.start)?);
            out.extend_from_slice(MARK);
        }
        done = done.max(range.end);
    }
    out.extend_from_slice(body.get(done..)?);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(body: &str) -> Option<String> {
        redacted(body.as_bytes(), 1).and_then(|body| String::from_utf8(body).ok())
    }

    #[test]
    fn every_leak_is_taken_out_and_nothing_else() {
        let body = r#"{"a":"4111 1111 1111 1111","b":"AKIAIOSFODNN7EXAMPLE","c":"4111 1111 1111 1111","d":"kept"}"#;
        let (has, is) = (text(body), r#"{"a":"[REDACTED]","b":"[REDACTED]","c":"[REDACTED]","d":"kept"}"#);
        assert_eq!(has.as_deref(), Some(is));
        assert_eq!(text(r#"{"d":"kept"}"#), None);
    }

    #[test]
    fn what_one_gets_who_has_broken_in_is_not_sent_at_all() {
        let passwords = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n";
        assert_eq!(text(&format!("card 4111 1111 1111 1111\n{passwords}")), None);
        assert!(text(&"4111 1111 1111 1111, ".repeat(MOST)).is_some());
        assert_eq!(text(&"4111 1111 1111 1111, ".repeat(MOST + 1)), None);
    }
}
