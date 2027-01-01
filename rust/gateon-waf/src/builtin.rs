// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The rules the gateway loads beside the engine's own.
//!
//! What an attack looks like is for gwaf to say. A rule here names one of
//! gwaf's and adds what is the gateway's to decide: the ID that the history
//! and the exceptions know it by, the switch it answers to, the paranoia level
//! from which it runs, and its status. The few that are written out are no
//! detection: they read what the gateway decided, or state a site's policy.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use gwaf::{Action, Confidence, Phase, Rule, RuleId, Severity, Target, TargetKind, Transform, op};
use gwaf_patterns::{leaks, signatures};

use Confidence::{Certain, High, Low, Medium};

use crate::operator::segments;

/// A rule taken from gwaf: its ID here and there, its confidence where the
/// gateway holds it at another than gwaf's, its status (0 is the one it has),
/// the paranoia level from which it runs, its category and its tags.
type Taken = (u32, u32, Option<Confidence>, u16, u8, &'static str, &'static [&'static str]);

/// A rule of the gateway.
#[derive(Clone, Debug)]
pub struct BuiltIn {
    /// As the engine runs it.
    pub rule: Rule,
    /// The paranoia level from which it runs.
    pub level: u8,
    /// The family it belongs to.
    pub category: &'static str,
    /// The gwaf rule whose detection it is, if it is not written here.
    pub from: Option<RuleId>,
}

impl BuiltIn {
    /// Whether a match refuses the request, or is only written down.
    pub fn is_blocking(&self) -> bool {
        !self.rule.actions.iter().any(|a| matches!(a, Action::Log))
    }
}

/// All of them, by ID.
///
/// # Errors
/// When gwaf has not got one that is named here, or cannot build it: then the
/// gateway has less protection than it lists, and must not run.
pub fn built_ins() -> Result<&'static [BuiltIn], &'static str> {
    static ALL: LazyLock<Result<Vec<BuiltIn>, String>> = LazyLock::new(all);
    match &*ALL {
        Ok(all) => Ok(all),
        Err(why) => Err(why),
    }
}

/// The one with this ID.
pub fn built_in(id: u32) -> Option<&'static BuiltIn> {
    let all = built_ins().ok()?;
    all.binary_search_by_key(&id, |b| b.rule.id.0).ok().and_then(|at| all.get(at))
}

fn all() -> Result<Vec<BuiltIn>, String> {
    let sources = [signatures::rules(), leaks::rules()];
    let mut source = BTreeMap::new();
    for rules in sources {
        source.extend(rules.map_err(|e| e.to_string())?.into_iter().map(|rule| (rule.id.0, rule)));
    }
    let mut all = own();
    for &(id, from, confidence, status, level, category, tags) in TAKEN {
        let mut rule =
            source.get(&from).cloned().ok_or_else(|| format!("rule {id} names gwaf's rule {from}, which it has not got"))?;
        rule.id = RuleId(id);
        rule.confidence = confidence.unwrap_or(rule.confidence);
        rule.tags = tags.iter().map(|&t| t.into()).collect();
        if status != 0 {
            rule.actions = vec![Action::BlockWithStatus(status)];
        }
        all.push(BuiltIn { rule, level, category, from: Some(RuleId(from)) });
    }
    all.sort_by_key(|b| b.rule.id);
    Ok(all)
}

/// A decision the gateway made and hands the engine: a rule that refuses when
/// the value called `name` is `is`.
fn decided(id: u32, name: &'static str, is: &str, severity: Severity, confidence: Confidence, msg: &'static str) -> Rule {
    Rule {
        severity,
        confidence,
        msg: msg.into(),
        actions: vec![Action::BlockWithStatus(403)],
        ..Rule::new(id, Phase::RequestHeaders, Target::named(TargetKind::Resolved, name), op::equals(is.as_bytes()))
    }
}

fn own() -> Vec<BuiltIn> {
    let of = |rule: Rule, level, category, tags: &[&'static str]| BuiltIn {
        rule: Rule { tags: tags.iter().map(|&t| t.into()).collect(), ..rule },
        level,
        category,
        from: None,
    };
    let (critical, error) = (Severity::Critical, Severity::Error);
    let feed = decided(1_910_001, REPUTATION, "blocked", critical, Certain, "IP reputation block (external feed)");
    let hostile = decided(1_910_002, REPUTATION, "hostile", critical, Certain, "Internal behaviour reputation block");
    let admin = "WordPress admin access from a non-allowlisted address";
    let admin = decided(1_100_001, ADMIN_ACCESS, "wp-admin", error, High, admin);
    let login = decided(1_100_002, ADMIN_ACCESS, "wp-login", error, High, "WordPress login from a non-allowlisted address");
    let amp = decided(1_180_000, ORIGIN, "amp-mismatch", error, High, "AMP source origin spoofing attempt");
    vec![
        of(feed, 1, "Reputation", &["reputation"]),
        of(hostile, 1, "Reputation", &["reputation"]),
        of(admin, 1, "WordPress", &["wp_scan"]),
        of(login, 1, "WordPress", &["wp_scan"]),
        of(amp, 1, "Exploit", &["attack-amp"]),
        of(depth(), 1, "Protocol", &["protocol", "dos"]),
        of(gambling(), 2, "Content-Scanner", &["gambling", "content"]),
        of(programs(), 3, "Scanner", &["scanner", "bot"]),
    ]
}

fn depth() -> Rule {
    Rule {
        transforms: vec![Transform::UrlDecode],
        actions: vec![Action::BlockWithStatus(403)],
        severity: Severity::Warning,
        confidence: High,
        msg: "Excessive path depth".into(),
        ..Rule::new(1_150_000, Phase::RequestHeaders, TargetKind::RequestPath, segments("excessive-path-depth", b'/', 15))
    }
}

fn gambling() -> Rule {
    const WORDS: [&str; 13] = [
        "betting",
        "gambling",
        "casino",
        "slot machine",
        "poker",
        "sportsbook",
        "jackpot",
        "lottery",
        "bookmaker",
        "wagering",
        "baccarat",
        "blackjack",
        "roulette",
    ];
    Rule {
        targets: vec![TargetKind::Args.into(), TargetKind::RequestHeaders.into(), TargetKind::RequestUri.into()],
        transforms: vec![Transform::UrlDecode, Transform::Lowercase],
        actions: vec![Action::Block],
        severity: Severity::Warning,
        confidence: Medium,
        msg: "Online gambling content detected".into(),
        ..Rule::new(1_210_001, Phase::RequestBody, TargetKind::Args, op::contains_any(WORDS))
    }
}

fn programs() -> Rule {
    const NAMES: [&str; 6] = ["python-requests", "go-http-client", "libwww-perl", "urllib", "postman", "insomnia"];
    let agent = Target::named(TargetKind::RequestHeaders, "User-Agent");
    Rule {
        transforms: vec![Transform::UrlDecode, Transform::Lowercase],
        actions: vec![Action::BlockWithStatus(403)],
        severity: Severity::Notice,
        confidence: Low,
        msg: "Automated non-browser client".into(),
        ..Rule::new(1_110_003, Phase::RequestHeaders, agent, op::contains_any(NAMES))
    }
}

/// What the gateway thinks of the client's address.
pub const REPUTATION: &str = "reputation";
/// Which page of an administrator somebody else asks for.
pub const ADMIN_ACCESS: &str = "admin_access";
/// Whether the headers agree on where the request came from.
pub const ORIGIN: &str = "origin";

/// Those whose detection is gwaf's. Two are held at a confidence above
/// gwaf's own, so that they stay at the paranoia level they have always had.
#[rustfmt::skip]
const TAKEN: &[Taken] = &[
    (1210002, 100001, None, 0, 1, "Content-Scanner", &["javascript", "malware"]),
    (1210003, 100002, None, 0, 1, "Injection", &["php", "injection"]),
    (1210004, 100003, None, 0, 1, "Injection", &["fileupload", "rce"]),
    (1100010, 100004, None, 403, 1, "RCE", &["rce", "golang"]),
    (1100011, 100005, None, 403, 1, "RCE", &["rce", "java"]),
    (1100016, 100006, None, 403, 1, "RCE", &["rce", "nodejs"]),
    (1100015, 100007, None, 403, 1, "Injection", &["lfi"]),
    (1100014, 100008, None, 403, 1, "RCE", &["rce", "cve-2014-6271"]),
    (1151000, 100039, None, 403, 1, "RCE", &["attack-rce", "cve-2021-44228"]),
    (1151001, 100040, None, 403, 1, "RCE", &["attack-rce", "cve-2022-22965"]),
    (1151002, 100009, None, 403, 2, "RCE", &["attack-rce"]),
    (1151003, 100010, None, 403, 1, "RCE", &["attack-rce", "cve-2023-50164"]),
    (1151005, 100012, None, 403, 1, "RCE", &["attack-rce", "cve-2023-0669"]),
    (1151006, 100013, None, 403, 1, "RCE", &["attack-rce", "cve-2022-42889"]),
    (1151007, 100014, None, 403, 1, "RCE", &["attack-rce", "cve-2022-30190"]),
    (1140000, 100017, None, 403, 1, "SQLi", &["attack-sqli"]),
    (1140002, 100018, None, 403, 1, "SQLi", &["attack-sqli"]),
    (1140001, 100019, None, 403, 2, "SQLi", &["attack-sqli"]),
    (1140003, 100020, None, 403, 1, "SQLi", &["attack-sqli", "cve-2023-34362"]),
    (1140004, 100044, None, 403, 1, "SQLi", &["attack-sqli", "cve-2023-34362"]),
    (1151010, 100045, None, 403, 1, "Exploit", &["attack-generic", "cve-2026-129243"]),
    (1141000, 100021, None, 403, 1, "XSS", &["attack-xss"]),
    (1141002, 100022, None, 403, 1, "XSS", &["attack-xss"]),
    (1160000, 100023, None, 403, 2, "Injection", &["attack-nosql"]),
    (1170000, 100041, None, 403, 1, "Exploit", &["attack-generic"]),
    (1170001, 100024, None, 403, 2, "Exploit", &["attack-generic"]),
    (1150001, 100042, None, 403, 1, "Protocol", &["attack-generic"]),
    (1150003, 100025, None, 403, 2, "Protocol", &["attack-ssrf"]),
    (1100004, 100026, None, 403, 1, "Malware", &["malware", "fileupload"]),
    (1100005, 100043, None, 403, 1, "Malware", &["malware", "rce"]),
    (1100006, 100027, None, 403, 1, "Malware", &["malware", "fileupload"]),
    (1100007, 100028, None, 403, 1, "Ransomware", &["ransomware"]),
    (1100008, 100029, None, 403, 1, "Malware", &["malware", "rce"]),
    (1100009, 100030, None, 403, 1, "Ransomware", &["ransomware"]),
    (1142000, 100031, None, 403, 3, "Ransomware", &["ransomware"]),
    (1190000, 100032, None, 403, 1, "Exploit", &["attack-malware"]),
    (1100003, 100033, None, 403, 1, "WordPress", &["wp_scan"]),
    (1100012, 100034, None, 403, 1, "WordPress", &["wp_scan"]),
    (1110000, 100035, None, 403, 1, "Scanner", &["scanner", "recon"]),
    (1110001, 100036, None, 403, 1, "Scanner", &["scanner"]),
    (1110002, 100037, None, 403, 1, "Scanner", &["scanner", "rce"]),
    (1110004, 100038, None, 403, 1, "Scanner", &["scanner", "recon"]),
    (1151004, 100011, Some(Medium), 403, 2, "RCE", &["attack-rce", "cve-2022-22947"]),
    (1151008, 100015, Some(Medium), 403, 2, "RCE", &["attack-rce"]),
    (1151009, 100016, None, 403, 2, "RCE", &["attack-rce", "cve-2014-6271"]),
    (1130000, 110001, None, 403, 1, "DLP", &["dlp", "compliance"]),
    (1130001, 110002, None, 403, 1, "DLP", &["dlp", "compliance"]),
    (1130002, 110022, None, 403, 1, "DLP", &["dlp"]),
    (1130003, 110003, None, 403, 1, "DLP", &["dlp"]),
    (1130004, 110004, None, 403, 1, "DLP", &["dlp"]),
    (1130005, 110005, None, 403, 1, "DLP", &["dlp"]),
    (1130006, 110006, None, 403, 1, "DLP", &["dlp"]),
    (1130007, 110007, None, 403, 1, "DLP", &["dlp"]),
    (1130008, 110008, None, 403, 1, "DLP", &["dlp", "compliance"]),
    (1130009, 110009, None, 403, 1, "DLP", &["dlp"]),
    (1130010, 110010, None, 403, 1, "DLP", &["dlp"]),
    (1130011, 110011, None, 403, 1, "DLP", &["dlp"]),
    (1130012, 110012, None, 403, 1, "DLP", &["dlp"]),
    (1130013, 110013, None, 403, 1, "DLP", &["dlp"]),
    (1130014, 110014, None, 403, 1, "DLP", &["dlp"]),
    (1130015, 110015, None, 403, 2, "DLP", &["dlp"]),
    (1130016, 110016, None, 403, 1, "DLP", &["dlp"]),
    (1130017, 110017, None, 403, 1, "DLP", &["dlp"]),
    (1130018, 110018, None, 403, 1, "DLP", &["dlp"]),
    (1130019, 110019, None, 403, 1, "DLP", &["dlp"]),
    (1130020, 110020, None, 403, 1, "DLP", &["dlp"]),
    (1130021, 110021, None, 403, 1, "DLP", &["dlp"]),
    (1130022, 110101, None, 403, 2, "DLP", &["dlp", "leakage"]),
    (1130023, 110102, None, 403, 2, "DLP", &["dlp", "leakage"]),
    (1130024, 110103, None, 403, 2, "DLP", &["dlp", "leakage"]),
    (1130025, 110104, None, 403, 2, "DLP", &["dlp", "leakage", "php"]),
    (1130026, 110105, None, 403, 2, "DLP", &["dlp", "leakage"]),
    (1130027, 110106, None, 403, 2, "DLP", &["dlp", "leakage"]),
    (1130028, 110107, None, 403, 2, "DLP", &["dlp", "leakage"]),
    (1130029, 110201, None, 403, 1, "DLP", &["dlp", "compromise"]),
    (1130030, 110202, None, 403, 1, "DLP", &["dlp", "compromise"]),
    (1130031, 110203, None, 403, 1, "DLP", &["dlp", "compromise"]),
    (1130032, 110204, None, 403, 1, "DLP", &["dlp", "compromise"]),
    (1130033, 110205, None, 403, 1, "DLP", &["dlp", "compromise"]),
    (1130034, 110206, None, 403, 1, "DLP", &["dlp", "compromise", "php"]),
    (1130035, 110207, None, 403, 1, "DLP", &["dlp", "compromise"]),
    (1131000, 111001, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
    (1131001, 111002, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
    (1131002, 111003, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
    (1131003, 111004, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
    (1131004, 111005, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
    (1131005, 111006, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
    (1131006, 111007, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
    (1131007, 111008, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
    (1131008, 111009, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
    (1131009, 111010, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
    (1131010, 111011, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
    (1131011, 111012, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
    (1131012, 111013, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
    (1131013, 111014, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
    (1131014, 111015, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
    (1131015, 111016, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
    (1131016, 111017, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
    (1131017, 111018, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
    (1131018, 111019, None, 0, 2, "DLP", &["dlp", "dlp-inbound"]),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rule_is_there_and_can_run() -> Result<(), Box<dyn std::error::Error>> {
        let all = built_ins()?;
        assert_eq!(all.len(), TAKEN.len() + 8);
        let rules = all.iter().map(|b| b.rule.clone()).collect();
        gwaf::Ruleset::compile_user_rules(rules)?;
        for b in all {
            // Or the engine drops what the gateway lists.
            let least = Confidence::from_paranoia_level(b.level.into());
            assert!(b.rule.confidence >= least, "{} runs at no level it is listed for", b.rule.id);
            assert!(!b.rule.msg.is_empty() && !b.rule.tags.is_empty(), "{}", b.rule.id);
            assert_eq!(built_in(b.rule.id.0).map(|b| b.rule.id), Some(b.rule.id));
        }
        assert!(built_in(1).is_none());
        Ok(())
    }
}
