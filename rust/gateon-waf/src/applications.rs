// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Applications whose ordinary requests look like attacks: what is not
//! looked for in which of their fields.

use std::collections::BTreeSet;

use gwaf::rulesets::profiles;
use gwaf::{Exception, RuleId, TargetKind};

/// The most paths and fields that are named, and the most exceptions that come
/// of them.
const NAMED: usize = 64;
const MOST: usize = 6_500;

/// One of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Application {
    /// WordPress.
    WordPress,
    /// Drupal.
    Drupal,
    /// Laravel.
    Laravel,
    /// A tracker, in which people write about attacks.
    IssueTracker,
}

impl Application {
    /// The one of this name, however it is spelled.
    pub fn named(name: &str) -> Option<Self> {
        Some(match name.trim().to_ascii_lowercase().replace(['-', '_', ' '], "").as_str() {
            "wordpress" | "wp" => Self::WordPress,
            "drupal" => Self::Drupal,
            "laravel" => Self::Laravel,
            "issuetracker" | "jira" | "gitlab" => Self::IssueTracker,
            _ => return None,
        })
    }

    fn exceptions(self) -> Vec<Exception> {
        let mut all = match self {
            Self::WordPress => profiles::wordpress(),
            Self::Drupal => profiles::drupal(),
            Self::Laravel => profiles::laravel(),
            Self::IssueTracker => profiles::issue_tracker(),
        };
        let twins: Vec<_> = all.iter().flat_map(twins).collect();
        all.extend(twins);
        if self == Self::IssueTracker {
            // A report of such an attack names an address inside.
            all.extend(["description", "body"].map(|key| Exception {
                rule: Some(RuleId(1_150_003)),
                path: Some(b"/rest/api/*".into()),
                target: Some(TargetKind::Args),
                key: Some(key.into()),
                note: "reports of attacks are kept here and never acted on".into(),
            }));
        }
        all
    }
}

/// The same exception for the gateway's rules that look for the same thing,
/// and for the engine's less certain one.
fn twins(of: &Exception) -> Vec<Exception> {
    let also: &[u32] = match of.rule {
        Some(RuleId(4019)) => &[1_100_005, 1_210_003, 5013],
        Some(RuleId(4010)) => &[1_151_002, 1_151_008, 5012],
        Some(RuleId(3010)) => &[1_141_000, 1_141_002, 1_210_002, 5011],
        Some(RuleId(2010)) => &[1_140_001, 1_140_000, 1_140_002, 5010],
        _ => &[],
    };
    also.iter().map(|id| Exception { rule: Some(RuleId(*id)), ..of.clone() }).collect()
}

/// Where the applications are, if not where they usually are: their paths, and
/// the fields that hold what people write.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    /// The paths; one that ends with a star is the beginning of one.
    pub paths: Vec<String>,
    /// The fields.
    pub fields: Vec<String>,
}

impl Scope {
    /// Whether nothing is said.
    pub fn is_usual(&self) -> bool {
        self.paths.is_empty() && self.fields.is_empty()
    }

    /// Checks it.
    ///
    /// # Errors
    /// When it would switch off more than one application needs, or nothing.
    pub fn check(&self) -> Result<(), String> {
        if self.is_usual() {
            return Ok(());
        }
        if self.paths.is_empty() || self.fields.is_empty() {
            return Err("name both paths and fields; with one alone, every field or every path would be exempt".into());
        }
        if self.paths.len() > NAMED || self.fields.len() > NAMED {
            return Err(format!("there are at most {NAMED} paths and {NAMED} fields"));
        }
        for path in self.paths.iter().map(|path| path.trim()) {
            if !path.starts_with('/') || matches!(path, "/" | "/*") {
                return Err(format!("{path:?} is no path of one application, such as /blog/*"));
            }
            if path.find('*').is_some_and(|at| at + 1 != path.len()) {
                return Err(format!("{path:?}: a star stands only at the end"));
            }
        }
        match self.fields.iter().find(|field| field.trim().is_empty() || field.contains('*')) {
            Some(field) => Err(format!("{field:?} is no name of a field; those are matched as they are")),
            None => Ok(()),
        }
    }
}

/// What is not looked for where these applications are.
///
/// # Errors
/// As [`Scope::check`], and when there would be too many.
pub fn exceptions(of: &[Application], scope: &Scope) -> Result<Vec<Exception>, String> {
    scope.check()?;
    let of: BTreeSet<_> = of.iter().collect();
    let all: Vec<_> = of.into_iter().flat_map(|one| one.exceptions()).collect();
    if scope.is_usual() {
        return Ok(all);
    }
    let mut seen = BTreeSet::new();
    let rules: Vec<_> = all.into_iter().filter(|one| seen.insert(one.rule.map(|id| id.0))).collect();
    if rules.len() * scope.paths.len() * scope.fields.len() > MOST {
        return Err(format!("so many paths and fields are more than {MOST} exceptions; name fewer"));
    }
    let places = || scope.paths.iter().flat_map(|path| scope.fields.iter().map(move |field| (path.trim(), field.trim())));
    let at = |one: &Exception| {
        let one = one.clone();
        places()
            .map(move |(path, field)| Exception { path: Some(path.into()), key: Some(field.into()), ..one.clone() })
            .collect::<Vec<_>>()
    };
    Ok(rules.iter().flat_map(at).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(paths: &[&str], fields: &[&str]) -> Scope {
        let all = |of: &[&str]| of.iter().map(|one| (*one).to_owned()).collect();
        Scope { paths: all(paths), fields: all(fields) }
    }

    #[test]
    fn a_scope_moves_an_application_and_never_switches_off_more() -> Result<(), String> {
        let tracker = [Application::IssueTracker, Application::IssueTracker];
        let usual = exceptions(&tracker, &Scope::default())?;
        assert!(usual.iter().all(|one| one.path.as_deref() == Some(b"/rest/api/*") && one.key.is_some()));
        let has = |all: &[Exception], id| all.iter().filter(|one| one.rule == Some(RuleId(id))).count();
        assert_eq!((has(&usual, 2010), has(&usual, 1_140_000), has(&usual, 1_150_003)), (2, 2, 2));
        let moved = exceptions(&tracker, &scope(&["/notes/*", " /wiki "], &["text"]))?;
        assert_eq!((has(&moved, 2010), has(&moved, 1_140_000)), (2, 2));
        assert!(moved.iter().all(|one| matches!(one.path.as_deref(), Some(b"/notes/*" | b"/wiki"))));
        for (paths, fields) in [
            (&["/a"][..], &[][..]),
            (&[], &["a"]),
            (&["/"], &["a"]),
            (&["/*"], &["a"]),
            (&["*"], &["a"]),
            (&["a"], &["a"]),
            (&["/a*/b"], &["a"]),
            (&["/a"], &["a*"]),
            (&["/a"], &[" "]),
            (&["/a"; 65], &["a"]),
            (&["/a"; 60], &["a"; 60]),
        ] {
            assert!(exceptions(&tracker, &scope(paths, fields)).is_err(), "{paths:?} {fields:?}");
        }
        Ok(())
    }

    #[test]
    fn an_application_has_several_names() {
        for (name, is) in
            [("Word-Press", Some(Application::WordPress)), ("issue tracker", Some(Application::IssueTracker)), ("joomla", None)]
        {
            assert_eq!(Application::named(name), is);
        }
    }
}
