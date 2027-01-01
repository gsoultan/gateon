// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whether one rule takes all that another takes, so that a route behind it
//! is never reached.

use std::cell::Cell;

use super::{Node, Rule, is_host};

/// How many pairs of conditions are compared for two rules. Rules that take
/// more are left unjudged.
const MOST: u32 = 4_096;

impl Rule {
    /// Whether every request `other` takes is one this takes too. That it
    /// says no proves nothing; that it says yes does.
    pub fn covers(&self, other: &Self) -> bool {
        self.0.covers(&other.0, &Cell::new(MOST))
    }

    /// The names of the headers it looks at.
    pub fn headers(&self) -> Vec<&str> {
        let mut found = Vec::new();
        self.0.headers(&mut found);
        found
    }
}

/// Whether `a`, which may start with `*.`, is every host `b` may be.
fn is_wider(a: &str, b: &str) -> bool {
    match (a.strip_prefix('*'), b.strip_prefix('*')) {
        (Some(a), Some(b)) => b.to_ascii_lowercase().ends_with(&a.to_ascii_lowercase()),
        (None, Some(_)) => false,
        (_, None) => is_host(a, b),
    }
}

impl Node {
    fn headers<'a>(&'a self, found: &mut Vec<&'a str>) {
        match self {
            Self::All(nodes) | Self::Any(nodes) => nodes.iter().for_each(|n| n.headers(found)),
            Self::Header(name, _) => found.push(name),
            _ => {}
        }
    }

    /// Whether it takes everything there is.
    fn is_open(&self) -> bool {
        match self {
            Self::PathPrefix(prefix) => prefix == "/",
            Self::Host(host) => host == "*",
            Self::L4 => true,
            _ => false,
        }
    }

    fn covers(&self, other: &Self, left: &Cell<u32>) -> bool {
        let Some(rest) = left.get().checked_sub(1) else { return false };
        left.set(rest);
        if self.is_open() {
            return true;
        }
        match (self, other) {
            (_, Self::Any(others)) => others.iter().all(|o| self.covers(o, left)),
            (Self::All(nodes), _) => nodes.iter().all(|n| n.covers(other, left)),
            (Self::Any(nodes), _) if nodes.iter().any(|n| n.covers(other, left)) => true,
            (_, Self::All(others)) => others.iter().any(|o| self.covers(o, left)),
            (Self::Not(node), Self::Not(other)) => other.covers(node, left),
            _ => self.is_wider(other),
        }
    }

    /// The same of two conditions.
    fn is_wider(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Host(a), Self::Host(b)) => is_wider(a, b),
            (Self::HostRegexp(a), Self::HostRegexp(b)) | (Self::PathRegex(a), Self::PathRegex(b)) => a.as_str() == b.as_str(),
            (Self::Path(a), Self::Path(b)) => a == b,
            (Self::PathPrefix(a), Self::Path(b) | Self::PathPrefix(b)) => b.starts_with(a.as_str()),
            (Self::PathRegex(a), Self::Path(b)) => a.is_match(b),
            (Self::Methods(a), Self::Methods(b)) => b.iter().all(|method| a.contains(method)),
            (Self::Header(a, x), Self::Header(b, y)) => a == b && x == y,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use beerus::Result;

    #[test]
    fn a_rule_covers_what_it_takes_all_of() -> Result<()> {
        for (wide, narrow, is_covered) in [
            ("PathPrefix(`/`)", "Host(`a.b`) && Methods(`GET`)", true),
            ("Host(`a.b`)", "Host(`A.b`) && PathPrefix(`/x`)", true),
            ("Host(`a.b`) && PathPrefix(`/x`)", "Host(`a.b`)", false),
            ("Host(`*.b`)", "Host(`*.a.b`)", true),
            ("Host(`*.a.b`)", "Host(`*.b`)", false),
            ("Host(`x.b`)", "Host(`*.b`)", false),
            ("Host(`*.b`)", "Host(`b`)", false),
            ("PathPrefix(`/a`)", "PathPrefix(`/ab`) || Path(`/a`)", true),
            ("PathPrefix(`/a`)", "PathPrefix(`/ab`) || Path(`/b`)", false),
            ("Path(`/a`) || Path(`/b`)", "Path(`/b`)", true),
            ("Path(`/a`) || Path(`/b`)", "Path(`/b`) && Host(`a.b`)", true),
            ("PathRegex(`^/v[0-9]$`)", "Path(`/v1`)", true),
            ("PathRegex(`^/v[0-9]$`)", "PathPrefix(`/v1`)", false),
            ("Methods(`GET`, `POST`)", "Methods(`GET`)", true),
            ("Methods(`GET`)", "Methods(`GET`, `POST`)", false),
            ("!PathPrefix(`/ab`)", "!PathPrefix(`/a`)", true),
            ("!PathPrefix(`/a`)", "!PathPrefix(`/ab`)", false),
            ("!PathPrefix(`/a`)", "PathPrefix(`/b`)", false),
            ("Headers(`X-A`, `1`)", "Headers(`x-a`, `1`) && PathPrefix(`/`)", true),
            ("Headers(`X-A`, `1`)", "Headers(`x-a`, `2`)", false),
        ] {
            assert_eq!(Rule::parse(wide)?.covers(&Rule::parse(narrow)?), is_covered, "{wide} over {narrow}");
        }
        assert_eq!(Rule::parse("Headers(`X-A`, `1`) && (Path(`/`) || Headers(`B`, `2`))")?.headers(), ["x-a", "b"]);
        Ok(())
    }

    #[test]
    fn rules_made_to_be_slow_are_given_up_on() -> Result<()> {
        let nested = |outer: &str, inner: &str, leaf: &str| {
            (0..14).fold(format!("Path(`/{leaf}`)"), |rule, i| {
                let joint = if i % 2 == 0 { outer } else { inner };
                format!("({rule} {joint} Path(`/{leaf}{i}`))")
            })
        };
        let (a, b) = (Rule::parse(&nested("||", "&&", "a"))?, Rule::parse(&nested("&&", "||", "b"))?);
        let left = Cell::new(u32::MAX);
        a.0.covers(&b.0, &left);
        assert!(u32::MAX - left.get() > MOST, "this is not slow");
        assert!(!a.covers(&b));
        Ok(())
    }
}
