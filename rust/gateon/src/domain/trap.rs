// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Paths nobody has business with, and links to them that nobody sees.

use std::fmt::Write as _;

/// Where traps are, unless the operator says otherwise.
pub const USUAL: [&str; 6] = ["/.env", "/.git", "/config.php", "/backup.sql", "/.aws", "/.ssh"];
/// What the gateway's own links begin with.
const LINK: &str = "/_gateon_trap_";

/// What only somebody comes upon who looks for a way in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decoys {
    /// Paths nobody has business with.
    pub traps: Vec<String>,
    /// Where links lead that nobody sees.
    pub links: Vec<String>,
    /// Where forms lead that nobody sees.
    pub forms: Vec<String>,
    /// What of both pages get.
    pub lure: String,
    /// Whether who falls for one gets nonsense.
    pub is_teasing: bool,
    /// A header with a token that only a thief would use.
    pub canary: Option<(String, String)>,
}

/// The trap a path leads into, if any: it or something in it.
pub fn caught<'a>(path: &str, traps: &'a [String]) -> Option<&'a str> {
    let is_in = |trap: &&String| path.strip_prefix(trap.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    traps.iter().find(is_in).map(String::as_str)
}

impl Decoys {
    /// Which of them a request fell for, if any.
    pub fn caught<'a>(&self, path: &str, header: impl Fn(&str) -> Option<&'a str>) -> Option<String> {
        if let Some((name, _)) = self.canary.as_ref().filter(|(name, token)| header(name) == Some(token)) {
            return Some(format!("the token in {name}, which was there to be stolen"));
        }
        if let Some(trap) = caught(path, &self.traps) {
            return Some(format!("the trap {trap}"));
        }
        let is_hidden = path.starts_with(LINK) || self.links.iter().chain(&self.forms).any(|hidden| hidden == path);
        is_hidden.then(|| format!("{path}, which nobody sees"))
    }
}

/// The gateway's own link. Every page has another one.
pub fn own_link(number: u64) -> String {
    hidden(&[format!("{LINK}{number}")], &[])
}

fn quoted(text: &str) -> String {
    text.replace('&', "&amp;").replace('"', "&#34;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Links and forms that a page can have without anybody seeing them, hearing
/// of them or getting to them with the keyboard. They are hidden even where
/// the page allows no styles.
pub fn hidden(links: &[String], forms: &[String]) -> String {
    let (mut all, unseen) = (String::new(), "hidden style=\"display:none\" aria-hidden=\"true\"");
    for link in links {
        let _ = write!(all, "<a href=\"{}\" rel=\"nofollow\" {unseen} tabindex=\"-1\"></a>", quoted(link));
    }
    for form in forms {
        let field = "<input type=\"text\" name=\"admin_password\" autocomplete=\"off\" tabindex=\"-1\">";
        let _ = write!(all, "<form action=\"{}\" method=\"POST\" {unseen}>{field}</form>", quoted(form));
    }
    all
}

/// Whether a page of another site made a browser send this, as an image or
/// the like: whoever reads that page did nothing.
pub fn is_led<'a>(header: impl Fn(&str) -> Option<&'a str>) -> bool {
    const PARTS: [&str; 9] = ["image", "script", "style", "font", "audio", "video", "track", "embed", "object"];
    header("sec-fetch-site") == Some("cross-site")
        && header("sec-fetch-mode") == Some("no-cors")
        && header("sec-fetch-dest").is_some_and(|dest| PARTS.contains(&dest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trap_is_a_path_and_what_is_in_it() {
        let canary = Some(("X-Key".into(), "k".into()));
        let decoys = Decoys {
            traps: vec!["/.git".into()],
            links: vec!["/old".into()],
            forms: vec!["/in".into()],
            canary,
            ..Decoys::default()
        };
        let shown = |_: &str| None;
        for path in ["/.git", "/.git/config", "/_gateon_trap_7", "/old", "/in"] {
            assert!(decoys.caught(path, shown).is_some_and(|what| !what.is_empty()), "{path}");
        }
        for path in ["/.gitignore", "/a/.git", "/", "/old/", "/old/x"] {
            assert_eq!(decoys.caught(path, shown), None, "{path}");
        }
        let with = |token| move |name: &str| (name == "X-Key").then_some(token);
        assert!(decoys.caught("/", with("k")).is_some() && decoys.caught("/", with("kk")).is_none());
    }

    #[test]
    fn what_is_hidden_says_nothing_else() {
        let all = hidden(&["/a\"><script>".into()], &["/b&c".into()]);
        assert!(all.contains("<a href=\"/a&#34;&gt;&lt;script&gt;\" ") && all.contains("action=\"/b&amp;c\""), "{all}");
        assert_eq!(all.matches(" hidden ").count(), 2);
        assert!(own_link(7).contains("\"/_gateon_trap_7\""));
    }
}
