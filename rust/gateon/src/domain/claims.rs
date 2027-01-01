// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is known of a caller who has shown who they are.

use kinetio_http::json::{Value, to_vec};

/// Names and values, as whoever issued the credential said them.
#[derive(Clone, Debug, PartialEq)]
pub struct Claims(Value);

impl Claims {
    /// These; nothing when it is no object.
    pub fn of(value: Value) -> Self {
        Self(value)
    }

    /// One text under one name.
    pub fn one(name: &str, text: &str) -> Self {
        Self(Value::Object(vec![(name.to_owned(), Value::String(text.to_owned()))]))
    }

    /// All of them.
    pub fn all(&self) -> &Value {
        &self.0
    }

    /// What is under a name.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(name)
    }

    /// A text under a name.
    pub fn text(&self, name: &str) -> Option<&str> {
        self.get(name)?.as_str()
    }

    /// Who the caller is counted as.
    pub fn tenant(&self) -> Option<&str> {
        self.text("tenant_id").or_else(|| self.text("sub")).filter(|tenant| !tenant.is_empty())
    }

    /// Whether the caller has a claim: something that is not nothing under
    /// that name, or a role, a group or a scope of it.
    pub fn has(&self, claim: &str) -> bool {
        let is_there = self.get(claim).is_some_and(|value| match value {
            Value::Null | Value::Bool(false) => false,
            Value::String(text) => !text.trim().is_empty(),
            _ => true,
        });
        let is_in = |name| match self.get(name) {
            Some(Value::String(text)) => text.split([' ', ',']).any(|item| item == claim),
            Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).any(|item| item == claim),
            _ => false,
        };
        !claim.is_empty() && (is_there || ["roles", "groups", "scope", "scp"].into_iter().any(is_in))
    }

    /// What is under a name, as a header can say it.
    pub fn shown(&self, name: &str) -> Option<String> {
        let text = match self.get(name)? {
            Value::Null => return None,
            Value::String(text) => text.clone(),
            other => String::from_utf8(to_vec(other)).ok()?,
        };
        // A line break would make another header of what comes after it.
        (!text.chars().any(char::is_control)).then(|| text.trim().to_owned())
    }

    /// The items of a list, or of a text that `split`s into them, under the
    /// first of two names that is there.
    fn listed(&self, names: [&str; 2], split: fn(char) -> bool) -> Vec<&str> {
        match names.iter().find_map(|name| self.get(name)) {
            Some(Value::String(text)) => text.split(split).collect(),
            Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        }
    }

    /// Whether the caller is allowed all of `scopes`, and is all of `roles`.
    ///
    /// # Errors
    /// What is missing.
    pub fn meet(&self, scopes: &[String], roles: &[String]) -> Result<(), String> {
        let missing = |wanted: &[String], has: Vec<&str>| wanted.iter().find(|w| !has.iter().any(|h| h.trim() == *w)).cloned();
        if let Some(scope) = missing(scopes, self.listed(["scope", "scp"], char::is_whitespace)) {
            return Err(format!("missing required scope: {scope}"));
        }
        match missing(roles, self.listed(["roles", "groups"], |c| c == ',')) {
            Some(role) => Err(format!("missing required role: {role}")),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use kinetio_http::json::from_slice;

    use super::*;

    #[test]
    fn a_caller_needs_everything_that_is_asked() -> Result<(), kinetio_http::json::Error> {
        for (claims, scope, role) in [
            (r#"{"scope": "read write", "roles": ["admin", 7]}"#, true, true),
            (r#"{"scp": ["write"], "groups": "user, admin"}"#, true, true),
            (r#"{"scope": "rewrite", "roles": "administrator"}"#, false, false),
            (r#"{"scope": null, "scp": "write", "roles": {"admin": true}}"#, false, false),
            ("[]", false, false),
        ] {
            let claims = Claims::of(from_slice(claims.as_bytes())?);
            assert_eq!(claims.meet(&["write".into()], &[]).is_ok(), scope, "{claims:?}");
            assert_eq!(claims.meet(&[], &["admin".into()]).is_ok(), role, "{claims:?}");
        }
        Ok(())
    }

    #[test]
    fn a_claim_cannot_be_more_than_one_header() -> Result<(), kinetio_http::json::Error> {
        let claims = Claims::of(from_slice(br#"{"a": "x\r\nX-Admin: 1", "b": 41, "c": ["d"], "e": " f ", "g": null}"#)?);
        let shown = ["a", "b", "c", "e", "g", "h"].map(|name| claims.shown(name));
        assert_eq!(shown, [None, Some("41".into()), Some(r#"["d"]"#.into()), Some("f".into()), None, None]);
        Ok(())
    }
}
