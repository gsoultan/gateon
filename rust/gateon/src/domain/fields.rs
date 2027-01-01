// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The headers of a request as HTTP/2 has them: names in lower case, and all
//! of them in one piece of memory.

/// Headers, in their order.
#[derive(Debug, Default)]
pub struct Fields {
    text: String,
    /// Where each name and each value ends.
    ends: Vec<(usize, usize)>,
}

impl Fields {
    /// None, with room for those of a usual request.
    pub fn new() -> Self {
        Self { text: String::with_capacity(1024), ends: Vec::with_capacity(24) }
    }

    /// Adds one. Its value is put together from `parts`; what is no text in
    /// them is marked as such.
    pub fn push(&mut self, name: &str, parts: &[&[u8]]) {
        self.text.extend(name.chars().map(|c| c.to_ascii_lowercase()));
        let name = self.text.len();
        for part in parts {
            self.text.push_str(&String::from_utf8_lossy(part));
        }
        self.ends.push((name, self.text.len()));
    }

    /// Their names and values.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        let mut from = 0;
        self.ends.iter().filter_map(move |(name, value)| {
            let start = std::mem::replace(&mut from, *value);
            self.text.get(start..*name).zip(self.text.get(*name..*value))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_keeps_its_own_name_and_value() {
        let mut fields = Fields::new();
        fields.push("X-Forwarded-For", &[b"10.0.0.1", b", ", b"10.0.0.2"]);
        fields.push("Empty", &[]);
        fields.push("x-raw", &[b"a\xff"]);
        let all: Vec<_> = fields.iter().collect();
        assert_eq!(all, [("x-forwarded-for", "10.0.0.1, 10.0.0.2"), ("empty", ""), ("x-raw", "a\u{fffd}")]);
    }
}
