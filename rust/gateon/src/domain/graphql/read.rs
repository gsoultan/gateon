// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Reads a GraphQL document as far as it says what is asked for. It is read
//! once from front to back, and nothing of it is kept but what each operation
//! and each fragment comes to.

/// How deep braces may be in each other.
const DEEPEST: usize = 250;
/// The most fragments that may be spread in a document.
const SPREADS: usize = 20_000;

/// A mark, a name, a number or a text of the language.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token<'a> {
    Mark(u8),
    /// `...`
    Spread,
    Name(&'a str),
    Number,
    Text,
    End,
}

/// What a selection comes to without the fragments in it.
#[derive(Debug, Default)]
pub struct Asked<'a> {
    /// What it is called.
    pub name: &'a str,
    /// How many fields are in each other.
    pub depth: u32,
    /// What its fields cost.
    pub cost: u64,
    /// Whether it asks for what there is.
    pub is_introspection: bool,
    /// The first field that the caller may not ask for.
    pub denied: Option<&'a str>,
    /// Its fragments, and how many fields each is in.
    pub spreads: Vec<(&'a str, u32)>,
}

/// What a document has.
#[derive(Debug, Default)]
pub struct Document<'a> {
    /// What can be run.
    pub operations: Vec<Asked<'a>>,
    /// What is used in that.
    pub fragments: Vec<Asked<'a>>,
}

/// What fields come to.
pub struct Prices<'p> {
    /// What one costs.
    pub cost: &'p dyn Fn(&str) -> u32,
    /// Whether the caller may not ask for it.
    pub is_denied: &'p dyn Fn(&str) -> bool,
}

struct Reader<'a, 'p> {
    text: &'a str,
    at: usize,
    next: Token<'a>,
    nesting: usize,
    spreads: usize,
    prices: &'p Prices<'p>,
}

type Result<T> = std::result::Result<T, String>;

fn is_name(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphanumeric()
}

impl<'a> Reader<'a, '_> {
    fn rest(&self) -> &'a str {
        self.text.get(self.at..).unwrap_or_default()
    }

    fn wrong(&self, what: &str) -> String {
        let line = self.text.get(..self.at.min(self.text.len())).unwrap_or_default().matches('\n').count() + 1;
        format!("{what} on line {line}")
    }

    /// Goes to what is next.
    fn step(&mut self) -> Result<Token<'a>> {
        let before = self.next;
        loop {
            let rest = self.rest().trim_start_matches([' ', '\t', '\n', '\r', ',', '\u{feff}']);
            self.at = self.text.len() - rest.len();
            if !rest.starts_with('#') {
                break;
            }
            self.at += rest.find(['\n', '\r']).unwrap_or(rest.len());
        }
        let rest = self.rest();
        let first = rest.bytes().next();
        let (token, length) = match first {
            None => (Token::End, 0),
            Some(b'.') if rest.starts_with("...") => (Token::Spread, 3),
            Some(mark @ (b'{' | b'}' | b'(' | b')' | b'[' | b']' | b':' | b'=' | b'!' | b'$' | b'@' | b'&' | b'|')) => {
                (Token::Mark(mark), 1)
            }
            Some(b'"') => (Token::Text, self.quoted(rest)?),
            Some(b'-' | b'0'..=b'9') => {
                let is_part = |b: u8| is_name(b) || matches!(b, b'.' | b'+' | b'-');
                (Token::Number, rest.bytes().take_while(|b| is_part(*b)).count())
            }
            Some(byte) if is_name(byte) => {
                let length = rest.bytes().take_while(|b| is_name(*b)).count();
                (Token::Name(rest.get(..length).unwrap_or_default()), length)
            }
            Some(_) => {
                let what: String = rest.chars().take(1).collect();
                return Err(self.wrong(&format!("unexpected {what:?}")));
            }
        };
        self.at += length;
        self.next = token;
        Ok(before)
    }

    /// How long a text is.
    fn quoted(&self, rest: &str) -> Result<usize> {
        let (bytes, mut at) = (rest.as_bytes(), 3);
        if rest.starts_with("\"\"\"") {
            while let Some(left) = bytes.get(at..).filter(|left| !left.is_empty()) {
                at += match left {
                    [b'\\', b'"', b'"', b'"', ..] => 4,
                    [b'"', b'"', b'"', ..] => return Ok(at + 3),
                    _ => 1,
                };
            }
            return Err(self.wrong("a text without an end"));
        }
        at = 1;
        loop {
            match bytes.get(at) {
                Some(b'"') => return Ok(at + 1),
                Some(b'\\') => at += 2,
                None | Some(b'\n' | b'\r') => return Err(self.wrong("a text without an end")),
                Some(_) => at += 1,
            }
        }
    }

    fn has(&mut self, mark: u8) -> Result<bool> {
        let is_here = self.next == Token::Mark(mark);
        if is_here {
            self.step()?;
        }
        Ok(is_here)
    }

    fn expect(&mut self, mark: u8) -> Result<()> {
        if self.has(mark)? { Ok(()) } else { Err(self.wrong(&format!("expected {:?}", char::from(mark)))) }
    }

    fn name(&mut self) -> Result<&'a str> {
        match self.step()? {
            Token::Name(name) => Ok(name),
            _ => Err(self.wrong("expected a name")),
        }
    }

    fn word(&mut self, word: &str) -> Result<bool> {
        let is_here = self.next == Token::Name(word);
        if is_here {
            self.step()?;
        }
        Ok(is_here)
    }

    fn deeper(&mut self) -> Result<()> {
        self.nesting += 1;
        if self.nesting > DEEPEST { Err(format!("the query nests more than {DEEPEST} levels deep")) } else { Ok(()) }
    }

    fn value(&mut self) -> Result<()> {
        match self.step()? {
            Token::Name(_) | Token::Number | Token::Text => return Ok(()),
            Token::Mark(b'$') => return self.name().map(drop),
            Token::Mark(b'[') => {
                self.deeper()?;
                while !self.has(b']')? {
                    self.value()?;
                }
            }
            Token::Mark(b'{') => {
                self.deeper()?;
                while !self.has(b'}')? {
                    self.named_value()?;
                }
            }
            _ => return Err(self.wrong("expected a value")),
        }
        self.nesting -= 1;
        Ok(())
    }

    fn named_value(&mut self) -> Result<()> {
        self.name()?;
        self.expect(b':')?;
        self.value()
    }

    fn arguments(&mut self) -> Result<()> {
        if self.has(b'(')? {
            self.named_value()?;
            while !self.has(b')')? {
                self.named_value()?;
            }
        }
        Ok(())
    }

    fn directives(&mut self) -> Result<()> {
        while self.has(b'@')? {
            self.name()?;
            self.arguments()?;
        }
        Ok(())
    }

    fn kind(&mut self) -> Result<()> {
        let mut lists = 0;
        while self.has(b'[')? {
            lists += 1;
        }
        self.name()?;
        self.has(b'!')?;
        for _ in 0..lists {
            self.expect(b']')?;
            self.has(b'!')?;
        }
        Ok(())
    }

    fn variables(&mut self) -> Result<()> {
        if !self.has(b'(')? {
            return Ok(());
        }
        while !self.has(b')')? {
            if self.next == Token::Text {
                self.step()?;
            }
            self.expect(b'$')?;
            self.name()?;
            self.expect(b':')?;
            self.kind()?;
            if self.has(b'=')? {
                self.value()?;
            }
            self.directives()?;
        }
        Ok(())
    }

    fn field(&mut self, asked: &mut Asked<'a>, depth: u32) -> Result<()> {
        let mut name = self.name()?;
        if self.has(b':')? {
            // It is asked for under another name.
            name = self.name()?;
        }
        asked.depth = asked.depth.max(depth);
        asked.cost = asked.cost.saturating_add(u64::from((self.prices.cost)(name)));
        asked.is_introspection |= name.starts_with("__") && name != "__typename";
        if asked.denied.is_none() && (self.prices.is_denied)(name) {
            asked.denied = Some(name);
        }
        self.arguments()?;
        self.directives()?;
        if self.next == Token::Mark(b'{') { self.selection(asked, depth + 1) } else { Ok(()) }
    }

    fn selection(&mut self, asked: &mut Asked<'a>, depth: u32) -> Result<()> {
        self.expect(b'{')?;
        self.deeper()?;
        loop {
            if self.next != Token::Spread {
                self.field(asked, depth)?;
            } else {
                self.step()?;
                match self.next {
                    Token::Name(name) if name != "on" => {
                        self.step()?;
                        self.spreads += 1;
                        if self.spreads > SPREADS {
                            return Err(format!("the query spreads more than {SPREADS} fragments"));
                        }
                        asked.spreads.push((name, depth - 1));
                        self.directives()?;
                    }
                    _ => {
                        if self.word("on")? {
                            self.name()?;
                        }
                        self.directives()?;
                        self.selection(asked, depth)?;
                    }
                }
            }
            if self.has(b'}')? {
                self.nesting -= 1;
                return Ok(());
            }
        }
    }

    fn document(&mut self) -> Result<Document<'a>> {
        let mut all = Document::default();
        self.step()?;
        while self.next != Token::End {
            let mut asked = Asked::default();
            if self.next == Token::Text {
                self.step()?;
            }
            if self.word("fragment")? {
                asked.name = self.name()?;
                if asked.name == "on" || !self.word("on")? {
                    return Err(self.wrong("expected what the fragment is on"));
                }
                self.name()?;
                self.directives()?;
                self.selection(&mut asked, 1)?;
                all.fragments.push(asked);
                continue;
            }
            if self.next != Token::Mark(b'{') {
                if !matches!(self.step()?, Token::Name("query" | "mutation" | "subscription")) {
                    return Err(self.wrong("expected an operation"));
                }
                if matches!(self.next, Token::Name(_)) {
                    asked.name = self.name()?;
                }
                self.variables()?;
                self.directives()?;
            }
            self.selection(&mut asked, 1)?;
            all.operations.push(asked);
        }
        if all.operations.is_empty() { Err("there is no operation in it".into()) } else { Ok(all) }
    }
}

/// Reads a document.
///
/// # Errors
/// What is wrong with it.
pub fn read<'a>(text: &'a str, prices: &Prices<'_>) -> Result<Document<'a>> {
    Reader { text, at: 0, next: Token::End, nesting: 0, spreads: 0, prices }.document()
}
