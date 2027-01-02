//! The grammar of the metadata text: sections, strings, numbers, lists and
//! comments.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::{TextError, TextFault};

/// The metadata has four levels. LVM itself refuses very deep sections too.
const MAX_DEPTH: u32 = 16;

/// The limit of names and values. It bounds the memory of the tree. A group with
/// 10 000 volumes has about 250 000.
const MAX_VALUES: usize = 1 << 20;

/// The value of a field.
#[derive(Debug, PartialEq)]
pub(crate) enum Value<'a> {
    Number(i64),
    Text(Cow<'a, str>),
    /// A number with a point. No field that the crate reads has one.
    Fraction,
    List(Vec<Value<'a>>),
}

/// What a name stands for.
#[derive(Debug, PartialEq)]
pub(crate) enum Node<'a> {
    Value(Value<'a>),
    Section(Section<'a>),
}

/// The names of a section in their order.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Section<'a> {
    pub(crate) entries: Vec<(Cow<'a, str>, Node<'a>)>,
}

impl<'a> Section<'a> {
    fn get(&self, name: &str) -> Option<&Node<'a>> {
        // The last one wins, as in LVM.
        let mut entries = self.entries.iter().rev();
        entries.find_map(|(key, node)| (key == name).then_some(node))
    }

    pub(crate) fn value(&self, name: &str) -> Option<&Value<'a>> {
        match self.get(name)? {
            Node::Value(value) => Some(value),
            Node::Section(_) => None,
        }
    }

    pub(crate) fn text(&self, name: &str) -> Option<&str> {
        match self.value(name)? {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    /// Returns a number that is not negative.
    pub(crate) fn number(&self, name: &str) -> Option<u64> {
        match self.value(name)? {
            Value::Number(number) => u64::try_from(*number).ok(),
            _ => None,
        }
    }

    /// Returns the values of a list. One value is a list of one.
    pub(crate) fn list(&self, name: &str) -> Option<&[Value<'a>]> {
        match self.value(name)? {
            Value::List(values) => Some(values),
            value => Some(core::slice::from_ref(value)),
        }
    }

    pub(crate) fn section(&self, name: &str) -> Option<&Section<'a>> {
        match self.get(name)? {
            Node::Section(section) => Some(section),
            Node::Value(_) => None,
        }
    }

    /// Returns the sections in this one, with their names.
    pub(crate) fn sections(&self) -> impl Iterator<Item = (&str, &Section<'a>)> {
        self.entries.iter().filter_map(|(name, node)| match node {
            Node::Section(section) => Some((name.as_ref(), section)),
            Node::Value(_) => None,
        })
    }
}

/// Parses a text. It ends at the first zero byte or at the end of `bytes`.
pub(crate) fn parse(bytes: &[u8]) -> Result<Section<'_>, TextError> {
    let end = bytes.iter().position(|&byte| byte == 0);
    let mut parser = Parser {
        rest: &bytes[..end.unwrap_or(bytes.len())],
        line: 1,
        values: 0,
    };
    parser.section(0)
}

struct Parser<'a> {
    rest: &'a [u8],
    line: u32,
    values: usize,
}

impl<'a> Parser<'a> {
    fn fail<T>(&self, fault: TextFault) -> Result<T, TextError> {
        Err(TextError {
            line: self.line,
            fault,
        })
    }

    /// Goes to the next byte that is not a space or in a comment.
    fn peek(&mut self) -> Option<u8> {
        loop {
            let (&first, rest) = self.rest.split_first()?;
            match first {
                b'#' => {
                    let end = self.rest.iter().position(|&byte| byte == b'\n');
                    self.rest = &self.rest[end.unwrap_or(self.rest.len())..];
                }
                b'\n' => {
                    self.line = self.line.saturating_add(1);
                    self.rest = rest;
                }
                // The C function `isspace` also has the vertical tab.
                b' ' | b'\t' | b'\r' | 0x0b | 0x0c => self.rest = rest,
                _ => return Some(first),
            }
        }
    }

    /// Takes the next byte if it is `sign`.
    fn take(&mut self, sign: u8) -> bool {
        let found = self.peek() == Some(sign);
        if found {
            self.rest = &self.rest[1..];
        }
        found
    }

    fn split(&mut self, length: usize) -> &'a [u8] {
        let (token, rest) = self.rest.split_at(length);
        self.rest = rest;
        token
    }

    fn count(&mut self) -> Result<(), TextError> {
        self.values += 1;
        if self.values > MAX_VALUES {
            return self.fail(TextFault::Values);
        }
        Ok(())
    }

    /// Parses the names up to the end of the section or of the text.
    fn section(&mut self, depth: u32) -> Result<Section<'a>, TextError> {
        let mut section = Section::default();
        loop {
            match self.peek() {
                None if depth == 0 => return Ok(section),
                None => return self.fail(TextFault::Syntax),
                Some(b'}') if depth > 0 => {
                    self.rest = &self.rest[1..];
                    return Ok(section);
                }
                Some(_) => {}
            }
            self.count()?;
            let name = self.name()?;
            let node = if self.take(b'{') {
                if depth >= MAX_DEPTH {
                    return self.fail(TextFault::Depth);
                }
                Node::Section(self.section(depth + 1)?)
            } else if self.take(b'=') {
                Node::Value(self.value()?)
            } else {
                return self.fail(TextFault::Syntax);
            };
            section.entries.push((name, node));
        }
    }

    fn name(&mut self) -> Result<Cow<'a, str>, TextError> {
        let name = match self.peek() {
            Some(quote @ (b'"' | b'\'')) => self.string(quote)?,
            _ => self.word(),
        };
        if name.is_empty() {
            return self.fail(TextFault::Syntax);
        }
        Ok(name)
    }

    /// Takes the bytes up to a space or a sign.
    fn word(&mut self) -> Cow<'a, str> {
        let ends = |byte: &u8| {
            byte.is_ascii_whitespace()
                || matches!(byte, 0x0b | b'#' | b'=' | b'{' | b'}' | b'[' | b']' | b',')
        };
        let end = self.rest.iter().position(ends).unwrap_or(self.rest.len());
        String::from_utf8_lossy(self.split(end))
    }

    fn string(&mut self, quote: u8) -> Result<Cow<'a, str>, TextError> {
        self.rest = &self.rest[1..];
        let mut end = 0;
        let mut escaped = false;
        loop {
            match self.rest.get(end) {
                None => return self.fail(TextFault::OpenString),
                Some(&byte) if byte == quote => break,
                Some(b'\\') if quote == b'"' && end + 1 < self.rest.len() => {
                    escaped = true;
                    end += 2;
                }
                Some(_) => end += 1,
            }
        }
        let content = self.split(end);
        self.rest = &self.rest[1..];
        for _ in content.split(|&byte| byte == b'\n').skip(1) {
            self.line = self.line.saturating_add(1);
        }
        if !escaped {
            return Ok(String::from_utf8_lossy(content));
        }
        let mut plain = Vec::with_capacity(content.len());
        let mut bytes = content.iter();
        while let Some(&byte) = bytes.next() {
            // Only these two have an escape. The others keep their backslash.
            match (byte, bytes.as_slice().first()) {
                (b'\\', Some(&next @ (b'"' | b'\\'))) => {
                    plain.push(next);
                    bytes.next();
                }
                _ => plain.push(byte),
            }
        }
        Ok(Cow::Owned(String::from_utf8_lossy(&plain).into_owned()))
    }

    fn value(&mut self) -> Result<Value<'a>, TextError> {
        if !self.take(b'[') {
            return self.single();
        }
        let mut values = Vec::new();
        while !self.take(b']') {
            values.push(self.single()?);
            self.take(b',');
        }
        Ok(Value::List(values))
    }

    fn single(&mut self) -> Result<Value<'a>, TextError> {
        self.count()?;
        match self.peek() {
            Some(quote @ (b'"' | b'\'')) => Ok(Value::Text(self.string(quote)?)),
            Some(b'0'..=b'9' | b'+' | b'-' | b'.') => self.number(),
            _ => {
                let word = self.word();
                if word.is_empty() {
                    return self.fail(TextFault::Syntax);
                }
                Ok(Value::Text(word))
            }
        }
    }

    fn number(&mut self) -> Result<Value<'a>, TextError> {
        let part = |byte: &u8| byte.is_ascii_digit() || *byte == b'.';
        let digits = self.rest[1..].iter().take_while(|byte| part(byte)).count();
        let token = self.split(1 + digits);
        if token.contains(&b'.') {
            return Ok(Value::Fraction);
        }
        let number = core::str::from_utf8(token)
            .ok()
            .and_then(|token| token.parse().ok());
        match number {
            Some(number) => Ok(Value::Number(number)),
            None => self.fail(TextFault::Number),
        }
    }
}
