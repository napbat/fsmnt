//! The grammar of the metadata text: sections, strings, numbers, lists and
//! comments.

use alloc::borrow::Cow;
use alloc::vec::Vec;

use fsmnt_parser_core::memory::{OutOfMemory, try_lossy_string, try_push};

use crate::error::{LvmError, Result, TextError, TextFault};

/// The metadata has four levels. LVM itself refuses very deep sections too.
const MAX_DEPTH: usize = 16;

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
pub(crate) fn parse(bytes: &[u8]) -> Result<Section<'_>> {
    let end = bytes.iter().position(|&byte| byte == 0);
    let mut parser = Parser {
        rest: &bytes[..end.unwrap_or(bytes.len())],
        line: 1,
        values: 0,
    };
    parser.root()
}

struct Parser<'a> {
    rest: &'a [u8],
    line: u32,
    values: usize,
}

impl<'a> Parser<'a> {
    fn fail<T>(&self, fault: TextFault) -> Result<T> {
        Err(LvmError::Text(TextError {
            line: self.line,
            fault,
        }))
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

    fn count(&mut self) -> Result<()> {
        self.values += 1;
        if self.values > MAX_VALUES {
            return self.fail(TextFault::Values);
        }
        Ok(())
    }

    /// Parses the names up to the end of the text.
    fn root(&mut self) -> Result<Section<'a>> {
        // The sections around the current one, each with the name of the section
        // in it.
        let mut outer: Vec<(Section<'a>, Cow<'a, str>)> = Vec::new();
        let mut section = Section::default();
        loop {
            match self.peek() {
                None if outer.is_empty() => return Ok(section),
                None => return self.fail(TextFault::Syntax),
                Some(b'}') => {
                    let Some((parent, name)) = outer.pop() else {
                        return self.fail(TextFault::Syntax);
                    };
                    self.rest = &self.rest[1..];
                    let inner = Node::Section(core::mem::replace(&mut section, parent));
                    try_push(&mut section.entries, (name, inner))?;
                    continue;
                }
                Some(_) => {}
            }
            self.count()?;
            let name = self.name()?;
            if self.take(b'{') {
                if outer.len() >= MAX_DEPTH {
                    return self.fail(TextFault::Depth);
                }
                try_push(&mut outer, (core::mem::take(&mut section), name))?;
            } else if self.take(b'=') {
                let value = Node::Value(self.value()?);
                try_push(&mut section.entries, (name, value))?;
            } else {
                return self.fail(TextFault::Syntax);
            }
        }
    }

    fn name(&mut self) -> Result<Cow<'a, str>> {
        let name = match self.peek() {
            Some(quote @ (b'"' | b'\'')) => self.string(quote)?,
            _ => self.word()?,
        };
        if name.is_empty() {
            return self.fail(TextFault::Syntax);
        }
        Ok(name)
    }

    /// Takes the bytes up to a space or a sign.
    fn word(&mut self) -> Result<Cow<'a, str>> {
        let ends = |byte: &u8| {
            byte.is_ascii_whitespace()
                || matches!(byte, 0x0b | b'#' | b'=' | b'{' | b'}' | b'[' | b']' | b',')
        };
        let end = self.rest.iter().position(ends).unwrap_or(self.rest.len());
        Ok(lossy(self.split(end))?)
    }

    fn string(&mut self, quote: u8) -> Result<Cow<'a, str>> {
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
            return Ok(lossy(content)?);
        }
        let mut plain = Vec::new();
        plain
            .try_reserve_exact(content.len())
            .map_err(OutOfMemory::from)?;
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
        Ok(Cow::Owned(try_lossy_string(&plain)?))
    }

    fn value(&mut self) -> Result<Value<'a>> {
        if !self.take(b'[') {
            return self.single();
        }
        let mut values = Vec::new();
        while !self.take(b']') {
            let value = self.single()?;
            try_push(&mut values, value)?;
            self.take(b',');
        }
        Ok(Value::List(values))
    }

    fn single(&mut self) -> Result<Value<'a>> {
        self.count()?;
        match self.peek() {
            Some(quote @ (b'"' | b'\'')) => Ok(Value::Text(self.string(quote)?)),
            Some(b'0'..=b'9' | b'+' | b'-' | b'.') => self.number(),
            _ => {
                let word = self.word()?;
                if word.is_empty() {
                    return self.fail(TextFault::Syntax);
                }
                Ok(Value::Text(word))
            }
        }
    }

    fn number(&mut self) -> Result<Value<'a>> {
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

/// Returns the text of bytes that are usually UTF-8.
fn lossy(bytes: &[u8]) -> Result<Cow<'_, str>, OutOfMemory> {
    match core::str::from_utf8(bytes) {
        Ok(text) => Ok(Cow::Borrowed(text)),
        Err(_) => try_lossy_string(bytes).map(Cow::Owned),
    }
}
