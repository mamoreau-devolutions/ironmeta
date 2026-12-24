//! The .NET binary format for XML (\[MC-NBFX\]), with the strings of SOAP (\[MC-NBFS\]) and those of a session
//! (\[MC-NBFSE\]).

use std::collections::HashMap;

use ironldap_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor};

use crate::dictionary;
use crate::framing::{read_size, write_size};
use crate::xml::{Attribute, DateTime, Decimal, Element, Node, Text, XML_NAMESPACE, XmlStr};

const CONTEXT: &str = "binary XML";

/// The deepest document that is written, and the default when reading.
pub const MAX_DEPTH: usize = 64;
/// The most namespaces in scope at one element.
const MAX_NAMESPACES: usize = 256;

/// What a document that comes from the network may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Elements inside each other.
    pub depth: usize,
    /// Elements, attributes, declarations and values together. An array counts each of its elements.
    pub nodes: usize,
    /// The bytes of the values that are references to a string, which take two bytes each in the document.
    pub referenced_text: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            depth: MAX_DEPTH,
            nodes: 1 << 20,
            referenced_text: 16 << 20,
        }
    }
}

/// The strings that the other side sent during a session: its messages refer to those of the messages before.
#[derive(Debug)]
pub struct ReceivedStrings {
    strings: Vec<XmlStr>,
    free: usize,
}

impl ReceivedStrings {
    /// `max_size` bounds the memory that the strings take, for the whole session.
    pub fn new(max_size: usize) -> Self {
        Self {
            strings: Vec::new(),
            free: max_size,
        }
    }

    /// Reads the string table at the start of a message, and gives the document after it.
    fn read<'a>(&mut self, bytes: &'a [u8]) -> DecodeResult<ReadCursor<'a>> {
        /// What a string takes beside its bytes.
        const OVERHEAD: usize = 32;

        let mut document = ReadCursor::new(bytes);
        let size = read_int(&mut document)?;
        let mut table = document.split(size)?;
        while !table.is_empty() {
            let string = read_string(&mut table)?;
            self.free = self
                .free
                .checked_sub(string.len() + OVERHEAD)
                .ok_or_else(|| invalid("string table", "the session has too many strings"))?;
            self.strings.push(string);
        }
        Ok(document)
    }

    fn get(&self, id: u32) -> Option<XmlStr> {
        self.strings.get(usize::try_from(id / 2).ok()?).cloned()
    }
}

impl Default for ReceivedStrings {
    /// Up to 1 MiB of strings.
    fn default() -> Self {
        Self::new(1 << 20)
    }
}

/// The strings that this side sent during a session.
#[derive(Debug)]
pub struct SentStrings {
    ids: HashMap<String, u32>,
    free: usize,
}

impl SentStrings {
    /// `max_size` is the most bytes that the string tables of the session take together. Names that do not fit are
    /// written in full.
    pub fn new(max_size: usize) -> Self {
        Self {
            ids: HashMap::new(),
            free: max_size,
        }
    }
}

impl Default for SentStrings {
    /// Up to 2048 bytes, which is what a .NET reader accepts by default.
    fn default() -> Self {
        Self::new(2048)
    }
}

/// Reads a message of a session: a string table and a document.
pub fn decode_message(bytes: &[u8], strings: &mut ReceivedStrings, limits: &Limits) -> DecodeResult<Element> {
    strings
        .read(bytes)
        .and_then(|document| Reader::new(document, Some(strings), limits).document())
        .map_err(DecodeError::into_truncated)
}

/// Reads a document that has no string table, and refers only to the strings of \[MC-NBFS\].
pub fn decode_document(bytes: &[u8], limits: &Limits) -> DecodeResult<Element> {
    Reader::new(ReadCursor::new(bytes), None, limits)
        .document()
        .map_err(DecodeError::into_truncated)
}

/// Writes a message of a session. The names and namespaces that are new go to its string table.
///
/// The messages must be sent in the order they were encoded. After an error, `strings` is as before.
pub fn encode_message(element: &Element, strings: &mut SentStrings) -> EncodeResult<Vec<u8>> {
    let (known, free) = (strings.ids.len(), strings.free);
    let mut writer = Writer {
        out: Vec::new(),
        table: Vec::new(),
        strings: Some(&mut *strings),
    };
    let result = writer.element(element, &mut Vec::new(), 0);
    let Writer { out, table, .. } = writer;
    let mut message = Vec::with_capacity(out.len() + table.len() + 5);
    match result.and_then(|()| write_size(&mut message, "string table", table.len())) {
        Ok(()) => {
            message.extend(table);
            message.extend(out);
            Ok(message)
        }
        Err(error) => {
            strings
                .ids
                .retain(|_, id| usize::try_from(*id / 2).is_ok_and(|index| index < known));
            strings.free = free;
            Err(error)
        }
    }
}

/// Writes a document without a string table.
pub fn encode_document(element: &Element) -> EncodeResult<Vec<u8>> {
    let mut writer = Writer {
        out: Vec::new(),
        table: Vec::new(),
        strings: None,
    };
    writer.element(element, &mut Vec::new(), 0)?;
    Ok(writer.out)
}

fn invalid(field: &'static str, reason: impl Into<String>) -> DecodeError {
    DecodeError::invalid_field(CONTEXT, field, reason)
}

fn read_int(cursor: &mut ReadCursor<'_>) -> DecodeResult<usize> {
    let (value, len) = read_size(cursor.remaining())?
        .ok_or_else(|| DecodeError::not_enough_bytes(CONTEXT, cursor.len(), cursor.len() + 1))?;
    cursor.advance(len)?;
    Ok(value)
}

fn read_string(cursor: &mut ReadCursor<'_>) -> DecodeResult<XmlStr> {
    let len = read_int(cursor)?;
    utf8(cursor.read_slice(len)?)
}

fn utf8(bytes: &[u8]) -> DecodeResult<XmlStr> {
    str::from_utf8(bytes)
        .map(XmlStr::from)
        .map_err(|_| invalid("string", "it is not UTF-8"))
}

/// The prefix that a record type implies: `a` for the first type of its range.
fn letter(kind: u8, first: u8) -> XmlStr {
    const LETTERS: &str = "abcdefghijklmnopqrstuvwxyz";
    let index = usize::from(kind.saturating_sub(first));
    XmlStr::from_static(LETTERS.get(index..=index).unwrap_or_default())
}

struct Reader<'a, 's> {
    cursor: ReadCursor<'a>,
    strings: Option<&'s ReceivedStrings>,
    max_depth: usize,
    nodes: usize,
    referenced_text: usize,
    /// The namespaces in scope, the nearest last.
    scope: Vec<(XmlStr, XmlStr)>,
}

/// An element that is open, and how many namespaces were in scope before it.
struct Open {
    element: Element,
    outer: usize,
}

impl<'a, 's> Reader<'a, 's> {
    fn new(cursor: ReadCursor<'a>, strings: Option<&'s ReceivedStrings>, limits: &Limits) -> Self {
        Self {
            cursor,
            strings,
            max_depth: limits.depth,
            nodes: limits.nodes,
            referenced_text: limits.referenced_text,
            scope: Vec::new(),
        }
    }

    /// Reads the whole document. The open elements are on a stack of ours, so that depth costs no call stack.
    fn document(mut self) -> DecodeResult<Element> {
        let mut open: Vec<Open> = Vec::new();
        loop {
            let kind = self.cursor.read_u8()?;
            let mut end = false;
            match kind {
                0x01 if !open.is_empty() => end = true,
                0x02 => {
                    read_string(&mut self.cursor)?;
                }
                0x03 => {
                    let Some(parent) = open.last_mut() else {
                        return Err(invalid("array", "it is not inside an element"));
                    };
                    self.array(&mut parent.element.children)?;
                }
                0x40..=0x77 => {
                    if open.len() >= self.max_depth {
                        return Err(invalid("element", "the document is too deep"));
                    }
                    let outer = self.scope.len();
                    let element = self.element(kind)?;
                    open.push(Open { element, outer });
                }
                0x80..=0xBD => {
                    let Some(parent) = open.last_mut() else {
                        return Err(invalid("text", "it is not inside an element"));
                    };
                    let text = self.text(kind & 0xFE)?;
                    parent.element.children.push(Node::Text(text));
                    end = kind & 1 == 1;
                }
                _ => return Err(unexpected(kind)),
            }
            if !end {
                continue;
            }
            let Some(Open { element, outer }) = open.pop() else {
                return Err(unexpected(kind));
            };
            self.scope.truncate(outer);
            match open.last_mut() {
                Some(parent) => parent.element.children.push(Node::Element(element)),
                None if self.cursor.is_empty() => return Ok(element),
                None => return Err(invalid("document", "there is data after it")),
            }
        }
    }

    fn spend(&mut self, nodes: usize) -> DecodeResult<()> {
        self.nodes = self
            .nodes
            .checked_sub(nodes)
            .ok_or_else(|| invalid("document", "it has too many nodes"))?;
        Ok(())
    }

    fn reference(&mut self) -> DecodeResult<XmlStr> {
        let id = u32::try_from(read_int(&mut self.cursor)?).unwrap_or(u32::MAX);
        if id % 2 == 0 {
            dictionary::string(id).map(XmlStr::from_static)
        } else {
            self.strings.and_then(|strings| strings.get(id))
        }
        .ok_or_else(|| invalid("string", format!("no string has the identifier {id}")))
    }

    fn name(&mut self, reference: bool) -> DecodeResult<XmlStr> {
        let name = if reference {
            self.reference()?
        } else {
            read_string(&mut self.cursor)?
        };
        if !is_name(&name) {
            return Err(invalid("name", "it is not a name of XML"));
        }
        Ok(name)
    }

    /// Reads an element record with its attributes, and puts its namespaces in scope.
    fn element(&mut self, kind: u8) -> DecodeResult<Element> {
        self.spend(1)?;
        let prefix = match kind {
            0x40 | 0x42 => XmlStr::default(),
            0x41 | 0x43 => self.name(false)?,
            0x44..=0x5D => letter(kind, 0x44),
            _ => letter(kind, 0x5E),
        };
        let name = self.name(matches!(kind, 0x42..=0x5D))?;
        let mut element = Element::new(prefix, XmlStr::default(), name);
        while let Some(kind @ 0x04..=0x3F) = self.cursor.remaining().first().copied() {
            self.cursor.advance(1)?;
            self.spend(1)?;
            if matches!(kind, 0x08..=0x0B) {
                let prefix = if kind & 1 == 1 {
                    self.name(false)?
                } else {
                    XmlStr::default()
                };
                let uri = if kind >= 0x0A {
                    self.reference()?
                } else {
                    read_string(&mut self.cursor)?
                };
                if uri.is_empty() && !prefix.is_empty() {
                    return Err(invalid("namespace", "a prefix has an empty one"));
                }
                if element.declarations.iter().any(|(other, _)| *other == prefix) {
                    return Err(invalid("namespace", "a prefix is declared twice"));
                }
                if self.scope.len() >= MAX_NAMESPACES {
                    return Err(invalid("namespace", "too many are in scope"));
                }
                self.scope.push((prefix.clone(), uri.clone()));
                element.declarations.push((prefix, uri));
                continue;
            }
            let prefix = match kind {
                0x04 | 0x06 => XmlStr::default(),
                0x05 | 0x07 => self.name(false)?,
                0x0C..=0x25 => letter(kind, 0x0C),
                _ => letter(kind, 0x26),
            };
            let name = self.name(matches!(kind, 0x06 | 0x07 | 0x0C..=0x25))?;
            let kind = self.cursor.read_u8()?;
            if !(0x80..=0xBC).contains(&kind) || kind & 1 == 1 {
                return Err(unexpected(kind));
            }
            let value = self.text(kind)?;
            element.attributes.push(Attribute {
                prefix,
                namespace: XmlStr::default(),
                name,
                value,
            });
        }
        element.namespace = self.namespace(&element.prefix)?;
        for attribute in &mut element.attributes {
            if !attribute.prefix.is_empty() {
                attribute.namespace = self.namespace(&attribute.prefix)?;
            }
        }
        Ok(element)
    }

    fn namespace(&self, prefix: &XmlStr) -> DecodeResult<XmlStr> {
        lookup(&self.scope, prefix).ok_or_else(|| invalid("prefix", "it has no namespace"))
    }

    /// Reads an array: an element, then the values that each repeat it.
    fn array(&mut self, children: &mut Vec<Node>) -> DecodeResult<()> {
        let kind = self.cursor.read_u8()?;
        if !(0x40..=0x77).contains(&kind) {
            return Err(unexpected(kind));
        }
        let outer = self.scope.len();
        let element = self.element(kind)?;
        self.scope.truncate(outer);
        if self.cursor.read_u8()? != 0x01 {
            return Err(invalid("array", "its element does not end"));
        }
        let kind = self.cursor.read_u8()?;
        if !matches!(
            kind,
            0xB5 | 0x8B | 0x8D | 0x8F | 0x91 | 0x93 | 0x95 | 0x97 | 0xAF | 0xB1
        ) {
            return Err(unexpected(kind));
        }
        let count = read_int(&mut self.cursor)?;
        if count == 0 {
            return Err(invalid("array", "it is empty"));
        }
        let size = 1 + element.attributes.len() + element.declarations.len();
        for _ in 0..count {
            self.spend(size)?;
            let mut item = element.clone();
            item.children.push(Node::Text(self.text(kind & 0xFE)?));
            children.push(Node::Element(item));
        }
        Ok(())
    }

    /// Reads the value of a text record, whose type is given without the bit that ends the element.
    fn text(&mut self, kind: u8) -> DecodeResult<Text> {
        if kind != 0xA4 {
            return self.value(kind);
        }
        self.spend(1)?;
        let mut values = Vec::new();
        loop {
            match self.cursor.read_u8()? {
                0xA6 => return Ok(Text::List(values)),
                kind @ 0x80..=0xBC if kind & 1 == 0 && kind != 0xA4 => values.push(self.value(kind)?),
                kind => return Err(unexpected(kind)),
            }
        }
    }

    fn value(&mut self, kind: u8) -> DecodeResult<Text> {
        self.spend(1)?;
        let cursor = &mut self.cursor;
        Ok(match kind {
            0x80 => Text::Int(0),
            0x82 => Text::Int(1),
            0x84 => Text::Bool(false),
            0x86 => Text::Bool(true),
            0x88 => Text::Int(i8::from_le_bytes(cursor.read_array()?).into()),
            0x8A => Text::Int(i16::from_le_bytes(cursor.read_array()?).into()),
            0x8C => Text::Int(i32::from_le_bytes(cursor.read_array()?).into()),
            0x8E => Text::Int(i64::from_le_bytes(cursor.read_array()?)),
            0x90 => Text::Float(f32::from_le_bytes(cursor.read_array()?)),
            0x92 => Text::Double(f64::from_le_bytes(cursor.read_array()?)),
            0x94 => Text::Decimal(
                Decimal::from_wire(cursor.read_array()?).ok_or_else(|| invalid("decimal", "it is out of range"))?,
            ),
            0x96 => Text::DateTime(
                DateTime::from_wire(u64::from_le_bytes(cursor.read_array()?))
                    .ok_or_else(|| invalid("date", "it is out of range"))?,
            ),
            0x98 | 0x9A | 0x9C => {
                let bytes = self.sized(kind - 0x98)?;
                Text::String(utf8(bytes)?)
            }
            0x9E | 0xA0 | 0xA2 => Text::Bytes(self.sized(kind - 0x9E)?.to_vec()),
            0xA8 => Text::String(XmlStr::default()),
            0xAA => {
                let string = self.reference()?;
                self.referenced_text = self
                    .referenced_text
                    .checked_sub(string.len())
                    .ok_or_else(|| invalid("text", "its references expand to too much"))?;
                Text::String(string)
            }
            0xAC => Text::UniqueId(cursor.read_array()?),
            0xAE => Text::TimeSpan(i64::from_le_bytes(cursor.read_array()?)),
            0xB0 => Text::Uuid(cursor.read_array()?),
            0xB2 => Text::UInt64(u64::from_le_bytes(cursor.read_array()?)),
            0xB4 => match cursor.read_u8()? {
                0 => Text::Bool(false),
                1 => Text::Bool(true),
                _ => return Err(invalid("boolean", "it is neither 0 nor 1")),
            },
            0xB6 | 0xB8 | 0xBA => {
                let (units, rest) = self.sized(kind - 0xB6)?.as_chunks::<2>();
                if !rest.is_empty() {
                    return Err(invalid("text", "it has half a UTF-16 unit"));
                }
                char::decode_utf16(units.iter().map(|unit| u16::from_le_bytes(*unit)))
                    .collect::<Result<String, _>>()
                    .map_err(|_| invalid("text", "it is not UTF-16"))?
                    .into()
            }
            0xBC => {
                let prefix = cursor.read_u8()?;
                if prefix > 25 {
                    return Err(invalid("qualified name", "its prefix is not a letter"));
                }
                Text::QName {
                    prefix: char::from(b'a' + prefix),
                    name: self.reference()?,
                }
            }
            _ => return Err(unexpected(kind)),
        })
    }

    /// Reads bytes after their length of one, two or four bytes, for the first, second and third type of a kind.
    fn sized(&mut self, form: u8) -> DecodeResult<&'a [u8]> {
        let len = match form {
            0 => usize::from(self.cursor.read_u8()?),
            2 => usize::from(u16::from_le_bytes(self.cursor.read_array()?)),
            _ => usize::try_from(i32::from_le_bytes(self.cursor.read_array()?))
                .map_err(|_| invalid("text", "its length is negative"))?,
        };
        self.cursor.read_slice(len)
    }
}

fn unexpected(kind: u8) -> DecodeError {
    invalid("record", format!("the type 0x{kind:02X} is not expected"))
}

/// Whether `value` can be a name or a prefix: what would change the structure of the document is refused.
fn is_name(value: &str) -> bool {
    !value.is_empty()
        && value != "xmlns"
        && !value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '&' | '"' | '\'' | '/' | '=' | ':'))
}

fn lookup(scope: &[(XmlStr, XmlStr)], prefix: &XmlStr) -> Option<XmlStr> {
    match scope.iter().rev().find(|(other, _)| other == prefix) {
        Some((_, uri)) => Some(uri.clone()),
        None if prefix.is_empty() => Some(XmlStr::default()),
        None if *prefix == "xml" => Some(XML_NAMESPACE),
        None => None,
    }
}

struct Writer<'s> {
    out: Vec<u8>,
    /// The strings that are new in this message.
    table: Vec<u8>,
    strings: Option<&'s mut SentStrings>,
}

fn refused(field: &'static str, reason: impl Into<String>) -> EncodeError {
    EncodeError::invalid_field(CONTEXT, field, reason)
}

impl Writer<'_> {
    fn element(&mut self, element: &Element, scope: &mut Vec<(XmlStr, XmlStr)>, depth: usize) -> EncodeResult<()> {
        if depth >= MAX_DEPTH {
            return Err(refused("element", "the document is too deep"));
        }
        self.named(&element.prefix, &element.name, 0x40, 0x5E, 0x44)?;
        let outer = scope.len();
        for (prefix, uri) in &element.declarations {
            if scope.iter().skip(outer).any(|(other, _)| other == prefix) {
                return Err(refused("namespace", "a prefix is declared twice"));
            }
            scope.push((prefix.clone(), uri.clone()));
        }
        if element
            .attributes
            .iter()
            .any(|attribute| attribute.prefix.is_empty() && !attribute.namespace.is_empty())
        {
            return Err(refused("attribute", "its namespace has no prefix"));
        }
        // The default namespace is not that of the attributes without a prefix.
        let attributes = element
            .attributes
            .iter()
            .filter(|attribute| !attribute.prefix.is_empty())
            .map(|attribute| (&attribute.prefix, &attribute.namespace));
        for (prefix, namespace) in core::iter::once((&element.prefix, &element.namespace)).chain(attributes) {
            if lookup(scope, prefix).as_ref() != Some(namespace) {
                if scope.iter().skip(outer).any(|(other, _)| other == prefix) {
                    return Err(refused("prefix", "it has two namespaces"));
                }
                scope.push((prefix.clone(), namespace.clone()));
            }
        }
        for attribute in &element.attributes {
            self.named(&attribute.prefix, &attribute.name, 0x04, 0x26, 0x0C)?;
            self.text(&attribute.value, false)?;
        }
        for (prefix, uri) in scope.iter().skip(outer) {
            let id = self.id(uri, true)?;
            if !prefix.is_empty() && (uri.is_empty() || !is_name(prefix)) {
                return Err(refused("namespace", "it is empty, or its prefix is not a name"));
            }
            self.out.push(match (id, prefix.is_empty()) {
                (None, true) => 0x08,
                (None, false) => 0x09,
                (Some(_), true) => 0x0A,
                (Some(_), false) => 0x0B,
            });
            if !prefix.is_empty() {
                self.string(prefix)?;
            }
            self.string_or_reference(uri, id)?;
        }
        let last = element.children.len().checked_sub(1);
        let mut ended = false;
        for (index, node) in element.children.iter().enumerate() {
            match node {
                Node::Element(child) => self.element(child, scope, depth + 1)?,
                // The last value ends the element, except a list, which has no such type.
                Node::Text(text) => {
                    ended = Some(index) == last && !matches!(text, Text::List(_));
                    self.text(text, ended)?;
                }
            }
        }
        if !ended {
            self.out.push(0x01);
        }
        scope.truncate(outer);
        Ok(())
    }

    /// Writes the type and the name of an element or attribute: `first` starts its types without a letter, and
    /// `letter` and `letter_reference` those with one.
    fn named(
        &mut self,
        prefix: &XmlStr,
        name: &XmlStr,
        first: u8,
        letter: u8,
        letter_reference: u8,
    ) -> EncodeResult<()> {
        if !is_name(name) {
            return Err(refused("name", "it is not a name of XML"));
        }
        let id = self.id(name, true)?;
        let form = if id.is_some() { 2 } else { 0 };
        match prefix.as_bytes() {
            [] => self.out.push(first + form),
            [c @ b'a'..=b'z'] => {
                let base = if id.is_some() { letter_reference } else { letter };
                self.out.push(base + (c - b'a'));
            }
            _ if !is_name(prefix) => return Err(refused("prefix", "it is not a name of XML")),
            _ => {
                self.out.push(first + form + 1);
                self.string(prefix)?;
            }
        }
        self.string_or_reference(name, id)
    }

    /// The identifier of a string that the reader knows. With `add`, a string that it does not know goes to the table
    /// when there is room.
    fn id(&mut self, value: &str, add: bool) -> EncodeResult<Option<u32>> {
        if let Some(id) = dictionary::id(value) {
            return Ok(Some(id));
        }
        let Some(strings) = self.strings.as_deref_mut() else {
            return Ok(None);
        };
        if let Some(id) = strings.ids.get(value) {
            return Ok(Some(*id));
        }
        // Five bytes hold the longest length.
        let Some(free) = strings
            .free
            .checked_sub(value.len() + 5)
            .filter(|_| add && !value.is_empty())
        else {
            return Ok(None);
        };
        let Some(id) = u32::try_from(strings.ids.len())
            .ok()
            .and_then(|count| count.checked_mul(2)?.checked_add(1))
        else {
            return Ok(None);
        };
        write_size(&mut self.table, "string", value.len())?;
        self.table.extend_from_slice(value.as_bytes());
        strings.free = free;
        strings.ids.insert(value.to_owned(), id);
        Ok(Some(id))
    }

    fn string(&mut self, value: &str) -> EncodeResult<()> {
        write_size(&mut self.out, "string", value.len())?;
        self.out.extend_from_slice(value.as_bytes());
        Ok(())
    }

    fn string_or_reference(&mut self, value: &str, id: Option<u32>) -> EncodeResult<()> {
        match id {
            Some(id) => write_size(&mut self.out, "string", usize::try_from(id).unwrap_or(usize::MAX)),
            None => self.string(value),
        }
    }

    /// Writes a value, in the shortest form that keeps it. `end` ends the element too.
    fn text(&mut self, text: &Text, end: bool) -> EncodeResult<()> {
        let end = u8::from(end);
        let mut fixed = |kind: u8, bytes: &[u8]| {
            self.out.push(kind + end);
            self.out.extend_from_slice(bytes);
        };
        match text {
            Text::Int(0) => fixed(0x80, &[]),
            Text::Int(1) => fixed(0x82, &[]),
            Text::Int(value) => {
                if let Ok(value) = i8::try_from(*value) {
                    fixed(0x88, &value.to_le_bytes());
                } else if let Ok(value) = i16::try_from(*value) {
                    fixed(0x8A, &value.to_le_bytes());
                } else if let Ok(value) = i32::try_from(*value) {
                    fixed(0x8C, &value.to_le_bytes());
                } else {
                    fixed(0x8E, &value.to_le_bytes());
                }
            }
            Text::Bool(false) => fixed(0x84, &[]),
            Text::Bool(true) => fixed(0x86, &[]),
            Text::Float(value) => fixed(0x90, &value.to_le_bytes()),
            Text::Double(value) => fixed(0x92, &value.to_le_bytes()),
            Text::Decimal(value) => fixed(0x94, &value.to_wire()),
            Text::DateTime(value) => fixed(0x96, &value.to_wire().to_le_bytes()),
            Text::UniqueId(value) => fixed(0xAC, value),
            Text::TimeSpan(value) => fixed(0xAE, &value.to_le_bytes()),
            Text::Uuid(value) => fixed(0xB0, value),
            Text::UInt64(value) => fixed(0xB2, &value.to_le_bytes()),
            Text::String(value) if value.is_empty() => fixed(0xA8, &[]),
            Text::String(value) => match self.id(value, false)? {
                Some(id) => {
                    self.out.push(0xAA + end);
                    self.string_or_reference(value, Some(id))?;
                }
                None => self.sized(0x98 + end, value.as_bytes())?,
            },
            Text::Bytes(value) => self.sized(0x9E + end, value)?,
            Text::QName { prefix, name } => {
                let prefix = u8::try_from(*prefix)
                    .ok()
                    .filter(u8::is_ascii_lowercase)
                    .ok_or_else(|| refused("qualified name", "its prefix is not a lowercase letter"))?;
                // The format has only a reference here: a name that does not fit in the table is written as text.
                match self.id(name, true)? {
                    Some(id) => {
                        self.out.extend([0xBC + end, prefix - b'a']);
                        self.string_or_reference(name, Some(id))?;
                    }
                    None => self.sized(0x98 + end, text.to_text().as_bytes())?,
                }
            }
            Text::List(values) => {
                self.out.push(0xA4);
                for value in values {
                    if matches!(value, Text::List(_)) {
                        return Err(refused("list", "it holds another list"));
                    }
                    self.text(value, false)?;
                }
                self.out.push(0xA6);
            }
        }
        Ok(())
    }

    /// Writes bytes with a length of one, two or four bytes, and the type of that form.
    fn sized(&mut self, kind: u8, bytes: &[u8]) -> EncodeResult<()> {
        if let Ok(len) = u8::try_from(bytes.len()) {
            self.out.extend([kind, len]);
        } else if let Ok(len) = u16::try_from(bytes.len()) {
            self.out.push(kind + 2);
            self.out.extend(len.to_le_bytes());
        } else {
            let len = i32::try_from(bytes.len()).map_err(|_| refused("text", "it is larger than 2 GiB"))?;
            self.out.push(kind + 4);
            self.out.extend(len.to_le_bytes());
        }
        self.out.extend_from_slice(bytes);
        Ok(())
    }
}
