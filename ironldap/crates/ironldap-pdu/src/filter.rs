//! Search filters: the `Filter` CHOICE of [RFC 4511] section 4.5.1.7, and its string representation
//! ([RFC 4515]).
//!
//! [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511#section-4.5.1.7
//! [RFC 4515]: https://www.rfc-editor.org/rfc/rfc4515

use core::fmt::{self, Write as _};
use core::str::FromStr;

use ironldap_core::{Decode, DecodeError, DecodeResult, Encode, EncodeError, EncodeResult, ReadCursor, Tag, WriteBuf};

use crate::common::{read_bytes, read_string};

/// The deepest nesting of `and`, `or` and `not` filters accepted, on the wire and in strings.
///
/// Bounds the recursion of the decoders against hostile input.
pub const MAX_FILTER_DEPTH: usize = 64;

const CTX: &str = "Filter";

/// `AttributeValueAssertion`: an attribute description and a value to compare it with.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct AttributeValueAssertion {
    pub attribute_desc: String,
    pub assertion_value: Vec<u8>,
}

impl AttributeValueAssertion {
    pub fn new(attribute_desc: impl Into<String>, assertion_value: impl Into<Vec<u8>>) -> Self {
        Self {
            attribute_desc: attribute_desc.into(),
            assertion_value: assertion_value.into(),
        }
    }

    /// Writes the two components, without an enclosing identifier.
    pub(crate) fn encode_components(&self, dst: &mut WriteBuf) {
        dst.write_octet_string(Tag::OCTET_STRING, self.attribute_desc.as_bytes());
        dst.write_octet_string(Tag::OCTET_STRING, &self.assertion_value);
    }

    pub(crate) fn decode_components(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Ok(Self {
            attribute_desc: read_string(src, Tag::OCTET_STRING)?,
            assertion_value: read_bytes(src, Tag::OCTET_STRING)?,
        })
    }
}

/// One component of a substring filter.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Substring {
    /// `initial [0]`: the value starts with these bytes (at most once, first).
    Initial(Vec<u8>),
    /// `any [1]`: these bytes appear, in order.
    Any(Vec<u8>),
    /// `final [2]`: the value ends with these bytes (at most once, last).
    Final(Vec<u8>),
}

impl Substring {
    const fn tag_number(&self) -> u32 {
        match self {
            Self::Initial(_) => 0,
            Self::Any(_) => 1,
            Self::Final(_) => 2,
        }
    }

    fn value(&self) -> &[u8] {
        match self {
            Self::Initial(v) | Self::Any(v) | Self::Final(v) => v,
        }
    }
}

/// `SubstringFilter`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct SubstringFilter {
    pub attr_type: String,
    pub substrings: Vec<Substring>,
}

/// `MatchingRuleAssertion`, the operand of an extensible match.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct MatchingRuleAssertion {
    /// `matchingRule [1]`: OID or name of the matching rule.
    pub matching_rule: Option<String>,
    /// `type [2]`: the attribute to match; all attributes supporting the rule when absent.
    pub attr_type: Option<String>,
    /// `matchValue [3]`.
    pub match_value: Vec<u8>,
    /// `dnAttributes [4]`: also match the attributes of the entry's DN.
    pub dn_attributes: bool,
}

/// `Filter`: the condition entries must meet to be returned by a search.
///
/// `And` and `Or` may be empty: those are the absolute true `(&)` and false `(|)` filters of [RFC 4526].
///
/// [RFC 4526]: https://www.rfc-editor.org/rfc/rfc4526
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Filter {
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Not(Box<Filter>),
    EqualityMatch(AttributeValueAssertion),
    Substrings(SubstringFilter),
    GreaterOrEqual(AttributeValueAssertion),
    LessOrEqual(AttributeValueAssertion),
    Present(String),
    ApproxMatch(AttributeValueAssertion),
    ExtensibleMatch(MatchingRuleAssertion),
}

impl Default for Filter {
    /// `(objectClass=*)`, the filter that matches every entry.
    fn default() -> Self {
        Self::present("objectClass")
    }
}

impl Filter {
    /// `(attr=value)`.
    pub fn eq(attr: impl Into<String>, value: impl Into<Vec<u8>>) -> Self {
        Self::EqualityMatch(AttributeValueAssertion::new(attr, value))
    }

    /// `(attr=*)`.
    pub fn present(attr: impl Into<String>) -> Self {
        Self::Present(attr.into())
    }

    /// `(&...)`.
    pub fn and(filters: impl IntoIterator<Item = Filter>) -> Self {
        Self::And(filters.into_iter().collect())
    }

    /// `(|...)`.
    pub fn or(filters: impl IntoIterator<Item = Filter>) -> Self {
        Self::Or(filters.into_iter().collect())
    }

    /// Parses the string representation of [RFC 4515], such as `(&(objectClass=user)(cn=adm*))`.
    ///
    /// The outer parentheses may be omitted around a single item (`cn=admin`).
    ///
    /// [RFC 4515]: https://www.rfc-editor.org/rfc/rfc4515
    pub fn parse(s: &str) -> Result<Self, FilterParseError> {
        Self::parse_text(s, false)
    }

    /// As [`Filter::parse`], for filters that users type: it also takes spaces between the components, a filter
    /// without its outer parentheses (`&(a=1)(b=2)`), and an item without its own behind `!` (`(!cn=admin)`).
    /// Anything else is an error, as ignoring a part would match other entries than asked.
    pub fn parse_lenient(s: &str) -> Result<Self, FilterParseError> {
        Self::parse_text(s, true)
    }

    fn parse_text(s: &str, lenient: bool) -> Result<Self, FilterParseError> {
        let bytes = s.trim().as_bytes();
        let mut parser = Parser {
            s: bytes,
            pos: 0,
            lenient,
        };
        let filter = if bytes.first() == Some(&b'(') {
            parser.filter(0)?
        } else if lenient && matches!(bytes.first(), Some(b'&' | b'|' | b'!')) {
            parser.component(0)?
        } else {
            parser.pos = bytes.len();
            parse_item(bytes, 0)?
        };
        if parser.pos != bytes.len() {
            return Err(FilterParseError::new(
                parser.pos,
                "trailing characters after the filter",
            ));
        }
        Ok(filter)
    }

    const fn tag(&self) -> Tag {
        match self {
            Self::And(_) => Tag::context(0, true),
            Self::Or(_) => Tag::context(1, true),
            Self::Not(_) => Tag::context(2, true),
            Self::EqualityMatch(_) => Tag::context(3, true),
            Self::Substrings(_) => Tag::context(4, true),
            Self::GreaterOrEqual(_) => Tag::context(5, true),
            Self::LessOrEqual(_) => Tag::context(6, true),
            Self::Present(_) => Tag::context(7, false),
            Self::ApproxMatch(_) => Tag::context(8, true),
            Self::ExtensibleMatch(_) => Tag::context(9, true),
        }
    }

    fn encode_depth(&self, dst: &mut WriteBuf, depth: usize) -> EncodeResult<()> {
        if depth > MAX_FILTER_DEPTH {
            return Err(EncodeError::invalid_field(CTX, "depth", "filter nested too deeply"));
        }
        let tag = self.tag();
        match self {
            Self::And(filters) | Self::Or(filters) => dst.write_constructed(tag, |dst| {
                filters.iter().try_for_each(|f| f.encode_depth(dst, depth + 1))
            }),
            Self::Not(filter) => dst.write_constructed(tag, |dst| filter.encode_depth(dst, depth + 1)),
            Self::EqualityMatch(ava) | Self::GreaterOrEqual(ava) | Self::LessOrEqual(ava) | Self::ApproxMatch(ava) => {
                dst.write_constructed(tag, |dst| {
                    ava.encode_components(dst);
                    Ok(())
                })
            }
            Self::Substrings(sub) => dst.write_constructed(tag, |dst| {
                dst.write_octet_string(Tag::OCTET_STRING, sub.attr_type.as_bytes());
                dst.write_constructed(Tag::SEQUENCE, |dst| {
                    for s in &sub.substrings {
                        dst.write_octet_string(Tag::context(s.tag_number(), false), s.value());
                    }
                    Ok(())
                })
            }),
            Self::Present(attr) => {
                dst.write_octet_string(tag, attr.as_bytes());
                Ok(())
            }
            Self::ExtensibleMatch(mra) => dst.write_constructed(tag, |dst| {
                if let Some(rule) = &mra.matching_rule {
                    dst.write_octet_string(Tag::context(1, false), rule.as_bytes());
                }
                if let Some(attr) = &mra.attr_type {
                    dst.write_octet_string(Tag::context(2, false), attr.as_bytes());
                }
                dst.write_octet_string(Tag::context(3, false), &mra.match_value);
                // DEFAULT FALSE: omitted when false.
                if mra.dn_attributes {
                    dst.write_boolean(Tag::context(4, false), true);
                }
                Ok(())
            }),
        }
    }

    fn decode_depth(src: &mut ReadCursor<'_>, depth: usize) -> DecodeResult<Self> {
        if depth > MAX_FILTER_DEPTH {
            return Err(DecodeError::invalid_field(CTX, "depth", "filter nested too deeply"));
        }
        let (tag, mut c) = src.read_tlv()?;
        let expect = |constructed: bool| {
            if tag.constructed == constructed {
                Ok(())
            } else {
                Err(DecodeError::invalid_field(
                    CTX,
                    "tag",
                    format!("{tag} has the wrong form"),
                ))
            }
        };
        if tag.class != ironldap_core::TagClass::ContextSpecific {
            return Err(DecodeError::invalid_field(
                CTX,
                "tag",
                format!("{tag} is not a filter choice"),
            ));
        }
        let filter = match tag.number {
            0 | 1 => {
                expect(true)?;
                let mut filters = Vec::new();
                while !c.is_empty() {
                    filters.push(Self::decode_depth(&mut c, depth + 1)?);
                }
                if tag.number == 0 {
                    Self::And(filters)
                } else {
                    Self::Or(filters)
                }
            }
            2 => {
                expect(true)?;
                let inner = Self::decode_depth(&mut c, depth + 1)?;
                if !c.is_empty() {
                    return Err(DecodeError::invalid_field(CTX, "not", "more than one filter"));
                }
                Self::Not(Box::new(inner))
            }
            3 | 5 | 6 | 8 => {
                expect(true)?;
                let ava = AttributeValueAssertion::decode_components(&mut c)?;
                match tag.number {
                    3 => Self::EqualityMatch(ava),
                    5 => Self::GreaterOrEqual(ava),
                    6 => Self::LessOrEqual(ava),
                    _ => Self::ApproxMatch(ava),
                }
            }
            4 => {
                expect(true)?;
                let attr_type = read_string(&mut c, Tag::OCTET_STRING)?;
                let mut seq = c.read_element(Tag::SEQUENCE)?;
                let mut substrings = Vec::new();
                while !seq.is_empty() {
                    let (tag, value) = seq.read_tlv()?;
                    let value = value.remaining().to_vec();
                    substrings.push(match (tag.class, tag.constructed, tag.number) {
                        (ironldap_core::TagClass::ContextSpecific, false, 0) => Substring::Initial(value),
                        (ironldap_core::TagClass::ContextSpecific, false, 1) => Substring::Any(value),
                        (ironldap_core::TagClass::ContextSpecific, false, 2) => Substring::Final(value),
                        _ => {
                            return Err(DecodeError::invalid_field(
                                CTX,
                                "substrings",
                                format!("unexpected {tag}"),
                            ));
                        }
                    });
                }
                if substrings.is_empty() {
                    return Err(DecodeError::invalid_field(CTX, "substrings", "empty (SIZE (1..MAX))"));
                }
                // RFC 4511 4.5.1.7.2: `initial` at most once and first, `final` at most once and last; and no
                // empty piece, which the string form (RFC 4515) cannot write.
                let last = substrings.len() - 1;
                let misplaced = substrings.iter().enumerate().any(|(i, piece)| match piece {
                    Substring::Initial(value) => i != 0 || value.is_empty(),
                    Substring::Final(value) => i != last || value.is_empty(),
                    Substring::Any(value) => value.is_empty(),
                });
                if misplaced {
                    return Err(DecodeError::invalid_field(
                        CTX,
                        "substrings",
                        "initial first, final last, each at most once, none empty",
                    ));
                }
                Self::Substrings(SubstringFilter { attr_type, substrings })
            }
            7 => {
                expect(false)?;
                let attr = core::str::from_utf8(c.read_remaining())
                    .map_err(|e| DecodeError::invalid_field(CTX, "present", e.to_string()))?;
                Self::Present(attr.to_owned())
            }
            9 => {
                expect(true)?;
                let matching_rule = match c.read_optional(Tag::context(1, false))? {
                    Some(mut v) => Some(utf8(&mut v, "matchingRule")?),
                    None => None,
                };
                let attr_type = match c.read_optional(Tag::context(2, false))? {
                    Some(mut v) => Some(utf8(&mut v, "type")?),
                    None => None,
                };
                let match_value = read_bytes(&mut c, Tag::context(3, false))?;
                // RFC 4511 4.5.1.7.7: without a matching rule, the type must be present.
                if matching_rule.is_none() && attr_type.is_none() {
                    return Err(DecodeError::invalid_field(
                        CTX,
                        "extensibleMatch",
                        "neither matchingRule nor type",
                    ));
                }
                let dn_attributes = if c.next_is(Tag::context(4, false)) {
                    c.read_boolean(Tag::context(4, false))?
                } else {
                    false
                };
                Self::ExtensibleMatch(MatchingRuleAssertion {
                    matching_rule,
                    attr_type,
                    match_value,
                    dn_attributes,
                })
            }
            _ => {
                return Err(DecodeError::invalid_field(
                    CTX,
                    "tag",
                    format!("{tag} is not a filter choice"),
                ));
            }
        };
        Ok(filter)
    }
}

fn utf8(c: &mut ReadCursor<'_>, field: &'static str) -> DecodeResult<String> {
    core::str::from_utf8(c.read_remaining())
        .map(str::to_owned)
        .map_err(|e| DecodeError::invalid_field(CTX, field, e.to_string()))
}

impl core::ops::Not for Filter {
    type Output = Self;

    /// `(!filter)`.
    fn not(self) -> Self {
        Self::Not(Box::new(self))
    }
}

impl Encode for Filter {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        self.encode_depth(dst, 0)
    }

    fn name(&self) -> &'static str {
        CTX
    }
}

impl Decode<'_> for Filter {
    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Self::decode_depth(src, 0)
    }
}

impl FromStr for Filter {
    type Err = FilterParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// An error in the string representation of a filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterParseError {
    /// Byte offset in the (trimmed) input where the problem is.
    pub position: usize,
    pub reason: String,
}

impl FilterParseError {
    fn new(position: usize, reason: impl Into<String>) -> Self {
        Self {
            position,
            reason: reason.into(),
        }
    }
}

impl fmt::Display for FilterParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid filter at byte {}: {}", self.position, self.reason)
    }
}

impl std::error::Error for FilterParseError {}

struct Parser<'a> {
    s: &'a [u8],
    pos: usize,
    lenient: bool,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<(), FilterParseError> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(FilterParseError::new(
                self.pos,
                format!("expected `{}`", char::from(byte)),
            ))
        }
    }

    /// `filter = "(" filtercomp ")"`.
    fn filter(&mut self, depth: usize) -> Result<Filter, FilterParseError> {
        self.check_depth(depth)?;
        self.expect(b'(')?;
        let filter = self.component(depth)?;
        self.skip_spaces();
        self.expect(b')')?;
        Ok(filter)
    }

    fn check_depth(&self, depth: usize) -> Result<(), FilterParseError> {
        if depth > MAX_FILTER_DEPTH {
            return Err(FilterParseError::new(self.pos, "filter nested too deeply"));
        }
        Ok(())
    }

    /// `filtercomp = and / or / not / item`.
    fn component(&mut self, depth: usize) -> Result<Filter, FilterParseError> {
        self.skip_spaces();
        match self.peek() {
            Some(b'&') => {
                self.pos += 1;
                Ok(Filter::And(self.list(depth)?))
            }
            Some(b'|') => {
                self.pos += 1;
                Ok(Filter::Or(self.list(depth)?))
            }
            Some(b'!') => {
                self.pos += 1;
                self.skip_spaces();
                self.check_depth(depth + 1)?;
                let inner = if self.lenient && !matches!(self.peek(), Some(b'(' | b'&' | b'|' | b'!')) {
                    self.item()?
                } else {
                    self.filter(depth + 1)?
                };
                Ok(Filter::Not(Box::new(inner)))
            }
            _ => self.item(),
        }
    }

    /// An item, up to the parenthesis that ends it, or the end of a text without one.
    fn item(&mut self) -> Result<Filter, FilterParseError> {
        let start = self.pos;
        let rest = &self.s[start..];
        let len = match rest.iter().position(|&b| b == b')') {
            Some(len) => len,
            None if self.s.first() != Some(&b'(') => rest.len(),
            None => return Err(FilterParseError::new(start, "unterminated item")),
        };
        self.pos += len;
        parse_item(&rest[..len], start)
    }

    fn list(&mut self, depth: usize) -> Result<Vec<Filter>, FilterParseError> {
        let mut filters = Vec::new();
        self.skip_spaces();
        while self.peek() == Some(b'(') {
            filters.push(self.filter(depth + 1)?);
            self.skip_spaces();
        }
        Ok(filters)
    }

    fn skip_spaces(&mut self) {
        while self.lenient && matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }
}

/// Parses `item = simple / present / substring / extensible`; `offset` locates `item` in the input.
fn parse_item(item: &[u8], offset: usize) -> Result<Filter, FilterParseError> {
    let eq = item
        .iter()
        .position(|&b| b == b'=')
        .ok_or_else(|| FilterParseError::new(offset, "missing `=`"))?;
    let (op, attr_end) = match eq.checked_sub(1).map(|i| item[i]) {
        Some(op @ (b'~' | b'>' | b'<' | b':')) => (op, eq - 1),
        _ => (b'=', eq),
    };
    let attr = &item[..attr_end];
    let value = &item[eq + 1..];
    let value_offset = offset + eq + 1;

    if op == b':' {
        return parse_extensible(attr, value, offset, value_offset);
    }
    let attr = attribute(attr, offset)?;
    let filter = match op {
        b'~' => Filter::ApproxMatch(AttributeValueAssertion::new(attr, unescape(value, value_offset)?)),
        b'>' => Filter::GreaterOrEqual(AttributeValueAssertion::new(attr, unescape(value, value_offset)?)),
        b'<' => Filter::LessOrEqual(AttributeValueAssertion::new(attr, unescape(value, value_offset)?)),
        _ if value == b"*" => Filter::Present(attr),
        _ if value.contains(&b'*') => {
            let parts: Vec<&[u8]> = value.split(|&b| b == b'*').collect();
            let last = parts.len() - 1;
            let mut substrings = Vec::new();
            let mut part_offset = value_offset;
            for (i, part) in parts.iter().enumerate() {
                if !part.is_empty() {
                    let bytes = unescape(part, part_offset)?;
                    substrings.push(match i {
                        0 => Substring::Initial(bytes),
                        _ if i == last => Substring::Final(bytes),
                        _ => Substring::Any(bytes),
                    });
                }
                part_offset += part.len() + 1;
            }
            if substrings.is_empty() {
                // `(cn=**)`: RFC 4511 needs at least one substring, and this one would print as a presence filter.
                return Err(FilterParseError::new(value_offset, "a substring filter needs a value"));
            }
            Filter::Substrings(SubstringFilter {
                attr_type: attr,
                substrings,
            })
        }
        _ => Filter::EqualityMatch(AttributeValueAssertion::new(attr, unescape(value, value_offset)?)),
    };
    Ok(filter)
}

/// `extensible = ( attr [dnattrs] [matchingrule] COLON EQUALS assertionvalue )
///             / ( [dnattrs] matchingrule COLON EQUALS assertionvalue )`.
fn parse_extensible(left: &[u8], value: &[u8], offset: usize, value_offset: usize) -> Result<Filter, FilterParseError> {
    let mut parts = left.split(|&b| b == b':');
    let first = parts.next().unwrap_or_default();
    let attr_type = if first.is_empty() {
        None
    } else {
        Some(attribute(first, offset)?)
    };
    let mut dn_attributes = false;
    let mut matching_rule = None;
    for part in parts {
        if part.eq_ignore_ascii_case(b"dn") && !dn_attributes && matching_rule.is_none() {
            dn_attributes = true;
        } else if matching_rule.is_none() && !part.is_empty() {
            matching_rule = Some(attribute(part, offset)?);
        } else {
            return Err(FilterParseError::new(offset, "malformed extensible match"));
        }
    }
    if attr_type.is_none() && matching_rule.is_none() {
        return Err(FilterParseError::new(
            offset,
            "an extensible match needs an attribute or a matching rule",
        ));
    }
    Ok(Filter::ExtensibleMatch(MatchingRuleAssertion {
        matching_rule,
        attr_type,
        match_value: unescape(value, value_offset)?,
        dn_attributes,
    }))
}

/// Whether the name of an attribute or of a matching rule can hold a byte: no name can escape it.
fn in_attribute(byte: u8) -> bool {
    !byte.is_ascii_control() && !b"()*\\=~<>:&|! ".contains(&byte)
}

/// Validates an attribute description (or matching rule) of a filter string.
fn attribute(bytes: &[u8], offset: usize) -> Result<String, FilterParseError> {
    if bytes.is_empty() {
        return Err(FilterParseError::new(offset, "empty attribute description"));
    }
    if let Some(i) = bytes.iter().position(|&b| !in_attribute(b)) {
        return Err(FilterParseError::new(
            offset + i,
            format!(
                "unexpected `{}` in attribute description",
                char::from(bytes[i]).escape_default()
            ),
        ));
    }
    String::from_utf8(bytes.to_vec()).map_err(|_| FilterParseError::new(offset, "attribute description is not UTF-8"))
}

/// Decodes the `\XX` escapes of an assertion value.
fn unescape(bytes: &[u8], offset: usize) -> Result<Vec<u8>, FilterParseError> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                let hex = bytes
                    .get(i + 1..i + 3)
                    .filter(|h| h.iter().all(u8::is_ascii_hexdigit))
                    .and_then(|h| core::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                    .ok_or_else(|| FilterParseError::new(offset + i, "`\\` must be followed by two hex digits"))?;
                out.push(hex);
                i += 3;
            }
            b @ (b'(' | b')' | b'*' | 0) => {
                return Err(FilterParseError::new(
                    offset + i,
                    format!("`{}` must be escaped in a value", char::from(b).escape_default()),
                ));
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Ok(out)
}

/// Writes `value` with the escapes of [RFC 4515]: the special characters always, and the bytes that are not
/// printable UTF-8 text.
///
/// [RFC 4515]: https://www.rfc-editor.org/rfc/rfc4515#section-3
fn write_escaped(f: &mut fmt::Formatter<'_>, value: &[u8]) -> fmt::Result {
    let special = |c: char| matches!(c, '*' | '(' | ')' | '\\' | '\0') || c.is_control();
    match core::str::from_utf8(value) {
        Ok(s) => {
            for c in s.chars() {
                if special(c) {
                    let mut buf = [0u8; 4];
                    for b in c.encode_utf8(&mut buf).bytes() {
                        write!(f, "\\{b:02x}")?;
                    }
                } else {
                    f.write_char(c)?;
                }
            }
        }
        Err(_) => {
            for &b in value {
                if (b.is_ascii_graphic() && !special(char::from(b))) || b == b' ' {
                    f.write_char(char::from(b))?;
                } else {
                    write!(f, "\\{b:02x}")?;
                }
            }
        }
    }
    Ok(())
}

/// Writes the name of an attribute or of a matching rule, which may come from a hostile client. RFC 4515 has no
/// escapes in it: what it cannot hold is written as one all the same, so that the text is no filter rather than
/// another one.
fn write_name(f: &mut fmt::Formatter<'_>, name: &str) -> fmt::Result {
    for c in name.chars() {
        match u8::try_from(c) {
            Ok(b) if b.is_ascii() && !in_attribute(b) => write!(f, "\\{b:02x}")?,
            _ => f.write_char(c)?,
        }
    }
    Ok(())
}

impl fmt::Display for Filter {
    /// Writes the string representation of [RFC 4515].
    ///
    /// [RFC 4515]: https://www.rfc-editor.org/rfc/rfc4515
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ava = |f: &mut fmt::Formatter<'_>, ava: &AttributeValueAssertion, op: &str| {
            f.write_char('(')?;
            write_name(f, &ava.attribute_desc)?;
            f.write_str(op)?;
            write_escaped(f, &ava.assertion_value)?;
            f.write_char(')')
        };
        match self {
            Self::And(filters) | Self::Or(filters) => {
                f.write_str(if matches!(self, Self::And(_)) { "(&" } else { "(|" })?;
                for filter in filters {
                    write!(f, "{filter}")?;
                }
                f.write_char(')')
            }
            Self::Not(filter) => write!(f, "(!{filter})"),
            Self::EqualityMatch(a) => ava(f, a, "="),
            Self::GreaterOrEqual(a) => ava(f, a, ">="),
            Self::LessOrEqual(a) => ava(f, a, "<="),
            Self::ApproxMatch(a) => ava(f, a, "~="),
            Self::Present(attr) => {
                f.write_char('(')?;
                write_name(f, attr)?;
                f.write_str("=*)")
            }
            Self::Substrings(sub) => {
                f.write_char('(')?;
                write_name(f, &sub.attr_type)?;
                f.write_char('=')?;
                let mut star_written = false;
                for s in &sub.substrings {
                    match s {
                        Substring::Initial(v) => {
                            write_escaped(f, v)?;
                            f.write_char('*')?;
                            star_written = true;
                        }
                        Substring::Any(v) => {
                            if !star_written {
                                f.write_char('*')?;
                            }
                            write_escaped(f, v)?;
                            f.write_char('*')?;
                            star_written = true;
                        }
                        Substring::Final(v) => {
                            if !star_written {
                                f.write_char('*')?;
                            }
                            write_escaped(f, v)?;
                            star_written = false;
                        }
                    }
                }
                if sub.substrings.is_empty() {
                    f.write_char('*')?;
                }
                f.write_char(')')
            }
            Self::ExtensibleMatch(mra) => {
                f.write_char('(')?;
                if let Some(attr) = &mra.attr_type {
                    write_name(f, attr)?;
                }
                if mra.dn_attributes {
                    f.write_str(":dn")?;
                }
                if let Some(rule) = &mra.matching_rule {
                    // A rule of that name would pass for the mark above.
                    let mark = !mra.dn_attributes && rule.eq_ignore_ascii_case("dn");
                    f.write_str(if mark { ":\\" } else { ":" })?;
                    write_name(f, rule)?;
                }
                f.write_str(":=")?;
                write_escaped(f, &mra.match_value)?;
                f.write_char(')')
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use ironldap_core::{decode_exact, encode_vec};

    use super::*;

    /// Filters the grammar forbids, refused rather than decoded into a different filter: `not` with two
    /// filters (RFC 4511 4.5.1), substrings with `final` before `any` or an empty piece (4.5.1.7.2), an
    /// extensible match with neither rule nor type (4.5.1.7.7).
    #[test]
    fn decode_refuses_what_the_grammar_forbids() {
        let bad: [&[u8]; 5] = [
            &[0xA2, 0x06, 0x87, 0x01, 0x61, 0x87, 0x01, 0x62],
            &[
                0xA4, 0x0C, 0x04, 0x02, 0x63, 0x6E, 0x30, 0x06, 0x82, 0x01, 0x61, 0x81, 0x01, 0x62,
            ],
            &[
                0xA4, 0x0C, 0x04, 0x02, 0x63, 0x6E, 0x30, 0x06, 0x80, 0x01, 0x61, 0x80, 0x01, 0x62,
            ],
            &[0xA4, 0x08, 0x04, 0x02, 0x63, 0x6E, 0x30, 0x02, 0x81, 0x00],
            &[0xA9, 0x03, 0x83, 0x01, 0x78],
        ];
        for bytes in bad {
            assert!(decode_exact::<Filter>(bytes).is_err(), "{bytes:02X?}");
        }
        // The same shapes, valid.
        let good: [&[u8]; 3] = [
            &[0xA2, 0x03, 0x87, 0x01, 0x61],
            &[
                0xA4, 0x0C, 0x04, 0x02, 0x63, 0x6E, 0x30, 0x06, 0x80, 0x01, 0x61, 0x82, 0x01, 0x62,
            ],
            &[0xA9, 0x06, 0x82, 0x01, 0x61, 0x83, 0x01, 0x78],
        ];
        for bytes in good {
            assert!(decode_exact::<Filter>(bytes).is_ok(), "{bytes:02X?}");
        }
    }

    /// RFC 4515 3: an escape is exactly two hex digits; `\+f` is not one.
    #[test]
    fn lenient_filters() {
        for (text, expected) in [
            ("&(a=1)(b=2)", "(&(a=1)(b=2))"),
            ("(!cn=admin)", "(!(cn=admin))"),
            ("!cn=admin", "(!(cn=admin))"),
            (" ( & (a=1)\n (b= 2 ) ) ", "(&(a=1)(b= 2 ))"),
            ("|(a=1)( ! (b=2))", "(|(a=1)(!(b=2)))"),
            ("cn=admin", "(cn=admin)"),
            ("&", "(&)"),
        ] {
            assert_eq!(Filter::parse_lenient(text).unwrap().to_string(), expected, "{text}");
        }
        // Nothing is ignored: the filter would match other entries than its author means.
        for text in [
            "(&(a=1)((b=2)(!c=3)))",
            "((a=1))",
            "&(a=1",
            "(&(a=1)",
            "&(a=1)b=2",
            "(a=1)(b=2)",
            "!!a=1",
            "asdf(sdf",
            "!",
            "",
        ] {
            assert!(Filter::parse_lenient(text).is_err(), "{text}");
        }
        for text in ["&(a=1)(b=2)", "(!a=1)", "(& (a=1))", "!(a=1)"] {
            assert!(Filter::parse(text).is_err(), "{text}");
        }
        let deep = "!(".repeat(100_000);
        assert!(Filter::parse_lenient(&deep).is_err());
    }

    #[test]
    fn escape_needs_two_hex_digits() {
        assert!(Filter::parse("(cn=\\+f)").is_err());
        assert!(Filter::parse("(cn=\\0f)").is_ok());
    }

    /// The name of an attribute comes from the client too: whatever it holds, the text is not that of another filter.
    #[test]
    fn hostile_attribute_names() {
        for name in [
            "a=1)(b",
            "cn~",
            "cn>",
            "cn<",
            "cn:",
            "cn:dn:1.2:",
            "cn\0",
            "a*",
            "a b",
            "a\\29",
        ] {
            let extensible = |rule: Option<&str>, attribute: &str| {
                Filter::ExtensibleMatch(MatchingRuleAssertion {
                    matching_rule: rule.map(str::to_owned),
                    attr_type: Some(attribute.to_owned()),
                    match_value: b"x".to_vec(),
                    dn_attributes: false,
                })
            };
            for filter in [
                Filter::eq(name, "x"),
                Filter::present(name),
                Filter::Substrings(SubstringFilter {
                    attr_type: name.to_owned(),
                    substrings: vec![Substring::Initial(b"x".to_vec())],
                }),
                extensible(None, name),
                extensible(Some(name), "sn"),
                // The rule named dn is not the mark for the attributes of the DN.
                extensible(Some("dn"), "cn"),
            ] {
                let bytes = encode_vec(&Filter::and([filter])).unwrap();
                let text = decode_exact::<Filter>(&bytes).unwrap().to_string();
                assert!(Filter::parse(&text).is_err(), "{text}");
            }
        }
    }

    /// What a lenient parse accepts can be sent.
    #[test]
    fn lenient_nesting_is_bounded() {
        let nested = |count: usize| format!("{}cn=a{}", "(!".repeat(count), ")".repeat(count));
        encode_vec(&Filter::parse_lenient(&nested(MAX_FILTER_DEPTH)).unwrap()).unwrap();
        assert!(Filter::parse_lenient(&nested(MAX_FILTER_DEPTH + 1)).is_err());
    }

    fn roundtrip_string(s: &str) {
        let filter = Filter::parse(s).unwrap();
        assert_eq!(filter.to_string(), s, "{filter:?}");
        let bytes = encode_vec(&filter).unwrap();
        assert_eq!(decode_exact::<Filter>(&bytes).unwrap(), filter);
    }

    #[test]
    fn string_roundtrips() {
        for s in [
            "(cn=Babs Jensen)",
            "(!(cn=Tim Howes))",
            "(&(objectClass=Person)(|(sn=Jensen)(cn=Babs J*)))",
            "(o=univ*of*mich*)",
            "(seeAlso=)",
            "(cn:caseExactMatch:=Fred Flintstone)",
            "(cn:=Betty Rubble)",
            "(sn:dn:2.4.6.8.10:=Barney Rubble)",
            "(o:dn:=Ace Industry)",
            "(:1.2.3:=Wilma Flintstone)",
            "(:dn:2.4.6.8.10:=Dino)",
            "(o=Parens R Us \\28for all your parenthetical needs\\29)",
            "(cn=*\\2a*)",
            "(filename=C:\\5cMyFile)",
            "(sn=Lu\u{010D}i\u{0107})",
            "(userAccountControl:1.2.840.113556.1.4.803:=2)",
            "(cn=*mid*)",
            "(cn=*end)",
            "(cn~=approx)",
            "(age>=21)",
            "(age<=65)",
            "(&)",
            "(|)",
        ] {
            roundtrip_string(s);
        }
    }

    #[test]
    fn rfc4515_binary_values() {
        let filter = Filter::parse("(bin=\\00\\00\\00\\04)").unwrap();
        assert_eq!(filter, Filter::eq("bin", vec![0, 0, 0, 4]));
        assert_eq!(filter.to_string(), "(bin=\\00\\00\\00\\04)");

        // Invalid UTF-8 is escaped byte by byte.
        let filter = Filter::eq("objectGUID", vec![0xFF, b'a', 0x2A]);
        assert_eq!(filter.to_string(), "(objectGUID=\\ffa\\2a)");
        assert_eq!(Filter::parse(&filter.to_string()).unwrap(), filter);
    }

    #[test]
    fn parse_shapes() {
        assert_eq!(Filter::parse("cn=admin").unwrap(), Filter::eq("cn", "admin"));
        assert_eq!(Filter::parse("  (cn=*)  ").unwrap(), Filter::present("cn"));
        assert_eq!(
            Filter::parse("(cn=a*b*c)").unwrap(),
            Filter::Substrings(SubstringFilter {
                attr_type: "cn".into(),
                substrings: vec![
                    Substring::Initial(b"a".to_vec()),
                    Substring::Any(b"b".to_vec()),
                    Substring::Final(b"c".to_vec()),
                ],
            })
        );
        assert_eq!(
            Filter::parse("(&(a=1)(!(b=2)))").unwrap(),
            Filter::and([Filter::eq("a", "1"), !Filter::eq("b", "2")])
        );
    }

    #[test]
    fn parse_errors() {
        for s in [
            "",
            "(",
            "()",
            "(cn)",
            "(cn=a",
            "(cn=a))",
            "(=a)",
            "(cn=a\\4)",
            "(cn=**)",
            "(cn=a\\zz)",
            "(cn=a(b)",
            "(:=a)",
            "(&(cn=a)",
            "(c n=a)",
        ] {
            assert!(Filter::parse(s).is_err(), "{s:?} should not parse");
        }
        let deep = format!(
            "{}(cn=a){}",
            "(!".repeat(MAX_FILTER_DEPTH + 2),
            ")".repeat(MAX_FILTER_DEPTH + 2)
        );
        assert!(Filter::parse(&deep).is_err());
    }

    #[test]
    fn known_vectors() {
        // (&(objectClass=user)(cn=adm*)), as encoded by OpenLDAP's ldapsearch.
        let filter = Filter::parse("(&(objectClass=user)(cn=adm*))").unwrap();
        let expected = [
            0xA0, 0x22, // and
            0xA3, 0x13, // equalityMatch
            0x04, 0x0B, b'o', b'b', b'j', b'e', b'c', b't', b'C', b'l', b'a', b's', b's', //
            0x04, 0x04, b'u', b's', b'e', b'r', //
            0xA4, 0x0B, // substrings
            0x04, 0x02, b'c', b'n', //
            0x30, 0x05, 0x80, 0x03, b'a', b'd', b'm', // initial
        ];
        assert_eq!(encode_vec(&filter).unwrap(), expected);
        assert_eq!(decode_exact::<Filter>(&expected).unwrap(), filter);

        // (objectClass=*)
        assert_eq!(
            encode_vec(&Filter::default()).unwrap(),
            [
                0x87, 0x0B, b'o', b'b', b'j', b'e', b'c', b't', b'C', b'l', b'a', b's', b's'
            ]
        );

        // Extensible match with dnAttributes.
        let filter = Filter::parse("(cn:dn:1.2:=x)").unwrap();
        assert_eq!(
            encode_vec(&filter).unwrap(),
            [
                0xA9, 0x0F, 0x81, 0x03, b'1', b'.', b'2', 0x82, 0x02, b'c', b'n', 0x83, 0x01, b'x', 0x84, 0x01, 0xFF
            ]
        );
    }

    #[test]
    fn decode_rejects() {
        // Wrong form for present.
        assert!(decode_exact::<Filter>(&[0xA7, 0x00]).is_err());
        // Universal tag.
        assert!(decode_exact::<Filter>(&[0x04, 0x00]).is_err());
        // Unknown choice.
        assert!(decode_exact::<Filter>(&[0xAA, 0x00]).is_err());
        // Nesting beyond the limit.
        let mut nested = vec![0x87, 0x01, b'a'];
        for _ in 0..=MAX_FILTER_DEPTH + 1 {
            let mut outer = vec![0xA2];
            let mut buf = WriteBuf::new();
            buf.write_length(nested.len());
            outer.extend_from_slice(buf.as_slice());
            outer.extend_from_slice(&nested);
            nested = outer;
        }
        assert!(decode_exact::<Filter>(&nested).is_err());
    }
}
