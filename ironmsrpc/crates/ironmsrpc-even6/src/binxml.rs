//! BinXml ([MS-EVEN6] 2.2.12 and 3.1.4.7): the binary form of the XML of events.
//!
//! A template is read once into a tree of [`Item`]s, then instantiated with its values.

use core::fmt::{self, Write as _};

use ironmsrpc_core::{DecodeError, DecodeResult, ReadCursor, Uuid, from_utf16le};

const CTX: &str = "BinXml";
/// Elements and templates within each other. The handling of the tree is recursive.
const MAX_DEPTH: usize = 64;
/// The characters of names and texts of an event, and its nodes: a template may use a value many times, and that value
/// may be such a template.
const MAX_SIZE: usize = 16 << 20;

/// An element of an event.
///
/// `to_string` gives its XML text.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XmlElement {
    pub name: String,
    pub attributes: Vec<(String, String)>,
    pub children: Vec<XmlNode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlNode {
    Element(XmlElement),
    Text(String),
}

impl XmlElement {
    pub fn elements(&self) -> impl Iterator<Item = &Self> {
        self.children.iter().filter_map(|c| match c {
            XmlNode::Element(e) => Some(e),
            XmlNode::Text(_) => None,
        })
    }

    /// The first child element with this name.
    pub fn child(&self, name: &str) -> Option<&Self> {
        self.elements().find(|e| e.name == name)
    }

    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    /// The text of the element, without that of its child elements.
    pub fn text(&self) -> String {
        let texts = self.children.iter().filter_map(|c| match c {
            XmlNode::Element(_) => None,
            XmlNode::Text(t) => Some(t.as_str()),
        });
        texts.collect()
    }
}

/// Writes `text` escaped. A character that XML does not have becomes U+FFFD.
fn escape(f: &mut fmt::Formatter<'_>, text: &str, in_attribute: bool) -> fmt::Result {
    for c in text.chars() {
        match c {
            '&' => f.write_str("&amp;")?,
            '<' => f.write_str("&lt;")?,
            '>' => f.write_str("&gt;")?,
            '"' if in_attribute => f.write_str("&quot;")?,
            // Read back as they are, not as a line feed or a space.
            '\r' => f.write_str("&#13;")?,
            '\n' if in_attribute => f.write_str("&#10;")?,
            '\t' if in_attribute => f.write_str("&#9;")?,
            '\t' | '\n' => f.write_char(c)?,
            '\0'..='\u{1F}' | '\u{FFFE}' | '\u{FFFF}' => f.write_char('\u{FFFD}')?,
            _ => f.write_char(c)?,
        }
    }
    Ok(())
}

impl fmt::Display for XmlElement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{}", self.name)?;
        for (name, value) in &self.attributes {
            write!(f, " {name}=\"")?;
            escape(f, value, true)?;
            f.write_char('"')?;
        }
        if self.children.is_empty() {
            return f.write_str("/>");
        }
        f.write_char('>')?;
        for child in &self.children {
            match child {
                XmlNode::Element(element) => write!(f, "{element}")?,
                XmlNode::Text(text) => escape(f, text, false)?,
            }
        }
        write!(f, "</{}>", self.name)
    }
}

/// Reads the BinXml of an event. Processing instructions are left out.
pub fn parse_binxml(bytes: &[u8]) -> DecodeResult<XmlElement> {
    let mut left = MAX_SIZE;
    let mut elements = fragment(&mut ReadCursor::new(bytes), 0, &mut left)?;
    if elements.len() != 1 {
        return Err(invalid("a document has one root element"));
    }
    elements.pop().ok_or_else(|| invalid("a document has one root element"))
}

fn invalid(reason: impl Into<String>) -> DecodeError {
    DecodeError::invalid_field(CTX, "document", reason)
}

/// Without the bit that says that more follows.
const MORE: u8 = 0x40;
const EOF: u8 = 0x00;
const OPEN_START_ELEMENT: u8 = 0x01;
const CLOSE_START_ELEMENT: u8 = 0x02;
const CLOSE_EMPTY_ELEMENT: u8 = 0x03;
const END_ELEMENT: u8 = 0x04;
const VALUE_TEXT: u8 = 0x05;
const ATTRIBUTE: u8 = 0x06;
const CDATA_SECTION: u8 = 0x07;
const CHAR_REF: u8 = 0x08;
const ENTITY_REF: u8 = 0x09;
const PI_TARGET: u8 = 0x0A;
const PI_DATA: u8 = 0x0B;
const TEMPLATE_INSTANCE: u8 = 0x0C;
const NORMAL_SUBSTITUTION: u8 = 0x0D;
const OPTIONAL_SUBSTITUTION: u8 = 0x0E;
const FRAGMENT_HEADER: u8 = 0x0F;

const NULL_TYPE: u8 = 0x00;
const STRING_TYPE: u8 = 0x01;
const BINXML_TYPE: u8 = 0x21;
const ARRAY: u8 = 0x80;

/// An element as it is encoded.
struct Definition {
    /// The value without which the element is left out.
    dependency: Option<u16>,
    name: String,
    attributes: Vec<(String, Vec<Item>)>,
    children: Vec<Item>,
}

enum Item {
    Element(Definition),
    Text(String),
    Substitution { id: u16, optional: bool },
}

fn read_name(src: &mut ReadCursor<'_>) -> DecodeResult<String> {
    let _hash = src.read_u16()?;
    let len = usize::from(src.read_u16()?);
    let name = from_utf16le(CTX, src.read_slice(len * 2)?)?;
    let _terminator = src.read_u16()?;
    // It is written into the XML as it is.
    let refused = |c: char| c.is_whitespace() || c.is_control() || "<>&\"'/=\u{FFFE}\u{FFFF}".contains(c);
    if name.is_empty() || name.contains(refused) {
        return Err(DecodeError::invalid_field(CTX, "Name", "not a name of XML"));
    }
    Ok(name)
}

fn counted_string(src: &mut ReadCursor<'_>) -> DecodeResult<String> {
    let len = usize::from(src.read_u16()?);
    Ok(string(src.read_slice(len * 2)?))
}

/// UTF-16 text without its terminator, if it has one. Events hold what programs wrote: it may be ill-formed.
fn string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes.as_chunks().0.iter().map(|b| u16::from_le_bytes(*b)).collect();
    String::from_utf16_lossy(&units).trim_end_matches('\0').to_owned()
}

/// The text, substitution or reference that `token` starts; `None` for another token.
fn char_data(token: u8, src: &mut ReadCursor<'_>) -> DecodeResult<Option<Item>> {
    let item = match token {
        VALUE_TEXT => {
            let kind = src.read_u8()?;
            if kind != STRING_TYPE {
                return Err(invalid(format!("text of type {kind}")));
            }
            Item::Text(counted_string(src)?)
        }
        CDATA_SECTION => Item::Text(counted_string(src)?),
        CHAR_REF => {
            let c = char::from_u32(u32::from(src.read_u16()?));
            Item::Text(c.unwrap_or(char::REPLACEMENT_CHARACTER).to_string())
        }
        ENTITY_REF => {
            let entity = read_name(src)?;
            let text = match entity.as_str() {
                "lt" => "<",
                "gt" => ">",
                "amp" => "&",
                "quot" => "\"",
                "apos" => "'",
                _ => return Err(invalid(format!("unknown entity {entity}"))),
            };
            Item::Text(text.to_owned())
        }
        NORMAL_SUBSTITUTION | OPTIONAL_SUBSTITUTION => {
            let id = src.read_u16()?;
            // The value has its own type.
            let _kind = src.read_u8()?;
            Item::Substitution {
                id,
                optional: token == OPTIONAL_SUBSTITUTION,
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(item))
}

/// The element whose start token was read.
fn element(token: u8, src: &mut ReadCursor<'_>, in_template: bool, depth: usize) -> DecodeResult<Definition> {
    if depth > MAX_DEPTH {
        return Err(invalid("elements too deep"));
    }
    let dependency = in_template.then(|| src.read_u16()).transpose()?;
    let _length = src.read_u32()?;
    let name = read_name(src)?;
    let mut attributes = Vec::new();
    if token & MORE != 0 {
        let _length = src.read_u32()?;
    }
    let mut token = src.read_u8()?;
    while token & !MORE == ATTRIBUTE {
        let name = read_name(src)?;
        let mut value = Vec::new();
        loop {
            token = src.read_u8()?;
            match char_data(token & !MORE, src)? {
                Some(item) => value.push(item),
                None => break,
            }
        }
        attributes.push((name, value));
    }
    let mut children = Vec::new();
    match token {
        CLOSE_EMPTY_ELEMENT => {}
        CLOSE_START_ELEMENT => loop {
            let token = src.read_u8()?;
            match token & !MORE {
                END_ELEMENT => break,
                OPEN_START_ELEMENT => children.push(Item::Element(element(token, src, in_template, depth + 1)?)),
                PI_TARGET => processing_instruction(src)?,
                kind => {
                    let item = char_data(kind, src)?;
                    children.push(item.ok_or_else(|| invalid(format!("token {token:#x} in an element")))?);
                }
            }
        },
        _ => return Err(invalid(format!("token {token:#x} in a start tag"))),
    }
    Ok(Definition {
        dependency: dependency.filter(|&d| d != 0xFFFF),
        name,
        attributes,
        children,
    })
}

/// The one whose target token was read.
fn processing_instruction(src: &mut ReadCursor<'_>) -> DecodeResult<()> {
    let _target = read_name(src)?;
    if src.read_u8()? != PI_DATA {
        return Err(invalid("a processing instruction without data"));
    }
    counted_string(src).map(drop)
}

/// The start of an element, or of a template instance, after what may come before it. `None` at the end.
fn next_element(src: &mut ReadCursor<'_>) -> DecodeResult<Option<u8>> {
    loop {
        if src.is_empty() {
            return Ok(None);
        }
        let token = src.read_u8()?;
        match token & !MORE {
            EOF => return Ok(None),
            FRAGMENT_HEADER => {
                let version = src.read_array::<3>()?;
                if version[0] != 1 {
                    return Err(invalid(format!("version {}.{}", version[0], version[1])));
                }
            }
            PI_TARGET => processing_instruction(src)?,
            OPEN_START_ELEMENT | TEMPLATE_INSTANCE => return Ok(Some(token)),
            _ => return Err(invalid(format!("token {token:#x} in a fragment"))),
        }
    }
}

/// The elements of a document, or of a value that is one.
fn fragment(src: &mut ReadCursor<'_>, depth: usize, left: &mut usize) -> DecodeResult<Vec<XmlElement>> {
    if depth > MAX_DEPTH {
        return Err(invalid("templates too deep"));
    }
    // A value may be read many times and give nothing.
    spend(left, src.len())?;
    let mut output = Vec::new();
    while let Some(token) = next_element(src)? {
        let mut instance = Instance {
            values: Vec::new(),
            left: &mut *left,
        };
        let definition = if token == TEMPLATE_INSTANCE {
            let _always_zero = src.read_u8()?;
            let _id = Uuid::read(src)?;
            let len = src.read_u32()?;
            let len = usize::try_from(len).map_err(|_| invalid("template too long"))?;
            let mut template = src.split(len)?;
            instance.values = values(src)?;
            let token = next_element(&mut template)?.filter(|t| t & !MORE == OPEN_START_ELEMENT);
            let token = token.ok_or_else(|| invalid("a template without an element"))?;
            element(token, &mut template, true, depth)?
        } else {
            element(token, src, false, depth)?
        };
        instance.element(&definition, depth, &mut output)?;
    }
    Ok(output)
}

struct Value<'a> {
    kind: u8,
    bytes: &'a [u8],
}

fn values<'a>(src: &mut ReadCursor<'a>) -> DecodeResult<Vec<Value<'a>>> {
    let count = src.read_u32()?;
    let specification_len = usize::try_from(count).ok().and_then(|c| c.checked_mul(4));
    let mut specification = src.split(specification_len.ok_or_else(|| invalid("too many values"))?)?;
    let mut values = Vec::with_capacity(specification.len() / 4);
    while !specification.is_empty() {
        let len = usize::from(specification.read_u16()?);
        let kind = specification.read_u8()?;
        let _always_zero = specification.read_u8()?;
        values.push(Value {
            kind,
            bytes: src.read_slice(len)?,
        });
    }
    Ok(values)
}

fn spend(left: &mut usize, size: usize) -> DecodeResult<()> {
    // Each node takes memory besides its text.
    let after = left.checked_sub(size + 16);
    *left = after.ok_or_else(|| invalid("the event is too large"))?;
    Ok(())
}

/// The value of a substitution.
enum Substituted {
    Null,
    Text(String),
    Texts(Vec<String>),
    Elements(Vec<XmlElement>),
}

struct Instance<'a, 'b> {
    values: Vec<Value<'a>>,
    left: &'b mut usize,
}

impl Instance<'_, '_> {
    fn substitute(&mut self, id: u16, depth: usize) -> DecodeResult<Substituted> {
        let value = self.values.get(usize::from(id));
        let value = value.ok_or_else(|| invalid(format!("no value {id}")))?;
        spend(self.left, value.bytes.len())?;
        Ok(match value.kind {
            NULL_TYPE => Substituted::Null,
            BINXML_TYPE => {
                let mut src = ReadCursor::new(value.bytes);
                Substituted::Elements(fragment(&mut src, depth + 1, self.left)?)
            }
            kind if kind & ARRAY != 0 => Substituted::Texts(texts(kind & !ARRAY, value.bytes)?),
            kind => Substituted::Text(text(kind, value.bytes)?),
        })
    }

    /// The text of an attribute; `None` when the attribute is left out.
    fn attribute(&mut self, items: &[Item], depth: usize) -> DecodeResult<Option<String>> {
        let mut output = String::new();
        for item in items {
            match item {
                Item::Text(text) => output.push_str(text),
                Item::Substitution { id, optional } => match self.substitute(*id, depth)? {
                    Substituted::Null if *optional => return Ok(None),
                    Substituted::Null => {}
                    Substituted::Text(text) => output.push_str(&text),
                    Substituted::Texts(texts) => output.push_str(&texts.join(" ")),
                    Substituted::Elements(_) => return Err(invalid("an element in an attribute")),
                },
                Item::Element(_) => return Err(invalid("an element in an attribute")),
            }
        }
        Ok(Some(output))
    }

    /// Adds `definition` with its values to `output`: nothing when a value that it depends on is null, and one element
    /// for each item of an array that it holds.
    fn element(&mut self, definition: &Definition, depth: usize, output: &mut Vec<XmlElement>) -> DecodeResult<()> {
        if let Some(id) = definition.dependency {
            let value = self.values.get(usize::from(id));
            if value.is_none_or(|v| v.kind == NULL_TYPE) {
                return Ok(());
            }
        }
        // What it is made of takes time, even where it gives nothing: here once, and its content for each item.
        let attribute_items: usize = definition.attributes.iter().map(|(_, items)| 1 + items.len()).sum();
        spend(self.left, definition.children.len() + attribute_items)?;
        let mut repeated = 1;
        let mut content = Vec::with_capacity(definition.children.len());
        for item in &definition.children {
            content.push(match item {
                Item::Substitution { id, optional } => {
                    let value = self.substitute(*id, depth)?;
                    match &value {
                        Substituted::Null if *optional => return Ok(()),
                        Substituted::Texts(texts) => repeated = repeated.max(texts.len()),
                        _ => {}
                    }
                    Some(value)
                }
                Item::Element(_) | Item::Text(_) => None,
            });
        }
        let mut attributes = Vec::with_capacity(definition.attributes.len());
        for (name, items) in &definition.attributes {
            if let Some(value) = self.attribute(items, depth)? {
                attributes.push((name.clone(), value));
            }
        }
        for index in 0..repeated {
            let attributes_len: usize = attributes.iter().map(|(n, v)| n.len() + v.len() + 16).sum();
            spend(self.left, definition.name.len() + attributes_len + content.len())?;
            let mut children = Vec::new();
            for (item, value) in definition.children.iter().zip(&mut content) {
                let text = match (item, value) {
                    (Item::Text(text), _) => text.as_str(),
                    (Item::Element(child), _) => {
                        let mut elements = Vec::new();
                        self.element(child, depth + 1, &mut elements)?;
                        children.extend(elements.into_iter().map(XmlNode::Element));
                        continue;
                    }
                    // Its size is already counted, and it is not one of an array: once.
                    (_, Some(Substituted::Elements(elements))) => {
                        children.extend(core::mem::take(elements).into_iter().map(XmlNode::Element));
                        continue;
                    }
                    (_, Some(Substituted::Text(text))) => text.as_str(),
                    (_, Some(Substituted::Texts(texts))) => texts.get(index).map_or("", String::as_str),
                    (_, Some(Substituted::Null) | None) => "",
                };
                if !text.is_empty() {
                    spend(self.left, text.len())?;
                    match children.last_mut() {
                        Some(XmlNode::Text(before)) => before.push_str(text),
                        _ => children.push(XmlNode::Text(text.to_owned())),
                    }
                }
            }
            output.push(XmlElement {
                name: definition.name.clone(),
                attributes: attributes.clone(),
                children,
            });
        }
        Ok(())
    }
}

/// The items of an array of values of the type `kind`.
fn texts(kind: u8, bytes: &[u8]) -> DecodeResult<Vec<String>> {
    let size = match kind {
        // Each with its terminator.
        STRING_TYPE => {
            let mut items: Vec<Vec<u8>> = vec![Vec::new()];
            for unit in bytes.as_chunks::<2>().0 {
                if *unit == [0, 0] {
                    items.push(Vec::new());
                } else if let Some(item) = items.last_mut() {
                    item.extend_from_slice(unit);
                }
            }
            // What follows the last terminator.
            items.pop_if(|last| last.is_empty());
            return Ok(items.iter().map(|item| string(item)).collect());
        }
        0x02 => {
            let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
            return bytes.split(|&b| b == 0).map(|item| text(kind, item)).collect();
        }
        0x03 | 0x04 => 1,
        0x05 | 0x06 => 2,
        0x07 | 0x08 | 0x0B | 0x0D | 0x14 => 4,
        0x09 | 0x0A | 0x0C | 0x10 | 0x11 | 0x15 => 8,
        0x0F | 0x12 => 16,
        0x13 => {
            let mut src = ReadCursor::new(bytes);
            let mut sids = Vec::new();
            while !src.is_empty() {
                sids.push(sid(&mut src)?);
            }
            return Ok(sids);
        }
        _ => return Err(invalid(format!("an array of type {kind:#x}"))),
    };
    bytes.chunks(size).map(|item| text(kind, item)).collect()
}

fn sid(src: &mut ReadCursor<'_>) -> DecodeResult<String> {
    let revision = src.read_u8()?;
    let count = src.read_u8()?;
    let mut authority = [0; 8];
    authority[2..].copy_from_slice(&src.read_array::<6>()?);
    let mut text = format!("S-{revision}-{}", u64::from_be_bytes(authority));
    for _ in 0..count {
        let _ = write!(text, "-{}", src.read_u32()?);
    }
    Ok(text)
}

/// The XML text of a value of the type `kind`.
fn text(kind: u8, bytes: &[u8]) -> DecodeResult<String> {
    let mut src = ReadCursor::new(bytes);
    if bytes.is_empty() {
        return Ok(String::new());
    }
    let text = match kind {
        STRING_TYPE => return Ok(string(bytes)),
        // The code page of the server is not known: Latin-1.
        0x02 => {
            return Ok(bytes
                .iter()
                .map(|&b| char::from(b))
                .collect::<String>()
                .trim_end_matches('\0')
                .to_owned());
        }
        0x03 => src.read_i8()?.to_string(),
        0x04 => src.read_u8()?.to_string(),
        0x05 => src.read_i16()?.to_string(),
        0x06 => src.read_u16()?.to_string(),
        0x07 => src.read_i32()?.to_string(),
        0x08 => src.read_u32()?.to_string(),
        0x09 => src.read_i64()?.to_string(),
        0x0A => src.read_u64()?.to_string(),
        0x0B => f32::from_le_bytes(src.read_array()?).to_string(),
        0x0C => f64::from_le_bytes(src.read_array()?).to_string(),
        // [MS-EVEN6] says one byte; Windows sends the four of a `BOOL`.
        0x0D => return Ok(bytes.iter().any(|&b| b != 0).to_string()),
        0x0E => {
            let mut text = String::with_capacity(bytes.len() * 2);
            for b in bytes {
                let _ = write!(text, "{b:02X}");
            }
            return Ok(text);
        }
        0x0F => format!("{{{}}}", Uuid::read(&mut src)?),
        0x10 if bytes.len() == 4 => format!("{:#x}", src.read_u32()?),
        0x10 | 0x15 => format!("{:#x}", src.read_u64()?),
        0x11 => file_time(src.read_u64()?),
        0x12 => {
            let mut fields = [0; 8];
            for field in &mut fields {
                *field = src.read_u16()?;
            }
            let [year, month, _, day, hour, minute, second, milliseconds] = fields;
            format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{milliseconds:03}Z")
        }
        0x13 => sid(&mut src)?,
        0x14 => format!("{:#x}", src.read_u32()?),
        _ => return Err(invalid(format!("a value of type {kind:#x}"))),
    };
    // A SID may have less than its length says.
    if !src.is_empty() && kind != 0x13 {
        return Err(invalid(format!("{} bytes for a value of type {kind:#x}", bytes.len())));
    }
    Ok(text)
}

/// `ticks` of 100 ns since 1601.
pub(crate) fn file_time(ticks: u64) -> String {
    let seconds = ticks / 10_000_000;
    let (days, seconds_of_day) = (seconds / 86_400, seconds % 86_400);
    // Years that start in March, from the one of 1600: a leap day is the last one.
    let days = days + 306;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = 1600 + era * 400 + year_of_era + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:07}Z",
        seconds_of_day / 3600,
        seconds_of_day / 60 % 60,
        seconds_of_day % 60,
        ticks % 10_000_000
    )
}
