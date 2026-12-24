//! A small tree of XML, for documents of strangers: no DTD, no entities but those of XML, and bounds for all that grows.

use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::ResolveResult;
use quick_xml::reader::NsReader;

use crate::{Error, Result};

/// A feed has seven levels.
pub(crate) const MAX_DEPTH: usize = 32;
/// The elements and attributes of a document.
const MAX_NODES: usize = 500_000;
const MAX_ATTRIBUTES: usize = 64;

#[derive(Debug, Default)]
pub(crate) struct Element {
    /// The local name.
    pub(crate) name: String,
    /// Those without a namespace.
    attributes: Vec<(String, String)>,
    children: Vec<Element>,
}

impl Element {
    pub(crate) fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    pub(crate) fn text(&self, name: &str) -> String {
        self.attribute(name).unwrap_or_default().to_owned()
    }

    /// An `xs:boolean`.
    pub(crate) fn flag(&self, name: &str) -> Option<bool> {
        match self.attribute(name)?.trim() {
            v if v == "1" || v.eq_ignore_ascii_case("true") => Some(true),
            v if v == "0" || v.eq_ignore_ascii_case("false") => Some(false),
            _ => None,
        }
    }

    pub(crate) fn children(&self) -> &[Element] {
        &self.children
    }

    pub(crate) fn named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }

    /// The `item`s in all children that are a `list`.
    pub(crate) fn list<'a>(&'a self, list: &'a str, item: &'a str) -> impl Iterator<Item = &'a Element> + 'a {
        self.named(list).flat_map(move |c| c.named(item))
    }
}

fn start(event: &BytesStart<'_>, nodes: &mut usize) -> Result<Element> {
    let mut attributes = Vec::new();
    *nodes += 1;
    for (index, attribute) in event.attributes().enumerate() {
        let attribute = attribute.map_err(Error::xml)?;
        *nodes += 1;
        if index >= MAX_ATTRIBUTES {
            return Err(Error::xml(format!(
                "more than {MAX_ATTRIBUTES} attributes of an element"
            )));
        }
        let name: &str = attribute.key.as_ref();
        // Declarations and extensions.
        if name == "xmlns" || name.contains(':') {
            continue;
        }
        let value = attribute
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(Error::xml)?;
        attributes.push((name.to_owned(), value.into_owned()));
    }
    if *nodes > MAX_NODES {
        return Err(Error::xml(format!("more than {MAX_NODES} elements and attributes")));
    }
    let name: &str = event.local_name().into_inner();
    Ok(Element {
        name: name.to_owned(),
        attributes,
        children: Vec::new(),
    })
}

/// The root of `document`, with the elements of `namespace` only: others are extensions. Text is left out, since a feed has
/// its values in attributes.
pub(crate) fn parse(document: &str, namespace: &str) -> Result<Element> {
    let mut reader = NsReader::from_str(document);
    let mut nodes = 0;
    let mut stack: Vec<Element> = Vec::new();
    // How deep the reader is in an element of another namespace.
    let mut foreign = 0_usize;
    let mut root = None;
    loop {
        let (found, event) = reader.read_resolved_event().map_err(Error::xml)?;
        let is_ours = matches!(found, ResolveResult::Bound(ns) if ns.0 == namespace);
        match event {
            Event::Start(_) | Event::Empty(_) if root.is_some() => {
                return Err(Error::xml("a second root element"));
            }
            Event::Start(e) => {
                if stack.len() + foreign >= MAX_DEPTH {
                    return Err(Error::xml(format!("elements nested deeper than {MAX_DEPTH}")));
                }
                let element = start(&e, &mut nodes)?;
                if foreign > 0 || !is_ours {
                    if stack.is_empty() {
                        return Err(Error::xml("the document is not a feed"));
                    }
                    foreign += 1;
                } else {
                    stack.push(element);
                }
            }
            Event::Empty(e) => {
                let element = start(&e, &mut nodes)?;
                match stack.last_mut() {
                    Some(parent) if foreign == 0 && is_ours => parent.children.push(element),
                    Some(_) => {}
                    None if is_ours => root = Some(element),
                    None => return Err(Error::xml("the document is not a feed")),
                }
            }
            Event::End(_) if foreign > 0 => foreign -= 1,
            Event::End(_) => {
                let element = stack.pop().ok_or_else(|| Error::xml("an end without a start"))?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(element),
                    None => root = Some(element),
                }
            }
            Event::DocType(_) => return Err(Error::xml("a DTD, which no feed has")),
            Event::GeneralRef(r) => {
                let name = r.xml10_content();
                let is_known = r.is_char_ref() || matches!(&*name, "lt" | "gt" | "amp" | "apos" | "quot");
                if !is_known {
                    return Err(Error::xml(format!("an unknown entity &{name};")));
                }
            }
            Event::Eof => {
                return match root {
                    Some(root) if stack.is_empty() => Ok(root),
                    _ => Err(Error::xml("the document ends too early")),
                };
            }
            Event::Text(_) | Event::CData(_) | Event::Comment(_) | Event::Decl(_) | Event::PI(_) => {}
        }
    }
}

/// Writes elements with attributes, indented.
pub(crate) struct Writer {
    out: String,
    open: Vec<&'static str>,
    /// The start tag is not closed yet.
    is_started: bool,
}

impl Writer {
    pub(crate) fn new() -> Self {
        Self {
            out: "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n".to_owned(),
            open: Vec::new(),
            is_started: false,
        }
    }

    pub(crate) fn start(&mut self, name: &'static str) -> &mut Self {
        self.finish_start();
        self.indent();
        self.out.push('<');
        self.out.push_str(name);
        self.open.push(name);
        self.is_started = true;
        self
    }

    pub(crate) fn attribute(&mut self, name: &str, value: &str) -> &mut Self {
        self.out.push(' ');
        self.out.push_str(name);
        self.out.push_str("=\"");
        for c in value.chars() {
            match c {
                '<' => self.out.push_str("&lt;"),
                '>' => self.out.push_str("&gt;"),
                '&' => self.out.push_str("&amp;"),
                '"' => self.out.push_str("&quot;"),
                '\t' => self.out.push_str("&#9;"),
                '\n' => self.out.push_str("&#10;"),
                '\r' => self.out.push_str("&#13;"),
                // No XML can have these.
                c if c < ' ' || matches!(c, '\u{FFFE}' | '\u{FFFF}') => self.out.push('\u{FFFD}'),
                c => self.out.push(c),
            }
        }
        self.out.push('"');
        self
    }

    /// Leaves out an empty value.
    pub(crate) fn text(&mut self, name: &str, value: &str) -> &mut Self {
        if !value.is_empty() {
            self.attribute(name, value);
        }
        self
    }

    pub(crate) fn flag(&mut self, name: &str, value: Option<bool>) -> &mut Self {
        if let Some(value) = value {
            self.attribute(name, if value { "true" } else { "false" });
        }
        self
    }

    pub(crate) fn end(&mut self) -> &mut Self {
        let name = self.open.pop().unwrap_or_default();
        if self.is_started {
            self.is_started = false;
            self.out.push_str(" />\r\n");
        } else {
            self.indent();
            self.out.push_str("</");
            self.out.push_str(name);
            self.out.push_str(">\r\n");
        }
        self
    }

    pub(crate) fn into_string(self) -> String {
        self.out
    }

    fn finish_start(&mut self) {
        if self.is_started {
            self.is_started = false;
            self.out.push_str(">\r\n");
        }
    }

    fn indent(&mut self) {
        self.out.extend(core::iter::repeat_n("  ", self.open.len()));
    }
}
