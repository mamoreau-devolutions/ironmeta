//! An XML document as a tree.

use core::fmt::Write as _;
use std::borrow::Cow;

use ironldap_core::{DecodeError, DecodeResult};

pub use crate::value::{DateTime, DateTimeKind, Decimal, Text, XmlStr};

/// The namespace of the prefix `xml`, which needs no declaration.
pub(crate) const XML_NAMESPACE: XmlStr = XmlStr::from_static("http://www.w3.org/XML/1998/namespace");

/// An element. Its namespace is known: the reader finds it from the prefix, and the writer declares the prefix where it
/// is not in scope.
#[derive(Clone, Debug, PartialEq)]
pub struct Element {
    /// Empty for the default namespace.
    pub prefix: XmlStr,
    /// Empty for no namespace.
    pub namespace: XmlStr,
    pub name: XmlStr,
    /// The namespaces declared here, as prefix and URI. Only those that a value uses have to be here.
    pub declarations: Vec<(XmlStr, XmlStr)>,
    pub attributes: Vec<Attribute>,
    pub children: Vec<Node>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Attribute {
    /// Empty when the attribute has no namespace.
    pub prefix: XmlStr,
    pub namespace: XmlStr,
    pub name: XmlStr,
    pub value: Text,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Node {
    Element(Element),
    Text(Text),
}

impl Element {
    pub fn new(prefix: impl Into<XmlStr>, namespace: impl Into<XmlStr>, name: impl Into<XmlStr>) -> Self {
        Self {
            prefix: prefix.into(),
            namespace: namespace.into(),
            name: name.into(),
            declarations: Vec::new(),
            attributes: Vec::new(),
            children: Vec::new(),
        }
    }

    /// Adds a child element.
    #[must_use]
    pub fn with_child(mut self, child: Self) -> Self {
        self.children.push(Node::Element(child));
        self
    }

    /// Adds content.
    #[must_use]
    pub fn with_text(mut self, text: impl Into<Text>) -> Self {
        self.children.push(Node::Text(text.into()));
        self
    }

    /// Adds an attribute; without a namespace, `prefix` and `namespace` are empty.
    #[must_use]
    pub fn with_attribute(
        mut self,
        prefix: impl Into<XmlStr>,
        namespace: impl Into<XmlStr>,
        name: impl Into<XmlStr>,
        value: impl Into<Text>,
    ) -> Self {
        self.attributes.push(Attribute {
            prefix: prefix.into(),
            namespace: namespace.into(),
            name: name.into(),
            value: value.into(),
        });
        self
    }

    /// Declares a prefix that a value uses, such as the `xsd` of `xsd:string`.
    #[must_use]
    pub fn with_declaration(mut self, prefix: impl Into<XmlStr>, namespace: impl Into<XmlStr>) -> Self {
        self.declarations.push((prefix.into(), namespace.into()));
        self
    }

    pub fn is(&self, namespace: &str, name: &str) -> bool {
        self.name == name && self.namespace == namespace
    }

    /// The child elements.
    pub fn elements(&self) -> impl Iterator<Item = &Self> {
        self.children.iter().filter_map(|node| match node {
            Node::Element(element) => Some(element),
            Node::Text(_) => None,
        })
    }

    /// The first child element of this name.
    pub fn child(&self, namespace: &str, name: &str) -> Option<&Self> {
        self.elements().find(|element| element.is(namespace, name))
    }

    /// The value of an attribute, whose `namespace` is empty when it has none.
    pub fn attribute(&self, namespace: &str, name: &str) -> Option<&Text> {
        self.attributes
            .iter()
            .find(|attribute| attribute.name == name && attribute.namespace == namespace)
            .map(|attribute| &attribute.value)
    }

    fn values(&self) -> impl Iterator<Item = &Text> {
        self.children.iter().filter_map(|node| match node {
            Node::Text(text) => Some(text),
            Node::Element(_) => None,
        })
    }

    /// The characters of the element, without those of its children.
    pub fn text(&self) -> Cow<'_, str> {
        let mut values = self.values();
        let first = values.next().map(Text::to_text).unwrap_or_default();
        values.fold(first, |text, value| text + value.to_text())
    }

    /// The bytes of an element whose content is base64. A writer may send them in several records.
    pub fn bytes(&self) -> DecodeResult<Vec<u8>> {
        use base64::Engine as _;

        if self.values().all(|value| matches!(value, Text::Bytes(_))) {
            let mut bytes = Vec::new();
            for value in self.values() {
                if let Text::Bytes(value) = value {
                    bytes.extend_from_slice(value);
                }
            }
            return Ok(bytes);
        }
        let mut text = self.text().into_owned();
        text.retain(|c| !c.is_ascii_whitespace());
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .map_err(|_| DecodeError::invalid_field("XML", "content", "it is not base64"))
    }

    /// The document as text, for diagnostics: it shows every value, passwords too.
    pub fn to_xml(&self) -> String {
        let mut out = String::new();
        self.write_xml(&mut out);
        out
    }

    fn write_xml(&self, out: &mut String) {
        let name = |prefix: &XmlStr, name: &XmlStr| {
            if prefix.is_empty() {
                name.to_string()
            } else {
                format!("{prefix}:{name}")
            }
        };
        let tag = name(&self.prefix, &self.name);
        let _ = write!(out, "<{tag}");
        for (prefix, uri) in &self.declarations {
            let _ = write!(out, " xmlns{}{prefix}=\"", if prefix.is_empty() { "" } else { ":" });
            escape(out, uri, true);
            out.push('"');
        }
        for attribute in &self.attributes {
            let _ = write!(out, " {}=\"", name(&attribute.prefix, &attribute.name));
            escape(out, &attribute.value.to_text(), true);
            out.push('"');
        }
        out.push('>');
        for node in &self.children {
            match node {
                Node::Element(element) => element.write_xml(out),
                Node::Text(text) => escape(out, &text.to_text(), false),
            }
        }
        let _ = write!(out, "</{tag}>");
    }
}

fn escape(out: &mut String, text: &str, attribute: bool) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if attribute => out.push_str("&quot;"),
            '\t' | '\n' if !attribute => out.push(c),
            '\0'..'\u{20}' | '\u{FFFE}' | '\u{FFFF}' => {
                let _ = write!(out, "&#{};", u32::from(c));
            }
            _ => out.push(c),
        }
    }
}
