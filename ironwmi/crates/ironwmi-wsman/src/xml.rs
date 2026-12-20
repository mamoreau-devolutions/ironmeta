//! A minimal element tree for WS-Management responses: element and attribute names are kept by local name
//! (prefixes dropped), which is unambiguous in the messages WinRM sends.

use quick_xml::Reader;
use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};

use crate::error::{Error, Result};

/// An XML element.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Element {
    /// Local name.
    pub name: String,
    /// The prefix of the name, if any.
    pub prefix: Option<String>,
    /// Attributes by local name, in document order.
    pub attributes: Vec<(String, String)>,
    /// Character data directly in this element, concatenated.
    pub text: String,
    pub children: Vec<Element>,
}

impl Element {
    /// The first child named `name` (local name, ASCII case-sensitive).
    pub fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find(|c| c.name == name)
    }

    /// The children named `name`.
    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }

    /// Follows a path of child names.
    pub fn path(&self, names: &[&str]) -> Option<&Element> {
        names.iter().try_fold(self, |element, name| element.child(name))
    }

    /// The value of the attribute with local name `name`.
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    /// `xsi:nil="true"`.
    pub fn is_nil(&self) -> bool {
        matches!(self.attribute("nil"), Some("true" | "1"))
    }
}

fn split_name(raw: &str) -> Result<(Option<String>, String)> {
    Ok(match raw.split_once(':') {
        Some((prefix, local)) => (Some(prefix.to_owned()), local.to_owned()),
        None => (None, raw.to_owned()),
    })
}

fn start(e: &BytesStart<'_>) -> Result<Element> {
    let (prefix, name) = split_name(e.name().as_ref())?;
    let mut attributes = Vec::new();
    for attribute in e.attributes() {
        let attribute = attribute.map_err(|err| Error::Xml(err.to_string()))?;
        let (prefix, local) = split_name(attribute.key.as_ref())?;
        if prefix.as_deref() == Some("xmlns") || (prefix.is_none() && local == "xmlns") {
            continue;
        }
        let value = attribute
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|err| Error::Xml(err.to_string()))?;
        attributes.push((local, value.into_owned()));
    }
    Ok(Element {
        name,
        prefix,
        attributes,
        ..Element::default()
    })
}

fn entity(name: &str) -> Option<char> {
    Some(match name {
        "lt" => '<',
        "gt" => '>',
        "amp" => '&',
        "apos" => '\'',
        "quot" => '"',
        _ => return None,
    })
}

/// Parses a document into its root element.
pub fn parse(document: &str) -> Result<Element> {
    let mut reader = Reader::from_str(document);
    let mut stack: Vec<Element> = Vec::new();
    loop {
        let event = reader.read_event().map_err(|err| Error::Xml(err.to_string()))?;
        match event {
            Event::Start(e) => stack.push(start(&e)?),
            Event::Empty(e) => {
                let element = start(&e)?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(element),
                    None => return Ok(element),
                }
            }
            Event::End(_) => {
                let element = stack.pop().ok_or_else(|| Error::Xml("unbalanced end tag".into()))?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(element),
                    None => return Ok(element),
                }
            }
            Event::Text(t) => {
                if let Some(element) = stack.last_mut() {
                    element.text.push_str(&t.xml10_content());
                }
            }
            Event::CData(t) => {
                if let Some(element) = stack.last_mut() {
                    element.text.push_str(&t.xml10_content());
                }
            }
            Event::GeneralRef(r) => {
                let c = if r.is_char_ref() {
                    r.resolve_char_ref().map_err(|err| Error::Xml(err.to_string()))?
                } else {
                    entity(&r.xml10_content())
                };
                let c = c.ok_or_else(|| Error::Xml(format!("unknown entity &{};", r.xml10_content())))?;
                if let Some(element) = stack.last_mut() {
                    element.text.push(c);
                }
            }
            Event::Eof => return Err(Error::Xml("document ended inside an element".into())),
            Event::Comment(_) | Event::Decl(_) | Event::PI(_) | Event::DocType(_) => {}
        }
    }
}

/// Escapes text for element content and attribute values.
pub fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '&' => escaped.push_str("&amp;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            c => escaped.push(c),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tree() {
        let root = parse(
            r#"<?xml version="1.0"?><s:Envelope xmlns:s="x"><s:Body><a b="1&amp;2">x &lt; y&#65;</a><c xsi:nil="true"/></s:Body></s:Envelope>"#,
        )
        .unwrap();
        assert_eq!(root.name, "Envelope");
        let a = root.path(&["Body", "a"]).unwrap();
        assert_eq!(a.text, "x < yA");
        assert_eq!(a.attribute("b"), Some("1&2"));
        assert!(root.path(&["Body", "c"]).unwrap().is_nil());
        assert_eq!(escape("<a&'\">"), "&lt;a&amp;&apos;&quot;&gt;");
    }
}
