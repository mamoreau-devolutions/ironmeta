//! A minimal element tree for WS-Management responses: element and attribute names are kept by local name
//! (prefixes dropped), which is unambiguous in the messages WinRM sends.

use quick_xml::Reader;
use quick_xml::events::attributes::Attribute;
use quick_xml::events::{BytesStart, Event};

use crate::cim::Reference;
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
        self.attribute("nil").is_some_and(is_true)
    }
}

/// Whether an `xs:boolean` is true. White space around it means nothing: the client of Windows writes `"true "`.
pub(crate) fn is_true(value: &str) -> bool {
    matches!(value.trim(), "true" | "1")
}

fn split_name(raw: &str) -> Result<(Option<String>, String)> {
    Ok(match raw.split_once(':') {
        Some((prefix, local)) => (Some(prefix.to_owned()), local.to_owned()),
        None => (None, raw.to_owned()),
    })
}

/// The value of an attribute, as [`parse`] reads it.
pub(crate) fn attribute_value(attribute: &Attribute<'_>) -> Result<String> {
    quick_xml::escape::unescape(&attribute.value)
        .map(std::borrow::Cow::into_owned)
        .map_err(|error| Error::Xml(error.to_string()))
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
        attributes.push((local, attribute_value(&attribute)?));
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

/// The deepest element nesting [`parse`] accepts. WS-Management envelopes, embedded instances included, stay
/// far below it; a deeper document would make the recursive handling of the tree (dropping it included)
/// overflow the stack.
pub const MAX_DEPTH: usize = 256;

/// The most elements and attributes [`parse`] accepts. Each takes some 100 octets of memory, and as little as 4 in the
/// document.
pub const MAX_NODES: usize = 1_000_000;

/// The most attributes, namespace declarations included, of the elements that are open at one place of the document: each
/// one is compared with the others.
pub const MAX_ATTRIBUTES: usize = 1024;

/// How deep endpoint references are accepted in the selectors of endpoint references: the key of an association can
/// refer to another one. As the value of a selector is text, a reference there is read as an object path, and each
/// level doubles the escapes of the paths below.
pub const MAX_NESTED_REFERENCES: usize = 4;

/// The longest object path of a reference in a selector, in octets.
const MAX_NESTED_PATH: usize = 1024 * 1024;

/// Whether an element named `name`, below the elements of `stack`, is the reference of a selector.
fn is_nested_reference(stack: &[Element], name: &str) -> bool {
    name == "EndpointReference" && stack.last().is_some_and(|parent| parent.name == "Selector")
}

/// What [`parse`] has read, against its limits.
#[derive(Default)]
struct Limits {
    nodes: usize,
    /// The attributes of each open element.
    open: Vec<usize>,
    attributes: usize,
}

impl Limits {
    fn count(&mut self, e: &BytesStart<'_>, is_empty: bool) -> Result<()> {
        let allowed = MAX_ATTRIBUTES - self.attributes;
        // Without the search of duplicates, which `start` does.
        let attributes = e.attributes().with_checks(false).take(allowed + 1).count();
        if attributes > allowed {
            return Err(Error::Xml(format!("more than {MAX_ATTRIBUTES} attributes")));
        }
        self.nodes += 1 + attributes;
        if self.nodes > MAX_NODES {
            return Err(Error::Xml(format!("more than {MAX_NODES} elements and attributes")));
        }
        if !is_empty {
            self.attributes += attributes;
            self.open.push(attributes);
        }
        Ok(())
    }

    fn end(&mut self) {
        self.attributes -= self.open.pop().unwrap_or(0);
    }
}

/// Parses a document into its root element.
///
/// Line ends stay as they are, where XML 1.0 (2.11, 3.3.3) makes them LF, or spaces in an attribute: Windows writes a CR of
/// a value as it is, and its own client reads it so.
pub fn parse(document: &str) -> Result<Element> {
    let mut reader = Reader::from_str(document);
    let mut limits = Limits::default();
    let mut stack: Vec<Element> = Vec::new();
    loop {
        let event = reader.read_event().map_err(|err| Error::Xml(err.to_string()))?;
        match event {
            Event::Start(e) => {
                if stack.len() >= MAX_DEPTH {
                    return Err(Error::Xml(format!("elements nested deeper than {MAX_DEPTH}")));
                }
                limits.count(&e, false)?;
                let element = start(&e)?;
                if is_nested_reference(&stack, &element.name) {
                    let depth = (1..stack.len())
                        .filter(|&i| is_nested_reference(&stack[..i], &stack[i].name))
                        .count();
                    if depth >= MAX_NESTED_REFERENCES {
                        return Err(Error::Protocol(format!(
                            "references nested deeper than {MAX_NESTED_REFERENCES}"
                        )));
                    }
                }
                stack.push(element);
            }
            Event::Empty(e) => {
                limits.count(&e, true)?;
                let element = start(&e)?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(element),
                    None => return Ok(element),
                }
            }
            Event::End(_) => {
                limits.end();
                let element = stack.pop().ok_or_else(|| Error::Xml("unbalanced end tag".into()))?;
                // The references within this one are checked already.
                if is_nested_reference(&stack, &element.name)
                    && Reference::from_element(&element).is_some_and(|r| r.to_path().len() > MAX_NESTED_PATH)
                {
                    return Err(Error::Protocol(format!(
                        "a nested reference longer than {MAX_NESTED_PATH} octets"
                    )));
                }
                match stack.last_mut() {
                    Some(parent) => parent.children.push(element),
                    None => return Ok(element),
                }
            }
            Event::Text(t) => {
                if let Some(element) = stack.last_mut() {
                    element.text.push_str(&t);
                }
            }
            Event::CData(t) => {
                if let Some(element) = stack.last_mut() {
                    element.text.push_str(&t);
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
///
/// CR, LF and tab stay as they are, as Windows' client sends them: Windows does not read character references, `&#13;` would
/// be five characters of the value. Another parser than [`parse`] reads CR LF as LF.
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
    fn deep_nesting_is_refused() {
        let ok = format!("{}{}", "<a>".repeat(MAX_DEPTH), "</a>".repeat(MAX_DEPTH));
        assert!(parse(&ok).is_ok());
        let deep = format!("{}{}", "<a>".repeat(200_000), "</a>".repeat(200_000));
        assert!(parse(&deep).is_err());
    }

    // Some octets for each took 100 of memory, and more time than there is for the attributes of one element.
    #[test]
    fn too_many_nodes_are_refused() {
        let children = |count: usize| format!("<a>{}</a>", "<b/>".repeat(count));
        assert_eq!(parse(&children(MAX_NODES - 1)).unwrap().children.len(), MAX_NODES - 1);
        assert!(parse(&children(MAX_NODES)).is_err());
        let attributes = |count: usize| -> String { (0..count).map(|i| format!(" a{i}=''")).collect() };
        assert!(parse(&format!("<a{}/>", attributes(MAX_ATTRIBUTES))).is_ok());
        assert!(parse(&format!("<a{}/>", attributes(500_000))).is_err());
        // Those of elements that are closed do not count.
        let some = attributes(MAX_ATTRIBUTES / 2);
        assert!(parse(&format!("<r>{}</r>", format!("<a{some}><b{some}/></a>").repeat(3))).is_ok());
        assert!(parse(&format!("<a{some}><b{some}><c x=''/></b></a>")).is_err());
    }

    #[test]
    fn control_characters_survive_a_round_trip() {
        let text = "a\r\nb\tc\rd";
        // Windows reads no character reference.
        assert_eq!(escape(text), text);
        let element = parse(&format!("<e x=\"{0}\">{0}</e>", escape(text))).unwrap();
        assert_eq!(element.text, text);
        assert_eq!(element.attribute("x"), Some(text));
    }

    #[test]
    fn parses_tree() {
        let root = parse(
            r#"<?xml version="1.0"?><s:Envelope xmlns:s="x"><s:Body><a b="1&amp;2">x &lt; y&#65;</a><c xsi:nil="true "/></s:Body></s:Envelope>"#,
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
