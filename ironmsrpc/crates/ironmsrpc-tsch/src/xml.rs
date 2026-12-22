//! A small tree of XML elements, which keeps what the model of tasks does not know: comments, white space, the order
//! of the elements and their namespaces.

use core::fmt;
use core::str::FromStr;
use std::sync::Arc;

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult};
use quick_xml::events::{BytesRef, BytesStart, Event};
use quick_xml::{Reader, XmlVersion};

/// The XML namespace of tasks.
pub const TASK_NAMESPACE: &str = "http://schemas.microsoft.com/windows/2004/02/mit/task";

/// The levels of elements below the root that a document may have. The handling of the tree is recursive.
const MAX_DEPTH: usize = 128;
/// The longest document, in bytes.
const MAX_SIZE: usize = 4 << 20;
/// Tags, texts, comments and processing instructions of a document.
const MAX_NODES: usize = 200_000;
/// Attributes of an element, and namespaces in scope.
const MAX_ATTRIBUTES: usize = 256;

/// What the `xml` prefix always stands for.
const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";
const CTX: &str = "TaskXml";

/// An XML element of a task, with all it holds.
///
/// It gives access to what the model has no field for. It is made from text, which declares its namespace (that of
/// tasks is [`TASK_NAMESPACE`]), and `to_string` gives its text back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlElement {
    prefix: String,
    name: String,
    namespace: Arc<str>,
    /// The prefixes that the element declares, the empty one for the default namespace.
    declarations: Vec<(String, Arc<str>)>,
    attributes: Vec<Attribute>,
    nodes: Vec<Node>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Attribute {
    prefix: String,
    name: String,
    /// Empty without a prefix.
    namespace: Arc<str>,
    value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    Element(XmlElement),
    Text(String),
    CData(String),
    Comment(String),
    Instruction(String),
}

impl Node {
    fn element(&self) -> Option<&XmlElement> {
        match self {
            Self::Element(element) => Some(element),
            _ => None,
        }
    }
}

impl XmlElement {
    /// An empty element in the namespace of tasks.
    pub(crate) fn new(name: &str) -> Self {
        Self::with_prefix("", name)
    }

    fn with_prefix(prefix: &str, name: &str) -> Self {
        Self {
            prefix: prefix.to_owned(),
            name: name.to_owned(),
            namespace: Arc::from(TASK_NAMESPACE),
            declarations: Vec::new(),
            attributes: Vec::new(),
            nodes: Vec::new(),
        }
    }

    /// The name, without a prefix.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The namespace, empty if there is none.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// The value of the attribute `name`, which is in no namespace.
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|a| a.name == name && a.prefix.is_empty())
            .map(|a| a.value.as_str())
    }

    /// The text of the element and of those in it.
    pub fn text(&self) -> String {
        let mut text = String::new();
        self.collect_text(&mut text);
        text
    }

    fn collect_text(&self, out: &mut String) {
        for node in &self.nodes {
            match node {
                Node::Element(element) => element.collect_text(out),
                Node::Text(text) | Node::CData(text) => out.push_str(text),
                Node::Comment(_) | Node::Instruction(_) => {}
            }
        }
    }

    /// The elements in this one.
    pub fn children(&self) -> impl Iterator<Item = &Self> {
        self.nodes.iter().filter_map(Node::element)
    }

    /// The first element `name` in this one, in the namespace of tasks.
    pub fn child(&self, name: &str) -> Option<&Self> {
        self.children().find(|c| c.is(name))
    }

    /// Whether this is the element `name` of the namespace of tasks.
    pub(crate) fn is(&self, name: &str) -> bool {
        self.name == name && *self.namespace == *TASK_NAMESPACE
    }

    /// An empty element to put in this one, in the namespace of tasks.
    pub(crate) fn new_child(&self, name: &str) -> Self {
        let prefix = if *self.namespace == *TASK_NAMESPACE {
            self.prefix.as_str()
        } else {
            ""
        };
        Self::with_prefix(prefix, name)
    }

    /// The first element `name` in this one, which is added if there is none: in front of the first one that the
    /// schema puts after it, as `order` says.
    pub(crate) fn child_or_insert(&mut self, name: &str, order: &[&str]) -> &mut Self {
        let index = self
            .nodes
            .iter()
            .position(|n| n.element().is_some_and(|e| e.is(name)))
            .unwrap_or_else(|| {
                let after = order
                    .iter()
                    .position(|n| *n == name)
                    .and_then(|i| order.get(i + 1..))
                    .unwrap_or_default();
                let index = self
                    .nodes
                    .iter()
                    .position(|n| n.element().is_some_and(|e| after.iter().any(|a| e.is(a))))
                    .unwrap_or(self.nodes.len());
                self.nodes.insert(index, Node::Element(self.new_child(name)));
                index
            });
        match &mut self.nodes[index] {
            Node::Element(element) => element,
            _ => unreachable!("the index is that of an element"),
        }
    }

    pub(crate) fn remove_children(&mut self, name: &str) {
        self.nodes.retain(|n| !n.element().is_some_and(|e| e.is(name)));
    }

    pub(crate) fn push(&mut self, element: Self) {
        self.nodes.push(Node::Element(element));
    }

    /// Puts `elements` in the places of the ones there are, and what remains at the end. The rest stays.
    pub(crate) fn replace_elements(&mut self, elements: Vec<Self>) {
        let mut elements = elements.into_iter();
        self.nodes.retain_mut(|node| match node {
            Node::Element(element) => elements.next().map(|e| *element = e).is_some(),
            _ => true,
        });
        self.nodes.extend(elements.map(Node::Element));
    }

    /// Replaces all that the element holds. The text is one that [`check_text`] accepts.
    pub(crate) fn set_text(&mut self, text: String) {
        self.nodes.clear();
        if !text.is_empty() {
            self.nodes.push(Node::Text(text));
        }
    }

    /// Sets or removes the attribute `name`, which is in no namespace.
    pub(crate) fn set_attribute(&mut self, name: &'static str, value: Option<&str>) -> EncodeResult<()> {
        let index = self
            .attributes
            .iter()
            .position(|a| a.name == name && a.prefix.is_empty());
        match (value, index) {
            (None, None) => {}
            (None, Some(index)) => {
                self.attributes.remove(index);
            }
            (Some(value), index) => {
                check_text(name, value)?;
                match index {
                    Some(index) => value.clone_into(&mut self.attributes[index].value),
                    None => self.attributes.push(Attribute {
                        prefix: String::new(),
                        name: name.to_owned(),
                        namespace: Arc::from(""),
                        value: value.to_owned(),
                    }),
                }
            }
        }
        Ok(())
    }

    fn append_text(&mut self, text: &str) {
        if let Some(Node::Text(last)) = self.nodes.last_mut() {
            last.push_str(text);
        } else if !text.is_empty() {
            self.nodes.push(Node::Text(text.to_owned()));
        }
    }

    /// Writes the element where the prefixes in `scope` are declared.
    fn write<'a>(&'a self, out: &mut String, scope: &mut Vec<(&'a str, &'a str)>) {
        let outer = scope.len();
        scope.extend(self.declarations.iter().map(|(p, n)| (p.as_str(), &**n)));
        // An element that comes from another document, or from the model, may need more.
        let names = self
            .attributes
            .iter()
            .filter(|a| !a.prefix.is_empty())
            .map(|a| (a.prefix.as_str(), &*a.namespace));
        for (prefix, namespace) in core::iter::once((self.prefix.as_str(), &*self.namespace)).chain(names) {
            if find_namespace(scope.iter().copied(), prefix) != Some(namespace) {
                scope.push((prefix, namespace));
            }
        }

        out.push('<');
        push_name(out, &self.prefix, &self.name);
        for (prefix, namespace) in scope.iter().skip(outer) {
            out.push_str(if prefix.is_empty() { " xmlns" } else { " xmlns:" });
            out.push_str(prefix);
            push_value(out, namespace);
        }
        for attribute in &self.attributes {
            out.push(' ');
            push_name(out, &attribute.prefix, &attribute.name);
            push_value(out, &attribute.value);
        }
        if self.nodes.is_empty() {
            out.push_str(" />");
        } else {
            out.push('>');
            for node in &self.nodes {
                match node {
                    Node::Element(element) => element.write(out, scope),
                    Node::Text(text) => push_escaped(out, text, false),
                    Node::CData(text) => push_all(out, &["<![CDATA[", text, "]]>"]),
                    Node::Comment(text) => push_all(out, &["<!--", text, "-->"]),
                    Node::Instruction(text) => push_all(out, &["<?", text, "?>"]),
                }
            }
            out.push_str("</");
            push_name(out, &self.prefix, &self.name);
            out.push('>');
        }
        scope.truncate(outer);
    }
}

impl fmt::Display for XmlElement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        self.write(&mut out, &mut Vec::new());
        f.write_str(&out)
    }
}

impl FromStr for XmlElement {
    type Err = DecodeError;

    /// Reads a document, of which it keeps the root element. It refuses a DTD.
    fn from_str(document: &str) -> DecodeResult<Self> {
        let document = document.trim_start_matches('\u{FEFF}');
        if document.len() > MAX_SIZE {
            return Err(DecodeError::invalid_field(CTX, "document", "it is too long"));
        }
        let mut reader = Reader::from_str(document);
        reader.config_mut().check_comments = true;
        // The errors of the parser may quote the text, which may be anything: only the position is told.
        Parser::default().parse(&mut reader).map_err(|Malformed(reason)| {
            let position = usize::try_from(reader.buffer_position()).unwrap_or(usize::MAX);
            let before = document.as_bytes().get(..position).unwrap_or(document.as_bytes());
            let line = before.split(|b| *b == b'\n').count();
            DecodeError::invalid_field(CTX, "document", format!("{reason}, at line {line}"))
        })
    }
}

/// Why a document is refused.
struct Malformed(&'static str);

impl From<quick_xml::Error> for Malformed {
    fn from(_: quick_xml::Error) -> Self {
        Self("it is not well-formed")
    }
}

/// The elements that are open, and what is declared in them.
#[derive(Default)]
struct Parser {
    /// With the number of namespaces in scope outside of each.
    open: Vec<(XmlElement, usize)>,
    scope: Vec<(String, Arc<str>)>,
    root: Option<XmlElement>,
    nodes: usize,
}

impl Parser {
    fn parse(mut self, reader: &mut Reader<&[u8]>) -> Result<XmlElement, Malformed> {
        let mut first = true;
        loop {
            let event = reader.read_event()?;
            self.nodes += 1;
            if self.nodes > MAX_NODES {
                return Err(Malformed("it has too many elements"));
            }
            match event {
                Event::Start(e) => self.start(&e)?,
                Event::Empty(e) => {
                    self.start(&e)?;
                    self.end()?;
                }
                Event::End(_) => self.end()?,
                Event::Text(t) => {
                    let text = t.xml10_content();
                    if text.contains("]]>") {
                        return Err(Malformed("it is not well-formed"));
                    }
                    self.text(&text)?;
                }
                Event::GeneralRef(r) => {
                    let c = resolve(&r)?;
                    let mut buffer = [0; 4];
                    let text = c.encode_utf8(&mut buffer);
                    match self.open.last_mut() {
                        Some((element, _)) => element.append_text(checked(text)?),
                        None => return Err(Malformed("it has text outside of its element")),
                    }
                }
                Event::CData(t) => {
                    let text = checked(&t.xml10_content())?.to_owned();
                    match self.open.last_mut() {
                        Some((element, _)) => element.nodes.push(Node::CData(text)),
                        None => return Err(Malformed("it has text outside of its element")),
                    }
                }
                // Those outside of the root element are dropped.
                Event::Comment(t) => {
                    let text = t.xml10_content();
                    // Written back, the last hyphen would make `--->`.
                    if text.ends_with('-') {
                        return Err(Malformed("it is not well-formed"));
                    }
                    self.push(Node::Comment(checked(&text)?.to_owned()));
                }
                Event::PI(p) => {
                    let text: &str = &p;
                    let target = text.split([' ', '\t', '\r', '\n']).next().unwrap_or_default();
                    if !is_name(target) || target.eq_ignore_ascii_case("xml") {
                        return Err(Malformed("it is not well-formed"));
                    }
                    self.push(Node::Instruction(checked(text)?.to_owned()));
                }
                Event::Decl(_) if first => {}
                Event::Decl(_) => return Err(Malformed("it is not well-formed")),
                Event::DocType(_) => return Err(Malformed("it has a DTD")),
                Event::Eof => {
                    return match self.root {
                        Some(root) if self.open.is_empty() => Ok(root),
                        _ => Err(Malformed("it ends too early")),
                    };
                }
            }
            first = false;
        }
    }

    fn start(&mut self, e: &BytesStart<'_>) -> Result<(), Malformed> {
        if self.open.len() > MAX_DEPTH {
            return Err(Malformed("its elements are too deep"));
        }
        if self.root.is_some() {
            return Err(Malformed("it has several root elements"));
        }
        let outer = self.scope.len();
        let mut declarations = Vec::new();
        let mut attributes: Vec<Attribute> = Vec::new();
        for (i, attribute) in e.attributes().enumerate() {
            if i >= MAX_ATTRIBUTES {
                return Err(Malformed("an element has too many attributes"));
            }
            let attribute = attribute.map_err(|_| Malformed("it is not well-formed"))?;
            if attribute.value.contains('<') {
                return Err(Malformed("it is not well-formed"));
            }
            let value = attribute.normalized_value(XmlVersion::Implicit1_0)?;
            let value = checked(&value)?;
            let (prefix, name) = split_name(attribute.key.as_ref())?;
            let declared = match (prefix, name) {
                ("", "xmlns") => "",
                ("xmlns", name) => name,
                _ => {
                    attributes.push(Attribute {
                        prefix: prefix.to_owned(),
                        name: name.to_owned(),
                        namespace: Arc::from(""),
                        value: value.to_owned(),
                    });
                    continue;
                }
            };
            // The prefix `xml` needs no declaration, and may have only this one.
            if declared == "xml" && value == XML_NAMESPACE {
                continue;
            }
            if matches!(declared, "xml" | "xmlns") || (value.is_empty() && !declared.is_empty()) {
                return Err(Malformed("a namespace is not valid"));
            }
            declarations.push((declared.to_owned(), Arc::from(value)));
        }
        self.scope.extend(declarations.iter().cloned());
        if self.scope.len() > MAX_ATTRIBUTES {
            return Err(Malformed("it has too many namespaces"));
        }

        for i in 0..attributes.len() {
            if attributes[i].prefix.is_empty() {
                continue;
            }
            let namespace = self.namespace(&attributes[i].prefix)?;
            let name = &attributes[i].name;
            if attributes
                .iter()
                .take(i)
                .any(|a| a.name == *name && a.namespace == namespace)
            {
                return Err(Malformed("an element has an attribute twice"));
            }
            attributes[i].namespace = namespace;
        }
        let name = e.name();
        let (prefix, name) = split_name(name.as_ref())?;
        let element = XmlElement {
            prefix: prefix.to_owned(),
            name: name.to_owned(),
            namespace: self.namespace(prefix)?,
            declarations,
            attributes,
            nodes: Vec::new(),
        };
        self.open.push((element, outer));
        Ok(())
    }

    fn end(&mut self) -> Result<(), Malformed> {
        let (element, outer) = self.open.pop().ok_or(Malformed("it is not well-formed"))?;
        self.scope.truncate(outer);
        if self.open.is_empty() {
            self.root = Some(element);
        } else {
            self.push(Node::Element(element));
        }
        Ok(())
    }

    fn text(&mut self, text: &str) -> Result<(), Malformed> {
        let text = checked(text)?;
        match self.open.last_mut() {
            Some((element, _)) => element.append_text(text),
            None if text.bytes().all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')) => {}
            None => return Err(Malformed("it has text outside of its element")),
        }
        Ok(())
    }

    /// Adds a node to the innermost element, if there is one.
    fn push(&mut self, node: Node) {
        if let Some((element, _)) = self.open.last_mut() {
            element.nodes.push(node);
        }
    }

    fn namespace(&self, prefix: &str) -> Result<Arc<str>, Malformed> {
        if let Some((_, namespace)) = self.scope.iter().rev().find(|(p, _)| p == prefix) {
            return Ok(Arc::clone(namespace));
        }
        find_namespace(core::iter::empty(), prefix)
            .map(Arc::from)
            .ok_or(Malformed("a prefix has no namespace"))
    }
}

/// What a prefix stands for, with the innermost declarations at the end of `scope`.
fn find_namespace<'a>(scope: impl DoubleEndedIterator<Item = (&'a str, &'a str)>, prefix: &str) -> Option<&'a str> {
    let declared = scope.rev().find(|(p, _)| *p == prefix).map(|(_, n)| n);
    declared.or(match prefix {
        "" => Some(""),
        "xml" => Some(XML_NAMESPACE),
        _ => None,
    })
}

/// The prefix, empty if there is none, and the local name.
fn split_name(name: &str) -> Result<(&str, &str), Malformed> {
    let (prefix, local) = match name.split_once(':') {
        Some((prefix, local)) if is_name(prefix) => (prefix, local),
        Some(_) => return Err(Malformed("a name is not valid")),
        None => ("", name),
    };
    if is_name(local) {
        Ok((prefix, local))
    } else {
        Err(Malformed("a name is not valid"))
    }
}

/// Whether this is a name without a colon.
fn is_name(name: &str) -> bool {
    let is_start = |c: char| {
        matches!(c,
            'A'..='Z' | '_' | 'a'..='z' | '\u{C0}'..='\u{D6}' | '\u{D8}'..='\u{F6}' | '\u{F8}'..='\u{2FF}'
            | '\u{370}'..='\u{37D}' | '\u{37F}'..='\u{1FFF}' | '\u{200C}'..='\u{200D}' | '\u{2070}'..='\u{218F}'
            | '\u{2C00}'..='\u{2FEF}' | '\u{3001}'..='\u{D7FF}' | '\u{F900}'..='\u{FDCF}'
            | '\u{FDF0}'..='\u{FFFD}' | '\u{10000}'..='\u{EFFFF}')
    };
    let is_other =
        |c: char| matches!(c, '-' | '.' | '0'..='9' | '\u{B7}' | '\u{300}'..='\u{36F}' | '\u{203F}'..='\u{2040}');
    name.starts_with(is_start) && name.chars().all(|c| is_start(c) || is_other(c))
}

fn resolve(reference: &BytesRef<'_>) -> Result<char, Malformed> {
    if let Some(c) = reference.resolve_char_ref()? {
        return Ok(c);
    }
    let name: &str = reference;
    Ok(match name {
        "lt" => '<',
        "gt" => '>',
        "amp" => '&',
        "apos" => '\'',
        "quot" => '"',
        _ => return Err(Malformed("it has an unknown entity")),
    })
}

fn is_allowed(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..)
}

fn checked(text: &str) -> Result<&str, Malformed> {
    if text.chars().all(is_allowed) {
        Ok(text)
    } else {
        Err(Malformed("it has a character that XML does not allow"))
    }
}

/// Refuses what XML cannot hold.
pub(crate) fn check_text(field: &'static str, text: &str) -> EncodeResult<()> {
    if text.chars().all(is_allowed) {
        Ok(())
    } else {
        Err(EncodeError::invalid_field(
            CTX,
            field,
            "the text has a character that XML does not allow",
        ))
    }
}

fn push_all(out: &mut String, texts: &[&str]) {
    for text in texts {
        out.push_str(text);
    }
}

fn push_name(out: &mut String, prefix: &str, name: &str) {
    if !prefix.is_empty() {
        out.push_str(prefix);
        out.push(':');
    }
    out.push_str(name);
}

fn push_value(out: &mut String, value: &str) {
    out.push_str("=\"");
    push_escaped(out, value, true);
    out.push('"');
}

/// A parser makes a line feed of a literal carriage return, and in attributes a space of any white space: they are
/// written as references.
fn push_escaped(out: &mut String, text: &str, attribute: bool) {
    for c in text.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\r' => out.push_str("&#xD;"),
            '"' if attribute => out.push_str("&quot;"),
            '\n' if attribute => out.push_str("&#xA;"),
            '\t' if attribute => out.push_str("&#x9;"),
            c => out.push(c),
        }
    }
}
