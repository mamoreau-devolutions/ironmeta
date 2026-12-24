//! The other side of [`operations`](crate::operations): the requests as a server or a proxy reads them, and the answers.

use ironldap_core::{DecodeError, DecodeResult, EncodeResult};
use ironldap_pdu::{Control, Filter, SearchRequest, SearchScope, ValueRange};

use crate::operations::{
    ACTION_ENUMERATE, ACTION_GET, ACTION_PULL, ACTION_RELEASE, DATA, DIRECTORY_ACCESS, ENUMERATION, LDAP_QUERY, Object,
    Page, ROOT_DSE, SELECTION, Syntax, controls_element, element, read_controls, wsen,
};
use crate::soap::{AD, Message};
use crate::xml::{Element, Text};

/// A request that reads the directory.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Request {
    Get(GetRequest),
    Enumerate(EnumerateRequest),
    Pull(PullRequest),
    /// Ends the search that has this context.
    Release(String),
}

/// Which attributes a request asks for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Selection {
    /// Those that LDAP gives by default. `true` also when the request names none.
    pub all: bool,
    /// Those of the directory, as LDAP names them, with the range of values asked for.
    pub names: Vec<String>,
    /// Those that the web services make: `objectReferenceProperty`, `container-hierarchy-parent`, `distinguishedName` and
    /// `relativeDistinguishedName`.
    pub synthetic: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GetRequest {
    /// A DN or a GUID; empty for the root DSE.
    pub object: String,
    /// `None` for the whole object, whose answer has another form.
    pub selection: Option<Selection>,
    pub controls: Vec<Control>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct EnumerateRequest {
    /// The base may be a GUID, and is `None` for the domain.
    pub base: Option<String>,
    pub scope: SearchScope,
    pub filter: Filter,
    pub selection: Selection,
    /// The attribute, and `true` for ascending order.
    pub sort: Option<(String, bool)>,
}

impl EnumerateRequest {
    /// The same search for LDAP, below `base`. The attributes are only those of the directory.
    pub fn to_search(&self, base: &str) -> SearchRequest {
        let mut search = SearchRequest::new(base, self.scope, self.filter.clone());
        search.attributes = self.selection.to_attributes();
        search
    }
}

impl Selection {
    /// The attributes that a search of LDAP asks for.
    pub fn to_attributes(&self) -> Vec<String> {
        let all = self.all.then(|| "*".to_owned());
        all.into_iter().chain(self.names.iter().cloned()).collect()
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PullRequest {
    pub context: String,
    /// The most objects to give, 1 by default.
    pub count: u32,
    pub controls: Vec<Control>,
}

impl Request {
    /// `None` when `message` is a request of another kind.
    pub fn read(message: &Message) -> DecodeResult<Option<Self>> {
        let body = |namespace, name: &str| {
            let found = message.body.iter().find(|element| element.is(namespace, name));
            found.ok_or_else(|| invalid(format!("its body has no {name}")))
        };
        Ok(Some(match message.action.as_str() {
            ACTION_GET => Self::Get(read_get(message)?),
            ACTION_ENUMERATE => Self::Enumerate(read_enumerate(body(ENUMERATION, "Enumerate")?)?),
            ACTION_PULL => {
                let pull = body(ENUMERATION, "Pull")?;
                let count = pull
                    .child(ENUMERATION, "MaxElements")
                    .map(|count| count.text().trim().parse());
                Self::Pull(PullRequest {
                    context: context(pull)?,
                    count: count
                        .unwrap_or(Ok(1))
                        .ok()
                        .filter(|count| *count > 0)
                        .ok_or_else(|| invalid("it asks for a number of objects that is not valid"))?,
                    controls: read_controls(pull.elements())?,
                })
            }
            ACTION_RELEASE => Self::Release(context(body(ENUMERATION, "Release")?)?),
            _ => return Ok(None),
        }))
    }
}

/// The LDAP port that says which directory of the server a request is for.
pub fn directory_port(message: &Message) -> DecodeResult<u16> {
    let instance = message.header("instance").map(|header| header.text().trim().to_owned());
    let port = instance
        .as_deref()
        .and_then(|value| value.strip_prefix("ldap:")?.parse().ok());
    port.ok_or_else(|| invalid("it does not say for which directory it is"))
}

fn invalid(reason: impl Into<String>) -> DecodeError {
    DecodeError::invalid_field("ADWS request", "message", reason)
}

fn context(parent: &Element) -> DecodeResult<String> {
    let context = parent.child(ENUMERATION, "EnumerationContext");
    context
        .map(|context| context.text().trim().to_owned())
        .ok_or_else(|| invalid("it has no context"))
}

/// The reference to an object, as LDAP has it: the root DSE has no name.
fn reference(text: &str) -> String {
    let text = text.trim();
    if text == ROOT_DSE { "" } else { text }.to_owned()
}

fn read_get(message: &Message) -> DecodeResult<GetRequest> {
    let object = message
        .header("objectReferenceProperty")
        .ok_or_else(|| invalid("it does not say which object it is for"))?;
    let partial = message
        .body
        .iter()
        .find(|element| element.is(DIRECTORY_ACCESS, "BaseObjectSearchRequest"));
    let controls = match partial {
        Some(partial) => read_controls(partial.elements())?,
        None => read_controls(&message.body)?,
    };
    let selection = partial.map(|partial| {
        check_dialect(partial)?;
        let names = partial
            .elements()
            .filter(|name| name.is(DIRECTORY_ACCESS, "AttributeType"));
        read_selection(names, &[partial])
    });
    Ok(GetRequest {
        object: reference(&object.text()),
        selection: selection.transpose()?,
        controls,
    })
}

fn check_dialect(element: &Element) -> DecodeResult<()> {
    let dialect = element.attribute("", "Dialect").map(Text::to_text).unwrap_or_default();
    if dialect.trim() == SELECTION {
        Ok(())
    } else {
        Err(invalid("it names attributes in another language"))
    }
}

/// `parents` are the elements around the names, which can declare their prefixes, the nearest one first.
fn read_selection<'a>(elements: impl Iterator<Item = &'a Element>, parents: &[&Element]) -> DecodeResult<Selection> {
    let mut selection = Selection::default();
    let mut is_empty = true;
    for element in elements {
        is_empty = false;
        let (is_data, mut name) = attribute_name(element, parents)?;
        if !is_data {
            match name.as_str() {
                "all" => selection.all = true,
                "objectReferenceProperty"
                | "container-hierarchy-parent"
                | "distinguishedName"
                | "relativeDistinguishedName" => selection.synthetic.push(name),
                _ => return Err(invalid(format!("the web services have no attribute {name}"))),
            }
            continue;
        }
        if let Some(low) = element.attribute("", "RangeLow") {
            let high = element
                .attribute("", "RangeHigh")
                .map_or_else(|| "*".into(), Text::to_text);
            name = format!("{name};range={}-{}", low.to_text().trim(), high.trim());
            if ValueRange::parse_description(&name).is_none() {
                return Err(invalid("a range is not valid"));
            }
        }
        selection.names.push(name);
    }
    selection.all |= is_empty;
    Ok(selection)
}

/// Reads the name of an attribute, and `true` when it is of the directory.
fn attribute_name(element: &Element, parents: &[&Element]) -> DecodeResult<(bool, String)> {
    let text = element.text();
    let text = text.trim();
    let (prefix, name) = text.split_once(':').unwrap_or(("", text));
    let declared = core::iter::once(element)
        .chain(parents.iter().copied())
        .flat_map(|element| &element.declarations)
        .find(|(declared, _)| declared.as_str() == prefix)
        .map(|(_, namespace)| namespace.as_str());
    // The declaration can also be further out, where it is no longer seen: these are the usual prefixes.
    let is_data = match declared.unwrap_or(prefix) {
        DATA | "addata" => true,
        AD | "ad" => false,
        _ => return Err(invalid("an attribute has a prefix that is not known")),
    };
    let valid = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    if name.is_empty() || !name.chars().all(valid) {
        return Err(invalid("the name of an attribute is not valid"));
    }
    Ok((is_data, name.to_owned()))
}

fn read_enumerate(request: &Element) -> DecodeResult<EnumerateRequest> {
    let (mut base, mut scope) = (None, SearchScope::WholeSubtree);
    let mut filter = Filter::present("objectClass");
    if let Some(element) = request.child(ENUMERATION, "Filter") {
        let dialect = element.attribute("", "Dialect").map(Text::to_text).unwrap_or_default();
        if dialect.trim() != LDAP_QUERY {
            return Err(invalid("its filter is in another language"));
        }
        let query = element
            .child(LDAP_QUERY, "LdapQuery")
            .ok_or_else(|| invalid("its filter is empty"))?;
        let part = |name: &'static str| {
            let part = query.child(LDAP_QUERY, name).map(|part| part.text().trim().to_owned());
            part.ok_or_else(|| invalid(format!("its filter has no {name}")))
        };
        filter = Filter::parse(&part("Filter")?).map_err(|error| invalid(error.to_string()))?;
        base = Some(reference(&part("BaseObject")?));
        scope = match part("Scope")?.to_ascii_lowercase().as_str() {
            "base" => SearchScope::BaseObject,
            "onelevel" => SearchScope::SingleLevel,
            "subtree" => SearchScope::WholeSubtree,
            _ => return Err(invalid("its scope is not known")),
        };
    }
    let selection = match request.child(AD, "Selection") {
        Some(selection) => {
            check_dialect(selection)?;
            let names = selection.elements().filter(|name| name.is(AD, "SelectionProperty"));
            read_selection(names, &[selection, request])?
        }
        None => Selection {
            all: true,
            ..Selection::default()
        },
    };
    let sort = request.child(AD, "Sorting").map(|sorting| {
        check_dialect(sorting)?;
        let property = sorting
            .child(AD, "SortingProperty")
            .ok_or_else(|| invalid("it does not say what to sort by"))?;
        let (is_data, name) = attribute_name(property, &[sorting, request])?;
        if !is_data {
            return Err(invalid("it sorts by an attribute that the directory does not have"));
        }
        let ascending = property.attribute("", "Ascending").map(Text::to_text);
        Ok((
            name,
            !matches!(ascending.as_deref().map(str::trim), Some("false" | "0")),
        ))
    });
    Ok(EnumerateRequest {
        base,
        scope,
        filter,
        selection,
        sort: sort.transpose()?,
    })
}

fn response(request: &Message, body: Element) -> Message {
    let mut message = Message::response(format!("{}Response", request.action), request.message_id.clone());
    message.body.push(body);
    message
}

/// The answer to a [`GetRequest`].
pub fn get_response(
    request: &Message,
    selection: Option<&Selection>,
    object: &Object,
    syntax: impl Fn(&str) -> Syntax,
) -> EncodeResult<Message> {
    if selection.is_none() {
        let mut message = response(request, object.to_element(syntax)?);
        if !object.controls.is_empty() {
            message.body.push(controls_element(&object.controls));
        }
        return Ok(message);
    }
    let da = |name| element("da", DIRECTORY_ACCESS, name);
    let mut body = da("BaseObjectSearchResponse");
    for attribute in object.attribute_elements(syntax)? {
        body = body.with_child(da("PartialAttribute").with_child(attribute));
    }
    if !object.controls.is_empty() {
        body = body.with_child(controls_element(&object.controls));
    }
    Ok(response(request, body))
}

/// The answer to an [`EnumerateRequest`].
pub fn enumerate_response(request: &Message, context: &str) -> Message {
    let context = wsen("EnumerationContext").with_text(context);
    response(request, wsen("EnumerateResponse").with_child(context))
}

/// The answer to a [`PullRequest`].
pub fn pull_response(request: &Message, page: &Page, syntax: impl Fn(&str) -> Syntax) -> EncodeResult<Message> {
    let mut body = wsen("PullResponse");
    if let Some(context) = &page.context {
        body = body.with_child(wsen("EnumerationContext").with_text(context.as_str()));
    }
    let mut items = wsen("Items");
    for object in &page.objects {
        items = items.with_child(object.to_element(&syntax)?);
    }
    body = body.with_child(items);
    if page.is_last {
        body = body.with_child(wsen("EndOfSequence"));
    }
    if !page.controls.is_empty() {
        body = body.with_child(controls_element(&page.controls));
    }
    Ok(response(request, body))
}

/// The answer to a request that ends a search.
pub fn release_response(request: &Message) -> Message {
    Message::response(format!("{}Response", request.action), request.message_id.clone())
}
