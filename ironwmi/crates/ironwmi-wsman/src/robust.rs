//! Robust connections ([MS-WSMV] 3.1.4.1.39): a client that lost its connection asks for the answer of the request that it
//! had sent, instead of having it run again.
//!
//! An `OperationID` in the header names the request. A server that knows of it puts it in its answer, and keeps the answer
//! for a while after the connection is lost. The client then sends the same request over another connection, with
//! `mustUnderstand="true"` on the `OperationID`, and gets an `Acknowledge` message and the answer.

use std::time::Duration;

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

use crate::request::{WMI_RESOURCE_PREFIX, action, ns};
use crate::xml::{attribute_value, escape, is_true, parse};
use crate::{Error, Result};

/// How long a server keeps the answer of a request whose connection is lost: 3 minutes and 15 seconds.
pub const RETENTION: Duration = Duration::from_secs(195);

/// How long a client may ask for the answer: less than [`RETENTION`], after which the server would run the request again.
pub const RETRY: Duration = Duration::from_secs(185);

/// Where the actions of the messages about the connection itself begin.
const CONTROL: &str = "http://schemas.microsoft.com/wbem/wsman/1/wsman/";

const SHELL: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/";

/// The resources of the CIM classes of any vendor.
const CIM_RESOURCE_PREFIX: &str = "http://schemas.dmtf.org/wbem/wscim/1/";

/// The longest `OperationID` that is read: longer than a `uuid:`.
const MAX_ID: usize = 128;

/// The operation that the header of an envelope names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RobustOperation {
    /// Its number, in upper case and without `uuid:`.
    pub id: String,
    /// The client asks for the answer again (`mustUnderstand="true"`).
    pub is_repeated: bool,
}

/// The kinds of resources, whose support a server tells apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKind {
    /// WMI and other CIM classes.
    Management,
    /// Shells, those of PowerShell included.
    Shell,
}

/// What a client has to know of a request before it asks for its answer again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Repeatable {
    pub kind: ResourceKind,
    /// Windows keeps the answers of such requests: those of a shell's `Command`, `Send` and `Receive`, and those of WMI. It
    /// runs a `Create`, `Signal` or `Delete` of a shell again, and a `Release`.
    pub is_saved: bool,
}

impl Repeatable {
    /// Of a request envelope; `None` when it cannot be read.
    pub fn of(envelope: &str) -> Option<Self> {
        let envelope = parse(envelope).ok()?;
        let header = envelope.child("Header")?;
        let text = |name| header.child(name).map(|e| e.text.trim());
        let action = text("Action")?;
        let resource = text("ResourceURI").unwrap_or_default();
        if resource.starts_with(WMI_RESOURCE_PREFIX) || resource.starts_with(CIM_RESOURCE_PREFIX) {
            let is_method = action.strip_prefix(resource).is_some_and(|rest| rest.starts_with('/'));
            let saved = [
                action::GET,
                action::PUT,
                action::CREATE,
                action::DELETE,
                action::ENUMERATE,
                action::PULL,
            ];
            return Some(Self {
                kind: ResourceKind::Management,
                is_saved: is_method || saved.contains(&action),
            });
        }
        Some(Self {
            kind: ResourceKind::Shell,
            is_saved: matches!(action.strip_prefix(SHELL), Some("Command" | "Send" | "Receive")),
        })
    }
}

/// The name without its prefix.
fn local<'a>(e: &'a BytesStart<'_>) -> &'a str {
    let name: &'a str = e.name().into_inner();
    name.rsplit(':').next().unwrap_or(name)
}

/// Where things are in the header of an envelope.
#[derive(Default)]
struct Header {
    /// The end tag of the header.
    end: usize,
    /// Its `OperationID` and `SequenceId`, whole.
    fields: Vec<core::ops::Range<usize>>,
    ids: Vec<(String, bool)>,
    sequences: Vec<String>,
}

/// Reads the first header; `None` when there is none, or when it is not well-formed.
fn header(envelope: &str) -> Option<Header> {
    // The reader does not count a byte order mark: such an envelope is left as it is.
    if envelope.starts_with('\u{feff}') {
        return None;
    }
    let mut reader = Reader::from_str(envelope);
    let position = |reader: &Reader<&[u8]>| usize::try_from(reader.buffer_position()).ok();
    let mut found = Header::default();
    // The names of the open elements: the envelope, the header, a field.
    let mut depth = 0usize;
    let mut in_header = false;
    // A field being read: where it starts, whether it is an `OperationID`, its `mustUnderstand`, its text.
    let mut field: Option<(usize, bool, bool, String)> = None;
    loop {
        let before = position(&reader)?;
        let event = reader.read_event().ok()?;
        let after = position(&reader)?;
        let is_empty = matches!(event, Event::Empty(_));
        match event {
            Event::Start(e) | Event::Empty(e) => {
                match (depth, local(&e)) {
                    (1, "Header") if is_empty => return None,
                    (1, "Header") => in_header = true,
                    (2, name @ ("OperationID" | "SequenceId" | "SequenceID")) if in_header => {
                        let must = e
                            .attributes()
                            .flatten()
                            .find(|a| a.key.as_ref().ends_with(":mustUnderstand"));
                        let must = must.and_then(|a| attribute_value(&a).ok());
                        let must = must.is_some_and(|must| is_true(&must));
                        field = Some((before, name == "OperationID", must, String::new()));
                    }
                    // Text only.
                    (3, _) if field.is_some() => return None,
                    _ => {}
                }
                if !is_empty {
                    depth += 1;
                }
            }
            Event::End(_) => {
                depth = depth.checked_sub(1)?;
                if depth == 1 && in_header {
                    found.end = before;
                    return Some(found);
                }
            }
            Event::Text(t) => {
                if let Some((.., text)) = &mut field {
                    text.push_str(&t);
                }
            }
            Event::CData(t) => {
                if let Some((.., text)) = &mut field {
                    text.push_str(&t);
                }
            }
            // No number has a reference.
            Event::GeneralRef(_) if field.is_some() => return None,
            Event::Eof => return None,
            _ => {}
        }
        if depth == 2
            && let Some((start, is_id, must, text)) = field.take()
        {
            found.fields.push(start..after);
            let text = text.trim().to_owned();
            if is_id {
                found.ids.push((text, must));
            } else {
                found.sequences.push(text);
            }
        }
    }
}

/// Takes the operation out of the header of an envelope: what it names, and the envelope without it. `None` when it names none,
/// or cannot be read.
///
/// # Errors
///
/// [`Error::Protocol`] when it names more than one operation, or is not the first message of the operation.
pub fn take_operation(envelope: &str) -> Result<Option<(RobustOperation, String)>> {
    let Some(header) = header(envelope).filter(|h| !h.fields.is_empty()) else {
        return Ok(None);
    };
    let bad = |what: &str| Err(Error::Protocol(what.to_owned()));
    let mut rest = String::with_capacity(envelope.len());
    let mut at = 0;
    for field in &header.fields {
        rest.push_str(envelope.get(at..field.start).unwrap_or_default());
        at = field.end;
    }
    rest.push_str(envelope.get(at..).unwrap_or_default());
    let [(id, is_repeated)] = header.ids.as_slice() else {
        return bad("not one OperationID");
    };
    if header.sequences.len() > 1 || header.sequences.iter().any(|s| s != "1") {
        return bad("a SequenceId other than 1");
    }
    // Windows writes `uuid:` twice in some messages.
    let mut id = id.as_str();
    while let Some(number) = id.strip_prefix("uuid:") {
        id = number;
    }
    if id.is_empty() || id.len() > MAX_ID || !id.bytes().all(|b| b.is_ascii_graphic()) {
        return bad("not an OperationID");
    }
    let operation = RobustOperation {
        id: id.to_ascii_uppercase(),
        is_repeated: *is_repeated,
    };
    Ok(Some((operation, rest)))
}

/// Names the operation in the header of an envelope that names none yet; `None` when it has no header.
pub fn put_operation(envelope: &str, operation: &RobustOperation) -> Option<String> {
    let end = header(envelope).filter(|h| h.fields.is_empty())?.end;
    let (head, tail) = (envelope.get(..end)?, envelope.get(end..)?);
    let soap = ns::SOAP;
    let wsman = ns::MS_WSMAN;
    let id = escape(&operation.id);
    let is_repeated = operation.is_repeated;
    // With their namespaces: the envelope may be of anyone.
    Some(format!(
        r#"{head}<p:OperationID xmlns:p="{wsman}" xmlns:s="{soap}" s:mustUnderstand="{is_repeated}">uuid:{id}</p:OperationID><p:SequenceId xmlns:p="{wsman}" xmlns:s="{soap}" s:mustUnderstand="false">1</p:SequenceId>{tail}"#
    ))
}

/// The message that comes before an answer that is sent again.
pub fn acknowledge(operation: &RobustOperation, message_id: &str) -> String {
    format!(
        r#"<s:Envelope xmlns:s="{}" xmlns:a="{}" xmlns:w="{}" xmlns:p="{}"><s:Header><a:To>{}</a:To><w:ResourceURI s:mustUnderstand="true">{CONTROL}RobustConnection</w:ResourceURI><a:Action s:mustUnderstand="true">{CONTROL}Acknowledge</a:Action><a:MessageID>{}</a:MessageID><p:OperationID>uuid:{}</p:OperationID></s:Header><s:Body><p:LastSequenceIdReceived>1</p:LastSequenceIdReceived></s:Body></s:Envelope>"#,
        ns::SOAP,
        ns::ADDRESSING,
        ns::WSMAN,
        ns::MS_WSMAN,
        ns::ANONYMOUS,
        escape(message_id),
        escape(&operation.id),
    )
}

/// Whether a message is about the connection, and answers nothing.
fn is_control(message: &str) -> bool {
    let action = parse(message)
        .ok()
        .and_then(|e| Some(e.path(&["Header", "Action"])?.text.trim().to_owned()));
    let action = action.as_deref().and_then(|a| a.strip_prefix(CONTROL));
    action.is_some_and(|name| {
        ["Acknowledge", "AcknowledgeRequest", "Keepalive"]
            .iter()
            .any(|n| n.eq_ignore_ascii_case(name))
    })
}

/// The answer in the messages that a server sent, one after the other, without those that are about the connection.
///
/// # Errors
///
/// [`Error::Protocol`] when there is not one answer.
pub fn answer(messages: String) -> Result<String> {
    // Nearly always one message, which is read later.
    if !messages.contains(CONTROL) {
        return Ok(messages);
    }
    // The reader does not count a byte order mark.
    let messages = messages.trim_start_matches('\u{feff}');
    let mut reader = Reader::from_str(messages);
    let mut depth = 0usize;
    let mut answers = Vec::new();
    let mut start = 0;
    let malformed = || Error::Protocol("the messages of the answer are not well-formed".to_owned());
    loop {
        let event = reader.read_event().map_err(|error| Error::Xml(error.to_string()))?;
        let after = usize::try_from(reader.buffer_position()).map_err(|_| malformed())?;
        match event {
            Event::Start(_) => {
                depth += 1;
                continue;
            }
            Event::End(_) => depth = depth.checked_sub(1).ok_or_else(malformed)?,
            Event::Empty(_) => {}
            Event::Eof => break,
            _ => continue,
        }
        if depth == 0 {
            answers.push(messages.get(start..after).ok_or_else(malformed)?);
            start = after;
        }
    }
    answers.retain(|message| !is_control(message));
    match answers.as_slice() {
        [answer] if depth == 0 => Ok(answer.trim_start().to_owned()),
        _ => Err(Error::Protocol("not one answer from the server".to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::{self, Settings};

    const ID: &str = "387071C4-6B88-4CAD-A225-1171CE7820FD";

    fn operation(is_repeated: bool) -> RobustOperation {
        RobustOperation {
            id: ID.to_owned(),
            is_repeated,
        }
    }

    fn envelope() -> String {
        request::enumerate_wql("root/cimv2", "SELECT * FROM Win32_Share", 1)
            .envelope(&Settings::new("http://s/"), "uuid:1")
    }

    #[test]
    fn an_operation_goes_in_a_header_and_out_of_it() {
        let original = envelope();
        for is_repeated in [false, true] {
            let named = put_operation(&original, &operation(is_repeated)).unwrap();
            assert!(parse(&named).is_ok());
            assert_eq!(put_operation(&named, &operation(false)), None, "one only");
            let (taken, rest) = take_operation(&named).unwrap().unwrap();
            assert_eq!((taken, rest), (operation(is_repeated), original.clone()));
        }
        assert_eq!(take_operation(&original).unwrap(), None);
        assert_eq!(put_operation(&request::identify_envelope(), &operation(false)), None);
    }

    // As Windows writes them, and others may.
    #[test]
    fn the_forms_of_an_operation() {
        let take = |fields: &str| {
            let text = format!(
                "<s:E><s:Header><a:To>x</a:To>{fields}</s:Header><s:Body><p:OperationID>2</p:OperationID></s:Body></s:E>"
            );
            take_operation(&text).map(|taken| taken.map(|(operation, _)| operation))
        };
        for (fields, is_repeated) in [
            (
                format!(
                    r#"<p:OperationID s:mustUnderstand="false">uuid:{ID}</p:OperationID><p:SequenceId>1</p:SequenceId>"#
                ),
                false,
            ),
            (format!(r#"<p:OperationID>uuid:uuid:{ID}</p:OperationID>"#), false),
            (
                format!(
                    r#"<p:SequenceID> 1 </p:SequenceID><p:OperationID s:mustUnderstand="1"> {} </p:OperationID>"#,
                    ID.to_lowercase()
                ),
                true,
            ),
            (
                format!(
                    r#"<p:OperationID s:mustUnderstand="true ">uuid:{ID}</p:OperationID><p:SequenceId s:mustUnderstand="false ">1</p:SequenceId>"#
                ),
                true,
            ),
        ] {
            assert_eq!(take(&fields).unwrap(), Some(operation(is_repeated)), "{fields}");
        }
        assert_eq!(take("").unwrap(), None);
        for fields in [
            "<p:OperationID/>",
            "<p:OperationID>uuid:</p:OperationID>",
            "<p:OperationID>a b</p:OperationID>",
            "<p:OperationID>a</p:OperationID><p:OperationID>b</p:OperationID>",
            "<p:SequenceId>1</p:SequenceId>",
            "<p:OperationID>a</p:OperationID><p:SequenceId>2</p:SequenceId>",
            "<p:OperationID>a</p:OperationID><p:SequenceId>1</p:SequenceId><p:SequenceId>1</p:SequenceId>",
            &format!("<p:OperationID>{}</p:OperationID>", "a".repeat(MAX_ID + 1)),
        ] {
            assert!(take(fields).is_err(), "{fields}");
        }
    }

    #[test]
    fn the_answer_is_the_message_that_is_not_about_the_connection() {
        let acknowledge = acknowledge(&operation(true), "uuid:2");
        assert!(parse(&acknowledge).is_ok());
        let keep_alive = acknowledge.replace("wsman/Acknowledge<", "wsman/KeepAlive<");
        let original = envelope();
        for messages in [
            original.clone(),
            format!("{acknowledge}{original}"),
            format!("\u{feff}{acknowledge}\r\n{keep_alive}{original}{keep_alive}"),
        ] {
            assert_eq!(answer(messages).unwrap().trim(), original);
        }
        // One that only speaks of it.
        let about = original.replace("Win32_Share", &format!("{CONTROL}Acknowledge"));
        assert_eq!(answer(about.clone()).unwrap(), about);
        for messages in [
            acknowledge.clone(),
            format!("{acknowledge}{original}{original}"),
            format!("{acknowledge}{}", original.replace("</s:Envelope>", "")),
        ] {
            assert!(answer(messages).is_err());
        }
    }

    // What a server of Windows did in a lab.
    #[test]
    fn what_may_be_asked_for_again() {
        let wmi = format!("{WMI_RESOURCE_PREFIX}root/cimv2/Win32_Process");
        let method = format!("{wmi}/Create");
        let shell = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd";
        let powershell = "http://schemas.microsoft.com/powershell/Microsoft.PowerShell";
        let command = format!("{SHELL}Command");
        let signal = format!("{SHELL}Signal");
        for (uri, action, kind, is_saved) in [
            (wmi.as_str(), action::GET, ResourceKind::Management, true),
            (&wmi, action::DELETE, ResourceKind::Management, true),
            (&wmi, &method, ResourceKind::Management, true),
            (&wmi, action::RELEASE, ResourceKind::Management, false),
            (&wmi, action::SUBSCRIBE, ResourceKind::Management, false),
            (shell, &command, ResourceKind::Shell, true),
            (powershell, &command, ResourceKind::Shell, true),
            (shell, &signal, ResourceKind::Shell, false),
            (shell, action::CREATE, ResourceKind::Shell, false),
            (powershell, action::DELETE, ResourceKind::Shell, false),
        ] {
            let request = request::Request {
                action: action.to_owned(),
                ..request::get(uri, &[])
            };
            let envelope = request.envelope(&Settings::new("http://s/"), "uuid:1");
            assert_eq!(
                Repeatable::of(&envelope),
                Some(Repeatable { kind, is_saved }),
                "{uri} {action}"
            );
        }
        assert_eq!(Repeatable::of(&request::identify_envelope()), None);
    }
}
