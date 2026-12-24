//! The invitation into a session: the Remote Assistance Connection String 2 ([MS-RAI] 2.2.2), a small XML document.
//!
//! It comes from the server, so it is read strictly: only elements and attributes, within limits, and no references but
//! those of XML itself.

use core::fmt;

use crate::sessenv::MAX_INVITATION;

const MAX_DEPTH: usize = 8;
const MAX_ATTRIBUTES: usize = 16;
const MAX_LISTENERS: usize = 64;
const MAX_HOST: usize = 255;

/// Why a text is no invitation. It never has a part of the text, which lets its holder into the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvitationError {
    /// More than [`MAX_INVITATION`] characters.
    TooLong,
    /// No well-formed XML, or more of XML than an invitation has, such as a document type.
    Malformed,
    /// More elements in each other, attributes or listeners than any invitation has.
    TooMany,
    /// This element or attribute is not there, or empty.
    Missing(&'static str),
    /// This attribute has a value that it cannot have, or this element is there twice.
    Invalid(&'static str),
}

impl fmt::Display for InvitationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => f.write_str("the invitation is too long"),
            Self::Malformed => f.write_str("the invitation is malformed"),
            Self::TooMany => f.write_str("the invitation has too many parts"),
            Self::Missing(what) => write!(f, "the invitation has no {what}"),
            Self::Invalid(what) => write!(f, "the invitation has an invalid {what}"),
        }
    }
}

impl core::error::Error for InvitationError {}

/// The hash function of a [`KeyHash`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyHashAlgorithm {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl KeyHashAlgorithm {
    const fn size(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// The fingerprint of the server: the hash of the `PublicKeyBlob` of its certificate in `TS_UD_SC_SEC1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyHash {
    pub algorithm: KeyHashAlgorithm,
    pub digest: Vec<u8>,
}

impl KeyHash {
    fn parse(algorithm: KeyHashAlgorithm, base64: &str) -> Option<Self> {
        let digest = decode_base64(base64)?;
        (digest.len() == algorithm.size()).then_some(Self { algorithm, digest })
    }

    /// `KH2`: the name of the algorithm, a colon and the hash.
    fn parse_named(value: &str) -> Option<Self> {
        let (name, base64) = value.split_once(':')?;
        let algorithm = match name.to_ascii_lowercase().as_str() {
            "sha256" => KeyHashAlgorithm::Sha256,
            "sha384" => KeyHashAlgorithm::Sha384,
            "sha512" => KeyHashAlgorithm::Sha512,
            _ => return None,
        };
        Self::parse(algorithm, base64)
    }
}

/// Where the session waits for its client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowListener {
    /// A name, or an IPv4 or IPv6 address without brackets.
    pub host: String,
    pub endpoint: ShadowEndpoint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShadowEndpoint {
    /// RDP over TCP.
    Port(u16),
    /// RDP over a WebSocket at this address.
    Uri(String),
}

/// What an RDP client needs to connect to a session as its shadow.
///
/// Whoever has it can connect: `Debug` hides the secret parts, and there is no `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct Invitation {
    text: String,
    authentication: String,
    key_hash: KeyHash,
    session: Option<String>,
    listeners: Vec<ShadowListener>,
}

impl fmt::Debug for Invitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invitation")
            .field("key_hash", &self.key_hash)
            .field("listeners", &self.listeners)
            .finish_non_exhaustive()
    }
}

impl Invitation {
    /// The invitation as the server sent it, which the `remdesk` channel of the RDP client needs whole.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The authentication string (`ID`), for the working directory of the Client Info PDU.
    pub fn authentication(&self) -> &str {
        &self.authentication
    }

    /// `KH2` when the invitation has it, else `KH`: the one to compare the key of the server with.
    pub fn key_hash(&self) -> &KeyHash {
        &self.key_hash
    }

    /// The identifier of the session (`SID`), which is not that of the Terminal Services.
    pub fn session(&self) -> Option<&str> {
        self.session.as_deref()
    }

    /// At least one. The server chose them: try each, and take the first that connects.
    pub fn listeners(&self) -> &[ShadowListener] {
        &self.listeners
    }

    /// Reads an invitation. Elements and attributes that [MS-RAI] does not have are left out.
    pub fn parse(text: &str) -> Result<Self, InvitationError> {
        let limit = usize::try_from(MAX_INVITATION).unwrap_or(usize::MAX);
        if text.encode_utf16().count() > limit {
            return Err(InvitationError::TooLong);
        }
        let mut reader = Reader::new(text);
        let mut path: Vec<&str> = Vec::new();
        let mut is_root_read = false;
        let mut authentication = None;
        let mut session = None;
        let mut listeners = Vec::new();
        while let Some(tag) = reader.next()? {
            let element = match tag {
                Tag::End(name) => {
                    if path.pop() != Some(name) {
                        return Err(InvitationError::Malformed);
                    }
                    continue;
                }
                Tag::Start(element) => element,
            };
            if path.is_empty() && core::mem::replace(&mut is_root_read, true) {
                return Err(InvitationError::Malformed);
            }
            path.push(element.name);
            if path.len() > MAX_DEPTH {
                return Err(InvitationError::TooMany);
            }
            match path.as_slice() {
                ["E", "A"] => {
                    if authentication.replace(read_authentication(&element)?).is_some() {
                        return Err(InvitationError::Invalid("A"));
                    }
                }
                ["E", "C", "T"] => session = session.or_else(|| element.get("SID").map(str::to_owned)),
                ["E", "C", "T", "L"] => {
                    if listeners.len() == MAX_LISTENERS {
                        return Err(InvitationError::TooMany);
                    }
                    listeners.push(read_listener(&element)?);
                }
                ["E", ..] => {}
                _ => return Err(InvitationError::Missing("E")),
            }
            if element.is_empty {
                path.pop();
            }
        }
        if !path.is_empty() {
            return Err(InvitationError::Malformed);
        }
        if !is_root_read {
            return Err(InvitationError::Missing("E"));
        }
        let (authentication, key_hash) = authentication.ok_or(InvitationError::Missing("A"))?;
        if listeners.is_empty() {
            return Err(InvitationError::Missing("L"));
        }
        Ok(Self {
            text: text.to_owned(),
            authentication,
            key_hash,
            session,
            listeners,
        })
    }
}

/// The authentication string and the hash to use.
fn read_authentication(element: &Element<'_>) -> Result<(String, KeyHash), InvitationError> {
    let id = element.required("ID")?;
    // A `KH2` that this crate cannot read is an error: `KH` instead would be the weaker check, unnoticed.
    let key_hash = if let Some(value) = element.get("KH2") {
        KeyHash::parse_named(value).ok_or(InvitationError::Invalid("KH2"))?
    } else {
        KeyHash::parse(KeyHashAlgorithm::Sha1, element.required("KH")?).ok_or(InvitationError::Invalid("KH"))?
    };
    Ok((id.to_owned(), key_hash))
}

fn read_listener(element: &Element<'_>) -> Result<ShadowListener, InvitationError> {
    let host = element.required("N")?;
    let is_other = |c: char| c.is_control() || c.is_whitespace() || "/\\@?#\"'<>&[]".contains(c);
    if host.encode_utf16().count() > MAX_HOST || host.contains(is_other) {
        return Err(InvitationError::Invalid("N"));
    }
    let endpoint = if let Some(uri) = element.get("U") {
        if uri.is_empty() || uri.contains(|c: char| c.is_control() || c.is_whitespace()) {
            return Err(InvitationError::Invalid("U"));
        }
        ShadowEndpoint::Uri(uri.to_owned())
    } else {
        let port = element.required("P")?;
        let is_number = port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit());
        match port.parse() {
            Ok(port) if is_number && port != 0 => ShadowEndpoint::Port(port),
            _ => return Err(InvitationError::Invalid("P")),
        }
    };
    Ok(ShadowListener {
        host: host.to_owned(),
        endpoint,
    })
}

struct Element<'a> {
    name: &'a str,
    attributes: Vec<(&'a str, String)>,
    /// `<name/>`.
    is_empty: bool,
}

impl Element<'_> {
    fn get(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }

    fn required(&self, name: &'static str) -> Result<&str, InvitationError> {
        self.get(name)
            .filter(|v| !v.is_empty())
            .ok_or(InvitationError::Missing(name))
    }
}

enum Tag<'a> {
    Start(Element<'a>),
    End(&'a str),
}

/// The tags of a document that has nothing but tags and white space.
struct Reader<'a> {
    rest: &'a str,
}

const fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

impl<'a> Reader<'a> {
    fn new(text: &'a str) -> Self {
        let mut rest = text.strip_prefix('\u{FEFF}').unwrap_or(text);
        if let Some((declaration, after)) = rest.strip_prefix("<?xml ").and_then(|r| r.split_once("?>"))
            && !declaration.contains(['<', '>'])
        {
            rest = after;
        }
        Self { rest }
    }

    fn skip_space(&mut self) -> bool {
        let before = self.rest.len();
        self.rest = self.rest.trim_start_matches(is_space);
        self.rest.len() != before
    }

    fn take(&mut self, expected: &str) -> bool {
        match self.rest.strip_prefix(expected) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn expect(&mut self, expected: &str) -> Result<(), InvitationError> {
        if self.take(expected) {
            Ok(())
        } else {
            Err(InvitationError::Malformed)
        }
    }

    /// A name of ASCII letters and digits, which all those of [MS-RAI] are.
    fn name(&mut self) -> Result<&'a str, InvitationError> {
        let is_other = |c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
        let end = self.rest.find(is_other).unwrap_or(self.rest.len());
        let (name, rest) = self.rest.split_at(end);
        if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            return Err(InvitationError::Malformed);
        }
        self.rest = rest;
        Ok(name)
    }

    fn next(&mut self) -> Result<Option<Tag<'a>>, InvitationError> {
        self.skip_space();
        if self.rest.is_empty() {
            return Ok(None);
        }
        // Not a name: a text, a comment, a document type or an instruction.
        self.expect("<")?;
        if self.take("/") {
            let name = self.name()?;
            self.skip_space();
            self.expect(">")?;
            return Ok(Some(Tag::End(name)));
        }
        let name = self.name()?;
        let mut attributes: Vec<(&str, String)> = Vec::new();
        loop {
            let is_apart = self.skip_space();
            let is_empty = self.take("/");
            if is_empty || self.rest.starts_with('>') {
                self.expect(">")?;
                return Ok(Some(Tag::Start(Element {
                    name,
                    attributes,
                    is_empty,
                })));
            }
            if !is_apart {
                return Err(InvitationError::Malformed);
            }
            let attribute = self.name()?;
            self.skip_space();
            self.expect("=")?;
            self.skip_space();
            let quote = if self.take("\"") {
                '"'
            } else {
                self.expect("'")?;
                '\''
            };
            let (raw, rest) = self.rest.split_once(quote).ok_or(InvitationError::Malformed)?;
            self.rest = rest;
            if attributes.iter().any(|(n, _)| *n == attribute) {
                return Err(InvitationError::Malformed);
            }
            if attributes.len() == MAX_ATTRIBUTES {
                return Err(InvitationError::TooMany);
            }
            attributes.push((attribute, unescape(raw).ok_or(InvitationError::Malformed)?));
        }
    }
}

const fn is_xml(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..)
}

/// The value of an attribute: its references resolved, and a space for each line break or tab.
fn unescape(raw: &str) -> Option<String> {
    let mut value = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(c) = rest.chars().next() {
        rest = rest.split_at(c.len_utf8()).1;
        match c {
            '&' => {
                let (name, after) = rest.split_once(';')?;
                rest = after;
                value.push(match name {
                    "amp" => '&',
                    "lt" => '<',
                    "gt" => '>',
                    "quot" => '"',
                    "apos" => '\'',
                    _ => character(name.strip_prefix('#')?)?,
                });
            }
            '\r' => {
                rest = rest.strip_prefix('\n').unwrap_or(rest);
                value.push(' ');
            }
            '\n' | '\t' => value.push(' '),
            '<' => return None,
            c if is_xml(c) => value.push(c),
            _ => return None,
        }
    }
    Some(value)
}

/// The number of a character reference, after its `#`.
fn character(number: &str) -> Option<char> {
    let (digits, radix) = number.strip_prefix('x').map_or((number, 10), |hex| (hex, 16));
    if !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    char::from_u32(u32::from_str_radix(digits, radix).ok()?).filter(|c| is_xml(*c))
}

/// Base64 with its padding, and no other character.
fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let (groups, []) = text.as_bytes().as_chunks::<4>() else {
        return None;
    };
    let body = text.trim_end_matches('=').len();
    let padding = text.len() - body;
    if padding > 2 || body == 0 {
        return None;
    }
    let mut bytes = Vec::with_capacity(groups.len() * 3);
    for (index, group) in groups.iter().enumerate() {
        let mut bits = 0u32;
        for (at, byte) in group.iter().enumerate() {
            let digit = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' if index * 4 + at >= body => 0,
                _ => return None,
            };
            bits = bits << 6 | u32::from(digit);
        }
        let [_, decoded @ ..] = bits.to_be_bytes();
        bytes.extend(decoded);
    }
    let kept = bytes.len() - padding;
    // The bits that the padding leaves over are 0.
    if bytes.iter().skip(kept).any(|b| *b != 0) {
        return None;
    }
    bytes.truncate(kept);
    Some(bytes)
}
