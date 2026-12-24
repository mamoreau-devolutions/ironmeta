use core::fmt;

use crate::{Error, RdpSettings, Result, Secret, text};

/// The longest `.rdp` file that is read: some have a certificate chain in them.
pub const MAX_RDP_LEN: usize = 1024 * 1024;

const MAX_LINES: usize = 10_000;

/// Values that are not for a log.
const SECRETS: [&str; 4] = ["password 51", "gatewayaccesstoken", "signature", "clearmodepassword"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Encoding {
    #[default]
    Utf8,
    Utf8WithMark,
    /// Little endian, with its mark: as Windows saves the files.
    Utf16,
}

/// The value of a setting.
#[derive(Clone, PartialEq, Eq)]
pub enum RdpValue {
    /// `i`
    Integer(i64),
    /// `s`
    Text(String),
    /// `b`: bytes in hexadecimal, as they are written.
    Binary(String),
}

impl From<i64> for RdpValue {
    fn from(value: i64) -> Self {
        Self::Integer(value)
    }
}

impl From<bool> for RdpValue {
    fn from(value: bool) -> Self {
        Self::Integer(value.into())
    }
}

impl From<&str> for RdpValue {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

impl From<String> for RdpValue {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

/// A line of the file.
#[derive(Clone, PartialEq, Eq)]
pub enum Line {
    Setting {
        name: String,
        value: RdpValue,
    },
    /// What is not a setting, or one whose value is not what its type says: kept as it is.
    Other(String),
}

impl Line {
    fn parse(line: &str) -> Self {
        let setting = || {
            let (name, rest) = line.split_once(':')?;
            let (kind, value) = rest.split_once(':')?;
            let value = match kind.trim() {
                "i" | "I" => RdpValue::Integer(value.trim().parse().ok()?),
                "s" | "S" => RdpValue::Text(value.to_owned()),
                "b" | "B" => RdpValue::Binary(value.to_owned()),
                _ => return None,
            };
            Some(Self::Setting {
                name: name.trim().to_owned(),
                value,
            })
        };
        setting().unwrap_or_else(|| Self::Other(line.to_owned()))
    }

    fn is(&self, wanted: &str) -> bool {
        self.name().is_some_and(|name| name.eq_ignore_ascii_case(wanted))
    }

    /// The name of the setting, also of one whose value cannot be read.
    pub fn name(&self) -> Option<&str> {
        match self {
            Self::Setting { name, .. } => Some(name),
            Self::Other(line) => {
                let (name, rest) = line.split_once(':')?;
                rest.contains(':').then_some(name.trim())
            }
        }
    }
}

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Setting { name, value } => match value {
                RdpValue::Integer(value) => write!(f, "{name}:i:{value}"),
                RdpValue::Text(value) => write!(f, "{name}:s:{value}"),
                RdpValue::Binary(value) => write!(f, "{name}:b:{value}"),
            },
            Self::Other(line) => f.write_str(line),
        }
    }
}

/// Without the values that are secrets.
impl fmt::Debug for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name().filter(|_| SECRETS.iter().any(|secret| self.is(secret))) {
            Some(name) => write!(f, "{name}:***"),
            None => fmt::Display::fmt(self, f),
        }
    }
}

/// The signature of the file, which nobody checked.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature {
    /// The settings that it covers, by the names of [MS-RDPERP]'s tools, such as `Full Address`.
    ///
    /// [MS-RDPERP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdperp/
    pub scope: Vec<String>,
    /// Base64: 12 bytes, then a detached PKCS #7 message.
    pub value: String,
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signature")
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// A `.rdp` file: its lines in their order, also those that are not known.
///
/// Names are compared without their case. Of a setting that is there twice, the last one counts, and
/// [`set`](Self::set) leaves only one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RdpFile {
    lines: Vec<Line>,
    encoding: Encoding,
}

impl RdpFile {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads a file in UTF-8, or in UTF-16 with its mark.
    pub fn parse(file: &[u8]) -> Result<Self> {
        if file.len() > MAX_RDP_LEN {
            return Err(Error::TooLarge {
                what: "the .rdp file",
                max: MAX_RDP_LEN,
            });
        }
        let (encoding, content) = text::decode(".rdp file", file)?;
        let mut lines = Vec::new();
        for line in content.split(['\r', '\n']).filter(|line| !line.trim().is_empty()) {
            if line.contains(is_forbidden) {
                return Err(Error::malformed(".rdp file", "a control character"));
            }
            if lines.len() == MAX_LINES {
                return Err(Error::malformed(".rdp file", format!("more than {MAX_LINES} lines")));
            }
            lines.push(Line::parse(line));
        }
        Ok(Self { lines, encoding })
    }

    pub fn lines(&self) -> &[Line] {
        &self.lines
    }

    pub fn encoding(&self) -> Encoding {
        self.encoding
    }

    pub fn set_encoding(&mut self, encoding: Encoding) {
        self.encoding = encoding;
    }

    pub fn get(&self, name: &str) -> Option<&RdpValue> {
        self.lines.iter().rev().find_map(|line| match line {
            Line::Setting { value, .. } if line.is(name) => Some(value),
            _ => None,
        })
    }

    pub fn integer(&self, name: &str) -> Option<i64> {
        match self.get(name)? {
            RdpValue::Integer(value) => Some(*value),
            _ => None,
        }
    }

    /// Not 0.
    pub fn flag(&self, name: &str) -> Option<bool> {
        self.integer(name).map(|value| value != 0)
    }

    /// `None` also for an empty text: files have many of them, for what is not set.
    pub fn text(&self, name: &str) -> Option<&str> {
        match self.get(name)? {
            RdpValue::Text(value) => Some(value.as_str()).filter(|value| !value.is_empty()),
            _ => None,
        }
    }

    /// Replaces the setting where it is, or adds it at the end. A signature does not cover the new value: see
    /// [`remove_signature`](Self::remove_signature).
    pub fn set(&mut self, name: &str, value: impl Into<RdpValue>) -> Result<()> {
        let value = value.into();
        let is_wrong_value = match &value {
            RdpValue::Integer(_) => false,
            RdpValue::Text(value) | RdpValue::Binary(value) => value.contains(is_line_break),
        };
        if name.trim().is_empty() || name.contains(':') || name.contains(is_line_break) || is_wrong_value {
            return Err(Error::malformed("setting", "it does not fit a line of a .rdp file"));
        }
        let position = self.lines.iter().position(|line| line.is(name));
        let line = |name: &str| Line::Setting {
            name: name.to_owned(),
            value,
        };
        match position {
            Some(position) => {
                let name = self.lines[position].name().unwrap_or(name).to_owned();
                self.lines[position] = line(&name);
                let mut index = 0;
                self.lines.retain(|other| {
                    index += 1;
                    index - 1 == position || !other.is(&name)
                });
            }
            None => self.lines.push(line(name)),
        }
        Ok(())
    }

    /// Whether it was there.
    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.lines.len();
        self.lines.retain(|line| !line.is(name));
        self.lines.len() < before
    }

    /// What is known of the settings.
    pub fn settings(&self) -> RdpSettings {
        RdpSettings::read(self)
    }

    /// The signature, which is **not checked**: that it is there says nothing about who wrote the file.
    pub fn signature(&self) -> Option<Signature> {
        Some(Signature {
            scope: self
                .text("signscope")
                .unwrap_or_default()
                .split(',')
                .map(|name| name.trim().to_owned())
                .filter(|name| !name.is_empty())
                .collect(),
            value: self.text("signature")?.to_owned(),
        })
    }

    /// Whether it has a signature, which is not checked.
    pub fn is_signed(&self) -> bool {
        self.text("signature").is_some()
    }

    /// For a file that was changed: its signature is no longer right, and Windows refuses such a file.
    pub fn remove_signature(&mut self) {
        self.remove("signature");
        self.remove("signscope");
    }

    /// The token for the RD gateway.
    pub fn gateway_access_token(&self) -> Option<Secret> {
        self.text("gatewayaccesstoken").map(Secret::from)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let text = self.to_string();
        match self.encoding {
            Encoding::Utf8 => text.into_bytes(),
            Encoding::Utf8WithMark => [&[0xEF, 0xBB, 0xBF], text.as_bytes()].concat(),
            Encoding::Utf16 => [0xFF, 0xFE]
                .into_iter()
                .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
                .collect(),
        }
    }
}

/// The text of the file, its secrets included.
impl fmt::Display for RdpFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.lines.iter().try_for_each(|line| write!(f, "{line}\r\n"))
    }
}

fn is_line_break(c: char) -> bool {
    matches!(c, '\r' | '\n') || is_forbidden(c)
}

/// Text ends there for a program in C.
fn is_forbidden(c: char) -> bool {
    c == '\0'
}
