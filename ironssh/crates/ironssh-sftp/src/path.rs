//! [`SftpPath`]: a path or file name, as the bytes the peer sent.

use core::borrow::Borrow;
use core::fmt::{self, Write as _};

/// A path or the name of a file. SFTP version 3 gives neither an encoding: they are the bytes of the server's file
/// system, nearly always UTF-8, which Unix does not require. This type keeps the bytes, so that every name listed can be
/// used as it is, and shows them as text.
///
/// Methods that take a path take `impl AsRef<[u8]>`: a `&str` or a `String` as well as this type. A name from a listing is
/// put behind its directory with [`join`](Self::join), which keeps its bytes; `format!` gives the same for a name in UTF-8
/// only.
///
/// [`Display`](fmt::Display) gives UTF-8 as it is. In a name with other bytes, those are shown as `\xE9` and a backslash as
/// `\\`. For no two names to be shown alike, that also goes for the odd name in UTF-8 that has such an escape in it (a
/// backslash, an `x` and two digits from `80` to `FF`).
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SftpPath(Vec<u8>);

impl SftpPath {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// The path as text; `None` when it is not UTF-8.
    pub fn to_str(&self) -> Option<&str> {
        core::str::from_utf8(&self.0).ok()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn starts_with(&self, prefix: impl AsRef<[u8]>) -> bool {
        self.0.starts_with(prefix.as_ref())
    }

    pub fn ends_with(&self, suffix: impl AsRef<[u8]>) -> bool {
        self.0.ends_with(suffix.as_ref())
    }

    /// The path of `name` in this directory.
    #[must_use]
    pub fn join(&self, name: impl AsRef<[u8]>) -> Self {
        let mut path = self.0.clone();
        if !path.is_empty() && !path.ends_with(b"/") {
            path.push(b'/');
        }
        path.extend_from_slice(name.as_ref());
        Self(path)
    }
}

/// Whether `text` has what looks like the escape of a byte: `\x80` to `\xFF`.
fn has_escape(text: &str) -> bool {
    text.as_bytes()
        .windows(4)
        .any(|w| matches!(w, [b'\\', b'x', b'8'..=b'9' | b'A'..=b'F', b'0'..=b'9' | b'A'..=b'F']))
}

impl fmt::Display for SftpPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(text) = self.to_str()
            && !has_escape(text)
        {
            return f.pad(text);
        }
        for chunk in self.0.utf8_chunks() {
            for c in chunk.valid().chars() {
                if c == '\\' {
                    f.write_char(c)?;
                }
                f.write_char(c)?;
            }
            for byte in chunk.invalid() {
                write!(f, "\\x{byte:02X}")?;
            }
        }
        Ok(())
    }
}

impl fmt::Debug for SftpPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.to_string(), f)
    }
}

impl AsRef<[u8]> for SftpPath {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Borrow<[u8]> for SftpPath {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}

impl From<&[u8]> for SftpPath {
    fn from(path: &[u8]) -> Self {
        Self(path.to_vec())
    }
}

impl From<Vec<u8>> for SftpPath {
    fn from(path: Vec<u8>) -> Self {
        Self(path)
    }
}

impl From<&str> for SftpPath {
    fn from(path: &str) -> Self {
        Self(path.as_bytes().to_vec())
    }
}

impl From<String> for SftpPath {
    fn from(path: String) -> Self {
        Self(path.into_bytes())
    }
}

impl PartialEq<str> for SftpPath {
    fn eq(&self, other: &str) -> bool {
        self.0 == other.as_bytes()
    }
}

impl PartialEq<&str> for SftpPath {
    fn eq(&self, other: &&str) -> bool {
        self.0 == other.as_bytes()
    }
}

impl PartialEq<String> for SftpPath {
    fn eq(&self, other: &String) -> bool {
        self.0 == other.as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_stays_as_it_is() {
        for text in [
            "",
            "/srv/données",
            "C:\\x\\y",
            "a\\\\b",
            "\\xe9",
            "\\x7F",
            "\\x8",
            "\u{fffd}",
        ] {
            let path = SftpPath::from(text);
            assert_eq!(path.to_string(), text);
            assert_eq!(path.to_str(), Some(text));
            assert_eq!(path, text);
        }
        assert_eq!(format!("{:>4}|", SftpPath::from("ab")), "  ab|");
    }

    /// Every name is shown in its own way: the shown form can be read back.
    #[test]
    fn no_two_names_are_shown_alike() {
        let parts: [&[u8]; 9] = [
            b"\\",
            b"x",
            b"E9",
            b"\xE9",
            b"\\xE9",
            b"\\\\xE9",
            b"\xC3",
            b"\xA9",
            "\u{fffd}".as_bytes(),
        ];
        let mut shown = std::collections::BTreeMap::new();
        for i in 0..parts.len().pow(4) {
            let name: Vec<u8> = (0..4u32)
                .flat_map(|at| parts[i / parts.len().pow(at) % parts.len()])
                .copied()
                .collect();
            let path = SftpPath::from(name.clone());
            let other = shown.insert(path.to_string(), name.clone());
            assert!(other.is_none_or(|other| other == name), "{path}");
        }
        assert_eq!(SftpPath::from(b"caf\xE9\\".as_slice()).to_string(), "caf\\xE9\\\\");
        assert_eq!(SftpPath::from("caf\\xE9").to_string(), "caf\\\\xE9");
    }

    #[test]
    fn joins_bytes() {
        let name = SftpPath::from(b"caf\xE9".as_slice());
        assert_eq!(SftpPath::from("/d").join(&name).as_bytes(), b"/d/caf\xE9");
        assert_eq!(SftpPath::from("/").join("a"), "/a");
        assert_eq!(SftpPath::default().join("a"), "a");
        assert_eq!(name.to_str(), None);
        assert!(name.starts_with("caf") && name.ends_with([0xE9]) && !name.is_empty());
    }
}
