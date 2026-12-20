//! Protocol version exchange ([RFC 4253] section 4.2).
//!
//! ```text
//! SSH-protoversion-softwareversion SP comments CR LF
//! ```
//!
//! [RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253#section-4.2

use ironssh_core::{DecodeError, DecodeResult, Encode, EncodeError, EncodeResult, WriteBuf};

/// Largest identification line, CR LF included.
pub const MAX_IDENTIFICATION_LEN: usize = 255;
/// Largest line a server may send before its identification line. The RFC sets no limit; this bounds the
/// buffering.
pub const MAX_PRE_IDENTIFICATION_LINE_LEN: usize = 8192;

/// An identification string, such as `SSH-2.0-OpenSSH_9.6 Ubuntu-3`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identification {
    /// `2.0`, or `1.99` for a server that also speaks SSH-1.
    pub proto_version: String,
    pub software_version: String,
    pub comments: Option<String>,
}

impl Identification {
    const CTX: &'static str = "Identification";

    /// An SSH-2.0 identification.
    pub fn new(software_version: impl Into<String>) -> Self {
        Self {
            proto_version: "2.0".to_owned(),
            software_version: software_version.into(),
            comments: None,
        }
    }

    /// Whether the peer speaks SSH-2 (`2.0`, or `1.99` for compatibility).
    pub fn is_ssh2(&self) -> bool {
        matches!(self.proto_version.as_str(), "2.0" | "1.99")
    }

    /// The line without CR LF: `V_C` or `V_S` of the exchange hash.
    pub fn to_line(&self) -> String {
        let mut line = format!("SSH-{}-{}", self.proto_version, self.software_version);
        if let Some(comments) = &self.comments {
            line.push(' ');
            line.push_str(comments);
        }
        line
    }

    /// Parses a line without its CR LF (or LF).
    ///
    /// The software version is everything up to the first space: it may contain `-`, which the RFC forbids
    /// but several implementations send.
    pub fn parse(line: &[u8]) -> DecodeResult<Self> {
        let line =
            core::str::from_utf8(line).map_err(|_| DecodeError::invalid_field(Self::CTX, "line", "not UTF-8"))?;
        let rest = line
            .strip_prefix("SSH-")
            .ok_or_else(|| DecodeError::invalid_field(Self::CTX, "line", "does not start with `SSH-`"))?;
        let (proto_version, rest) = rest
            .split_once('-')
            .ok_or_else(|| DecodeError::invalid_field(Self::CTX, "protoversion", "missing `-`"))?;
        let (software_version, comments) = match rest.split_once(' ') {
            Some((software, comments)) => (software, Some(comments)),
            None => (rest, None),
        };
        if proto_version.is_empty() || software_version.is_empty() {
            return Err(DecodeError::invalid_field(
                Self::CTX,
                "line",
                "empty protoversion or softwareversion",
            ));
        }
        Ok(Self {
            proto_version: proto_version.to_owned(),
            software_version: software_version.to_owned(),
            comments: comments.map(str::to_owned),
        })
    }

    fn validate(&self) -> EncodeResult<()> {
        let printable = |s: &str| s.bytes().all(|b| b.is_ascii_graphic() && b != b'-');
        if !printable(&self.proto_version) || !printable(&self.software_version) || self.software_version.is_empty() {
            return Err(EncodeError::invalid_field(
                Self::CTX,
                "softwareversion",
                "must be printable US-ASCII without spaces or `-`",
            ));
        }
        if self.comments.as_deref().is_some_and(|c| c.contains(['\r', '\n'])) {
            return Err(EncodeError::invalid_field(Self::CTX, "comments", "contains CR or LF"));
        }
        Ok(())
    }
}

impl Encode for Identification {
    /// Writes the line followed by CR LF.
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        self.validate()?;
        let line = self.to_line();
        if line.len() + 2 > MAX_IDENTIFICATION_LEN {
            return Err(EncodeError::invalid_field(
                Self::CTX,
                "line",
                "longer than 255 bytes with CR LF",
            ));
        }
        dst.write_slice(line.as_bytes());
        dst.write_slice(b"\r\n");
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::CTX
    }
}

/// A line received during the version exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionLine<'a> {
    /// A line the server sent before its identification, without CR LF.
    Other(&'a [u8]),
    Identification(Identification),
}

/// Reads the next line of the version exchange and returns it with the number of bytes it takes.
///
/// Lines end with CR LF; a lone LF is accepted. Returns a "not enough bytes" error (see
/// [`DecodeError::is_incomplete`]) until a whole line is available. Only a server may send lines before its
/// identification: a server reading the client's line should reject [`VersionLine::Other`].
pub fn read_version_line(src: &[u8]) -> DecodeResult<(VersionLine<'_>, usize)> {
    const CTX: &str = "VersionLine";

    let is_identification = src.starts_with(b"SSH-");
    let limit = if is_identification {
        MAX_IDENTIFICATION_LEN
    } else {
        MAX_PRE_IDENTIFICATION_LINE_LEN
    };
    let Some(lf) = src.iter().take(limit).position(|&b| b == b'\n') else {
        if src.len() >= limit {
            return Err(DecodeError::invalid_field(
                CTX,
                "line",
                format!("no line feed within {limit} bytes"),
            ));
        }
        // "SSH-" may still be incomplete: wait for more bytes in every case.
        return Err(DecodeError::not_enough_bytes(CTX, src.len(), src.len() + 1));
    };
    let line = &src[..lf];
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let consumed = lf + 1;
    if is_identification {
        Ok((VersionLine::Identification(Identification::parse(line)?), consumed))
    } else {
        Ok((VersionLine::Other(line), consumed))
    }
}

#[cfg(test)]
mod tests {
    use ironssh_core::encode_vec;

    use super::*;

    #[test]
    fn encode() {
        let ident = Identification::new("IronSSH_0.1");
        assert_eq!(encode_vec(&ident).unwrap(), b"SSH-2.0-IronSSH_0.1\r\n");
        let with_comments = Identification {
            comments: Some("Devolutions".to_owned()),
            ..ident
        };
        assert_eq!(with_comments.to_line(), "SSH-2.0-IronSSH_0.1 Devolutions");
        assert!(encode_vec(&Identification::new("bad-name")).is_err());
        assert!(encode_vec(&Identification::new("bad name")).is_err());
        assert!(encode_vec(&Identification::new("x".repeat(250))).is_err());
    }

    #[test]
    fn parse_openssh() {
        let input = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\nrest";
        let (line, consumed) = read_version_line(input).unwrap();
        assert_eq!(consumed, input.len() - 4);
        let VersionLine::Identification(ident) = line else {
            panic!("expected an identification");
        };
        assert_eq!(ident.proto_version, "2.0");
        assert_eq!(ident.software_version, "OpenSSH_9.6p1");
        assert_eq!(ident.comments.as_deref(), Some("Ubuntu-3ubuntu13"));
        assert!(ident.is_ssh2());
        assert_eq!(ident.to_line(), "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13");
    }

    #[test]
    fn lenient_parsing() {
        // Lone LF, `-` in the software version, SSH-1.99.
        let (line, _) = read_version_line(b"SSH-1.99-Cisco-1.25\n").unwrap();
        let VersionLine::Identification(ident) = line else {
            panic!("expected an identification");
        };
        assert_eq!(ident.software_version, "Cisco-1.25");
        assert!(ident.is_ssh2());
        let (line, _) = read_version_line(b"SSH-1.5-old\r\n").unwrap();
        assert!(matches!(line, VersionLine::Identification(i) if !i.is_ssh2()));
    }

    #[test]
    fn lines_before_identification() {
        let input = b"Welcome\r\nSSH-2.0-x\r\n";
        let (line, consumed) = read_version_line(input).unwrap();
        assert_eq!(line, VersionLine::Other(b"Welcome"));
        let (line, _) = read_version_line(&input[consumed..]).unwrap();
        assert_eq!(line, VersionLine::Identification(Identification::new("x")));
    }

    #[test]
    fn incomplete_and_too_long() {
        assert!(read_version_line(b"SS").unwrap_err().is_incomplete());
        assert!(read_version_line(b"SSH-2.0-x").unwrap_err().is_incomplete());
        let long = [b"SSH-2.0-".as_slice(), &[b'x'; 300]].concat();
        assert!(!read_version_line(&long).unwrap_err().is_incomplete());
        assert!(read_version_line(b"SSH-2.0\r\n").is_err());
    }
}
