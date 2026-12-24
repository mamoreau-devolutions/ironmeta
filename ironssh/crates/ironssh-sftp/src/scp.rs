//! The messages of `scp` (the protocol of the old `rcp`): lines, each answered by a zero byte, or by 1 or 2 and a line
//! that tells what is wrong. The contents of a file follow its line. There is no specification; this is what OpenSSH does.

/// A line of the side that sends files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScpMessage {
    /// The times of the file or directory in the next message, in seconds since 1970.
    Times {
        modified: u64,
        accessed: u64,
    },
    /// A file: `size` bytes follow once this is answered, then a zero byte, or an error.
    File {
        mode: u32,
        size: u64,
        name: Vec<u8>,
    },
    /// What follows is in this directory, up to its [`EndDirectory`](Self::EndDirectory).
    Directory {
        mode: u32,
        name: Vec<u8>,
    },
    EndDirectory,
}

impl ScpMessage {
    /// The line, with its end. `None` when the name is not one that [`is_name`](Self::is_name) allows.
    pub fn encode(&self) -> Option<Vec<u8>> {
        let (mut line, name) = match self {
            Self::Times { modified, accessed } => (format!("T{modified} 0 {accessed} 0"), None),
            Self::File { mode, size, name } => (format!("C{:04o} {size} ", mode & 0o7777), Some(name)),
            Self::Directory { mode, name } => (format!("D{:04o} 0 ", mode & 0o7777), Some(name)),
            Self::EndDirectory => ("E".to_owned(), None),
        };
        if name.is_some_and(|name| !Self::is_name(name)) {
            return None;
        }
        line.push('\n');
        let mut line = line.into_bytes();
        if let Some(name) = name {
            line.splice(line.len() - 1..line.len() - 1, name.iter().copied());
        }
        Some(line)
    }

    /// Reads a line, given without its end. `None` when it is not a message, or when the name in it is not one: a server could
    /// otherwise have files written outside of the directory they are meant for.
    pub fn decode(line: &[u8]) -> Option<Self> {
        let (&kind, rest) = line.split_first()?;
        match kind {
            b'T' => {
                let mut fields = core::str::from_utf8(rest).ok()?.split(' ');
                let modified = number(fields.next()?)?;
                number(fields.next()?)?;
                let accessed = number(fields.next()?)?;
                number(fields.next()?)?;
                fields.next().is_none().then_some(Self::Times { modified, accessed })
            }
            b'C' | b'D' => {
                let mut fields = rest.splitn(3, |&byte| byte == b' ');
                let mode = core::str::from_utf8(fields.next()?).ok()?;
                let size = number(core::str::from_utf8(fields.next()?).ok()?)?;
                let name = fields.next()?.to_vec();
                if !(1..=7).contains(&mode.len()) || !mode.bytes().all(|b| b.is_ascii_digit()) || !Self::is_name(&name)
                {
                    return None;
                }
                let mode = u32::from_str_radix(mode, 8).ok()? & 0o7777;
                Some(if kind == b'C' {
                    Self::File { mode, size, name }
                } else {
                    Self::Directory { mode, name }
                })
            }
            b'E' if rest.is_empty() => Some(Self::EndDirectory),
            _ => None,
        }
    }

    /// Whether this is the name of a file in a directory, which the protocol can carry: not empty, not `.` or `..`, without
    /// a slash, a zero byte or the end of a line.
    pub fn is_name(name: &[u8]) -> bool {
        !matches!(name, b"" | b"." | b"..") && !name.iter().any(|byte| matches!(byte, b'/' | b'\n' | 0))
    }
}

fn number(text: &str) -> Option<u64> {
    // `parse` takes a sign.
    text.bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| text.parse().ok())
        .flatten()
}

/// `path` as one word of a Unix shell. One without special characters stays as it is, for other systems.
pub fn quote_for_shell(path: &[u8]) -> Vec<u8> {
    let is_plain = |byte: &u8| byte.is_ascii_alphanumeric() || b"/._-+:,@%".contains(byte);
    if !path.is_empty() && path.iter().all(is_plain) {
        return path.to_vec();
    }
    let mut quoted = vec![b'\''];
    for &byte in path {
        if byte == b'\'' {
            quoted.extend_from_slice(b"'\\''");
        } else {
            quoted.push(byte);
        }
    }
    quoted.push(b'\'');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        let messages = [
            (
                ScpMessage::Times {
                    modified: 1_183_828_267,
                    accessed: 5,
                },
                &b"T1183828267 0 5 0\n"[..],
            ),
            (
                ScpMessage::File {
                    mode: 0o644,
                    size: 299,
                    name: b"a name \xe9".to_vec(),
                },
                b"C0644 299 a name \xe9\n",
            ),
            (
                ScpMessage::Directory {
                    mode: 0o2755,
                    name: b"dir".to_vec(),
                },
                b"D2755 0 dir\n",
            ),
            (ScpMessage::EndDirectory, b"E\n"),
        ];
        for (message, line) in messages {
            assert_eq!(message.encode().as_deref(), Some(line));
            assert_eq!(ScpMessage::decode(&line[..line.len() - 1]), Some(message));
        }
    }

    #[test]
    fn what_is_not_a_message() {
        for line in [
            "",
            "X",
            "E ",
            "T1 0 2",
            "T1 0 2 0 3",
            "T-1 0 2 0",
            "C0644 +5 a",
            "C0644 5",
            "C0644 5 ",
            "C0648 5 a",
            "C 5 a",
            "C0644 5 ..",
            "C0644 5 .",
            "C0644 5 a/b",
            "C0644 5 /a",
            "D0755 0 ../x",
            "C+644 5 a",
            "C0644 99999999999999999999999 a",
        ] {
            assert_eq!(ScpMessage::decode(line.as_bytes()), None, "{line}");
        }
        for name in [&b".."[..], b"a/b", b"a\nb", b""] {
            let message = ScpMessage::Directory {
                mode: 0,
                name: name.to_vec(),
            };
            assert_eq!(message.encode(), None);
        }
    }

    #[test]
    fn quoting() {
        for (path, quoted) in [
            ("/tmp/a-b_c.txt", "/tmp/a-b_c.txt"),
            ("C:/x", "C:/x"),
            ("", "''"),
            ("a b", "'a b'"),
            ("it's $HOME", "'it'\\''s $HOME'"),
            ("~/a", "'~/a'"),
            ("*", "'*'"),
        ] {
            assert_eq!(quote_for_shell(path.as_bytes()), quoted.as_bytes());
        }
    }
}
