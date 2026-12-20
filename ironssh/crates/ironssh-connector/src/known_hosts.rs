//! OpenSSH `known_hosts` files: which host keys a client trusts for which hosts.
//!
//! Supported: comma-separated host patterns with `*` and `?` wildcards and `!` negation, `[host]:port` for
//! ports other than 22, hashed entries (`|1|salt|hash`, HMAC-SHA1), the `@revoked` marker, and comments.
//! `@cert-authority` lines are kept but never match, since certificates are not supported.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::{KeyInit as _, Mac as _};
use ironssh_crypto::HostKey;

/// The outcome of looking a host key up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnownHostStatus {
    /// A line lists this key for this host.
    Trusted,
    /// The host is listed, but with other keys: possibly a man-in-the-middle, or a changed key.
    Changed,
    /// The host is not listed.
    Unknown,
    /// A `@revoked` line lists this key.
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Marker {
    None,
    Revoked,
    CertAuthority,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Hosts {
    Patterns(Vec<String>),
    Hashed { salt: Vec<u8>, hash: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    marker: Marker,
    hosts: Hosts,
    key_type: String,
    blob: Vec<u8>,
}

/// The entries of one or more `known_hosts` files.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KnownHosts {
    entries: Vec<Entry>,
}

/// The name a host is listed under: `host` on port 22, `[host]:port` otherwise.
pub fn host_name(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    }
}

/// The host key type an algorithm signs with (`rsa-sha2-*` keys are `ssh-rsa`).
pub(crate) fn key_type_of_algorithm(algorithm: &str) -> &str {
    match algorithm {
        "rsa-sha2-256" | "rsa-sha2-512" => "ssh-rsa",
        other => other,
    }
}

impl KnownHosts {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses the text of a `known_hosts` file. Lines that cannot be parsed are skipped, as OpenSSH does;
    /// their number is returned with the entries.
    pub fn parse(text: &str) -> (Self, usize) {
        let mut known_hosts = Self::new();
        let mut skipped = 0;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match parse_line(line) {
                Some(entry) => known_hosts.entries.push(entry),
                None => skipped += 1,
            }
        }
        (known_hosts, skipped)
    }

    /// Adds the entries of another file.
    pub fn extend(&mut self, other: Self) {
        self.entries.extend(other.entries);
    }

    /// Looks up `key` for the host `name` (as [`host_name`] gives it).
    pub fn check(&self, name: &str, key: &HostKey) -> KnownHostStatus {
        let mut listed = false;
        let mut trusted = false;
        for entry in self.entries.iter().filter(|entry| entry.hosts.matches(name)) {
            let same_key = entry.blob == key.blob();
            match entry.marker {
                Marker::Revoked if same_key => return KnownHostStatus::Revoked,
                Marker::Revoked | Marker::CertAuthority => {}
                Marker::None => {
                    listed = true;
                    trusted |= same_key;
                }
            }
        }
        // A revoked key also revokes it for hosts not named on the line.
        if self
            .entries
            .iter()
            .any(|entry| entry.marker == Marker::Revoked && entry.hosts.is_wildcard() && entry.blob == key.blob())
        {
            return KnownHostStatus::Revoked;
        }
        match (trusted, listed) {
            (true, _) => KnownHostStatus::Trusted,
            (false, true) => KnownHostStatus::Changed,
            (false, false) => KnownHostStatus::Unknown,
        }
    }

    /// The key types listed for `name`, so the client can prefer the matching host key algorithms.
    pub fn key_types(&self, name: &str) -> Vec<String> {
        let mut types = Vec::new();
        for entry in &self.entries {
            if entry.marker == Marker::None && entry.hosts.matches(name) && !types.contains(&entry.key_type) {
                types.push(entry.key_type.clone());
            }
        }
        types
    }

    /// A line to append to a `known_hosts` file for `key` on `name` (unhashed).
    pub fn line(name: &str, key: &HostKey) -> String {
        format!("{name} {} {}", key.key_type(), BASE64.encode(key.blob()))
    }
}

fn parse_line(line: &str) -> Option<Entry> {
    let mut fields = line.split_whitespace();
    let mut first = fields.next()?;
    let marker = match first {
        "@revoked" => Marker::Revoked,
        "@cert-authority" => Marker::CertAuthority,
        other if other.starts_with('@') => return None,
        _ => Marker::None,
    };
    if marker != Marker::None {
        first = fields.next()?;
    }
    let hosts = if let Some(rest) = first.strip_prefix("|1|") {
        let (salt, hash) = rest.split_once('|')?;
        Hosts::Hashed {
            salt: BASE64.decode(salt).ok()?,
            hash: BASE64.decode(hash).ok()?,
        }
    } else {
        Hosts::Patterns(first.split(',').map(str::to_ascii_lowercase).collect())
    };
    let key_type = fields.next()?.to_owned();
    let blob = BASE64.decode(fields.next()?).ok()?;
    // The blob must name the same type as the line, and parse when it is a type we know.
    let parsed = HostKey::parse(&blob);
    if let Ok(key) = &parsed
        && key.key_type() != key_type
    {
        return None;
    }
    Some(Entry {
        marker,
        hosts,
        key_type,
        blob,
    })
}

impl Hosts {
    fn matches(&self, name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        match self {
            Self::Hashed { salt, hash } => {
                let Ok(mut mac) = hmac::Hmac::<sha1::Sha1>::new_from_slice(salt) else {
                    return false;
                };
                mac.update(name.as_bytes());
                mac.verify_slice(hash).is_ok()
            }
            Self::Patterns(patterns) => {
                let mut matched = false;
                for pattern in patterns {
                    if let Some(negated) = pattern.strip_prefix('!') {
                        if wildcard_match(negated, &name) {
                            return false;
                        }
                    } else if wildcard_match(pattern, &name) {
                        matched = true;
                    }
                }
                matched
            }
        }
    }

    fn is_wildcard(&self) -> bool {
        matches!(self, Self::Patterns(patterns) if patterns.iter().any(|p| p == "*"))
    }
}

/// `*` matches any run of characters, `?` any one character.
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some('*') => {
                star = Some((p, t));
                p += 1;
            }
            Some(&c) if c == '?' || c == text[t] => {
                p += 1;
                t += 1;
            }
            _ => match star {
                Some((star_p, star_t)) => {
                    p = star_p + 1;
                    t = star_t + 1;
                    star = Some((star_p, star_t + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ed25519(byte: u8) -> HostKey {
        HostKey::parse(&ironssh_crypto::host_key::encode_ed25519_public_key(&[byte; 32])).unwrap()
    }

    fn hashed(name: &str, salt: &[u8]) -> String {
        let mut mac = hmac::Hmac::<sha1::Sha1>::new_from_slice(salt).unwrap();
        mac.update(name.as_bytes());
        format!(
            "|1|{}|{}",
            BASE64.encode(salt),
            BASE64.encode(mac.finalize().into_bytes())
        )
    }

    #[test]
    fn plain_patterns_ports_and_status() {
        let key = ed25519(1);
        let other = ed25519(2);
        let text = format!(
            "# comment\n{}\n{} \nbad line\n*.example.com,!evil.example.com {}\n",
            KnownHosts::line("server", &key),
            KnownHosts::line(&host_name("server", 2222), &other),
            KnownHosts::line("x", &key).trim_start_matches("x "),
        );
        let (known, skipped) = KnownHosts::parse(&text);
        assert_eq!(skipped, 1);
        assert_eq!(known.check("server", &key), KnownHostStatus::Trusted);
        assert_eq!(known.check("SERVER", &key), KnownHostStatus::Trusted);
        assert_eq!(known.check("server", &other), KnownHostStatus::Changed);
        assert_eq!(known.check("[server]:2222", &other), KnownHostStatus::Trusted);
        assert_eq!(known.check("[server]:2222", &key), KnownHostStatus::Changed);
        assert_eq!(known.check("unknown", &key), KnownHostStatus::Unknown);
        assert_eq!(known.check("a.example.com", &key), KnownHostStatus::Trusted);
        assert_eq!(known.check("evil.example.com", &key), KnownHostStatus::Unknown);
        assert_eq!(known.key_types("server"), ["ssh-ed25519"]);
        assert_eq!(host_name("h", 22), "h");
    }

    #[test]
    fn hashed_entries_and_revocation() {
        let key = ed25519(3);
        let blob = BASE64.encode(key.blob());
        let text = format!(
            "{} ssh-ed25519 {blob}\n@revoked * ssh-ed25519 {}\n",
            hashed("hidden.example", b"0123456789abcdef0123"),
            BASE64.encode(ed25519(4).blob()),
        );
        let (known, skipped) = KnownHosts::parse(&text);
        assert_eq!(skipped, 0);
        assert_eq!(known.check("hidden.example", &key), KnownHostStatus::Trusted);
        assert_eq!(known.check("other.example", &key), KnownHostStatus::Unknown);
        assert_eq!(known.check("hidden.example", &ed25519(4)), KnownHostStatus::Revoked);
        assert_eq!(known.check("anything", &ed25519(4)), KnownHostStatus::Revoked);
    }

    #[test]
    fn mismatched_type_is_skipped() {
        let key = ed25519(5);
        let text = format!("server ssh-rsa {}\n", BASE64.encode(key.blob()));
        assert_eq!(KnownHosts::parse(&text).1, 1);
    }

    #[test]
    fn wildcards() {
        assert!(wildcard_match("*", "anything"));
        assert!(wildcard_match("a?c", "abc"));
        assert!(!wildcard_match("a?c", "abbc"));
        assert!(wildcard_match("*.b.*", "x.b.y"));
        assert!(!wildcard_match("*.b", "x.c"));
        assert!(wildcard_match("10.0.*", "10.0.0.1"));
    }
}
