//! OpenSSH `known_hosts` files: which host keys a client trusts for which hosts.
//!
//! Supported: comma-separated host patterns with `*` and `?` wildcards and `!` negation, `[host]:port` for
//! ports other than 22, hashed entries (`|1|salt|hash`, HMAC-SHA1), the `@revoked` marker, comments, and
//! `@cert-authority` lines: a host certificate signed by such a CA is trusted for the hosts of the line when
//! it is a host certificate, names the host among its principals and is within its validity period.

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
    /// A `@revoked` line lists this key, or the CA of its certificate.
    Revoked,
    /// A host certificate from a CA trusted for the host, but not valid for it: a user certificate, a host
    /// name missing from its principals, or outside its validity period.
    InvalidCertificate,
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

/// The host of a [`host_name`]: without the brackets and port.
fn bare_host(name: &str) -> &str {
    name.strip_prefix('[')
        .and_then(|rest| rest.rsplit_once("]:"))
        .map_or(name, |(host, _)| host)
}

impl KnownHostStatus {
    /// A revoked key stays revoked even with a valid certificate; anything else a valid certificate trusts.
    fn max_trusted(self) -> Self {
        match self {
            Self::Revoked => Self::Revoked,
            _ => Self::Trusted,
        }
    }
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

    /// Looks up `key` for the host `name` (as [`host_name`] gives it), at the current time.
    pub fn check(&self, name: &str, key: &HostKey) -> KnownHostStatus {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        self.check_at(name, key, now)
    }

    /// Like [`check`](Self::check), at `now` (seconds since the Unix epoch).
    ///
    /// A host on another port than 22 that is not listed with its port is looked up without it, as OpenSSH
    /// does: the same key (or a certificate of a CA trusted for the host) is accepted, another one leaves the
    /// host [`Unknown`](KnownHostStatus::Unknown).
    pub fn check_at(&self, name: &str, key: &HostKey, now: u64) -> KnownHostStatus {
        let status = self.check_name_at(name, key, now);
        let host = bare_host(name);
        if status != KnownHostStatus::Unknown || host == name {
            return status;
        }
        match self.check_name_at(host, key, now) {
            KnownHostStatus::Changed => KnownHostStatus::Unknown,
            status => status,
        }
    }

    fn check_name_at(&self, name: &str, key: &HostKey, now: u64) -> KnownHostStatus {
        if let Some(certificate) = key.certificate() {
            let revoked_ca = self
                .entries
                .iter()
                .any(|entry| entry.marker == Marker::Revoked && entry.blob == certificate.ca_key());
            if revoked_ca {
                return KnownHostStatus::Revoked;
            }
            let trusted_ca = self.entries.iter().any(|entry| {
                entry.marker == Marker::CertAuthority && entry.blob == certificate.ca_key() && entry.hosts.matches(name)
            });
            if trusted_ca {
                // Principals name the host without the port; those of host certificates may be patterns.
                let host = bare_host(name);
                let named = certificate
                    .principals()
                    .iter()
                    .any(|principal| wildcard_match(&principal.to_ascii_lowercase(), &host.to_ascii_lowercase()));
                if certificate.is_host() && named && certificate.is_valid_at(now) {
                    return self.check_plain(name, key).max_trusted();
                }
                return KnownHostStatus::InvalidCertificate;
            }
        }
        // A plain key, or a certificate no trusted CA signed: the key itself must be listed.
        self.check_plain(name, key)
    }

    /// The CA lines decide nothing here: only plain lines (and revocations) for the key itself.
    fn check_plain(&self, name: &str, key: &HostKey) -> KnownHostStatus {
        let key_blob = key.public_key_blob();
        let mut listed = false;
        let mut trusted = false;
        for entry in self.entries.iter().filter(|entry| entry.hosts.matches(name)) {
            let same_key = entry.blob == key_blob;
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
            .any(|entry| entry.marker == Marker::Revoked && entry.hosts.is_wildcard() && entry.blob == key_blob)
        {
            return KnownHostStatus::Revoked;
        }
        match (trusted, listed) {
            (true, _) => KnownHostStatus::Trusted,
            (false, true) => KnownHostStatus::Changed,
            (false, false) => KnownHostStatus::Unknown,
        }
    }

    /// The key types listed for `name` (or, if none, for the host without its port), so the client can prefer
    /// the matching host key algorithms.
    pub fn key_types(&self, name: &str) -> Vec<String> {
        let types = self.key_types_of(name);
        if types.is_empty() {
            self.key_types_of(bare_host(name))
        } else {
            types
        }
    }

    fn key_types_of(&self, name: &str) -> Vec<String> {
        let mut types = Vec::new();
        for entry in &self.entries {
            if entry.marker == Marker::None && entry.hosts.matches(name) && !types.contains(&entry.key_type) {
                types.push(entry.key_type.clone());
            }
        }
        types
    }

    /// Whether a `@cert-authority` line covers `name` (with or without its port), so that host certificates
    /// can be checked.
    pub fn has_cert_authority(&self, name: &str) -> bool {
        self.entries.iter().any(|entry| {
            entry.marker == Marker::CertAuthority && (entry.hosts.matches(name) || entry.hosts.matches(bare_host(name)))
        })
    }

    /// A line to append to a `known_hosts` file for `key` on `name` (unhashed); for a certificate, its key.
    pub fn line(name: &str, key: &HostKey) -> String {
        format!("{name} {} {}", key.key_type(), BASE64.encode(key.public_key_blob()))
    }

    /// A `@cert-authority` line trusting the CA key `ca` for the hosts `patterns` (comma-separated).
    pub fn cert_authority_line(patterns: &str, ca: &HostKey) -> String {
        format!(
            "@cert-authority {patterns} {} {}",
            ca.key_type(),
            BASE64.encode(ca.public_key_blob())
        )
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
pub(crate) fn wildcard_match(pattern: &str, text: &str) -> bool {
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

    // Made with ssh-keygen: two throwaway CAs and a host key (public parts only). The host certificates are
    // for `server.example` and `10.0.0.1`, the user certificate for `server.example`; all are valid from
    // 2020-01-01 to 2030-01-01.
    const CA: &str = "AAAAC3NzaC1lZDI1NTE5AAAAICCUuBJw6pDNXiCfXNbKLe1N1uXfrlR95MPlxzkuKVHY";
    const CA2: &str = "AAAAC3NzaC1lZDI1NTE5AAAAINJh3jafXpE1ksbVrHoX3YD6B6IqJqEKu2rQDR9OJNTP";
    const HOST_KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAILdaoHFOy03paiUSbui7gLKoAY5gd8KVRqZKRY2oU4C/";
    const HOST_CERT_CA: &str = "AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIDHX4KiGTAI/yJGvuiZrVuo8l2X4zn11CWS+ORE4DIScAAAAILdaoHFOy03paiUSbui7gLKoAY5gd8KVRqZKRY2oU4C/AAAAAAAAAAAAAAACAAAACXRlc3QtaG9zdAAAAB4AAAAOc2VydmVyLmV4YW1wbGUAAAAIMTAuMC4wLjEAAAAAXgwnUAAAAABw3B7QAAAAAAAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACAglLgScOqQzV4gn1zWyi3tTdbl365UfeTD5cc5LilR2AAAAFMAAAALc3NoLWVkMjU1MTkAAABAx4lA3ZZxiqMDFZLvN33NbcZjKBqChw+sBh5t/Bz8zy0uIvnWYdLwP3zWZT0ZRFXZd7JjvyXgdh5qcOQOjqnMBQ==";
    const USER_CERT_CA: &str = "AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIORSM2iX9w42YY9sfYwEDontrqB0dbzDGVRMvsgvzNRvAAAAILdaoHFOy03paiUSbui7gLKoAY5gd8KVRqZKRY2oU4C/AAAAAAAAAAAAAAABAAAACXRlc3QtdXNlcgAAABIAAAAOc2VydmVyLmV4YW1wbGUAAAAAXgwnUAAAAABw3B7QAAAAAAAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACAglLgScOqQzV4gn1zWyi3tTdbl365UfeTD5cc5LilR2AAAAFMAAAALc3NoLWVkMjU1MTkAAABAHTBjo9RZchfMYu3uJcwTJADhKlr9hgMRO//EMlh495ZgPtouoX4xiPDj2qXc9ZAGGCuYMDgo9Ak4ayiPOFFbBw==";
    const HOST_CERT_CA2: &str = "AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIK8gjnjWCH+eZTXu/pkTmm3GrEikL8J8z3n82s0tVWOPAAAAILdaoHFOy03paiUSbui7gLKoAY5gd8KVRqZKRY2oU4C/AAAAAAAAAAAAAAACAAAACG90aGVyLWNhAAAAEgAAAA5zZXJ2ZXIuZXhhbXBsZQAAAABeDCdQAAAAAHDcHtAAAAAAAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAINJh3jafXpE1ksbVrHoX3YD6B6IqJqEKu2rQDR9OJNTPAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEBqZvx3Z/9VnZKMf1TqGe8UMIOP4egfFz503Lch1rc0zvwb7kwVf2kDXx+UStRsnG9hjUOTGiRSNL1ZcvkDTSsL";
    const IN_2023: u64 = 1_700_000_000;

    fn key(base64: &str) -> HostKey {
        HostKey::parse(&BASE64.decode(base64).unwrap()).unwrap()
    }

    #[test]
    fn cert_authority() {
        let text = format!("@cert-authority *.example,[10.0.0.*]:2222 ssh-ed25519 {CA}\n");
        let (known, skipped) = KnownHosts::parse(&text);
        assert_eq!(skipped, 0);
        let certificate = key(HOST_CERT_CA);
        assert!(known.has_cert_authority("server.example"));
        assert!(!known.has_cert_authority("other.org"));
        assert_eq!(
            known.check_at("server.example", &certificate, IN_2023),
            KnownHostStatus::Trusted
        );
        assert_eq!(
            known.check_at("[10.0.0.1]:2222", &certificate, IN_2023),
            KnownHostStatus::Trusted
        );
        // Not a principal, expired, not yet valid, a user certificate.
        assert_eq!(
            known.check_at("other.example", &certificate, IN_2023),
            KnownHostStatus::InvalidCertificate
        );
        assert_eq!(
            known.check_at("server.example", &certificate, 1_900_000_000),
            KnownHostStatus::InvalidCertificate
        );
        assert_eq!(
            known.check_at("server.example", &certificate, 1_500_000_000),
            KnownHostStatus::InvalidCertificate
        );
        assert_eq!(
            known.check_at("server.example", &key(USER_CERT_CA), IN_2023),
            KnownHostStatus::InvalidCertificate
        );
        // Another CA is not trusted; nor is the plain key, which no line lists.
        assert_eq!(
            known.check_at("server.example", &key(HOST_CERT_CA2), IN_2023),
            KnownHostStatus::Unknown
        );
        assert_eq!(
            known.check_at("server.example", &key(HOST_KEY), IN_2023),
            KnownHostStatus::Unknown
        );
        assert_eq!(known.check("server.example", &certificate), KnownHostStatus::Trusted);
    }

    #[test]
    fn certificates_and_plain_lines() {
        // A certificate from an unknown CA still passes when its key is listed; a revoked CA or key does not.
        let plain = format!("server.example ssh-ed25519 {HOST_KEY}\n");
        assert_eq!(
            KnownHosts::parse(&plain)
                .0
                .check_at("server.example", &key(HOST_CERT_CA2), IN_2023),
            KnownHostStatus::Trusted
        );
        let revoked_ca = format!("@cert-authority * ssh-ed25519 {CA}\n@revoked * ssh-ed25519 {CA}\n");
        assert_eq!(
            KnownHosts::parse(&revoked_ca)
                .0
                .check_at("server.example", &key(HOST_CERT_CA), IN_2023),
            KnownHostStatus::Revoked
        );
        let revoked_key = format!("@cert-authority * ssh-ed25519 {CA}\n@revoked * ssh-ed25519 {HOST_KEY}\n");
        assert_eq!(
            KnownHosts::parse(&revoked_key)
                .0
                .check_at("server.example", &key(HOST_CERT_CA), IN_2023),
            KnownHostStatus::Revoked
        );
        // Lines are written for the certified key; the CA line for the CA.
        let certificate = key(HOST_CERT_CA);
        assert_eq!(
            KnownHosts::line("server.example", &certificate),
            format!("server.example ssh-ed25519 {HOST_KEY}")
        );
        assert_eq!(
            KnownHosts::cert_authority_line("*.example", &key(CA2)),
            format!("@cert-authority *.example ssh-ed25519 {CA2}")
        );
        assert_eq!(bare_host("[h]:22"), "h");
        assert_eq!(bare_host("h"), "h");
    }

    /// Round 6 bug: a host on another port was only looked up as `[host]:port`, so a host known on port 22, or
    /// covered by a `@cert-authority` pattern, was unknown there.
    #[test]
    fn another_port_falls_back_to_the_host() {
        let key_1 = ed25519(1);
        let key_2 = ed25519(2);
        let revoked = ed25519(3);
        let (known, _) = KnownHosts::parse(&format!(
            "{}\n@revoked {}\n",
            KnownHosts::line("server", &key_1),
            KnownHosts::line("server", &revoked)
        ));
        let name = host_name("server", 2222);
        assert_eq!(known.check(&name, &key_1), KnownHostStatus::Trusted);
        assert_eq!(known.check(&name, &revoked), KnownHostStatus::Revoked);
        // The server on port 22 does not say which key the one on 2222 has.
        assert_eq!(known.check(&name, &key_2), KnownHostStatus::Unknown);
        assert_eq!(known.key_types(&name), ["ssh-ed25519"]);
        assert_eq!(known.check(&host_name("other", 2222), &key_1), KnownHostStatus::Unknown);

        let (known, _) = KnownHosts::parse(&format!("@cert-authority *.example ssh-ed25519 {CA}\n"));
        let name = host_name("server.example", 2222);
        assert!(known.has_cert_authority(&name));
        assert_eq!(
            known.check_at(&name, &key(HOST_CERT_CA), IN_2023),
            KnownHostStatus::Trusted
        );
    }
}
