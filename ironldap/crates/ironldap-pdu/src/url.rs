//! LDAP URLs ([RFC 4516]), the form of referrals and continuation references ([RFC 4511] 4.1.10, 4.5.3).
//!
//! [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511
//! [RFC 4516]: https://www.rfc-editor.org/rfc/rfc4516

use core::fmt;
use core::str::FromStr;

use crate::common::parse_decimal;
use crate::{Filter, SearchRequest, SearchScope};

/// An LDAP URL: `ldap://host:port/dn?attributes?scope?filter?extensions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapUrl {
    /// `ldaps` rather than `ldap`.
    pub secure: bool,
    /// The host, without brackets for an IPv6 address; `None` when the URL has none (the client chooses).
    pub host: Option<String>,
    pub port: Option<u16>,
    /// The distinguished name, percent-decoded; empty when the URL has none.
    pub dn: String,
    pub attributes: Vec<String>,
    pub scope: Option<SearchScope>,
    /// The filter, percent-decoded and checked.
    pub filter: Option<String>,
    /// Extensions, percent-decoded, with their critical mark (`!`).
    pub extensions: Vec<UrlExtension>,
}

/// An extension of an LDAP URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlExtension {
    pub critical: bool,
    pub name: String,
    pub value: Option<String>,
}

/// Why an LDAP URL does not parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlParseError(String);

impl fmt::Display for UrlParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid LDAP URL: {}", self.0)
    }
}

impl core::error::Error for UrlParseError {}

fn error(message: impl Into<String>) -> UrlParseError {
    UrlParseError(message.into())
}

impl LdapUrl {
    pub fn parse(url: &str) -> Result<Self, UrlParseError> {
        let (scheme, rest) = url.split_once("://").ok_or_else(|| error("no scheme"))?;
        let secure = if scheme.eq_ignore_ascii_case("ldap") {
            false
        } else if scheme.eq_ignore_ascii_case("ldaps") {
            true
        } else {
            return Err(error(format!("unknown scheme {scheme:?}")));
        };
        let (authority, path) = match rest.split_once('/') {
            Some((authority, path)) => (authority, Some(path)),
            None => (rest, None),
        };
        if authority.contains('?') {
            return Err(error("no / before the first ?"));
        }
        let (host, port) = parse_authority(authority)?;

        let mut url = Self {
            secure,
            host,
            port,
            dn: String::new(),
            attributes: Vec::new(),
            scope: None,
            filter: None,
            extensions: Vec::new(),
        };
        let Some(path) = path else {
            return Ok(url);
        };
        let mut parts = path.splitn(5, '?');
        url.dn = decode(parts.next().unwrap_or_default())?;
        if let Some(attributes) = parts.next().filter(|a| !a.is_empty()) {
            url.attributes = attributes.split(',').map(decode).collect::<Result<_, _>>()?;
        }
        if let Some(scope) = parts.next().filter(|s| !s.is_empty()) {
            url.scope = Some(match scope.to_ascii_lowercase().as_str() {
                "base" => SearchScope::BaseObject,
                "one" => SearchScope::SingleLevel,
                "sub" => SearchScope::WholeSubtree,
                "subordinates" => SearchScope::SubordinateSubtree,
                other => return Err(error(format!("unknown scope {other:?}"))),
            });
        }
        if let Some(filter) = parts.next().filter(|f| !f.is_empty()) {
            let filter = decode(filter)?;
            Filter::parse(&filter).map_err(|e| error(format!("filter {filter:?}: {e}")))?;
            url.filter = Some(filter);
        }
        if let Some(extensions) = parts.next().filter(|e| !e.is_empty()) {
            for extension in extensions.split(',') {
                let (critical, extension) = match extension.strip_prefix('!') {
                    Some(rest) => (true, rest),
                    None => (false, extension),
                };
                let (name, value) = match extension.split_once('=') {
                    Some((name, value)) => (name, Some(decode(value)?)),
                    None => (extension, None),
                };
                url.extensions.push(UrlExtension {
                    critical,
                    name: decode(name)?,
                    value,
                });
            }
        }
        Ok(url)
    }

    /// The port, or the default of the scheme (389 or 636).
    pub fn port_or_default(&self) -> u16 {
        self.port.unwrap_or(if self.secure { 636 } else { 389 })
    }

    /// The search to send to this URL to go on with `original` ([RFC 4511] 4.1.10 and 4.5.3): the URL's DN,
    /// scope and filter where it has them, the original ones otherwise.
    ///
    /// [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511
    pub fn continue_search(&self, original: &SearchRequest) -> Result<SearchRequest, UrlParseError> {
        let mut request = original.clone();
        if !self.dn.is_empty() {
            request.base_object.clone_from(&self.dn);
        }
        if let Some(scope) = self.scope {
            request.scope = scope;
        }
        if let Some(filter) = &self.filter {
            request.filter = Filter::parse(filter).map_err(|e| error(format!("filter {filter:?}: {e}")))?;
        }
        Ok(request)
    }

    /// The first critical extension: a client that does not implement it must not use the URL ([RFC 4516] 2.1).
    ///
    /// [RFC 4516]: https://www.rfc-editor.org/rfc/rfc4516
    pub fn critical_extension(&self) -> Option<&UrlExtension> {
        self.extensions.iter().find(|e| e.critical)
    }
}

impl FromStr for LdapUrl {
    type Err = UrlParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

fn parse_authority(authority: &str) -> Result<(Option<String>, Option<u16>), UrlParseError> {
    if authority.is_empty() {
        return Ok((None, None));
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, rest) = rest.split_once(']').ok_or_else(|| error("unclosed IPv6 address"))?;
        let port = match rest {
            "" => None,
            _ => Some(
                rest.strip_prefix(':')
                    .ok_or_else(|| error("junk after the IPv6 address"))?,
            ),
        };
        (host.to_owned(), port)
    } else {
        match authority.rsplit_once(':') {
            // Its last group is not a port.
            Some((host, _)) if host.contains(':') => return Err(error("an IPv6 address goes in brackets")),
            Some((host, port)) => (decode(host)?, Some(port)),
            None => (decode(authority)?, None),
        }
    };
    let port = port
        .filter(|p| !p.is_empty())
        // Not shown: in `user:password@host`, it is the password.
        .map(|p| parse_decimal::<u16>(p).ok_or_else(|| error("the port is not a number up to 65535")))
        .transpose()?;
    Ok(((!host.is_empty()).then_some(host), port))
}

/// Percent-decodes a URL part as UTF-8.
fn decode(part: &str) -> Result<String, UrlParseError> {
    if !part.contains('%') {
        return Ok(part.to_owned());
    }
    let bytes = part.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let hex = bytes
                .get(i + 1..i + 3)
                .filter(|h| h.iter().all(u8::is_ascii_hexdigit))
                .and_then(|h| core::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| error(format!("bad percent escape in {part:?}")))?;
            out.push(hex);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| error(format!("{part:?} is not UTF-8")))
}

#[cfg(test)]
mod tests {

    use super::*;

    /// RFC 4516 2.1: a percent escape is exactly two hex digits.
    #[test]
    fn percent_escape_needs_two_hex_digits() {
        assert!(LdapUrl::parse("ldap:///CN=%+f").is_err());
        assert!(LdapUrl::parse("ldap:///CN=%2Cx").is_ok());
    }

    /// RFC 4516 2: a `/` comes before the first `?`; without it, the attributes would be part of the host.
    #[test]
    fn query_needs_a_slash() {
        assert!(LdapUrl::parse("ldap://dc.example.com?cn").is_err());
        assert!(LdapUrl::parse("ldap://dc.example.com:389?cn").is_err());
        assert!(LdapUrl::parse("ldap://dc.example.com/?cn").is_ok());
    }

    #[test]
    fn active_directory_reference() {
        let url = LdapUrl::parse("ldap://DomainDnsZones.contoso.com/DC=DomainDnsZones,DC=contoso,DC=com").unwrap();
        assert!(!url.secure);
        assert_eq!(url.host.as_deref(), Some("DomainDnsZones.contoso.com"));
        assert_eq!(url.port, None);
        assert_eq!(url.port_or_default(), 389);
        assert_eq!(url.dn, "DC=DomainDnsZones,DC=contoso,DC=com");
        assert_eq!(url.scope, None);
    }

    #[test]
    fn every_part() {
        let url = LdapUrl::parse(
            "ldaps://[2001:db8::1]:3269/OU=A%20B,DC=example,DC=com?cn,mail?one?(cn=J%2A)?!x-ext=1,bindname=cn%3Dx",
        )
        .unwrap();
        assert!(url.secure);
        assert_eq!(url.host.as_deref(), Some("2001:db8::1"));
        assert_eq!(url.port_or_default(), 3269);
        assert_eq!(url.dn, "OU=A B,DC=example,DC=com");
        assert_eq!(url.attributes, ["cn", "mail"]);
        assert_eq!(url.scope, Some(SearchScope::SingleLevel));
        assert_eq!(url.filter.as_deref(), Some("(cn=J*)"));
        assert_eq!(url.extensions.len(), 2);
        assert_eq!(url.critical_extension().unwrap().name, "x-ext");
        assert_eq!(url.extensions[1].value.as_deref(), Some("cn=x"));

        let original = SearchRequest::new("DC=example,DC=com", SearchScope::WholeSubtree, Filter::present("cn"));
        let next = url.continue_search(&original).unwrap();
        assert_eq!(next.base_object, "OU=A B,DC=example,DC=com");
        assert_eq!(next.scope, SearchScope::SingleLevel);
        assert_eq!(next.filter, Filter::parse("(cn=J*)").unwrap());
    }

    #[test]
    fn port_has_digits_only() {
        for port in ["+389", "-1", "65536", "0x10"] {
            assert!(
                LdapUrl::parse(&format!("ldap://dc.example.com:{port}/")).is_err(),
                "{port}"
            );
        }
    }

    #[test]
    fn no_host() {
        let url = LdapUrl::parse("ldap:///DC=example,DC=com??base").unwrap();
        assert_eq!(url.host, None);
        assert_eq!(url.scope, Some(SearchScope::BaseObject));
        let url = LdapUrl::parse("ldap://host:1389").unwrap();
        assert_eq!(url.port, Some(1389));
        assert!(url.dn.is_empty());
    }

    #[test]
    fn errors() {
        for bad in [
            "http://host/",
            "host/dc=x",
            "ldap://host:99999/",
            "ldap://host/dc=x??deep",
            "ldap://host/dc=x???(cn=",
            "ldap://host/%zz",
            "ldap://[::1/",
            "ldap://fe80::1/",
        ] {
            assert!(LdapUrl::parse(bad).is_err(), "{bad}");
        }
    }
}
