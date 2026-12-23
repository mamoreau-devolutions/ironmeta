//! HTTP Digest authentication (RFC 7616), for servers that are not Windows, such as Intel AMT: MD5 or SHA-256, with
//! `qop=auth`, or without `qop` as RFC 2617 allows. The password does not go over the connection, but nothing else is protected without TLS.

use core::fmt::Write as _;

use picky::hash::HashAlgorithm;

use crate::client::new_message_id;

/// The parameters of a `WWW-Authenticate: Digest` header field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    realm: String,
    nonce: String,
    opaque: Option<String>,
    /// The nonce of the last request was too old: the password may be right.
    is_stale: bool,
    is_sha256: bool,
    is_session: bool,
    /// False for an old server, whose challenge has no `qop`: the answer has no counter then.
    has_qop: bool,
}

impl Challenge {
    /// The best challenge that a client can answer, SHA-256 before MD5, among the values of all the `WWW-Authenticate` fields.
    pub fn best<'a>(fields: impl IntoIterator<Item = &'a str>) -> Option<Self> {
        let all = fields.into_iter().flat_map(challenges).filter_map(Self::parse);
        all.reduce(|best, other| {
            if other.is_sha256 && !best.is_sha256 {
                other
            } else {
                best
            }
        })
    }

    /// One challenge.
    pub fn parse(field: &str) -> Option<Self> {
        let parameters = parameters(field)?;
        let get = |name: &str| {
            parameters
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, value)| value.as_str())
        };
        let algorithm = get("algorithm").unwrap_or("MD5").to_ascii_uppercase();
        let (algorithm, is_session) = algorithm
            .strip_suffix("-SESS")
            .map_or((algorithm.as_str(), false), |a| (a, true));
        let is_sha256 = match algorithm {
            "MD5" => false,
            "SHA-256" => true,
            _ => return None,
        };
        let has_qop = match get("qop") {
            Some(qop) if qop.split(',').any(|qop| qop.trim().eq_ignore_ascii_case("auth")) => true,
            Some(_) => return None,
            // The key of a session has the client's nonce, which only an answer with a qop carries.
            None if is_session => return None,
            None => false,
        };
        Some(Self {
            realm: get("realm")?.to_owned(),
            nonce: get("nonce")?.to_owned(),
            opaque: get("opaque").map(str::to_owned),
            is_stale: get("stale").is_some_and(|stale| stale.eq_ignore_ascii_case("true")),
            is_sha256,
            is_session,
            has_qop,
        })
    }

    /// The nonce.
    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    /// The value of the `WWW-Authenticate` field.
    pub fn header(&self) -> String {
        let mut text = format!(
            "Digest realm={}, nonce={}, algorithm={}",
            quote(&self.realm),
            quote(&self.nonce),
            self.algorithm()
        );
        if self.has_qop {
            text.push_str(", qop=\"auth\"");
        }
        if let Some(opaque) = &self.opaque {
            let _ = write!(text, ", opaque={}", quote(opaque));
        }
        if self.is_stale {
            text.push_str(", stale=true");
        }
        text
    }

    /// A challenge with MD5, as Intel AMT has.
    pub fn md5(realm: impl Into<String>, nonce: impl Into<String>) -> Self {
        Self {
            realm: realm.into(),
            nonce: nonce.into(),
            opaque: None,
            is_stale: false,
            is_sha256: false,
            is_session: false,
            has_qop: true,
        }
    }

    /// The same challenge, telling that the last request had an old nonce.
    #[must_use]
    pub fn stale(mut self) -> Self {
        self.is_stale = true;
        self
    }

    /// The same challenge, with SHA-256.
    #[must_use]
    pub fn with_sha256(mut self) -> Self {
        self.is_sha256 = true;
        self
    }

    fn algorithm(&self) -> &'static str {
        match (self.is_sha256, self.is_session) {
            (false, false) => "MD5",
            (false, true) => "MD5-sess",
            (true, false) => "SHA-256",
            (true, true) => "SHA-256-sess",
        }
    }

    fn hash(&self, text: &str) -> String {
        let algorithm = if self.is_sha256 {
            HashAlgorithm::SHA2_256
        } else {
            HashAlgorithm::MD5
        };
        let mut hex = String::new();
        for byte in algorithm.digest(text.as_bytes()) {
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }

    fn response(&self, user: &str, password: &str, request: &Exchange<'_>) -> String {
        let mut secret = self.hash(&format!("{user}:{}:{password}", self.realm));
        if self.is_session {
            secret = self.hash(&format!("{secret}:{}:{}", self.nonce, request.cnonce));
        }
        let target = self.hash(&format!("{}:{}", request.method, request.uri));
        if !self.has_qop {
            return self.hash(&format!("{secret}:{}:{target}", self.nonce));
        }
        self.hash(&format!(
            "{secret}:{}:{}:{}:auth:{target}",
            self.nonce, request.count, request.cnonce
        ))
    }
}

struct Exchange<'a> {
    method: &'a str,
    uri: &'a str,
    cnonce: &'a str,
    count: &'a str,
}

/// The client side: an account, and the challenge of the server.
#[derive(Clone)]
pub struct DigestClient {
    user: String,
    password: String,
    challenge: Option<Challenge>,
    count: u32,
}

impl core::fmt::Debug for DigestClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DigestClient")
            .field("user", &self.user)
            .field("challenge", &self.challenge)
            .finish_non_exhaustive()
    }
}

impl DigestClient {
    pub fn new(user: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            user: user.into(),
            password: password.into(),
            challenge: None,
            count: 0,
        }
    }

    /// Takes the challenge of a 401 response. Whether another try makes sense: not when the server refused the password.
    pub fn challenged<'a>(&mut self, fields: impl IntoIterator<Item = &'a str>, was_answered: bool) -> bool {
        self.count = 0;
        self.challenge = Challenge::best(fields);
        self.challenge.as_ref().is_some_and(|c| !was_answered || c.is_stale)
    }

    /// The value of the `Authorization` field of the next request; None before the server gave a challenge.
    pub fn authorization(&mut self, method: &str, uri: &str) -> Option<String> {
        let cnonce = new_message_id().replace("uuid:", "").replace('-', "");
        self.count += 1;
        self.authorization_with(method, uri, &cnonce)
    }

    fn authorization_with(&self, method: &str, uri: &str, cnonce: &str) -> Option<String> {
        let challenge = self.challenge.as_ref()?;
        let count = format!("{:08x}", self.count);
        let request = Exchange {
            method,
            uri,
            cnonce,
            count: &count,
        };
        let mut text = format!(
            "Digest username={}, realm={}, nonce={}, uri={}, algorithm={}, response=\"{}\"",
            quote(&self.user),
            quote(&challenge.realm),
            quote(&challenge.nonce),
            quote(uri),
            challenge.algorithm(),
            challenge.response(&self.user, &self.password, &request),
        );
        if challenge.has_qop {
            let _ = write!(text, ", qop=auth, nc={count}, cnonce=\"{cnonce}\"");
        }
        if let Some(opaque) = &challenge.opaque {
            let _ = write!(text, ", opaque={}", quote(opaque));
        }
        Some(text)
    }
}

/// The `Authorization: Digest` field of a request, for a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    user: String,
    nonce: String,
    count: u32,
    parameters: Vec<(String, String)>,
}

impl Answer {
    pub fn parse(field: &str) -> Option<Self> {
        let parameters = parameters(field)?;
        let get = |name: &str| {
            parameters
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, value)| value.clone())
        };
        Some(Self {
            user: get("username")?,
            nonce: get("nonce")?,
            count: u32::from_str_radix(&get("nc")?, 16).ok()?,
            parameters,
        })
    }

    /// The name of the account, as the client gave it.
    pub fn user(&self) -> &str {
        &self.user
    }

    /// The nonce that the client used.
    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    /// How many requests used the nonce, this one included. A server refuses one that it has seen.
    pub fn count(&self) -> u32 {
        self.count
    }

    /// Whether the client that answered `challenge` has `password`, and the request is the one it signed.
    pub fn is_valid(&self, challenge: &Challenge, password: &str, method: &str, uri: &str) -> bool {
        let get = |name: &str| {
            let found = self.parameters.iter().find(|(n, _)| n == name);
            found.map(|(_, value)| value.as_str()).unwrap_or_default()
        };
        let request = Exchange {
            method,
            uri,
            cnonce: get("cnonce"),
            count: get("nc"),
        };
        let expected = challenge.response(&self.user, password, &request);
        let given = get("response").as_bytes();
        let difference = expected.bytes().zip(given).fold(0, |all, (a, b)| all | (a ^ b));
        get("uri") == uri
            && get("qop") == "auth"
            && self.nonce == challenge.nonce
            && get("realm") == challenge.realm
            && expected.len() == given.len()
            && difference == 0
    }
}

/// The challenges of a header field: a comma separates them, as it does their parameters, so one starts at each scheme, a name
/// that has no `=`.
fn challenges(field: &str) -> Vec<&str> {
    let is_scheme = |part: &str| {
        let part = part.trim();
        let after = part.trim_start_matches(|c| !matches!(c, ' ' | '\t' | '='));
        !part.is_empty() && !after.trim_start().starts_with('=')
    };
    let (mut is_quoted, mut is_escaped) = (false, false);
    let parts = field.split(|c| {
        let was_escaped = core::mem::take(&mut is_escaped);
        match c {
            '"' if !was_escaped => is_quoted = !is_quoted,
            '\\' if is_quoted && !was_escaped => is_escaped = true,
            _ => {}
        }
        c == ',' && !is_quoted
    });
    let (mut found, mut challenge, mut start) = (Vec::new(), 0, 0);
    for part in parts {
        if start > challenge && is_scheme(part) {
            found.extend(field.get(challenge..start - 1));
            challenge = start;
        }
        start += part.len() + 1;
    }
    found.extend(field.get(challenge..));
    found
}

/// `name=value, name="value"`, after the scheme `Digest`; the names in lowercase. None if a name comes twice.
fn parameters(field: &str) -> Option<Vec<(String, String)>> {
    let (scheme, mut rest) = field.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Digest") {
        return None;
    }
    let mut parameters: Vec<(String, String)> = Vec::new();
    loop {
        rest = rest.trim_start_matches([' ', '\t', ',']);
        if rest.is_empty() {
            return Some(parameters);
        }
        let (name, value) = rest.split_once('=')?;
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim_start();
        let text = if let Some(quoted) = value.strip_prefix('"') {
            let mut text = String::new();
            let mut chars = quoted.chars();
            loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => text.push(chars.next()?),
                    c => text.push(c),
                }
            }
            rest = chars.as_str();
            text
        } else {
            let text = value.split(',').next()?;
            rest = value.strip_prefix(text)?;
            text.trim().to_owned()
        };
        if parameters.iter().any(|(n, _)| *n == name) {
            return None;
        }
        parameters.push((name, text));
    }
}

/// A quoted string. Control characters would end the header field: they are left out, and the answer is wrong then.
fn quote(text: &str) -> String {
    let mut quoted = String::from("\"");
    for c in text.chars().filter(|c| !c.is_control()) {
        if matches!(c, '"' | '\\') {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    const MD5: &str = r#"Digest realm="http-auth@example.org", qop="auth, auth-int", algorithm=MD5, nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS""#;

    /// The example of RFC 7616 3.9.1.
    #[test]
    fn rfc_example() {
        let sha256 = MD5.replace("MD5", "SHA-256");
        for (fields, response) in [
            (vec![MD5], "8ca523f5e9506fed4657c9700eebdbec"),
            (
                vec![MD5, sha256.as_str()],
                "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1",
            ),
        ] {
            let mut client = DigestClient::new("Mufasa", "Circle of Life");
            assert!(client.authorization("GET", "/").is_none());
            assert!(client.challenged(fields.iter().copied(), false));
            client.count = 1;
            let cnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";
            let field = client
                .authorization_with("GET", "/dir/index.html", cnonce)
                .expect("a field");
            assert!(field.contains(&format!("response=\"{response}\"")), "{field}");
            let challenge = Challenge::best(fields).expect("a challenge");
            let answer = Answer::parse(&field).expect("an answer");
            assert_eq!((answer.user.as_str(), answer.count), ("Mufasa", 1));
            assert!(answer.is_valid(&challenge, "Circle of Life", "GET", "/dir/index.html"));
            assert!(!answer.is_valid(&challenge, "circle of life", "GET", "/dir/index.html"));
            assert!(!answer.is_valid(&challenge, "Circle of Life", "POST", "/dir/index.html"));
            assert!(!answer.is_valid(&challenge, "Circle of Life", "GET", "/"));
        }
    }

    /// The example of RFC 2069, with the response that its erratum gives.
    #[test]
    fn server_without_qop() {
        let field = r#"Digest realm="testrealm@host.com", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093""#;
        let challenge = Challenge::parse(field).expect("a challenge");
        assert_eq!(Challenge::parse(&challenge.header()), Some(challenge));
        let mut client = DigestClient::new("Mufasa", "CircleOfLife");
        assert!(client.challenged([field], false));
        let answer = client.authorization("GET", "/dir/index.html").expect("a field");
        assert!(
            answer.contains("response=\"1949323746fe6a43ef61f9606e7febea\""),
            "{answer}"
        );
        assert!(!answer.contains("nc=") && !answer.contains("qop"), "{answer}");
    }

    /// A server may put all its challenges in one header field.
    #[test]
    fn challenges_in_one_field() {
        for field in [
            r#"Digest realm="r, Basic x", qop="auth, auth-int", nonce="n", Basic realm="b""#,
            r#"Basic realm="b\"", Digest realm="r, Basic x", qop = auth, nonce="n""#,
            r#"Negotiate, NTLM TlRMTVNTUAA==, Digest nonce=n, qop="auth", realm="r, Basic x",, Basic realm="b""#,
        ] {
            assert_eq!(
                Challenge::best([field]),
                Some(Challenge::md5("r, Basic x", "n")),
                "{field}"
            );
        }
    }

    #[test]
    fn sessions_quotes_and_counts() {
        let field = r#"digest REALM="a \"b\" \\c",nonce="n" , qop=auth,algorithm=md5-sess,stale=TRUE"#;
        let challenge = Challenge::parse(field).expect("a challenge");
        assert_eq!(challenge.realm, "a \"b\" \\c");
        assert!(challenge.is_stale);
        assert_eq!(Challenge::parse(&challenge.header()), Some(challenge.clone()));
        let mut client = DigestClient::new("a\"b", "p");
        // A stale nonce: the password was not refused.
        assert!(client.challenged([field], true));
        for count in 1..3 {
            let field = client.authorization("POST", "/wsman").expect("a field");
            let answer = Answer::parse(&field).expect("an answer");
            assert_eq!((answer.user.as_str(), answer.count), ("a\"b", count));
            assert!(answer.is_valid(&challenge, "p", "POST", "/wsman"));
        }
        assert!(!client.challenged([MD5], true), "the password was refused");
        assert!(!format!("{client:?}").contains("\"p\""));
    }

    #[test]
    fn what_is_no_challenge() {
        for field in [
            "",
            "Digest",
            "Basic realm=\"x\"",
            "Digest realm=\"x\"",
            "Digest realm=\"x\", nonce=\"n\", algorithm=MD5-sess",
            "Digest realm=\"x\", nonce=\"n\", qop=\"auth-int\"",
            "Digest realm=\"x\", nonce=\"n\", qop=\"auth\", algorithm=SHA-512-256",
            "Digest realm=\"x\", realm=\"y\", nonce=\"n\", qop=\"auth\"",
            "Digest realm=\"x\", nonce=\"n, qop=auth",
            "Digest realm=\"x\\",
            "Digest é",
        ] {
            assert_eq!(Challenge::parse(field), None, "{field}");
        }
    }
}
