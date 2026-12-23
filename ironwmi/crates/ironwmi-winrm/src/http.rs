//! HTTP/1.1 framing of WinRM requests and responses over any `futures` byte stream, with limits on what a
//! response may make the client buffer.

use futures_util::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::error::{HttpError, Result, http_error, lost, no_message};

/// The largest response head.
pub const MAX_HEAD: usize = 64 * 1024;
/// The largest response body.
pub const MAX_BODY: usize = 64 * 1024 * 1024;

/// The error of a connection that the server closed before any octet of the response.
pub(crate) const CLOSED_BEFORE_REPLY: &str = "connection closed before the response";

/// An HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The status code.
    pub status: u16,
    /// The header fields, in order.
    pub headers: Vec<(String, String)>,
    /// The body, de-chunked.
    pub body: Vec<u8>,
    /// Whether the connection can carry another request.
    pub reusable: bool,
}

impl Reply {
    /// The value of the first header field named `name` (case ignored).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The items of the comma-separated lists in the fields named `name`.
    fn list<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.values(name)
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .filter(|v| !v.is_empty())
    }

    /// Whether the connection carries no other request: the server closes it, or sent more than it was asked.
    pub fn closes(&self) -> bool {
        !self.reusable
    }

    /// Whether `WWW-Authenticate` names `scheme` (case ignored).
    pub fn offers(&self, scheme: &str) -> bool {
        self.list("www-authenticate")
            .any(|v| v.split(' ').next().is_some_and(|s| s.eq_ignore_ascii_case(scheme)))
    }

    /// The token after `scheme` (case ignored) in `WWW-Authenticate`, in whatever field it is.
    pub fn token(&self, scheme: &str) -> Option<Vec<u8>> {
        self.list("www-authenticate")
            .filter_map(|v| v.split_once(' '))
            .filter(|(s, _)| s.eq_ignore_ascii_case(scheme))
            .find_map(|(_, token)| base64_decode(token))
    }

    /// The envelope of an answer in clear. A fault comes with status 500; a page of the HTTP server is none.
    pub fn into_envelope(self) -> core::result::Result<String, HttpError> {
        if self.status == 401 {
            return Err(HttpError::with_hresult(
                "unauthorized (401)",
                ironwmi_pdu::hresult::ACCESS_DENIED,
            ));
        }
        let is_xml = self
            .header("content-type")
            .is_some_and(|t| t.to_ascii_lowercase().contains("xml"));
        if self.body.is_empty() || !(is_xml || (200..300).contains(&self.status)) {
            return Err(no_message(self.status));
        }
        String::from_utf8(self.body).map_err(|_| "response envelope is not UTF-8".to_owned().into())
    }
}

/// The head and body of a `POST /wsman` request.
pub fn request(host: &str, extra_headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut head = format!(
        "POST /wsman HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ironwmi\r\nConnection: Keep-Alive\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in extra_headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let mut message = head.into_bytes();
    message.extend_from_slice(body);
    message
}

/// Writes `message` and reads the response; `received` tells whether any octet of it came.
pub async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    message: &[u8],
    received: &mut bool,
) -> Result<Reply> {
    stream.write_all(message).await?;
    stream.flush().await?;
    read_reply(stream, received).await
}

/// Reads one HTTP response; `received` tells whether any octet of it came.
pub async fn read_reply<S: AsyncRead + Unpin>(stream: &mut S, received: &mut bool) -> Result<Reply> {
    let mut reader = ReplyReader::default();
    let mut chunk = vec![0; 8192];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return reader.end();
        }
        *received = true;
        if let Some(reply) = reader.push(&chunk[..n])? {
            return Ok(reply);
        }
    }
}

/// Reads an HTTP response from what comes, whatever the stream. The work is proportional to what came, even when the
/// server sends it an octet at a time.
#[derive(Debug, Default)]
pub struct ReplyReader {
    buffer: Vec<u8>,
    /// The octets of `buffer` already used, and those after them in which the end of a line was not found.
    start: usize,
    scanned: usize,
    /// The octets of the heads and of the trailer.
    head: usize,
    received: bool,
    state: State,
    reply: Option<Reply>,
    /// The response is to a `CONNECT`.
    is_connect: bool,
}

#[derive(Debug, Default, Clone, Copy)]
enum State {
    #[default]
    Head,
    /// A body of which so many octets are missing.
    Body(usize),
    /// A body that runs to the end of the connection.
    ToEnd,
    ChunkSize,
    Chunk(usize),
    ChunkEnd,
    Trailer,
    Done,
}

impl ReplyReader {
    /// Reads the response to a `CONNECT`: a success has no body, whatever its fields say, and the connection is then the
    /// tunnel (RFC 9110 9.3.6).
    pub fn for_connect() -> Self {
        Self {
            is_connect: true,
            ..Self::default()
        }
    }

    /// Adds `octets`; the response once it is whole.
    pub fn push(&mut self, octets: &[u8]) -> Result<Option<Reply>> {
        self.received |= !octets.is_empty();
        self.buffer.drain(..self.start);
        self.start = 0;
        self.buffer.extend_from_slice(octets);
        loop {
            match self.state {
                State::Head => {
                    let Some(head) = self.until(b"\r\n\r\n", "response head")? else {
                        return Ok(None);
                    };
                    self.count_head(head.len() + 4)?;
                    self.read_head(&head)?;
                }
                State::Body(0) => self.state = State::Done,
                State::Body(missing) => {
                    let Some(taken) = self.take_body(missing)? else {
                        return Ok(None);
                    };
                    self.state = State::Body(missing - taken);
                }
                State::ToEnd => {
                    self.take_body(usize::MAX)?;
                    return Ok(None);
                }
                State::ChunkSize => {
                    let Some(line) = self.until(b"\r\n", "chunk size line")? else {
                        return Ok(None);
                    };
                    let line = String::from_utf8_lossy(&line);
                    let digits = line.split(';').next().unwrap_or("").trim();
                    let size = digits
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit())
                        .then(|| usize::from_str_radix(digits, 16).ok())
                        .flatten()
                        .ok_or_else(|| http_error("bad chunk size"))?;
                    self.check_size(size)?;
                    self.state = if size == 0 { State::Trailer } else { State::Chunk(size) };
                }
                State::Chunk(0) => self.state = State::ChunkEnd,
                State::Chunk(missing) => {
                    let Some(taken) = self.take_body(missing)? else {
                        return Ok(None);
                    };
                    self.state = State::Chunk(missing - taken);
                }
                State::ChunkEnd => {
                    match self.rest() {
                        [b'\r', b'\n', ..] => self.start += 2,
                        [] | [b'\r'] => return Ok(None),
                        _ => return Err(http_error("a chunk longer than its size")),
                    }
                    self.state = State::ChunkSize;
                }
                // The fields after the last chunk (RFC 9112 7.1.2), then an empty line.
                State::Trailer => {
                    let Some(line) = self.until(b"\r\n", "trailer")? else {
                        return Ok(None);
                    };
                    self.count_head(line.len() + 2)?;
                    if line.is_empty() {
                        self.state = State::Done;
                    }
                }
                State::Done => {
                    let is_all = self.rest().is_empty();
                    return Ok(self.reply.take().map(|mut reply| {
                        // More than was asked: it would be read as the answer to the next request.
                        reply.reusable &= is_all;
                        reply
                    }));
                }
            }
        }
    }

    /// The server closed the connection: the response, if this is how it ends.
    pub fn end(&mut self) -> Result<Reply> {
        match (self.state, self.reply.take()) {
            (State::ToEnd, Some(reply)) => Ok(reply),
            (State::Head, _) if !self.received => Err(lost(CLOSED_BEFORE_REPLY)),
            (State::Head, _) => Err(lost("connection closed in the response head")),
            (State::Body(_), _) => Err(lost("connection closed in the body")),
            _ => Err(lost("connection closed in a chunk")),
        }
    }

    fn rest(&self) -> &[u8] {
        self.buffer.get(self.start..).unwrap_or_default()
    }

    /// What comes before `marker`, passing over both; none until it came.
    fn until(&mut self, marker: &[u8], what: &str) -> Result<Option<Vec<u8>>> {
        let rest = self.rest();
        let found = rest
            .get(self.scanned..)
            .unwrap_or_default()
            .windows(marker.len())
            .position(|w| w == marker);
        let Some(found) = found else {
            if rest.len() > MAX_HEAD {
                return Err(http_error(format!("{what} too long")));
            }
            self.scanned = (rest.len() + 1).saturating_sub(marker.len());
            return Ok(None);
        };
        let end = found + self.scanned;
        let before = rest.get(..end).unwrap_or_default().to_vec();
        self.start += end + marker.len();
        self.scanned = 0;
        Ok(Some(before))
    }

    /// Interim responses and trailers count: a server could send them for ever.
    fn count_head(&mut self, octets: usize) -> Result<()> {
        self.head += octets;
        if self.head > MAX_HEAD {
            return Err(http_error("response head too long"));
        }
        Ok(())
    }

    /// Moves at most `most` octets to the body; none when there is none.
    fn take_body(&mut self, most: usize) -> Result<Option<usize>> {
        let count = most.min(self.rest().len());
        if count == 0 {
            return Ok(None);
        }
        self.check_size(count)?;
        let octets = self.buffer.get(self.start..self.start + count).unwrap_or_default();
        if let Some(reply) = &mut self.reply {
            reply.body.extend_from_slice(octets);
        }
        self.start += count;
        Ok(Some(count))
    }

    /// Checked before reading, so that a hostile size does not make the client keep data without bound.
    fn check_size(&self, more: usize) -> Result<()> {
        let size = self.reply.as_ref().map_or(0, |reply| reply.body.len());
        if more > MAX_BODY.saturating_sub(size) {
            return Err(http_error("response body too large"));
        }
        Ok(())
    }

    fn read_head(&mut self, head: &[u8]) -> Result<()> {
        let head = String::from_utf8_lossy(head);
        let mut lines = head.split("\r\n");
        // Values of fields go back to the server (those of a Digest challenge): a lone LF would end a line there.
        if lines.clone().any(|line| line.contains(['\r', '\n', '\0'])) {
            return Err(http_error("a control character in the response head"));
        }
        let mut fields = lines.next().unwrap_or("").split_whitespace();
        let version = fields.next().filter(|v| v.starts_with("HTTP/"));
        let status = fields.next().and_then(|s| s.parse::<u16>().ok());
        let (Some(version), Some(status)) = (version, status) else {
            return Err(http_error("malformed status line"));
        };
        // An interim response (`100 Continue`) comes before the final one (RFC 9110 15.2).
        if (100..200).contains(&status) {
            return Ok(());
        }
        let mut reply = Reply {
            status,
            headers: lines
                .filter_map(|line| line.split_once(':'))
                .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
                .collect(),
            body: Vec::new(),
            reusable: true,
        };
        let has_option = |option: &str| reply.list("connection").any(|v| v.eq_ignore_ascii_case(option));
        // HTTP/1.0 closes the connection unless it says otherwise.
        let mut reusable = !has_option("close") && (version != "HTTP/1.0" || has_option("keep-alive"));
        let codings: Vec<&str> = reply
            .list("transfer-encoding")
            .filter(|v| !v.eq_ignore_ascii_case("identity"))
            .collect();
        self.state = match codings.as_slice() {
            _ if self.is_connect && (200..300).contains(&status) => {
                reusable = true;
                State::Done
            }
            // No body by definition (RFC 9112 6.3).
            _ if status == 204 || status == 304 => State::Done,
            [] => match body_length(&reply)? {
                Some(length) => {
                    self.check_size(length)?;
                    State::Body(length)
                }
                // Otherwise the body runs to the end of the connection.
                None => {
                    reusable = false;
                    State::ToEnd
                }
            },
            [coding] if coding.eq_ignore_ascii_case("chunked") => State::ChunkSize,
            // Its end is not known, or it is not what it seems.
            _ => return Err(http_error("unsupported Transfer-Encoding")),
        };
        reply.reusable = reusable;
        self.reply = Some(reply);
        Ok(())
    }
}

fn body_length(reply: &Reply) -> Result<Option<usize>> {
    let mut length = None;
    for value in reply.values("content-length") {
        // `usize::from_str` would also take a leading `+`.
        let value = value
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| value.parse::<usize>().ok())
            .flatten()
            .ok_or_else(|| http_error("invalid Content-Length"))?;
        if length.is_some_and(|length| length != value) {
            return Err(http_error("conflicting Content-Length fields"));
        }
        length = Some(value);
    }
    Ok(length)
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64, padded.
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Standard base64, padding optional.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut acc = 0u32;
    let mut bits = 0;
    for c in text.trim().bytes().filter(|&c| c != b'=') {
        let v = ALPHABET.iter().position(|&a| a == c)?;
        acc = (acc << 6) | u32::try_from(v).ok()?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xFF).ok()?);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use futures_util::io::Cursor;

    use super::*;
    use crate::error::Error;

    fn read(bytes: &[u8]) -> Result<Reply> {
        futures_util::FutureExt::now_or_never(read_reply(&mut Cursor::new(bytes.to_vec()), &mut false))
            .expect("in memory")
    }

    // Trailer fields used to be left in the connection, for the next answer.
    #[test]
    fn trailers_are_read() {
        let mut stream = Cursor::new(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-Sum: 1\r\nX-Other: 2\r\n\r\n"
                .to_vec(),
        );
        let reply = futures_util::FutureExt::now_or_never(read_reply(&mut stream, &mut false));
        let reply = reply.expect("in memory").unwrap();
        assert_eq!((reply.body.as_slice(), reply.closes()), (&b"ok"[..], false));
        // An octet at a time gives the same.
        let mut reader = ReplyReader::default();
        let whole = stream.into_inner();
        let (last, before) = whole.split_last().unwrap();
        assert!(before.iter().all(|&b| reader.push(&[b]).unwrap().is_none()));
        assert_eq!(reader.push(&[*last]).unwrap(), Some(reply));
        assert!(read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nokay\r\n0\r\n\r\n").is_err());
    }

    #[test]
    fn connections_that_are_not_used_again() {
        let closes = |head: &str| {
            read(format!("{head}\r\nContent-Length: 2\r\n\r\nok").as_bytes())
                .unwrap()
                .closes()
        };
        assert!(!closes("HTTP/1.1 200 OK"));
        assert!(!closes("HTTP/1.1 200 OK\r\nConnection: Keep-Alive"));
        assert!(closes("HTTP/1.1 200 OK\r\nConnection: x-other, Close"));
        assert!(closes("HTTP/1.1 200 OK\r\nConnection: x-other\r\nConnection: close"));
        assert!(closes("HTTP/1.0 200 OK"));
        assert!(!closes("HTTP/1.0 200 OK\r\nConnection: keep-alive"));
        // To the end of the connection.
        assert!(read(b"HTTP/1.1 200 OK\r\n\r\nok").unwrap().closes());
        // Another answer that nothing asked for.
        assert!(
            read(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 200 OK\r\n")
                .unwrap()
                .closes()
        );
    }

    // Read as without Transfer-Encoding: compressed octets as the message, or a wait until the connection ended.
    #[test]
    fn unknown_codings_are_refused() {
        for coding in [
            "gzip, chunked",
            "gzip",
            "chunked, chunked",
            "gzip\r\nTransfer-Encoding: chunked",
        ] {
            let reply = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: {coding}\r\nContent-Length: 2\r\n\r\nok");
            assert!(read(reply.as_bytes()).is_err(), "{coding}");
        }
        assert!(read(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 1\r\n\r\nok").is_err());
    }

    // The client read them until its timeout, or for ever without one.
    #[test]
    fn endless_interim_responses_are_refused() {
        let mut reader = ReplyReader::default();
        let interim = b"HTTP/1.1 100 Continue\r\n\r\n".repeat(100);
        let refused = (0..1000).any(|_| reader.push(&interim).is_err());
        assert!(refused);
    }

    // It came back in the Authorization of a Digest client, as a line of its own.
    #[test]
    fn a_line_feed_in_a_field_is_refused() {
        for end in ["\n", "\r", "\0"] {
            let reply = format!(
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"a{end}X: y\"\r\nContent-Length: 0\r\n\r\n"
            );
            assert!(read(reply.as_bytes()).is_err(), "{end:?}");
        }
    }

    // Each octet had the client go through all those before it.
    #[test]
    fn slow_heads_are_scanned_once() {
        let mut reader = ReplyReader::default();
        reader.push(b"HTTP/1.1 200 OK\r\nX: ").unwrap();
        for _ in 0..1000 {
            reader.push(b"x").unwrap();
        }
        assert_eq!(reader.scanned, reader.buffer.len() - 3);
    }

    #[test]
    fn tokens_come_from_any_field() {
        let reply = read(
            b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Kerberos\r\nwww-authenticate: Basic realm=\"x\", negotiate Zm9v\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(reply.token("Negotiate").unwrap(), b"foo");
        assert_eq!(reply.token("Kerberos"), None);
        assert!(reply.offers("kerberos") && !reply.offers("Nego"));
    }

    // A page of the HTTP server was read as the message, and refused as malformed XML.
    #[test]
    fn only_messages_are_envelopes() {
        let envelope = |head: &str| {
            read(format!("HTTP/1.1 {head}\r\nContent-Length: 4\r\n\r\n<a/>").as_bytes())
                .unwrap()
                .into_envelope()
        };
        assert_eq!(envelope("200 OK").unwrap(), "<a/>");
        assert_eq!(
            envelope("500 Error\r\nContent-Type: application/soap+xml").unwrap(),
            "<a/>"
        );
        let page = envelope("503 Unavailable\r\nContent-Type: text/html").unwrap_err();
        assert!(page.to_string().contains("503"), "{page}");
        assert!(envelope("401 Unauthorized\r\nContent-Type: text/xml").is_err());
    }

    // A body without Content-Length runs to the end of the connection; it used to read as empty.
    #[test]
    fn a_close_delimited_body_is_read() {
        let reply = read(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n<s:Envelope/>").unwrap();
        assert_eq!(reply.body, b"<s:Envelope/>");
        let empty = read(b"HTTP/1.1 204 No Content\r\n\r\nleft").unwrap();
        assert!(empty.body.is_empty());
    }

    #[test]
    fn an_invalid_content_length_is_refused() {
        assert!(read(b"HTTP/1.1 200 OK\r\nContent-Length: 12x\r\n\r\n0123456789abcdef").is_err());
        assert!(read(b"HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\nabc").is_err());
    }

    // `100 Continue` is not the reply.
    #[test]
    fn interim_responses_are_skipped() {
        let reply = read(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap();
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, b"ok");
    }

    #[test]
    fn base64() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            assert_eq!(base64_decode(&base64_encode(data)).unwrap(), data);
        }
    }

    #[test]
    fn replies() {
        let reply = read(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabcdef").unwrap();
        assert_eq!(
            (reply.status, reply.body.as_slice(), reply.closes()),
            (200, &b"abc"[..], true)
        );
        let reply =
            read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x\r\nde\r\n0\r\n\r\n").unwrap();
        assert_eq!(reply.body, b"abcde");
        assert!(read(b"HTTP/1.1 200 OK\r\nContent-Length: 999999999999\r\n\r\n").is_err());
        assert!(read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffff\r\n").is_err());
        assert!(read(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc").is_err());
        let mut received = true;
        let empty = futures_util::FutureExt::now_or_never(read_reply(&mut Cursor::new(Vec::new()), &mut received));
        assert!(matches!(empty, Some(Err(Error::Http(m))) if m.to_string() == CLOSED_BEFORE_REPLY));
    }
}
