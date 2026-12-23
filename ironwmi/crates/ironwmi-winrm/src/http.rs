//! HTTP/1.1 framing of WinRM requests and responses over any `futures` byte stream, with limits on what a
//! response may make the client buffer.

use futures_util::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::error::{Error, Result, http_error, lost};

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
}

impl Reply {
    /// The value of the first header field named `name` (case ignored).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Whether the server closes the connection after this response.
    pub fn closes(&self) -> bool {
        self.header("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"))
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
    let mut buffer = Vec::with_capacity(8192);
    let (status, headers, mut rest) = loop {
        let head_end = loop {
            if let Some(i) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                break i;
            }
            if buffer.len() > MAX_HEAD {
                return Err(http_error("response head too large"));
            }
            let mut chunk = [0; 8192];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(lost(if buffer.is_empty() {
                    CLOSED_BEFORE_REPLY
                } else {
                    "connection closed in the response head"
                }));
            }
            *received = true;
            buffer.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
        let rest = buffer.split_off(head_end + 4);
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| http_error("malformed status line"))?;
        let headers: Vec<(String, String)> = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
            .collect();
        // An interim response (`100 Continue`) comes before the final one (RFC 9110 15.2).
        if (100..200).contains(&status) {
            buffer = rest;
            continue;
        }
        break (status, headers, rest);
    };
    let mut reply = Reply {
        status,
        headers,
        body: Vec::new(),
    };
    reply.body = if reply
        .header("transfer-encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"))
    {
        read_chunked(stream, rest).await?
    } else {
        let length = match reply.header("content-length") {
            Some(value) => value
                .bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| value.parse::<usize>().ok())
                .flatten()
                .ok_or_else(|| http_error("invalid Content-Length"))?,
            // No body by definition (RFC 9112 6.3).
            None if status == 204 || status == 304 => 0,
            // Otherwise the body runs to the end of the connection.
            None => {
                loop {
                    if rest.len() > MAX_BODY {
                        return Err(http_error("response body too large"));
                    }
                    let mut chunk = [0; 8192];
                    let n = stream.read(&mut chunk).await?;
                    if n == 0 {
                        break;
                    }
                    rest.extend_from_slice(&chunk[..n]);
                }
                rest.len()
            }
        };
        if length > MAX_BODY {
            return Err(http_error("response body too large"));
        }
        while rest.len() < length {
            let mut chunk = vec![0; (length - rest.len()).min(65536)];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(lost("connection closed in the body"));
            }
            rest.extend_from_slice(&chunk[..n]);
        }
        rest.truncate(length);
        rest
    };
    Ok(reply)
}

async fn read_chunked<S: AsyncRead + Unpin>(stream: &mut S, mut buffer: Vec<u8>) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line_end = loop {
            if let Some(i) = buffer.windows(2).position(|w| w == b"\r\n") {
                break i;
            }
            if buffer.len() > MAX_HEAD {
                return Err(http_error("chunk size line too long"));
            }
            fill(stream, &mut buffer).await?;
        };
        let size_text = String::from_utf8_lossy(&buffer[..line_end]).into_owned();
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| http_error("bad chunk size"))?;
        buffer.drain(..line_end + 2);
        // Checked before reading, so a hostile size neither overflows nor makes us buffer without bound.
        if size > MAX_BODY - body.len() {
            return Err(http_error("response body too large"));
        }
        while buffer.len() < size + 2 {
            fill(stream, &mut buffer).await?;
        }
        if size == 0 {
            return Ok(body);
        }
        body.extend_from_slice(&buffer[..size]);
        buffer.drain(..size + 2);
    }
}

async fn fill<S: AsyncRead + Unpin>(stream: &mut S, buffer: &mut Vec<u8>) -> Result<()> {
    let mut chunk = [0; 8192];
    let n = stream.read(&mut chunk).await.map_err(Error::Io)?;
    if n == 0 {
        return Err(lost("connection closed in a chunk"));
    }
    buffer.extend_from_slice(&chunk[..n]);
    Ok(())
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

    fn read(bytes: &[u8]) -> Result<Reply> {
        futures_util::FutureExt::now_or_never(read_reply(&mut Cursor::new(bytes.to_vec()), &mut false))
            .expect("in memory")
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
