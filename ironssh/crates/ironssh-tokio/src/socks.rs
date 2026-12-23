//! The server side of the SOCKS handshake, for dynamic port forwarding: SOCKS5 ([RFC 1928], `CONNECT`
//! without authentication) and SOCKS4 / SOCKS4a. Only the handshake is here; once the destination is
//! known, the caller opens a `direct-tcpip` channel and reports the outcome with [`SocksRequest::reply`].
//!
//! [RFC 1928]: https://www.rfc-editor.org/rfc/rfc1928

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

const SOCKS4: u8 = 4;
const SOCKS5: u8 = 5;
const CONNECT: u8 = 1;
const NO_AUTHENTICATION: u8 = 0;
const NO_ACCEPTABLE_METHOD: u8 = 0xff;
const SOCKS5_COMMAND_NOT_SUPPORTED: u8 = 7;
const SOCKS5_ADDRESS_NOT_SUPPORTED: u8 = 8;
/// The longest SOCKS4 user ID or domain accepted.
const MAX_FIELD: usize = 255;

/// A client's request to connect, once the handshake read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SocksRequest {
    pub(crate) version: u8,
    /// A host name or an IP address, as text.
    pub(crate) host: String,
    pub(crate) port: u16,
}

impl SocksRequest {
    /// Tells the client whether the connection is made (`granted`); on success the stream then carries the
    /// connection's data.
    pub(crate) async fn reply<S: AsyncWrite + Unpin>(&self, stream: &mut S, granted: bool) -> io::Result<()> {
        let reply: &[u8] = match (self.version, granted) {
            (SOCKS4, true) => &[0, 0x5a, 0, 0, 0, 0, 0, 0],
            (SOCKS4, false) => &[0, 0x5b, 0, 0, 0, 0, 0, 0],
            // Bound address 0.0.0.0:0: the server's side of the connection is not known here.
            (_, true) => &[SOCKS5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
            // 5: connection refused.
            (_, false) => &[SOCKS5, 5, 0, 1, 0, 0, 0, 0, 0, 0],
        };
        stream.write_all(reply).await?;
        stream.flush().await
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

/// How long a client may take to say where to connect: one that never does would keep its connection for good.
const LIMIT: core::time::Duration = core::time::Duration::from_secs(30);

/// Reads a SOCKS handshake up to the destination, within [`LIMIT`]. Requests this side cannot serve (another command, a
/// SOCKS5 authentication it does not offer) are answered with the protocol's refusal and reported as an
/// error.
pub(crate) async fn accept<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> io::Result<SocksRequest> {
    tokio::time::timeout(LIMIT, read_request(stream)).await?
}

async fn read_request<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> io::Result<SocksRequest> {
    match stream.read_u8().await? {
        SOCKS5 => accept_socks5(stream).await,
        SOCKS4 => accept_socks4(stream).await,
        _ => Err(invalid("not a SOCKS4 or SOCKS5 client")),
    }
}

async fn accept_socks5<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> io::Result<SocksRequest> {
    let count = usize::from(stream.read_u8().await?);
    let mut methods = vec![0u8; count];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&NO_AUTHENTICATION) {
        stream.write_all(&[SOCKS5, NO_ACCEPTABLE_METHOD]).await?;
        stream.flush().await?;
        return Err(invalid("the SOCKS5 client requires authentication"));
    }
    stream.write_all(&[SOCKS5, NO_AUTHENTICATION]).await?;
    stream.flush().await?;

    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    let [version, command, _reserved, address_type] = header;
    if version != SOCKS5 {
        return Err(invalid("bad SOCKS5 request version"));
    }
    let host = match address_type {
        1 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        3 => {
            let len = usize::from(stream.read_u8().await?);
            let mut name = vec![0u8; len];
            stream.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|_| invalid("SOCKS5 host name is not UTF-8"))?
        }
        4 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            Ipv6Addr::from(ip).to_string()
        }
        _ => {
            refuse_socks5(stream, SOCKS5_ADDRESS_NOT_SUPPORTED).await?;
            return Err(invalid("unknown SOCKS5 address type"));
        }
    };
    let port = stream.read_u16().await?;
    if command != CONNECT {
        refuse_socks5(stream, SOCKS5_COMMAND_NOT_SUPPORTED).await?;
        return Err(invalid("only the SOCKS CONNECT command is supported"));
    }
    Ok(SocksRequest {
        version: SOCKS5,
        host,
        port,
    })
}

async fn refuse_socks5<S: AsyncWrite + Unpin>(stream: &mut S, code: u8) -> io::Result<()> {
    stream.write_all(&[SOCKS5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    stream.flush().await
}

/// A NUL-terminated field of at most [`MAX_FIELD`] bytes.
async fn read_nul_terminated<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let mut field = Vec::new();
    loop {
        match stream.read_u8().await? {
            0 => return Ok(field),
            _ if field.len() == MAX_FIELD => return Err(invalid("SOCKS4 field too long")),
            byte => field.push(byte),
        }
    }
}

async fn accept_socks4<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> io::Result<SocksRequest> {
    let command = stream.read_u8().await?;
    let port = stream.read_u16().await?;
    let mut ip = [0u8; 4];
    stream.read_exact(&mut ip).await?;
    let _user_id = read_nul_terminated(stream).await?;
    // SOCKS4a: 0.0.0.x (x not 0) means a host name follows.
    let host = if ip[..3] == [0, 0, 0] && ip[3] != 0 {
        String::from_utf8(read_nul_terminated(stream).await?).map_err(|_| invalid("SOCKS4a host name is not UTF-8"))?
    } else {
        Ipv4Addr::from(ip).to_string()
    };
    let request = SocksRequest {
        version: SOCKS4,
        host,
        port,
    };
    if command != CONNECT {
        request.reply(stream, false).await?;
        return Err(invalid("only the SOCKS CONNECT command is supported"));
    }
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn handshake(input: &[u8]) -> (io::Result<SocksRequest>, Vec<u8>) {
        let (mut ours, mut theirs) = tokio::io::duplex(1024);
        theirs.write_all(input).await.expect("write");
        let result = accept(&mut ours).await;
        drop(ours);
        let mut output = Vec::new();
        theirs.read_to_end(&mut output).await.expect("read");
        (result, output)
    }

    #[tokio::test]
    async fn socks5_domain_ipv4_ipv6() {
        let (request, output) = handshake(b"\x05\x02\x02\x00\x05\x01\x00\x03\x07example\x01\xbb").await;
        let request = request.expect("request");
        assert_eq!((request.host.as_str(), request.port), ("example", 443));
        assert_eq!(output, [5, 0]);

        let (request, _) = handshake(b"\x05\x01\x00\x05\x01\x00\x01\x0a\x00\x00\x01\x00\x16").await;
        assert_eq!(request.expect("request").host, "10.0.0.1");

        let mut v6 = b"\x05\x01\x00\x05\x01\x00\x04".to_vec();
        v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6.extend_from_slice(&[0, 80]);
        assert_eq!(handshake(&v6).await.0.expect("request").host, "::1");
    }

    #[tokio::test]
    async fn socks5_refusals() {
        // Username/password only.
        let (request, output) = handshake(b"\x05\x01\x02").await;
        assert!(request.is_err());
        assert_eq!(output, [5, 0xff]);
        // BIND.
        let (request, output) = handshake(b"\x05\x01\x00\x05\x02\x00\x01\x7f\x00\x00\x01\x00\x16").await;
        assert!(request.is_err());
        assert_eq!(output[2..4], [5, 7]);
    }

    /// A client that stops anywhere in its handshake, and leaves its connection open, kept it for good.
    #[tokio::test(start_paused = true)]
    async fn unfinished_handshakes() {
        for input in [
            b"\x05\x01\x00\x05\x01\x00\x03\x04echo\x00\x07".as_slice(),
            b"\x04\x01\x00\x07\x00\x00\x00\x01user\x00echo\x00",
        ] {
            for length in 0..input.len() {
                let (mut ours, mut theirs) = tokio::io::duplex(1024);
                theirs.write_all(&input[..length]).await.expect("write");
                let start = tokio::time::Instant::now();
                let error = accept(&mut ours).await.expect_err("cut short");
                assert_eq!((error.kind(), start.elapsed()), (io::ErrorKind::TimedOut, LIMIT));
            }
        }
    }

    #[tokio::test]
    async fn socks4_and_socks4a() {
        let (request, _) = handshake(b"\x04\x01\x00\x16\x7f\x00\x00\x01user\x00").await;
        let request = request.expect("request");
        assert_eq!(
            (request.version, request.host.as_str(), request.port),
            (4, "127.0.0.1", 22)
        );

        let (request, _) = handshake(b"\x04\x01\x00\x07\x00\x00\x00\x01\x00echo\x00").await;
        assert_eq!(request.expect("request").host, "echo");

        let long = [b"\x04\x01\x00\x07\x00\x00\x00\x01".as_slice(), &[b'a'; 300], b"\x00"].concat();
        assert!(handshake(&long).await.0.is_err());
        assert!(handshake(b"\x03").await.0.is_err());
    }
}
