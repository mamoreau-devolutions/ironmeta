//! A TCP hop that shows what a TLS handshake negotiated, and can deliver the client's side in small pieces; also used
//! by ironsql-web's tests.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

pub(crate) const X25519: u16 = 0x001D;
pub(crate) const X25519_MLKEM768: u16 = 0x11EC;

/// How the client's first bytes reach the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Delivery {
    AsSent,
    /// One byte, then 100 at a time, with a pause after each: a ClientHello never comes whole.
    Pieces,
}

/// What a ServerHello settles.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ServerHello {
    /// TLS 1.3, with the group of the server's key share.
    Tls13(u16),
    /// The same after a HelloRetryRequest, a second round trip: the client's first flight had no share of that group.
    Tls13Retried(u16),
    Tls12,
}

/// Forwards connections to a server, keeping what both sides send.
pub(crate) struct Tap {
    pub(crate) address: SocketAddr,
    from_client: Arc<Mutex<Vec<u8>>>,
    from_server: Arc<Mutex<Vec<u8>>>,
}

impl Tap {
    pub(crate) async fn new(target: SocketAddr, delivery: Delivery) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tap = Self {
            address: listener.local_addr().unwrap(),
            from_client: Arc::default(),
            from_server: Arc::default(),
        };
        let (from_client, from_server) = (Arc::clone(&tap.from_client), Arc::clone(&tap.from_server));
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let server = TcpStream::connect(target).await.unwrap();
                client.set_nodelay(true).unwrap();
                server.set_nodelay(true).unwrap();
                let (client_reader, client_writer) = client.into_split();
                let (server_reader, server_writer) = server.into_split();
                tokio::spawn(copy(client_reader, server_writer, Arc::clone(&from_client), delivery));
                tokio::spawn(copy(
                    server_reader,
                    client_writer,
                    Arc::clone(&from_server),
                    Delivery::AsSent,
                ));
            }
        });
        tap
    }

    /// The length of the ClientHello's TLS record (TDS 8.0).
    pub(crate) fn client_hello_len(&self) -> usize {
        let sent = self.from_client.lock().unwrap();
        assert_eq!(sent[0], 0x16, "a TLS handshake");
        5 + u16_at(&sent, 3)
    }

    /// The ServerHello of the last connection ([RFC 8446] 4.1.3 and 4.2.8), with whether a HelloRetryRequest came first; in
    /// TDS 7.x, it is inside a PRELOGIN packet. Forgets everything seen so far, for the next connection.
    ///
    /// [RFC 8446]: https://www.rfc-editor.org/rfc/rfc8446
    pub(crate) fn take_server_hello(&self) -> ServerHello {
        self.from_client.lock().unwrap().clear();
        let sent = core::mem::take(&mut *self.from_server.lock().unwrap());
        let mut from = 0;
        let mut retried = false;
        'hello: loop {
            let start = sent[from..]
                .windows(11)
                .position(|w| w[..3] == [0x16, 3, 3] && w[5] == 2 && w[9..] == [3, 3])
                .expect("a ServerHello");
            // The record header (5), the handshake header (4), the version (2), the random (32).
            let session_id = from + start + 5 + 4 + 2 + 32;
            // The cipher suite (2) and the compression method (1).
            let extensions = session_id + 1 + usize::from(sent[session_id]) + 3;
            let end = extensions + 2 + u16_at(&sent, extensions);
            let mut at = extensions + 2;
            while at < end {
                let len = u16_at(&sent, at + 2);
                if u16_at(&sent, at) == 51 {
                    if len == 2 {
                        // A HelloRetryRequest names the group only: the ServerHello follows.
                        from = end;
                        retried = true;
                        continue 'hello;
                    }
                    let group = u16::try_from(u16_at(&sent, at + 4)).unwrap();
                    return if retried {
                        ServerHello::Tls13Retried(group)
                    } else {
                        ServerHello::Tls13(group)
                    };
                }
                at += 4 + len;
            }
            return ServerHello::Tls12;
        }
    }
}

async fn copy<R, W>(mut reader: R, mut writer: W, seen: Arc<Mutex<Vec<u8>>>, delivery: Delivery)
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buffer = vec![0; 16 * 1024];
    let mut total = 0;
    loop {
        let in_pieces = delivery == Delivery::Pieces && total < 2_000;
        let size = match total {
            0 if in_pieces => 1,
            _ if in_pieces => 100,
            _ => buffer.len(),
        };
        let Ok(len @ 1..) = reader.read(&mut buffer[..size]).await else {
            break;
        };
        total += len;
        seen.lock().unwrap().extend_from_slice(&buffer[..len]);
        if writer.write_all(&buffer[..len]).await.is_err() {
            break;
        }
        if in_pieces {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    let _ = writer.shutdown().await;
}

fn u16_at(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]))
}

/// A self-signed `localhost` certificate (DER) and its key (PKCS#8), the same for the whole test program.
pub(crate) fn certificate() -> (Vec<u8>, Vec<u8>) {
    static CERTIFICATE: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    CERTIFICATE.get_or_init(create_certificate).clone()
}

fn create_certificate() -> (Vec<u8>, Vec<u8>) {
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let names = GeneralNames::new(GeneralName::new_dns_name("localhost").unwrap())
        .with_name(GeneralName::new_ip_address(vec![127, 0, 0, 1]));
    let certificate = CertificateBuilder::new()
        .validity(UtcDate::ymd(2024, 1, 1).unwrap(), UtcDate::ymd(2044, 1, 1).unwrap())
        .self_signed(DirectoryName::new_common_name("localhost"), &key)
        .subject_alt_name(names)
        .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
        .build()
        .unwrap();
    (certificate.to_der().unwrap(), key.to_pkcs8().unwrap())
}
