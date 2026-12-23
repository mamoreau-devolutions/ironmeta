//! Runs the test server behind a stand-in for Devolutions Gateway's `/jet/fwd/tcp/{id}` and `/jet/fwd/tls/{id}`
//! WebSocket routes, for clients outside this process: ironsql-web's WebAssembly tests in Node.js. Prints the
//! variables those tests read, one `NAME=value` per line, and serves for 600 seconds.
//!
//! ```sh
//! cargo run -p ironsql-async --example sql_gateway_standin                   # the test server
//! cargo run -p ironsql-async --example sql_gateway_standin -- sql.example.com:1433   # and a real server
//! ```
//!
//! The test server takes the SQL login `sa` / `Passw0rd` (or the Microsoft Entra ID access token `eyJ.page-token`,
//! asked for with FEDAUTHINFO for `Authentication=ActiveDirectory...`), offers TLS (a self-signed certificate) inside PRELOGIN
//! and TDS 8.0, MARS, and answers every batch with its text, `SELECT @P1` with its parameter.
//!
//! A third route (`IRONSQL_WEB_TEST_ROUTED`) leads to a server that routes every login to the test server, with
//! the database `sales` (Enhanced Routing).
//!
//! `/jet/fwd/tcp` copies the bytes to the server as they are. `/jet/fwd/tls` runs TLS (TDS 8.0, ALPN `tds/8.0`,
//! the certificate not checked) to the server and gives the client the plaintext, as the gateway does. Over a
//! WebSocket, messages carry bytes whose boundaries mean nothing: the stand-in cuts what it sends in small ones.

#![allow(
    clippy::unwrap_used,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::indexing_slicing
)]

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ironsql_server::pdu::types::SqlValue;

use base64::Engine as _;
use ironsql_server::{
    AcceptorConfig, Handler, LoginDecision, LoginRequest, Query, Reply, Server, ServerConfig, ServerEncryption,
    ServerHandle, ServerTlsConfig, Session, message_with,
};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};
use sha1::Digest as _;
use tokio::io::{AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};

const OP_CONTINUATION: u8 = 0;
const OP_BINARY: u8 = 2;
const OP_CLOSE: u8 = 8;
const OP_PING: u8 = 9;
/// The largest WebSocket message the stand-in sends to the client.
const CHUNK: usize = 1000;

/// The test server, for `OUTAGE`.
static SERVER: std::sync::OnceLock<ServerHandle> = std::sync::OnceLock::new();

#[derive(Clone)]
struct Echo;

impl Handler for Echo {
    fn login(&self, request: &LoginRequest) -> LoginDecision {
        match &request.credentials {
            ironsql_server::LoginCredentials::SqlServer { username, password }
                if username == "sa" && password == "Passw0rd" =>
            {
                LoginDecision::Accept
            }
            ironsql_server::LoginCredentials::AccessToken(token) if token == "eyJ.page-token" => LoginDecision::Accept,
            _ => LoginDecision::Reject(message_with(18456, 14, "Login failed.")),
        }
    }

    async fn query(&self, session: &mut Session, query: Query) -> Vec<Reply> {
        if let Some(value) = query.param("P1") {
            return vec![Reply::scalar("p1", value.clone())];
        }
        match query.sql.as_str() {
            "TRAN" => vec![Reply::scalar("transaction", i64::from(session.transaction().is_some()))],
            // Answers, then drops every connection, as a failover would: the client recovers its session.
            "OUTAGE" => {
                tokio::spawn(async {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if let Some(server) = SERVER.get() {
                        server.drop_connections();
                    }
                });
                vec![Reply::scalar("outage", 1i32)]
            }
            "RECOVERED" => vec![Reply::scalar("recovered", session.recovered().is_some())],
            "FAIL" => vec![Reply::error(50000, "it failed")],
            "BIG" => vec![Reply::rows(
                &["n"],
                (0..20_000i32).map(|n| vec![SqlValue::Int(n)]).collect(),
            )],
            "SELECT TOP 0 * FROM people" => vec![Reply::typed_rows(
                vec![
                    (
                        "name",
                        ironsql_server::pdu::types::param_type_info(&SqlValue::String(String::new())),
                    ),
                    ("n", ironsql_server::pdu::types::param_type_info(&SqlValue::Int(0))),
                ],
                Vec::new(),
            )],
            sql if sql.starts_with("INSERT BULK people ") => vec![Reply::Done],
            "SLOW" => vec![Reply::Delay(Duration::from_secs(60)), Reply::scalar("late", 1i32)],
            sql => vec![Reply::scalar("sql", sql.to_owned())],
        }
    }
}

fn tls() -> ServerTlsConfig {
    let validity = (UtcDate::ymd(2024, 1, 1).unwrap(), UtcDate::ymd(2044, 1, 1).unwrap());
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let names = GeneralNames::new(GeneralName::new_dns_name("localhost").unwrap())
        .with_name(GeneralName::new_ip_address(vec![127, 0, 0, 1]));
    let certificate = CertificateBuilder::new()
        .validity(validity.0, validity.1)
        .self_signed(DirectoryName::new_common_name("localhost"), &key)
        .subject_alt_name(names)
        .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
        .build()
        .unwrap();
    let der = certificate.to_der().unwrap();
    // Strict encryption validates the certificate, so the page has to know it.
    let pin = ironsql_async::connector::certificate::sha256(&der);
    let pin: String = pin.iter().map(|b| format!("{b:02x}")).collect();
    println!("IRONSQL_WEB_TEST_CERTIFICATE_SHA256={pin}");
    ServerTlsConfig::new(vec![der], key.to_pkcs8().unwrap()).unwrap()
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let config = ServerConfig {
        acceptor: AcceptorConfig {
            encryption: ServerEncryption::Off,
            mars: true,
            fed_auth_info: ironsql_pdu::token::FedAuthInfo {
                sts_url: Some(String::from("https://login.example.com/tenant")),
                spn: Some(String::from("https://database.example.com/")),
            },
            ..AcceptorConfig::default()
        },
        tls: Some(tls()),
        ..ServerConfig::default()
    };
    let server = Server::bind("127.0.0.1:0", config, Echo)
        .await
        .unwrap()
        .spawn()
        .unwrap();
    let address = server.local_addr();
    let server = SERVER.get_or_init(|| server);
    let gateway = start_gateway(address.to_string()).await;
    let router = Server::bind(
        "127.0.0.1:0",
        ServerConfig::default(),
        Router(server.local_addr().port()),
    )
    .await
    .unwrap()
    .spawn()
    .unwrap();
    let routed = start_gateway(router.local_addr().to_string()).await;
    println!("IRONSQL_WEB_TEST_ROUTED=ws://{routed}/jet/fwd/tcp/00000000-0000-0000-0000-000000000003?token=test");
    println!("IRONSQL_WEB_TEST_TCP=ws://{gateway}/jet/fwd/tcp/00000000-0000-0000-0000-000000000001?token=test");
    println!("IRONSQL_WEB_TEST_TLS=ws://{gateway}/jet/fwd/tls/00000000-0000-0000-0000-000000000001?token=test");
    if let Some(target) = std::env::args().nth(1) {
        let live = start_gateway(target).await;
        println!("IRONSQL_WEB_TEST_LIVE_TCP=ws://{live}/jet/fwd/tcp/00000000-0000-0000-0000-000000000002?token=test");
    }
    tokio::time::sleep(Duration::from_secs(600)).await;
}

/// Routes every login to the test server, on `localhost` at this port, and the database `sales`.
#[derive(Clone)]
struct Router(u16);

impl Handler for Router {
    fn login(&self, _request: &LoginRequest) -> LoginDecision {
        LoginDecision::Route(ironsql_server::pdu::token::RoutingInfo {
            host: String::from("localhost"),
            port: self.0,
            database: Some(String::from("sales")),
        })
    }

    async fn query(&self, _session: &mut Session, _query: Query) -> Vec<Reply> {
        Vec::new()
    }
}

async fn start_gateway(target: String) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let target = Arc::new(target);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let target = Arc::clone(&target);
            tokio::spawn(async move {
                if let Err(error) = serve(stream, &target).await {
                    eprintln!("gateway: {error}");
                }
            });
        }
    });
    address
}

async fn serve(stream: TcpStream, target: &str) -> io::Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let head = read_head(&mut reader).await?;
    let path = head
        .first()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or_default()
        .to_owned();
    let tls = path.starts_with("/jet/fwd/tls/");
    let authorized = (tls || path.starts_with("/jet/fwd/tcp/")) && path.contains("?token=");
    let key = header(&head, "Sec-WebSocket-Key").map(accept_key);
    let (true, Some(accept)) = (authorized, key) else {
        writer
            .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Ok(());
    };
    let upstream = TcpStream::connect(target).await?;
    let host = target.rsplit_once(':').map_or(target, |(host, _)| host).to_owned();
    writer
        .write_all(
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;
    writer.write_all(&frame(OP_PING, b"gw")).await?;
    if tls {
        let options = ironsql_tls::TlsOptions {
            server_name: host,
            trust_server_certificate: true,
            alpn_tds8: true,
            ..ironsql_tls::TlsOptions::default()
        };
        let upstream = ironsql_tls::connect(upstream, &options, false).await?;
        relay(reader, writer, upstream).await
    } else {
        relay(reader, writer, upstream).await
    }
}

/// Copies WebSocket messages to `upstream`, and `upstream` to WebSocket messages, until either side closes.
async fn relay<R, W, U>(mut reader: R, mut writer: W, upstream: U) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut up_reader, mut up_writer) = tokio::io::split(upstream);
    // Bytes relayed each way, for the log line that says how the connection ended.
    let (to_page, to_server) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let downstream = async {
        let mut buffer = vec![0; 16 * 1024];
        loop {
            let n = up_reader.read(&mut buffer).await.map_err(side("server read"))?;
            to_page.fetch_add(n, Ordering::Relaxed);
            if n == 0 {
                writer
                    .write_all(&frame(OP_CLOSE, &1000u16.to_be_bytes()))
                    .await
                    .map_err(side("WebSocket write"))?;
                return io::Result::Ok("the server closed");
            }
            for piece in buffer[..n].chunks(CHUNK) {
                writer
                    .write_all(&frame(OP_BINARY, piece))
                    .await
                    .map_err(side("WebSocket write"))?;
            }
        }
    };
    let upstream = async {
        loop {
            let (opcode, payload) = read_frame(&mut reader).await.map_err(side("WebSocket read"))?;
            match opcode {
                OP_BINARY | OP_CONTINUATION => {
                    to_server.fetch_add(payload.len(), Ordering::Relaxed);
                    // SQL Server reads one TDS packet per TLS record (on /jet/fwd/tls the TLS is ours): a page
                    // sends one packet per message, written whole and flushed before the next, so that TLS
                    // under backpressure never takes part of one and puts the rest in the next record.
                    up_writer.write_all(&payload).await.map_err(side("server write"))?;
                    up_writer.flush().await.map_err(side("server write"))?;
                }
                OP_CLOSE => {
                    up_writer.shutdown().await.map_err(side("server write"))?;
                    return io::Result::Ok("the page closed");
                }
                _ => {}
            }
        }
    };
    let ended = tokio::select! {
        result = downstream => result,
        result = upstream => result,
    };
    let (to_page, to_server) = (to_page.into_inner(), to_server.into_inner());
    match ended {
        Ok(how) => {
            eprintln!("gateway: {how} ({to_server} bytes to the server, {to_page} to the page)");
            Ok(())
        }
        Err(error) => Err(io::Error::new(
            error.kind(),
            format!("{error} ({to_server} bytes to the server, {to_page} to the page)"),
        )),
    }
}

/// Names the socket an error came from, so that a reset says which peer sent it.
fn side(what: &'static str) -> impl Fn(io::Error) -> io::Error {
    move |error| io::Error::new(error.kind(), format!("{what}: {error}"))
}

async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut head = [0; 2];
    reader.read_exact(&mut head).await?;
    let opcode = head[0] & 0x0F;
    let masked = head[1] & 0x80 != 0;
    let len = match head[1] & 0x7F {
        126 => u64::from(reader.read_u16().await?),
        127 => reader.read_u64().await?,
        len => u64::from(len),
    };
    let mut mask = [0; 4];
    if masked {
        reader.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0; usize::try_from(len).unwrap()];
    reader.read_exact(&mut payload).await?;
    if masked {
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[i % 4];
        }
    }
    Ok((opcode, payload))
}

/// A server frame (unmasked).
fn frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x80 | opcode];
    match payload.len() {
        len @ 0..=125 => out.push(u8::try_from(len).unwrap()),
        len @ 126..=0xFFFF => {
            out.push(126);
            out.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        }
        len => {
            out.push(127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

fn accept_key(key: &str) -> String {
    let digest = sha1::Sha1::digest(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes());
    base64::engine::general_purpose::STANDARD.encode(digest)
}

async fn read_head<R: AsyncRead + Unpin>(reader: &mut BufReader<R>) -> io::Result<Vec<String>> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let line = line.trim_end().to_owned();
        if line.is_empty() {
            return Ok(lines);
        }
        lines.push(line);
    }
}

fn header<'a>(lines: &'a [String], name: &str) -> Option<&'a str> {
    lines.iter().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}
