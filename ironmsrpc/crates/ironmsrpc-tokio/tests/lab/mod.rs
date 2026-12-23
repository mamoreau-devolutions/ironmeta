//! The Windows server of the live tests, reached directly or through a Devolutions Gateway.
//!
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` name the server and an
//! administrator, `IRONMSRPC_TEST_KDC` (`tcp://dc:88`) the KDC of the Kerberos tests. With `IRONMSRPC_TEST_GATEWAY`
//! (`ws://127.0.0.1:7171`, a gateway that validates no tokens), each connection is a WebSocket through that gateway,
//! behind a port of this machine. With `IRONMSRPC_TEST_GATEWAY_INJECTION=1` too, the gateway has the account of the
//! tests, and the client only one made up for the connection. The tests of other crates include this file.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::fmt::Write as _;
use std::hash::{BuildHasher as _, Hasher as _};
use std::io;

use ironmsrpc_tokio::connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_tokio::pdu::AuthLevel;
use ironmsrpc_tokio::{Error, PipeTransport, RpcClient, TcpTransport, smb, sspi_binder};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

pub(crate) fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

pub(crate) struct Lab {
    pub(crate) server: String,
    /// The account on the server. With injection, only the gateway gets it.
    pub(crate) user: String,
    pub(crate) password: String,
    /// `host:port` of the gateway.
    pub(crate) gateway: Option<String>,
    pub(crate) injects: bool,
}

/// Where the client connects for one connection to the server, and with which account.
pub(crate) struct Route {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) user: String,
    pub(crate) password: String,
    pub(crate) kdc_url: Option<String>,
}

impl Route {
    pub(crate) fn credentials(&self, package: AuthPackage) -> Credentials {
        let mut credentials = Credentials::new(self.user.clone(), self.password.clone()).with_package(package);
        if package != AuthPackage::Ntlm {
            credentials.kdc_url.clone_from(&self.kdc_url);
        }
        credentials
    }

    fn smb_credentials(&self, package: AuthPackage) -> smb::Credentials {
        let mut credentials = smb::Credentials::new(self.user.clone(), self.password.clone());
        credentials.package = match package {
            AuthPackage::Ntlm => smb::connector::SspiPackage::Ntlm,
            AuthPackage::Kerberos => smb::connector::SspiPackage::Kerberos,
            _ => smb::connector::SspiPackage::Negotiate,
        };
        if package != AuthPackage::Ntlm {
            credentials.kdc_url.clone_from(&self.kdc_url);
        }
        credentials
    }
}

/// The `IPC$` share of the server, and the account of its session, for RPC authentication inside the pipes.
pub(crate) struct Pipes {
    pub(crate) tree: smb::Tree,
    pub(crate) credentials: Credentials,
    pub(crate) spn: String,
}

impl Pipes {
    /// Opens a pipe and binds, with the authentication of `config`.
    pub(crate) async fn connect(&self, pipe: &str, config: BindConfig) -> Result<RpcClient<PipeTransport>, Error> {
        let binder = if config.auth_level == AuthLevel::NONE {
            Binder::new(config)?
        } else {
            sspi_binder(config, &self.credentials, &self.spn)?
        };
        RpcClient::connect_pipe(&self.tree, pipe, binder).await
    }
}

impl Lab {
    /// The server of the environment; none, and the test does nothing, without it.
    pub(crate) fn from_env() -> Option<Self> {
        let gateway = env("IRONMSRPC_TEST_GATEWAY");
        Some(Self {
            server: env("IRONMSRPC_TEST_SERVER")?,
            user: env("IRONMSRPC_TEST_USER")?,
            password: env("IRONMSRPC_TEST_PASSWORD")?,
            injects: gateway.is_some() && env("IRONMSRPC_TEST_GATEWAY_INJECTION").as_deref() == Some("1"),
            gateway: gateway.map(|url| {
                let address = url
                    .strip_prefix("ws://")
                    .expect("the URL of the gateway starts with ws://");
                address.trim_end_matches('/').to_owned()
            }),
        })
    }

    /// NTLM, and Kerberos when the environment has a KDC.
    pub(crate) fn packages() -> Vec<AuthPackage> {
        let mut packages = vec![AuthPackage::Ntlm];
        packages.extend(env("IRONMSRPC_TEST_KDC").map(|_| AuthPackage::Kerberos));
        packages
    }

    pub(crate) fn spn(&self) -> String {
        format!("host/{}", self.server)
    }

    /// The way to a port of the server, for one connection.
    pub(crate) async fn route(&self, port: u16) -> Route {
        let Some(gateway) = &self.gateway else {
            return Route {
                host: self.server.clone(),
                port,
                user: self.user.clone(),
                password: self.password.clone(),
                kdc_url: env("IRONMSRPC_TEST_KDC"),
            };
        };
        let (session, id) = (uuid(), uuid());
        let token = token(
            "ASSOCIATION",
            &id,
            &format!(
                r#""dst_hst":"{}:{port}","jet_aid":"{session}","jet_ap":"{}","jet_cm":"fwd","jet_rec":"none""#,
                self.server,
                if port == 445 { "smb" } else { "msrpc" },
            ),
        );
        let (user, password, claims) = if self.injects {
            // A name with a realm, for the KDC that the gateway has for this session; it is good for NTLM too.
            let (user, password) = ("proxy-user@PROXY.TEST".to_owned(), uuid());
            self.provision(gateway, &token, &user, &password).await;
            (user, password, Some(format!(r#""jet_cred_id":"{id}""#)))
        } else {
            let (_, realm) = self.server.split_once('.').unwrap_or_default();
            let claims = env("IRONMSRPC_TEST_KDC")
                .map(|kdc| format!(r#""krb_realm":"{}","krb_kdc":"{kdc}""#, realm.to_lowercase()));
            (self.user.clone(), self.password.clone(), claims)
        };

        // The clients connect to a TCP port. The gateway knows the session once its answer is there.
        let stream = open(gateway, &format!("/jet/fwd/tcp/{session}?token={token}")).await;
        let stream = stream.expect("the WebSocket of the gateway");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (client, _) = listener.accept().await?;
            relay(client, stream).await
        });
        Route {
            host: "127.0.0.1".to_owned(),
            port,
            user,
            password,
            kdc_url: claims.map(|c| format!("http://{gateway}/jet/KdcProxy/{}", self::token("KDC", &uuid(), &c))),
        }
    }

    /// Gives the gateway the account of the tests for the connection of `token`.
    async fn provision(&self, gateway: &str, token: &str, user: &str, password: &str) {
        let account = |user: &str, password: &str| {
            format!(
                r#"{{"kind":"username-password","username":{},"password":{}}}"#,
                json(user),
                json(password)
            )
        };
        let body = format!(
            r#"[{{"id":"{}","kind":"provision-credentials","token":"{token}","proxy_credential":{},"target_credential":{},"time_to_live":60}}]"#,
            uuid(),
            account(user, password),
            account(&self.user, &self.password),
        );
        let scope = self::token("SCOPE", &uuid(), r#""scope":"gateway.preflight""#);
        let mut stream = TcpStream::connect(gateway).await.expect("the gateway");
        let head = format!(
            "POST /jet/preflight HTTP/1.1\r\nHost: {gateway}\r\nAuthorization: Bearer {scope}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(body.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.contains(r#""kind":"ack""#), "{answer}");
    }

    /// Connects to a TCP port of the server.
    pub(crate) async fn connect_tcp(
        &self,
        port: u16,
        config: BindConfig,
        package: AuthPackage,
    ) -> Result<RpcClient<TcpTransport>, Error> {
        let route = self.route(port).await;
        let binder = sspi_binder(config, &route.credentials(package), &self.spn())?;
        RpcClient::connect_tcp(&route.host, route.port, binder).await
    }

    /// An SMB session, for named pipes.
    pub(crate) async fn pipes(&self, package: AuthPackage) -> Result<Pipes, smb::Error> {
        let route = self.route(445).await;
        let address = (route.host.as_str(), route.port);
        let client = smb::Client::connect(address, &self.server, smb::ClientConfig::default()).await?;
        let session = client.authenticate(&route.smb_credentials(package)).await?;
        Ok(Pipes {
            tree: session.tree_connect("IPC$").await?,
            credentials: route.credentials(package),
            spn: self.spn(),
        })
    }
}

/// Opens a WebSocket.
async fn open(gateway: &str, path: &str) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(gateway).await?;
    stream.set_nodelay(true)?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {gateway}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
    }
    if head.starts_with(b"HTTP/1.1 101") {
        Ok(stream)
    } else {
        Err(io::Error::other(String::from_utf8_lossy(&head).into_owned()))
    }
}

/// Carries the bytes of `client` in the binary messages of a WebSocket, until either end closes.
async fn relay(client: TcpStream, stream: TcpStream) -> io::Result<()> {
    client.set_nodelay(true)?;
    let (mut from_gateway, mut to_gateway) = stream.into_split();
    let (mut from_client, mut to_client) = client.into_split();
    let send = async {
        let mut bytes = vec![0; 0xFFFF];
        loop {
            let count = from_client.read(&mut bytes).await?;
            // The end is a Close. A mask of zeros leaves the bytes as they are.
            let opcode = if count == 0 { 0x88 } else { 0x82 };
            let mut frame = vec![opcode, 0x80 | 126];
            frame.extend_from_slice(&u16::try_from(count).unwrap().to_be_bytes());
            if count == 0 {
                frame = vec![opcode, 0x80];
            }
            frame.extend_from_slice(&[0; 4]);
            frame.extend_from_slice(&bytes[..count]);
            to_gateway.write_all(&frame).await?;
            if count == 0 {
                return io::Result::Ok(());
            }
        }
    };
    let receive = async {
        loop {
            let opcode = from_gateway.read_u8().await? & 0x0F;
            let len = match from_gateway.read_u8().await? {
                126 => u64::from(from_gateway.read_u16().await?),
                127 => from_gateway.read_u64().await?,
                len => u64::from(len),
            };
            let mut message = vec![0; usize::try_from(len).unwrap()];
            from_gateway.read_exact(&mut message).await?;
            match opcode {
                0 | 2 => to_client.write_all(&message).await?,
                8 => return io::Result::Ok(()),
                _ => {}
            }
        }
    };
    tokio::select! {
        result = send => result,
        result = receive => result,
    }
}

/// A token whose signature means nothing.
fn token(kind: &str, id: &str, claims: &str) -> String {
    let head = base64_url(format!(r#"{{"alg":"RS256","typ":"JWT","cty":"{kind}"}}"#).as_bytes());
    let claims = base64_url(format!(r#"{{"exp":9999999999,"nbf":0,"jti":"{id}",{claims}}}"#).as_bytes());
    format!("{head}.{claims}.ZHVtbXk")
}

fn base64_url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for group in bytes.chunks(3) {
        let bits = group.iter().fold(0_u32, |bits, &byte| bits << 8 | u32::from(byte)) << (8 * (3 - group.len()));
        for i in 0..=group.len() {
            let index = usize::try_from(bits >> (18 - 6 * i) & 0x3F).unwrap();
            text.push(char::from(ALPHABET[index]));
        }
    }
    text
}

/// A JSON string.
fn json(text: &str) -> String {
    let mut out = String::from('"');
    for c in text.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            c if c < ' ' => write!(out, "\\u{:04x}", u32::from(c)).unwrap(),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A random UUID, of version 4.
fn uuid() -> String {
    let random = || std::collections::hash_map::RandomState::new().build_hasher().finish();
    let bits = u128::from(random()) << 64 | u128::from(random());
    let bits = bits & !(0xF000 << 64) & !(3 << 62) | 0x4000 << 64 | 2 << 62;
    let text = format!("{bits:032x}");
    let (a, rest) = text.split_at(8);
    let (b, rest) = rest.split_at(4);
    let (c, rest) = rest.split_at(4);
    let (d, e) = rest.split_at(4);
    format!("{a}-{b}-{c}-{d}-{e}")
}
