//! Reaching servers through the proxies of others.

#![allow(clippy::unwrap_used, reason = "tests")]

mod common;

use core::time::Duration;

use ironssh_tokio::{
    AuthMethodKind, Client, Config, Credentials, HostKeyPolicy, OutboundProxy, OutboundProxyKind, ProxyCommand,
    TokioError,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

fn config() -> Config {
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    config
}

/// A proxy: it checks each thing it is told, answers, and is then the server.
fn proxy(talk: Vec<(Vec<u8>, Vec<u8>)>) -> (DuplexStream, tokio::task::JoinHandle<()>) {
    let (client, mut stream) = tokio::io::duplex(256 * 1024);
    let ended = tokio::spawn(async move {
        for (expected, answer) in talk {
            let mut told = vec![0; expected.len()];
            stream.read_exact(&mut told).await.unwrap();
            assert_eq!(String::from_utf8_lossy(&told), String::from_utf8_lossy(&expected));
            assert_eq!(told, expected);
            stream.write_all(&answer).await.unwrap();
        }
        tokio::spawn(common::serve(stream, common::server_config(&[])));
    });
    (client, ended)
}

async fn log_in(proxy_client: &OutboundProxy, host: &str, talk: &[(&[u8], &[u8])]) {
    let talk = talk
        .iter()
        .map(|(told, answer)| (told.to_vec(), answer.to_vec()))
        .collect();
    let (stream, ended) = proxy(talk);
    let stream = proxy_client.connect_over(stream, host, 22).await.unwrap();
    ended.await.unwrap();
    let client = Client::connect_stream(stream, config()).await.unwrap();
    assert_eq!(client.exec("echo hi").await.unwrap().stdout, b"hi\n");
}

/// The name of the server is one that nothing here could resolve.
#[tokio::test]
async fn logins() {
    use OutboundProxyKind::{Http, Socks4a, Socks5, Telnet};

    const HOST: &str = "server.invalid";
    let without = |kind| OutboundProxy::new(kind, "proxy", 99);
    let with = |kind| without(kind).with_login("me", "s:cret");

    let granted: &[u8] = &[0, 0x5a, 0, 0, 0, 0, 0, 0];
    log_in(
        &without(Socks4a),
        HOST,
        &[(b"\x04\x01\x00\x16\x00\x00\x00\x01\x00server.invalid\x00", granted)],
    )
    .await;
    log_in(
        &with(Socks4a),
        HOST,
        &[(b"\x04\x01\x00\x16\x00\x00\x00\x01me\x00server.invalid\x00", granted)],
    )
    .await;

    let request: &[u8] = b"\x05\x01\x00\x03\x0eserver.invalid\x00\x16";
    log_in(
        &without(Socks5),
        HOST,
        &[(&[5, 1, 0], &[5, 0]), (request, &[5, 0, 0, 1, 127, 0, 0, 1, 1, 2])],
    )
    .await;
    log_in(
        &with(Socks5),
        HOST,
        &[
            (&[5, 2, 0, 2], &[5, 2]),
            (b"\x01\x02me\x06s:cret", &[1, 0]),
            (request, b"\x05\x00\x00\x03\x03abc\x01\x02"),
        ],
    )
    .await;

    log_in(
        &without(Http),
        HOST,
        &[(
            b"CONNECT server.invalid:22 HTTP/1.1\r\nHost: server.invalid:22\r\n\r\n",
            b"HTTP/1.0 200 Connection established\r\nVia: x\r\n\r\n",
        )],
    )
    .await;
    log_in(
        &with(Http),
        HOST,
        &[(
            b"CONNECT server.invalid:22 HTTP/1.1\r\nHost: server.invalid:22\r\nProxy-Authorization: Basic bWU6czpjcmV0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n\r\n",
        )],
    )
    .await;

    log_in(
        &without(Telnet),
        HOST,
        &[(b"connect server.invalid 22\n", b"Trying...\r\nSS\r\nConnected.\r\n")],
    )
    .await;
    let mut telnet = with(Telnet);
    r"%user/%PASS%%\r\n%host:%port via %proxyhost:%proxyport \x01x\é\n".clone_into(&mut telnet.telnet_command);
    log_in(
        &telnet,
        HOST,
        &[(
            "me/s:cret%\r\nserver.invalid:22 via proxy:99 \u{1}xé\n".as_bytes(),
            b"Welcome\r\n",
        )],
    )
    .await;
}

/// Addresses are sent as such, and names are resolved here when asked for.
#[tokio::test]
async fn addresses() {
    use OutboundProxyKind::{Http, Socks4, Socks4a, Socks5};

    let proxy = |kind| OutboundProxy::new(kind, "proxy", 99);
    let granted: &[u8] = &[0, 0x5a, 0, 0, 0, 0, 0, 0];
    log_in(
        &proxy(Socks4),
        "localhost",
        &[(&[4, 1, 0, 22, 127, 0, 0, 1, 0], granted)],
    )
    .await;
    log_in(
        &proxy(Socks4a),
        "192.0.2.7",
        &[(&[4, 1, 0, 22, 192, 0, 2, 7, 0], granted)],
    )
    .await;
    let mut request = vec![5, 1, 0, 4, 0x20, 1, 0xd, 0xb8];
    request.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 22]);
    let mut answer = vec![5, 0, 0, 4];
    answer.resize(22, 0);
    log_in(
        &proxy(Socks5),
        "[2001:db8::7]",
        &[(&[5, 1, 0], &[5, 0]), (&request, &answer)],
    )
    .await;
    log_in(
        &proxy(Http),
        "2001:db8::7",
        &[(
            b"CONNECT [2001:db8::7]:22 HTTP/1.1\r\nHost: [2001:db8::7]:22\r\n\r\n",
            b"HTTP/1.1 200 \r\n\r\n",
        )],
    )
    .await;
}

/// What a login says when the proxy answers this and closes.
async fn refusal(proxy: &OutboundProxy, answer: &[u8]) -> String {
    let (stream, mut end) = tokio::io::duplex(1024);
    end.write_all(answer).await.unwrap();
    end.shutdown().await.unwrap();
    let error = match proxy.connect_over(stream, "server", 22).await {
        Ok(stream) => Client::connect_stream(stream, config()).await.unwrap_err(),
        Err(error) => error,
    };
    assert!(matches!(error, TokioError::Proxy { .. }), "{error:?}");
    assert!(!format!("{error} {error:?}").contains("cret"));
    error.to_string()
}

#[tokio::test]
async fn refusals() {
    use OutboundProxyKind::{Http, Socks4a, Socks5, Telnet};

    let cases: &[(OutboundProxyKind, &[u8], &str)] = &[
        (
            Socks4a,
            &[0, 0x5b, 0, 0, 0, 0, 0, 0],
            "refused to connect to server:22: request rejected or failed (91)",
        ),
        (Socks4a, &[5, 2], "ended the connection without an answer"),
        (Socks4a, b"HTTP/1.1", "does not speak SOCKS 4"),
        (Socks5, &[5, 0xff], "takes no login with a user name and password"),
        (Socks5, &[5, 2, 1, 1], "refused the user name and password (status 1)"),
        (Socks5, &[5, 0, 5, 2], "ended the connection without an answer"),
        (
            Socks5,
            &[5, 0, 5, 2, 0, 1, 0, 0],
            "refused to connect to server:22: not allowed by its rules (2)",
        ),
        (Socks5, &[5, 0, 5, 99, 0, 1], "refused to connect to server:22: code 99"),
        (
            Http,
            b"HTTP/1.1 403 Not\x1b[2J here\r\nX: y\r\n\r\n",
            "refused to connect to server:22: 403 Not?[2J here",
        ),
        (
            Http,
            b"HTTP/1.1 407 Who?\r\nProxy-Authenticate: Negotiate\r\nproxy-authenticate: Basic realm=\"x\"\r\n\r\n",
            "refused to connect to server:22: 407 Who? (it takes: Negotiate, Basic)",
        ),
        (Http, b"SSH-2.0-x\r\n", "does not speak HTTP"),
        (Http, b"HTTP/1.1 200", "ended the connection without an answer"),
        (
            Telnet,
            b"Trying\r\nSorry, no route",
            "ended the connection: Trying  Sorry, no route",
        ),
        (Telnet, b"", "ended the connection"),
    ];
    for (kind, answer, message) in cases {
        let proxy = OutboundProxy::new(*kind, "proxy", 99).with_login("me", "s:cret");
        assert!(!format!("{proxy:?}").contains("cret"));
        assert_eq!(refusal(&proxy, answer).await, format!("the proxy proxy:99 {message}"));
    }
    let proxy = OutboundProxy::new(Socks5, "proxy", 99);
    assert_eq!(refusal(&proxy, &[5, 0xff]).await, "the proxy proxy:99 wants a login");
}

/// Proxies that hang up before they are told anything.
#[tokio::test]
async fn hung_up_on() {
    use OutboundProxyKind::{Http, Socks5, Telnet};

    for (kind, answer, message) in [
        (
            Http,
            &b"HTTP/1.1 403 No\r\n\r\n"[..],
            "refused to connect to server:22: 403 No",
        ),
        (Socks5, b"", "ended the connection without an answer"),
        (Telnet, b"Access denied\r\n", "ended the connection: Access denied"),
    ] {
        let (stream, mut end) = tokio::io::duplex(1024);
        end.write_all(answer).await.unwrap();
        drop(end);
        let error = match OutboundProxy::new(kind, "proxy", 99)
            .connect_over(stream, "server", 22)
            .await
        {
            Ok(stream) => Client::connect_stream(stream, config()).await.unwrap_err(),
            Err(error) => error,
        };
        assert_eq!(error.to_string(), format!("the proxy proxy:99 {message}"));
    }
}

/// What could not be said, or would say something else.
#[tokio::test]
async fn what_no_proxy_is_told() {
    use OutboundProxyKind::{Http, Socks4, Socks4a, Telnet};

    let long = "a".repeat(256);
    let mut telnet = OutboundProxy::new(Telnet, "proxy", 99).with_login("me", "a\nreboot");
    "%pass".clone_into(&mut telnet.telnet_command);
    let http = OutboundProxy::new(Http, "proxy", 99).with_login("a:b", "");
    let cases = [
        (OutboundProxy::new(Http, "proxy", 99), "a\r\nX: y"),
        (http, "server"),
        (
            OutboundProxy::new(Socks4a, "proxy", 99).with_login("a\0b", ""),
            "server",
        ),
        (OutboundProxy::new(Socks4a, "proxy", 99), long.as_str()),
        (OutboundProxy::new(Socks4, "proxy", 99), "::1"),
        (telnet, "server"),
    ];
    for (proxy, host) in cases {
        let (stream, mut end) = tokio::io::duplex(1024);
        let error = proxy.connect_over(stream, host, 22).await.unwrap_err();
        assert!(matches!(error, TokioError::Proxy { .. }), "{error:?}");
        let mut told = Vec::new();
        end.read_to_end(&mut told).await.unwrap();
        assert!(told.is_empty(), "{told:?}");
    }
}

/// A program between the two, without a shell and with one.
#[tokio::test]
async fn commands() {
    const BASH: &str = "exec 3<>/dev/tcp/%host/%port; cat <&3 & cat >&3";
    const POWERSHELL: &str = "$s = [Net.Sockets.TcpClient]::new('%h', %p).GetStream();\
        $t = $s.CopyToAsync([Console]::OpenStandardOutput());\
        $i = [Console]::OpenStandardInput(); $b = [byte[]]::new(65536);\
        while (($n = $i.Read($b, 0, $b.Length)) -gt 0) { $s.Write($b, 0, $n) }";
    let commands = if cfg!(windows) {
        [
            ProxyCommand::new("powershell.exe", ["-NoProfile", "-Command", POWERSHELL]),
            ProxyCommand::shell(format!("powershell.exe -NoProfile -Command \"{POWERSHELL}\"")),
        ]
    } else {
        [
            ProxyCommand::new("/bin/bash", ["-c", BASH]),
            ProxyCommand::shell(format!("exec /bin/bash -c '{BASH}'")),
        ]
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut server = common::spawn_server(common::server_config(&[]));
                tokio::io::copy_bidirectional(&mut socket, &mut server).await
            });
        }
    });
    for command in commands {
        let stream = command.connect("127.0.0.1", port).unwrap();
        let client = Client::connect_stream(stream, config()).await.unwrap();
        assert_eq!(client.exec("echo hi").await.unwrap().stdout, b"hi\n");
    }
}

#[tokio::test]
async fn commands_that_fail() {
    let command = ProxyCommand::shell("echo to %host %p %%&& echo no route 1>&2&& exit 3");
    let stream = command.connect("server", 22).unwrap();
    let error = Client::connect_stream(stream, config()).await.unwrap_err();
    let message = error.to_string();
    assert!(matches!(error, TokioError::Proxy { .. }), "{message}");
    assert!(message.starts_with("the proxy command ended with exit"), "{message}");
    assert!(message.contains(": 3: to server 22 % "), "{message}");
    assert!(message.ends_with("no route"), "{message}");

    // It ended before the client wrote anything, so that writing fails first.
    let mut stream = command.connect("server", 22).unwrap();
    while stream.write_all(b"x").await.is_ok() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let error = Client::connect_stream(stream, config()).await.unwrap_err();
    assert_eq!(error.to_string(), message);

    let error = ProxyCommand::new("ironssh-no-such-program", [""; 0])
        .connect("server", 22)
        .unwrap_err();
    assert!(error.to_string().starts_with("cannot run the proxy command"), "{error}");
    for host in ["a&calc", "$(id)", "-oProxyCommand=id", "a b", "a%PATH%", ""] {
        assert!(command.connect(host, 22).is_err(), "{host}");
    }
    assert!(ProxyCommand::new("echo", ["%h"]).connect("-x", 22).is_err());
}
