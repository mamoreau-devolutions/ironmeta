//! WinRM through an HTTP proxy that has another account than the server.

#[path = "common/loopback.rs"]
mod loopback;

use ironwmi_server::{Repository, ServerConfig, WinRmServer};
use ironwmi_tokio::wsman::{Instance, Value};
use ironwmi_tokio::{AuthPackage, Credentials, Error, HttpProxy, WinRmConnector, WmiQueryClient};
use ironwmi_winrm::digest::{Answer, Challenge};
use ironwmi_winrm::http::base64_encode;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

const NAMESPACE: &str = "root\\cimv2";
const PASSWORD: &str = "of the proxy";

/// How the proxy authenticates its clients.
#[derive(Clone, Copy)]
enum Login {
    None,
    Basic,
    /// It closes the connection when it sends its challenge.
    Digest,
    /// Asks a WinRM server at this port, which knows the account of the proxy.
    Ntlm(u16),
}

async fn server(user: &str, password: &str) -> WinRmServer {
    let mut repository = Repository::new();
    let instance = Instance::new("Win32_OperatingSystem", "").with("Caption", Value::Text("behind a proxy".into()));
    repository.add(NAMESPACE, instance);
    WinRmServer::start(ServerConfig::with_user(user, password), repository)
        .await
        .expect("start the server")
}

/// The head of a message; none at the end of the connection.
async fn read_head(stream: &mut TcpStream) -> Option<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.ok()?);
    }
    Some(String::from_utf8(head).expect("ASCII"))
}

fn field<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
}

/// Starts a proxy, and gives its port.
async fn proxy(login: Login) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let port = listener.local_addr().expect("an address").port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream, login));
        }
    });
    port
}

async fn serve(mut stream: TcpStream, login: Login) {
    let challenge = Challenge::md5("proxy", "nonce");
    let mut accounts = match login {
        Login::Ntlm(port) => Some(TcpStream::connect(("127.0.0.1", port)).await.expect("the accounts")),
        _ => None,
    };
    while let Some(head) = read_head(&mut stream).await {
        let mut words = head.split(' ');
        assert_eq!(words.next(), Some("CONNECT"));
        let target = words.next().expect("a target").to_owned();
        let authorization = field(&head, "Proxy-Authorization");
        let refusal = match login {
            Login::None => None,
            Login::Basic => {
                let expected = format!("Basic {}", base64_encode(format!("carol:{PASSWORD}").as_bytes()));
                (authorization != Some(&expected)).then(|| "Basic realm=\"proxy\"".to_owned())
            }
            Login::Digest => {
                let answer = authorization.and_then(Answer::parse);
                let is_valid = answer.is_some_and(|a| a.is_valid(&challenge, PASSWORD, "CONNECT", &target));
                (!is_valid).then(|| challenge.header())
            }
            Login::Ntlm(_) => {
                let token = authorization.and_then(|a| a.strip_prefix("NTLM ")).expect("a token");
                let accounts = accounts.as_mut().expect("the accounts");
                let request = format!(
                    "POST /wsman HTTP/1.1\r\nHost: a\r\nAuthorization: Negotiate {token}\r\nContent-Length: 0\r\n\r\n"
                );
                accounts.write_all(request.as_bytes()).await.expect("ask");
                let reply = read_head(accounts).await.expect("an answer");
                let next = field(&reply, "WWW-Authenticate").and_then(|c| c.strip_prefix("Negotiate "));
                (!reply.starts_with("HTTP/1.1 200"))
                    .then(|| next.map_or_else(|| "NTLM".to_owned(), |t| format!("NTLM {t}")))
            }
        };
        let Some(refusal) = refusal else {
            let mut server = TcpStream::connect(&target).await.expect("the server");
            stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .expect("answer");
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut server).await;
            return;
        };
        let closes = matches!(login, Login::Digest);
        let connection = if closes { "close" } else { "keep-alive" };
        let reply = format!(
            "HTTP/1.1 407 Who\r\nProxy-Authenticate: {refusal}\r\nProxy-Connection: {connection}\r\nContent-Length: 4\r\n\r\npage"
        );
        stream.write_all(reply.as_bytes()).await.expect("answer");
        if closes {
            return;
        }
    }
}

fn account(password: &str) -> Credentials {
    let mut account = Credentials::new("carol", password);
    account.package = AuthPackage::Ntlm;
    account
}

#[tokio::test(flavor = "multi_thread")]
async fn it_has_its_own_account() {
    let _limit = loopback::TimeLimit::start();
    let server = server("alice", "s3cret!").await;
    let accounts = self::server("carol", PASSWORD).await;
    let mut credentials = Credentials::new("alice", "s3cret!");
    credentials.package = AuthPackage::Ntlm;
    let connector = WinRmConnector::http(&format!("127.0.0.1:{}", server.address().port()), credentials);
    for login in [
        Login::None,
        Login::Basic,
        Login::Digest,
        Login::Ntlm(accounts.address().port()),
    ] {
        let port = proxy(login).await;
        let through = |password: &str| {
            let proxy = HttpProxy::new(&format!("127.0.0.1:{port}"));
            match login {
                Login::None => proxy,
                Login::Basic => proxy.with_basic(account(password)),
                Login::Digest => proxy.with_digest(account(password)),
                Login::Ntlm(_) => proxy.with_credentials(account(password)),
            }
        };
        let client = connector
            .clone()
            .with_http_proxy(through(PASSWORD))
            .connect(NAMESPACE)
            .await;
        let found = client
            .expect("connect")
            .query("SELECT * FROM Win32_OperatingSystem")
            .await
            .expect("query");
        assert_eq!(found[0].text("Caption"), Some("behind a proxy"));

        if matches!(login, Login::None) {
            continue;
        }
        let refused = connector
            .clone()
            .with_http_proxy(through("wrong"))
            .connect(NAMESPACE)
            .await;
        let error = refused.expect_err("a wrong password");
        assert_eq!(error.hresult(), 0x8019_0197, "{error}");
        // DCOM does not go through the proxy: it is not the way out of a wrong password.
        assert!(!WmiQueryClient::is_unavailable(&error));
    }
}

// It sent an empty name and password.
#[tokio::test]
async fn the_current_user_has_no_password_to_give() {
    let proxy = HttpProxy::new("127.0.0.1:1");
    for proxy in [
        proxy.clone().with_basic(Credentials::current_user()),
        proxy.with_digest(Credentials::current_user()),
    ] {
        let connector = WinRmConnector::http("server", account(PASSWORD)).with_http_proxy(proxy);
        let error = connector.connect(NAMESPACE).await.expect_err("no password");
        assert!(error.to_string().contains("need an account"), "{error}");
        assert!(!WmiQueryClient::is_unavailable(&error));
    }
}

#[tokio::test]
async fn a_proxy_that_opens_no_tunnel() {
    let _limit = loopback::TimeLimit::start();
    for (answer, hresult) in [
        ("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 4\r\n\r\ngone", 0x8019_01F6),
        ("HTTP/1.1 200 OK\r\n\r\nx", 0x8007_000D),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
        let proxy = HttpProxy::new(&listener.local_addr().expect("an address").to_string());
        let serving = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("a client");
            let head = read_head(&mut stream).await.expect("a request");
            assert!(
                head.starts_with("CONNECT [::1]:5985 HTTP/1.1\r\nHost: [::1]:5985\r\n"),
                "{head}"
            );
            stream.write_all(answer.as_bytes()).await.expect("answer");
            let _ = stream.read_u8().await;
        });
        let connector = WinRmConnector::http("::1", Credentials::new("alice", "x")).with_http_proxy(proxy);
        let error = connector.connect(NAMESPACE).await.expect_err("no tunnel");
        assert!(matches!(error, Error::Http(_)));
        assert_eq!(error.hresult(), hresult, "{error}");
        serving.await.expect("the proxy");
    }
}
