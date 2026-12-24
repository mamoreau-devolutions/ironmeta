//! `ironradius`: a small RADIUS command-line client, proxy and test server.

#![expect(clippy::print_stderr, clippy::print_stdout, reason = "command-line tool")]

use std::io::Write as _;
use std::process::ExitCode;
use std::sync::Arc;

use ironradius::core::{
    AccountingStatus, Attribute, AttributeKind, Credential, MessageAuthenticator, Response, RetryPolicy, Secret,
};
use ironradius::tokio::{
    Client, ClientCertificate, ClientConfig, Handler, Listener, Network, Outcome, PeerConfig, Policy, Proxy, Server,
    Service, TlsOptions, server_tls_config,
};
use ironradius_server::{TestServer, User};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::Duration;

const USAGE: &str = "\
Usage: ironradius <command> [options]

Commands:
  login <user>            log in, and ask for what the server wants to know
  account <start|stop|update> <session>
                          tell the server about a session
  status                  ask whether the server is there
  proxy                   forward the requests of clients to the server
  serve                   a test server, with the users of --user

The server:
  -s, --server HOST[:PORT]  repeatable: the next one is for when the one before does not answer
  -t, --transport KIND      udp (default), tcp or tls
      --old-server          accept answers without Message-Authenticator: without TLS, who can change the
                            traffic can then turn a refused login into an accepted one (CVE-2024-3596)
      --timeout SECONDS     how long to wait for a server (30)
      --ca FILE             trust this issuer, and no other
      --server-name NAME    the name in the server's certificate
      --cert FILE --key FILE  the client's certificate and key; for proxy and serve with --listen-tls, the
                            certificate of this side

login and account:
  -m, --method METHOD       pap (default), chap or mschapv2
  -a, --attribute NAME=VALUE  repeatable: text, a number, or 0x and hexadecimal digits

proxy and serve:
  -l, --listen ADDRESS:PORT      UDP, repeatable
      --listen-tls ADDRESS:PORT  TLS, repeatable
      --client-ca FILE           TLS clients need a certificate of this issuer
      --client NETWORK           who may send requests, such as 10.0.0.0/8; repeatable
      --allow-user NAME          proxy: only these users; repeatable
      --user NAME                serve: with the password in IRONRADIUS_PASSWORD; repeatable
      --code CODE                serve: ask for this code after the password

Environment:
  IRONRADIUS_SECRET         the secret shared with the server
  IRONRADIUS_CLIENT_SECRET  proxy and serve: the secret shared with the clients
  IRONRADIUS_PASSWORD       the password; login asks for it without it
  RUST_LOG                  what to log, such as ironradius_tokio=debug
";

type Failure = Box<dyn core::error::Error + Send + Sync>;

#[derive(Default)]
struct Options {
    words: Vec<String>,
    servers: Vec<String>,
    transport: Option<String>,
    is_old_server: bool,
    timeout: Option<u64>,
    ca: Option<String>,
    server_name: Option<String>,
    cert: Option<String>,
    key: Option<String>,
    method: Option<String>,
    attributes: Vec<Attribute>,
    listen: Vec<String>,
    listen_tls: Vec<String>,
    client_ca: Option<String>,
    clients: Vec<Network>,
    allowed_users: Vec<String>,
    users: Vec<String>,
    code: Option<String>,
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Options, Failure> {
    let mut options = Options::default();
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "-s" | "--server" => options.servers.push(value()?),
            "-t" | "--transport" => options.transport = Some(value()?),
            "--old-server" => options.is_old_server = true,
            "--timeout" => options.timeout = Some(value()?.parse()?),
            "--ca" => options.ca = Some(value()?),
            "--server-name" => options.server_name = Some(value()?),
            "--cert" => options.cert = Some(value()?),
            "--key" => options.key = Some(value()?),
            "-m" | "--method" => options.method = Some(value()?),
            "-a" | "--attribute" => options.attributes.push(parse_attribute(&value()?)?),
            "-l" | "--listen" => options.listen.push(value()?),
            "--listen-tls" => options.listen_tls.push(value()?),
            "--client-ca" => options.client_ca = Some(value()?),
            "--client" => options.clients.push(value()?.parse()?),
            "--allow-user" => options.allowed_users.push(value()?),
            "--user" => options.users.push(value()?),
            "--code" => options.code = Some(value()?),
            option if option.starts_with('-') => return Err(format!("unknown option {option}").into()),
            _ => options.words.push(arg),
        }
    }
    Ok(options)
}

fn parse_attribute(text: &str) -> Result<Attribute, Failure> {
    let (name, value) = text.split_once('=').ok_or("an attribute is NAME=VALUE")?;
    let kind = AttributeKind::from_name(name).ok_or_else(|| format!("unknown attribute {name}"))?;
    if let Some(digits) = value.strip_prefix("0x") {
        let digits: Option<Vec<u8>> = digits
            .chars()
            .map(|digit| digit.to_digit(16).and_then(|digit| u8::try_from(digit).ok()))
            .collect();
        let digits = digits
            .filter(|digits| digits.len().is_multiple_of(2))
            .ok_or("wrong hexadecimal digits")?;
        let bytes: Vec<u8> = digits.chunks(2).map(|pair| pair[0] << 4 | pair[1]).collect();
        return Ok(Attribute::new(kind, bytes)?);
    }
    match value.parse() {
        Ok(number) if !kind.is_text() => Ok(Attribute::u32(kind, number)),
        _ => Ok(Attribute::new(kind, value)?),
    }
}

/// `host`, `host:port`, `[address]:port` or an IPv6 address.
fn split_port(text: &str) -> Result<(&str, Option<u16>), Failure> {
    match text.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') || host.ends_with(']') => Ok((host, Some(port.parse()?))),
        _ => Ok((text, None)),
    }
}

fn from_env(name: &str) -> Result<Secret, Failure> {
    let value = std::env::var(name).map_err(|_| format!("{name} is not set"))?;
    Ok(value.into())
}

fn client(options: &Options) -> Result<Client, Failure> {
    let mut servers = Vec::new();
    for text in &options.servers {
        let (host, port) = split_port(text)?;
        let mut server = match options.transport.as_deref().unwrap_or("udp") {
            "udp" => Server::udp(host, from_env("IRONRADIUS_SECRET")?),
            "tcp" => Server::tcp(host, from_env("IRONRADIUS_SECRET")?),
            "tls" => Server::tls(host, tls_options(options)?),
            other => return Err(format!("unknown transport {other}").into()),
        };
        if let Some(port) = port {
            server.port = port;
            server.accounting_port = match server.accounting_port {
                1813 => port.checked_add(1).ok_or("no port for accounting")?,
                _ => port,
            };
        }
        if options.is_old_server {
            server.message_authenticator = MessageAuthenticator::Optional;
        }
        servers.push(server);
    }
    if servers.is_empty() {
        return Err("--server is missing".into());
    }
    let mut config = ClientConfig::new(servers);
    if let Some(seconds) = options.timeout {
        config.retry = RetryPolicy {
            max_duration: Duration::from_secs(seconds),
            ..config.retry
        };
    }
    Ok(Client::new(config)?)
}

fn tls_options(options: &Options) -> Result<TlsOptions, Failure> {
    let client_certificate = match (&options.cert, &options.key) {
        (Some(cert), Some(key)) if options.listen_tls.is_empty() => Some(ClientCertificate {
            certificates: std::fs::read(cert)?,
            private_key: std::fs::read(key)?,
        }),
        _ => None,
    };
    Ok(TlsOptions {
        ca_certificate: options.ca.as_ref().map(std::fs::read).transpose()?,
        exclude_system_roots: options.ca.is_some(),
        server_name: options.server_name.clone(),
        client_certificate,
        ..TlsOptions::default()
    })
}

/// A line from the user, without its end.
fn ask(question: &str) -> Result<Secret, Failure> {
    eprint!("{question} ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line)? == 0 {
        return Err("no answer".into());
    }
    Ok(line.trim_end_matches(['\r', '\n']).into())
}

fn print(response: &Response) {
    println!("{}", response.code);
    for attribute in &response.attributes {
        println!("  {attribute:?}");
    }
    for protected in &response.protected {
        println!("  {protected:?}");
    }
}

async fn login(options: &Options, user: &str) -> Result<bool, Failure> {
    let client = client(options)?;
    let password = from_env("IRONRADIUS_PASSWORD").or_else(|_| ask("Password (shown as you type):"))?;
    let credential = match options.method.as_deref().unwrap_or("pap") {
        "pap" => Credential::Password(password),
        "chap" => Credential::Chap(password),
        "mschapv2" => Credential::MsChap2(password),
        other => return Err(format!("unknown method {other}").into()),
    };
    let mut outcome = client.authenticate(user, &credential, &options.attributes).await?;
    loop {
        match outcome {
            Outcome::Accepted(response) => {
                print(&response);
                return Ok(true);
            }
            Outcome::Rejected(response) => {
                print(&response);
                if let Some(error) = response.mschap_error() {
                    println!("  MS-CHAP-Error={error}");
                }
                return Ok(false);
            }
            Outcome::Challenged(challenge) => {
                let question = challenge.response().reply_message();
                let answer = ask(question.as_deref().unwrap_or("Code:"))?;
                outcome = client.answer(&challenge, &Credential::Password(answer)).await?;
            }
        }
    }
}

async fn listen<H: Handler>(options: &Options, handler: H) -> Result<bool, Failure> {
    if options.clients.is_empty() {
        return Err("--client is missing".into());
    }
    let secret = from_env("IRONRADIUS_CLIENT_SECRET").or_else(|error| {
        if options.listen.is_empty() {
            Ok("not used over TLS".into())
        } else {
            Err(error)
        }
    })?;
    if secret.is_empty() {
        return Err("IRONRADIUS_CLIENT_SECRET is empty".into());
    }
    let peers = options
        .clients
        .iter()
        .map(|network| PeerConfig::new(format!("{network:?}"), *network, secret.clone()))
        .collect();
    let listener = Listener::new(peers, handler);
    let mut tasks = tokio::task::JoinSet::new();
    for address in &options.listen {
        let socket = UdpSocket::bind(address).await?;
        eprintln!("RADIUS on {}", socket.local_addr()?);
        tasks.spawn(Arc::clone(&listener).serve_udp(socket, Service::Both));
    }
    for address in &options.listen_tls {
        let (Some(cert), Some(key)) = (&options.cert, &options.key) else {
            return Err("--listen-tls needs --cert and --key".into());
        };
        let client_ca = options.client_ca.as_ref().map(std::fs::read).transpose()?;
        let config = server_tls_config(&[std::fs::read(cert)?], &std::fs::read(key)?, client_ca.as_deref())?;
        let socket = TcpListener::bind(address).await?;
        eprintln!("RADIUS over TLS on {}", socket.local_addr()?);
        tasks.spawn(Arc::clone(&listener).serve_tls(socket, config, Service::Both));
    }
    match tasks.join_next().await {
        Some(ended) => ended??,
        None => return Err("--listen or --listen-tls is missing".into()),
    }
    Ok(true)
}

async fn run(options: &Options) -> Result<bool, Failure> {
    let words: Vec<_> = options.words.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["login", user] => login(options, user).await,
        ["account", status, session] => {
            let status = match *status {
                "start" => AccountingStatus::Start,
                "stop" => AccountingStatus::Stop,
                "update" => AccountingStatus::InterimUpdate,
                other => return Err(format!("unknown status {other}").into()),
            };
            client(options)?.account(status, session, &options.attributes).await?;
            println!("Accounting-Response");
            Ok(true)
        }
        ["status"] => {
            let client = client(options)?;
            for (index, server) in options.servers.iter().enumerate() {
                println!("{server}: {}", client.status(index).await?.code);
            }
            Ok(true)
        }
        ["proxy"] => {
            let policy = Policy {
                users: Some(options.allowed_users.clone()).filter(|users| !users.is_empty()),
                ..Policy::default()
            };
            listen(options, Proxy::new(client(options)?, policy)).await
        }
        ["serve"] => {
            let mut user = User::new(from_env("IRONRADIUS_PASSWORD")?);
            if let Some(code) = &options.code {
                user = user.with_question("Code:", code.as_str());
            }
            let users = options.users.iter().map(|name| (name.clone(), user.clone()));
            listen(options, TestServer::new(users)).await
        }
        _ => Err("unknown command: see ironradius --help".into()),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|arg| arg == "--help" || arg == "-h") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let result = match parse(args.into_iter()) {
        Ok(options) => run(&options).await,
        Err(error) => Err(error),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        // The server refused.
        Ok(false) => ExitCode::from(2),
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
