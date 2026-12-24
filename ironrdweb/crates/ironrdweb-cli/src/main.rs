//! `ironrdweb`: a small command-line client of RemoteApp and desktop feeds, and a test server.

#![expect(clippy::print_stderr, clippy::print_stdout, reason = "command-line tool")]

use std::process::ExitCode;

use ironrdweb::core::{
    Client, Feed, GatewayRewrite, Host, Options, Publisher, RdpFile, Resource, ResourceFile, ResourceKind,
    SchemaVersion, Url, feed_url, txt_name, url_from_txt,
};
use ironrdweb::tokio::{AuthPackage, Credentials, HttpConfig, SspiBackend, TokioHttp};
use ironrdweb_server::{ServerConfig, TestServer, User};

const USAGE: &str = "\
Usage: ironrdweb <command> [options]

Commands:
  list <server | URL>             the resources of a feed
  rdp <server | URL> <resource>   the .rdp file of a resource, by its name, alias or ID, on standard output
  find <e-mail address> [TXT]     the DNS name with the feed of an address, or the feed in the text of that record
  serve                           a test server on 127.0.0.1, with a resource of each kind

list and rdp:
  -u, --user NAME        with the password in IRONRDWEB_PASSWORD; without it, the current Windows user
  -d, --domain NAME
      --package NAME     negotiate (default), ntlm or kerberos
      --kdc URL          tcp://HOST:88, or https://HOST/KdcProxy
      --ca FILE          trust this certificate too
      --allow-http       http:// URLs: anybody on the way can read and change what comes
      --gateway HOST     rdp: go through this RD gateway, which takes out the signature of the file

serve:
  -u, --user NAME        the user, with the password in IRONRDWEB_PASSWORD

Environment:
  IRONRDWEB_PASSWORD     the password
  RUST_LOG               what to log, such as ironrdweb_tokio=debug
";

type Failure = Box<dyn core::error::Error + Send + Sync>;

#[derive(Default)]
struct Arguments {
    words: Vec<String>,
    user: Option<String>,
    domain: Option<String>,
    package: AuthPackage,
    kdc: Option<String>,
    ca: Option<String>,
    gateway: Option<String>,
    allow_http: bool,
}

fn parse(mut arguments: impl Iterator<Item = String>) -> Result<Arguments, Failure> {
    let mut parsed = Arguments::default();
    while let Some(argument) = arguments.next() {
        let mut value = || arguments.next().ok_or_else(|| format!("{argument} needs a value"));
        match argument.as_str() {
            "-u" | "--user" => parsed.user = Some(value()?),
            "-d" | "--domain" => parsed.domain = Some(value()?),
            "--package" => {
                parsed.package = match value()?.as_str() {
                    "negotiate" => AuthPackage::Negotiate,
                    "ntlm" => AuthPackage::Ntlm,
                    "kerberos" => AuthPackage::Kerberos,
                    other => return Err(format!("unknown package {other}").into()),
                }
            }
            "--kdc" => parsed.kdc = Some(value()?),
            "--ca" => parsed.ca = Some(value()?),
            "--gateway" => parsed.gateway = Some(value()?),
            "--allow-http" => parsed.allow_http = true,
            option if option.starts_with('-') => return Err(format!("unknown option {option}").into()),
            _ => parsed.words.push(argument),
        }
    }
    Ok(parsed)
}

fn password() -> Result<String, Failure> {
    std::env::var("IRONRDWEB_PASSWORD").map_err(|_| "set IRONRDWEB_PASSWORD".into())
}

fn client(server: &str, arguments: &Arguments) -> Result<Client<TokioHttp>, Failure> {
    let url = if server.contains("://") {
        Url::parse(server)?
    } else {
        feed_url(server)?
    };
    let mut credentials = match &arguments.user {
        Some(user) => Credentials::new(user, password()?),
        None if cfg!(windows) => {
            let mut credentials = Credentials::new("", "");
            credentials.backend = SspiBackend::System;
            credentials
        }
        None => return Err("who logs in? See --user".into()),
    };
    credentials.domain.clone_from(&arguments.domain);
    credentials.kdc_url.clone_from(&arguments.kdc);
    credentials.package = arguments.package;
    let mut config = HttpConfig::new(credentials);
    config.tls.ca_certificate = arguments.ca.as_ref().map(std::fs::read).transpose()?;
    let options = Options {
        allow_http: arguments.allow_http,
        ..Options::default()
    };
    Ok(Client::new(TokioHttp::new(config)?, url, options)?)
}

async fn list(client: &Client<TokioHttp>) -> Result<(), Failure> {
    let workspace = client.feed().await?;
    for publisher in &workspace.feed.publishers {
        println!("{} ({})", printable(&publisher.name), printable(&publisher.id));
        for resource in &publisher.resources {
            let kind = match &resource.kind {
                ResourceKind::RemoteApp => "app",
                ResourceKind::Desktop => "desktop",
                _ => "other",
            };
            let folders = resource.folders.join(", ");
            println!(
                "  {kind:8} {}  [{}]  {}",
                printable(resource.name()),
                printable(&resource.id),
                printable(&folders)
            );
        }
    }
    Ok(())
}

/// The names come from the server, and a terminal obeys control characters.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '\u{FFFD}' } else { c })
        .collect()
}

async fn rdp(client: &Client<TokioHttp>, name: &str, gateway: Option<&str>) -> Result<(), Failure> {
    let workspace = client.feed().await?;
    let is_it = |r: &&Resource| r.id == name || [r.name(), &r.alias].iter().any(|n| n.eq_ignore_ascii_case(name));
    let resource = workspace.feed.resources().find(is_it).ok_or("no such resource")?;
    let link = resource.rdp_file().ok_or("the resource has no .rdp file")?;
    let mut file = client.rdp_file(&workspace, link).await?;
    if let Some(host) = gateway {
        GatewayRewrite::new(host).apply(&mut file)?;
    }
    eprintln!(
        "{}",
        if file.is_signed() {
            "signed (not checked)"
        } else {
            "not signed"
        }
    );
    use std::io::Write as _;
    std::io::stdout().write_all(&file.to_bytes())?;
    Ok(())
}

async fn serve(user: &str) -> Result<(), Failure> {
    let resource = |id: &str, title: &str, kind: ResourceKind| Resource {
        id: id.to_owned(),
        title: title.to_owned(),
        kind,
        hosts: vec![Host {
            terminal_server: "farm".to_owned(),
            file: Some(ResourceFile::rdp(format!("/RDWeb/Pages/rdp/{id}.rdp"))),
        }],
        ..Resource::default()
    };
    let publisher = Publisher {
        id: "rds.example.com".to_owned(),
        name: "Test".to_owned(),
        resources: vec![
            resource("notepad", "Notepad", ResourceKind::RemoteApp),
            resource("desktop", "Desktop", ResourceKind::Desktop),
        ],
        ..Publisher::default()
    };
    let users = vec![User::new(user, "", &password()?)];
    let mut config = ServerConfig::new(Feed::new(SchemaVersion::V2_0, vec![publisher]), users);
    for id in ["notepad", "desktop"] {
        let mut file = RdpFile::new();
        file.set("full address", "rds.example.com")?;
        if id == "notepad" {
            file.set("remoteapplicationmode", 1)?;
            file.set("remoteapplicationprogram", "||notepad")?;
        }
        config = config.with_rdp_file(&format!("/RDWeb/Pages/rdp/{id}.rdp"), &file);
    }
    let server = TestServer::http(config).await?;
    println!("{}", server.feed_url());
    tokio::signal::ctrl_c().await?;
    Ok(())
}

async fn run() -> Result<(), Failure> {
    let arguments = parse(std::env::args().skip(1))?;
    let words: Vec<&str> = arguments.words.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["list", server] => list(&client(server, &arguments)?).await,
        ["rdp", server, name] => rdp(&client(server, &arguments)?, name, arguments.gateway.as_deref()).await,
        ["find", address] => {
            println!("{}", txt_name(address)?);
            Ok(())
        }
        ["find", _, record] => {
            println!("{}", url_from_txt(record)?);
            Ok(())
        }
        ["serve"] => serve(arguments.user.as_deref().unwrap_or("user")).await,
        _ => {
            eprint!("{USAGE}");
            Err("no such command".into())
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    if std::env::args().skip(1).any(|a| a == "--help" || a == "-h") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
