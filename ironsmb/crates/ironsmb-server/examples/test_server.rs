//! The test server as a program, for the tests of the C# implementation (`dotnet/ironsmb`).
//!
//! It listens on a free port of the loopback interface, prints `listening on <address>`, and takes commands on its
//! standard input, one per line, until that ends: `expire` (the sessions) and `close` (the connections). It prints
//! `done` after each.

use std::io::Write as _;
use std::sync::Arc;
use std::time::Duration;

use ironsmb_server::{Cipher, Dialect, EchoPipe, KerberosService, Server, ServerConfig, Share, SigningAlgorithm, User};
use tokio::io::{AsyncBufReadExt as _, BufReader};

const USAGE: &str = "options:
  --user [DOMAIN\\]NAME:PASSWORD
  --kerberos SERVICE,REALM,ACCOUNT,PASSWORD   takes tickets for this service principal name too
  --share NAME=PATH[,encrypt][,read-only][,compress][,continuous][,dfs-root]
  --link SHARE:PATH=TARGET[;TARGET...]
  --dialects MIN-MAX           hexadecimal, 0202-0311
  --cipher ID, --signing ID    may be repeated, most preferred first
  --max-credits COUNT
  --session-lifetime MILLISECONDS
  --break-timeout MILLISECONDS
  --quic CERTIFICATE,KEY       DER files; also listens on QUIC, and prints `QUIC on <address>` (`quic` feature)
  --allow-anonymous, --unknown-users-are-guests
  --require-signing, --encrypt-sessions, --no-large-mtu, --no-leasing, --no-multichannel, --no-compression";

type Error = Box<dyn core::error::Error>;

struct Options {
    config: ServerConfig,
    /// The files of the certificate and its key, to listen on QUIC.
    quic: Option<(String, String)>,
}

fn split<'a>(text: &'a str, separator: &str) -> Result<(&'a str, &'a str), Error> {
    Ok(text
        .split_once(separator)
        .ok_or_else(|| format!("`{text}` has no `{separator}`"))?)
}

fn dialect(text: &str) -> Result<Dialect, Error> {
    Ok(Dialect(u16::from_str_radix(text, 16)?))
}

fn parse_share(text: &str) -> Result<Share, Error> {
    let (name, rest) = split(text, "=")?;
    let mut parts = rest.split(',');
    let mut share = Share::new(name, parts.next().unwrap_or_default());
    for option in parts {
        share = match option {
            "encrypt" => share.encrypted(),
            "read-only" => share.read_only(),
            "compress" => share.compressed(),
            "continuous" => share.continuously_available(),
            "dfs-root" => share.dfs_root(),
            _ => return Err(format!("unknown share option `{option}`").into()),
        };
    }
    Ok(share)
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Options, Error> {
    let mut quic = None;
    let mut config = ServerConfig::default().with_pipe("echo", Arc::new(|| Box::new(EchoPipe::default())));
    // However slow the machine of the tests is.
    config.login_timeout = Duration::from_secs(3600);
    let (mut ciphers, mut signing) = (Vec::new(), Vec::new());
    while let Some(option) = args.next() {
        match option.as_str() {
            "--allow-anonymous" => config.allow_anonymous = true,
            "--unknown-users-are-guests" => config.unknown_users_are_guests = true,
            "--require-signing" => config.require_signing = true,
            "--encrypt-sessions" => config.encrypt_sessions = true,
            "--no-large-mtu" => config.large_mtu = false,
            "--no-leasing" => config.leasing = false,
            "--no-multichannel" => config.multichannel = false,
            "--no-compression" => config.compression = None,
            _ => {
                let value = args.next().ok_or(USAGE)?;
                match option.as_str() {
                    "--user" => {
                        let (name, password) = split(&value, ":")?;
                        config.users.push(match name.split_once('\\') {
                            Some((domain, user)) => User::new(user, password).with_domain(domain),
                            None => User::new(name, password),
                        });
                    }
                    "--kerberos" => {
                        let &[service, realm, account, password] = value.split(',').collect::<Vec<_>>().as_slice()
                        else {
                            return Err("--kerberos takes four values".into());
                        };
                        let service = KerberosService::with_password(service, realm, account, password)?;
                        config = config.with_kerberos(service);
                    }
                    "--share" => config.shares.push(parse_share(&value)?),
                    "--link" => {
                        let (share, link) = split(&value, ":")?;
                        let (path, targets) = split(link, "=")?;
                        let index = config.shares.iter().position(|s| s.name == share);
                        let share = config.shares.remove(index.ok_or("a link comes after its share")?);
                        config.shares.push(share.with_dfs_link(path, targets.split(';')));
                    }
                    "--dialects" => {
                        let (min, max) = split(&value, "-")?;
                        config = config.with_dialect_range(dialect(min)?, dialect(max)?);
                    }
                    "--cipher" => ciphers.push(match value.as_str() {
                        "1" => Cipher::Aes128Ccm,
                        "2" => Cipher::Aes128Gcm,
                        "3" => Cipher::Aes256Ccm,
                        "4" => Cipher::Aes256Gcm,
                        _ => return Err("unknown cipher".into()),
                    }),
                    "--signing" => signing.push(match value.as_str() {
                        "0" => SigningAlgorithm::HmacSha256,
                        "1" => SigningAlgorithm::AesCmac,
                        "2" => SigningAlgorithm::AesGmac,
                        _ => return Err("unknown signing algorithm".into()),
                    }),
                    "--max-credits" => config.max_credits = value.parse()?,
                    "--session-lifetime" => {
                        config.session_lifetime = Some(Duration::from_millis(value.parse()?));
                    }
                    "--break-timeout" => config.oplock_break_timeout = Duration::from_millis(value.parse()?),
                    "--quic" => {
                        let (certificate, key) = split(&value, ",")?;
                        quic = Some((certificate.to_owned(), key.to_owned()));
                    }
                    _ => return Err(format!("unknown option `{option}`\n{USAGE}").into()),
                }
            }
        }
    }
    if !ciphers.is_empty() {
        config.ciphers = ciphers;
    }
    if !signing.is_empty() {
        config.signing_algorithms = signing;
    }
    Ok(Options { config, quic })
}

#[cfg(feature = "quic")]
fn listen_on_quic(server: Server, certificate: &str, key: &str) -> Result<Server, Error> {
    let (certificate, key) = (std::fs::read(certificate)?, std::fs::read(key)?);
    Ok(server.with_quic("127.0.0.1:0".parse()?, vec![certificate], key)?)
}

#[cfg(not(feature = "quic"))]
fn listen_on_quic(_: Server, _: &str, _: &str) -> Result<Server, Error> {
    Err("built without the `quic` feature".into())
}

fn say(line: &str) -> std::io::Result<()> {
    let mut output = std::io::stdout().lock();
    writeln!(output, "{line}")?;
    output.flush()
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let options = parse(std::env::args().skip(1))?;
    let mut server = Server::bind("127.0.0.1:0", options.config).await?;
    if let Some((certificate, key)) = &options.quic {
        server = listen_on_quic(server, certificate, key)?;
    }
    #[cfg(feature = "quic")]
    let quic = server.quic_addr();
    let server = server.spawn();
    say(&format!("listening on {}", server.local_addr()))?;
    #[cfg(feature = "quic")]
    if let Some(quic) = quic {
        say(&format!("QUIC on {quic}"))?;
    }
    let mut commands = BufReader::new(tokio::io::stdin()).lines();
    while let Some(command) = commands.next_line().await? {
        match command.trim() {
            "expire" => server.expire_sessions(),
            "close" => server.close_connections(),
            other => return Err(format!("unknown command `{other}`").into()),
        }
        say("done")?;
    }
    server.shutdown().await;
    Ok(())
}
