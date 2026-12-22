//! The test server as a program, for the tests of the C# implementation (`dotnet/ironldap`).
//!
//! It serves a small domain on free ports of the loopback interface, prints `listening on <address>`, then
//! `listening for TLS on <address>` when it has a certificate, and ends with its standard input.

use std::io::Write as _;

use ironldap_server::{Directory, Server, ServerConfig};
use tokio::net::TcpListener;

const USAGE: &str = "options:
  --base DN              the naming context (DC=example,DC=com by default)
  --password PASSWORD    that of the administrator, the account `admin`
  --cert FILE --key FILE the certificate and its key (DER, PKCS#8), for StartTLS and LDAPS";

type Error = Box<dyn core::error::Error>;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let (mut base, mut password) = (String::from("DC=example,DC=com"), None);
    let (mut certificate, mut key) = (None, None);
    let mut args = std::env::args().skip(1);
    while let Some(option) = args.next() {
        let value = args.next().ok_or(USAGE)?;
        match option.as_str() {
            "--base" => base = value,
            "--password" => password = Some(value),
            "--cert" => certificate = Some(std::fs::read(value)?),
            "--key" => key = Some(std::fs::read(value)?),
            _ => return Err(format!("unknown option `{option}`\n{USAGE}").into()),
        }
    }

    let directory = Directory::new()
        .with_naming_context(base.as_str(), [("objectClass", vec!["domain"])])
        .with_entry(
            format!("CN=Admin,{base}"),
            [
                ("objectClass", vec!["user"]),
                ("sAMAccountName", vec!["admin"]),
                ("userPassword", vec![password.as_deref().ok_or(USAGE)?]),
            ],
        );
    let config = ServerConfig {
        max_value_range: 2,
        ..ServerConfig::default()
    };
    let mut server = Server::new(directory, config);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut output = format!("listening on {}\n", listener.local_addr()?);
    let mut tls_listener = None;
    if let (Some(certificate), Some(key)) = (certificate, key) {
        server = server.with_tls(vec![certificate], key, None)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        output.push_str(&format!("listening for TLS on {}\n", listener.local_addr()?));
        tls_listener = Some(listener);
    }
    {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(output.as_bytes())?;
        stdout.flush()?;
    }

    let ldaps = async {
        match tls_listener {
            Some(listener) => server.listen_ldaps(listener).await,
            None => core::future::pending().await,
        }
    };
    let input = tokio::task::spawn_blocking(|| std::io::copy(&mut std::io::stdin(), &mut std::io::sink()));
    tokio::select! {
        result = server.listen(listener) => result?,
        result = ldaps => result?,
        result = input => { result??; }
    }
    Ok(())
}
