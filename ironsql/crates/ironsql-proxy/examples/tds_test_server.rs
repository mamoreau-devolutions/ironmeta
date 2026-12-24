//! The test server and the terminating proxy as a program, for the tests of the C# implementation (`dotnet/ironsql`).
//!
//! It serves free ports of the loopback interface, prints `server <address>` and `proxy <address>`, then ends with its
//! standard input. Both take the login of the options, as a SQL Server login or as the Windows user `EXAMPLE\USER`. The
//! proxy logs in to the server with it.
//!
//! The server answers a batch with its text, a call with the name of its procedure, `LOGIN` with the application of the
//! client, `RECOVERED` with whether the session was, and `WAIT` after a minute. `DROP CONNECTIONS` breaks them all.

use std::io::Write as _;
use std::sync::OnceLock;
use std::time::Duration;

use ironsql_proxy::{ForwardAll, TerminateConfig};
use ironsql_server::{
    AcceptorConfig, Authenticator, Handler, LoginAuthenticator, Procedure, Query, Reply, Server, ServerConfig,
    ServerHandle, ServerTlsConfig, Session,
};
use ironsql_tokio::{Config, Credentials, EncryptionMode};
use tokio::net::TcpListener;

const USAGE: &str = "options, all needed:
  --user USER            the account
  --password PASSWORD    its password
  --cert FILE            the certificate (DER)
  --key FILE             its key (DER, PKCS#8)";

type Error = Box<dyn core::error::Error>;

struct Echo {
    accounts: LoginAuthenticator,
    server: &'static OnceLock<ServerHandle>,
}

impl Handler for Echo {
    fn authenticator(&self) -> Option<Box<dyn Authenticator + Send>> {
        Some(Box::new(self.accounts.clone()))
    }

    async fn query(&self, session: &mut Session, query: Query) -> Vec<Reply> {
        match query.sql.trim() {
            "LOGIN" => vec![Reply::scalar("app", session.login().app_name.clone())],
            "RECOVERED" => vec![Reply::scalar("recovered", session.recovered().is_some())],
            "WAIT" => vec![Reply::scalar("n", 1), Reply::Delay(Duration::from_secs(60))],
            "DROP CONNECTIONS" => {
                if let Some(server) = self.server.get() {
                    server.drop_connections();
                }
                vec![Reply::Close]
            }
            sql if sql.starts_with("INSERT BULK") => vec![Reply::Done],
            _ => vec![Reply::scalar("sql", query.sql)],
        }
    }

    async fn procedure(&self, _session: &mut Session, call: Procedure) -> Vec<Reply> {
        vec![Reply::scalar("procedure", call.name)]
    }
}

/// The user, the password, and the files of the certificate and its key.
fn parse(mut args: impl Iterator<Item = String>) -> Result<[String; 4], String> {
    let (mut user, mut password, mut certificate, mut key) = (None, None, None, None);
    while let Some(option) = args.next() {
        let value = args.next().ok_or(USAGE)?;
        match option.as_str() {
            "--user" => user = Some(value),
            "--password" => password = Some(value),
            "--cert" => certificate = Some(value),
            "--key" => key = Some(value),
            // Not shown: it may be a password, or its second word.
            _ => return Err(format!("unknown option\n{USAGE}")),
        }
    }
    match (user, password, certificate, key) {
        (Some(user), Some(password), Some(certificate), Some(key)) => Ok([user, password, certificate, key]),
        _ => Err(USAGE.to_owned()),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Error> {
    let [username, password, certificate, key] = parse(std::env::args().skip(1))?;
    let (certificate, key) = (std::fs::read(certificate)?, std::fs::read(key)?);
    let tls = ServerTlsConfig::new(vec![certificate.clone()], key)?;
    let accounts = LoginAuthenticator::new("RUST")
        .with_sql_login(username.as_str(), password.as_str())
        .with_windows_user("EXAMPLE", username.as_str(), password.as_str())
        .with_channel_binding(&certificate, false);

    static SERVER: OnceLock<ServerHandle> = OnceLock::new();
    let config = ServerConfig {
        acceptor: AcceptorConfig {
            mars: true,
            ..AcceptorConfig::default()
        },
        tls: Some(tls.clone()),
        ..ServerConfig::default()
    };
    let handler = Echo {
        accounts: accounts.clone(),
        server: &SERVER,
    };
    let server = Server::bind("127.0.0.1:0", config, handler).await?.spawn()?;
    let address = server.local_addr();
    SERVER.set(server).map_err(|_| "the server runs already")?;

    let mut upstream = Config::new();
    upstream.set_server(&format!("127.0.0.1,{}", address.port()))?;
    upstream.credentials = Credentials::SqlServer { username, password };
    upstream.encryption = EncryptionMode::On;
    upstream.trust_server_certificate = true;
    let proxy = TerminateConfig::new(upstream).with_tls(tls);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    {
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "server {address}\nproxy {}", listener.local_addr()?)?;
        stdout.flush()?;
    }

    let mut input = tokio::task::spawn_blocking(|| std::io::copy(&mut std::io::stdin(), &mut std::io::sink()));
    loop {
        let (client, _) = tokio::select! {
            result = listener.accept() => result?,
            result = &mut input => {
                result??;
                return Ok(());
            }
        };
        client.set_nodelay(true)?;
        let (proxy, accounts) = (proxy.clone(), accounts.clone());
        tokio::spawn(async move {
            // How a connection ends is for the client to tell.
            drop(ironsql_proxy::terminate(client, &proxy, accounts, ForwardAll).await);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is not an option may be a password, or its second word.
    #[test]
    fn errors_do_not_repeat_arguments() {
        for args in [
            &["-psecret", "x"][..],
            &["--password=secret", "x"],
            &["--password", "my", "secret", "--user", "me"],
        ] {
            let error = parse(args.iter().map(|&arg| arg.to_owned())).unwrap_err();
            assert_eq!(error, format!("unknown option\n{USAGE}"));
        }
    }
}
