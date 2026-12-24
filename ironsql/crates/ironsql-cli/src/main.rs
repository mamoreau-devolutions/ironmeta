//! Command-line SQL Server client.

#![expect(clippy::print_stdout, clippy::print_stderr, reason = "command-line tool")]

use std::process::ExitCode;

use ironsql::tokio::{Client, QueryItem, SqlValue};
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, BufReader};

const USAGE: &str = "usage: ironsql <connection string> [-q <query>]

The connection string can also be given with the IRONSQL_CONNECTION environment variable.
Without -q, batches are read from standard input and run on each line containing only GO.";

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The command line.
#[derive(PartialEq, Eq)]
struct Arguments {
    connection: Option<String>,
    query: Option<String>,
}

/// Without the connection string: it holds a password.
impl core::fmt::Debug for Arguments {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Arguments")
            .field("connection", &self.connection.as_ref().map(|_| "***"))
            .field("query", &self.query)
            .finish()
    }
}

impl Arguments {
    /// `None` when help is asked for. Errors do not repeat the arguments: a connection string holds a password.
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Option<Self>, String> {
        let mut args = args.into_iter();
        let mut parsed = Self {
            connection: None,
            query: None,
        };
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-q" | "--query" => parsed.query = Some(args.next().ok_or(USAGE)?),
                "-h" | "--help" => return Ok(None),
                option if option.starts_with('-') => return Err(format!("unknown option\n{USAGE}")),
                _ if parsed.connection.is_some() => {
                    return Err(format!("more than one connection string (quote it?)\n{USAGE}"));
                }
                _ => parsed.connection = Some(arg),
            }
        }
        Ok(Some(parsed))
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let Arguments { connection, query } = match Arguments::parse(std::env::args().skip(1))? {
        Some(arguments) => arguments,
        None => {
            println!("{USAGE}");
            return Ok(());
        }
    };
    let connection = connection.or_else(|| std::env::var("IRONSQL_CONNECTION").ok());
    let connection = connection.ok_or(USAGE)?;
    let mut client = Client::connect_str(&connection).await?;
    let info = client.connection_info();
    eprintln!(
        "connected to {} {} (TDS {}, encryption: {:?}, packet size: {})",
        info.login_ack.prog_name.trim(),
        info.login_ack.version_string(),
        info.tds_version(),
        info.encryption,
        info.packet_size,
    );

    if let Some(query) = query {
        return run_batch(&mut client, &query).await;
    }

    run_script(&mut client, BufReader::new(tokio::io::stdin())).await?;

    client.close().await?;
    Ok(())
}

/// Runs the batches of `input`, each up to a line with `GO`. A batch the server refuses does not stop the script, unless
/// it is the last one without a `GO`; a connection that no longer works does.
async fn run_script(client: &mut Client, input: impl AsyncBufRead + Unpin) -> Result<(), Box<dyn std::error::Error>> {
    let mut lines = input.lines();
    let mut batch = String::new();
    while let Some(line) = lines.next_line().await? {
        if line.trim().eq_ignore_ascii_case("go") {
            if let Err(error) = run_batch(client, &batch).await {
                if client.is_broken() {
                    return Err(error);
                }
                eprintln!("error: {error}");
            }
            batch.clear();
        } else {
            batch.push_str(&line);
            batch.push('\n');
        }
    }
    if !batch.trim().is_empty() {
        run_batch(client, &batch).await?;
    }
    Ok(())
}

async fn run_batch(client: &mut Client, sql: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut stream = client.simple_query(sql).await?;
    while let Some(item) = stream.try_next().await? {
        match item {
            QueryItem::Metadata(columns) => {
                let names: Vec<&str> = columns.iter().map(|c| c.name.as_str()).collect();
                println!("{}", names.join("\t"));
                println!(
                    "{}",
                    names
                        .iter()
                        .map(|n| "-".repeat(n.len().max(4)))
                        .collect::<Vec<_>>()
                        .join("\t")
                );
            }
            QueryItem::Row(row) => {
                let values: Vec<String> = row
                    .values()
                    .iter()
                    .map(|v| match v {
                        SqlValue::Null => String::from("NULL"),
                        other => other.to_string(),
                    })
                    .collect();
                println!("{}", values.join("\t"));
            }
            QueryItem::Done(done) => {
                if let Some(rows) = done.rows
                    && !done.in_procedure
                {
                    println!("({rows} row(s) affected)\n");
                }
            }
            QueryItem::Message(message) => eprintln!("{}", message.message),
            QueryItem::ReturnStatus(status) => println!("return status: {status}"),
            QueryItem::ReturnValue(value) => println!("{} = {}", value.name, value.value),
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ironsql::core::{WriteBuf, encode_vec};
    use ironsql::pdu::TdsVersion;
    use ironsql::pdu::prelogin::{Encryption, PreLogin};
    use ironsql::pdu::token::{Done, LoginAck};
    use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    fn parse(args: &[&str]) -> Result<Option<Arguments>, String> {
        Arguments::parse(args.iter().map(|&arg| arg.to_owned()))
    }

    #[test]
    fn arguments() {
        let parsed = parse(&["Server=db", "-q", "SELECT 1"]).unwrap().unwrap();
        assert_eq!(parsed.connection.as_deref(), Some("Server=db"));
        assert_eq!(parsed.query.as_deref(), Some("SELECT 1"));
        // A statement may start with a dash (a comment).
        let parsed = parse(&["--query", "-- nothing"]).unwrap().unwrap();
        assert_eq!(parsed.query.as_deref(), Some("-- nothing"));
        assert_eq!(parse(&["--help"]).unwrap(), None);
        for refused in [
            &["--querry", "SELECT 1"][..],
            &["--trust"],
            &["-Q", "SELECT 1", "Server=db"],
            &["Server=db", "Password=hunter2"],
            &["-q"],
        ] {
            let error = parse(refused).unwrap_err();
            assert!(error.contains("usage:") && !error.contains("hunter2"), "{error}");
        }
    }

    /// Reads a message of one packet.
    async fn read_message(stream: &mut (impl AsyncRead + Unpin)) {
        let mut header = [0u8; 8];
        stream.read_exact(&mut header).await.unwrap();
        let mut payload = vec![0; usize::from(u16::from_be_bytes([header[2], header[3]])) - 8];
        stream.read_exact(&mut payload).await.unwrap();
    }

    fn response(payload: &[u8]) -> Vec<u8> {
        let length = u16::try_from(payload.len() + 8).unwrap().to_be_bytes();
        [&[4, 1, length[0], length[1], 0, 0, 1, 0], payload].concat()
    }

    #[tokio::test]
    async fn a_lost_connection_ends_the_script_with_an_error() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            read_message(&mut server).await;
            let prelogin = encode_vec(&PreLogin {
                encryption: Encryption::NotSupported,
                ..PreLogin::default()
            })
            .unwrap();
            server.write_all(&response(&prelogin)).await.unwrap();
            read_message(&mut server).await;
            let mut login = WriteBuf::new();
            LoginAck {
                interface: 1,
                tds_version: TdsVersion::V7_4,
                prog_name: String::from("test"),
                major: 16,
                minor: 0,
                build: 0,
            }
            .encode(&mut login)
            .unwrap();
            Done::default().encode(&mut login);
            server.write_all(&response(login.as_slice())).await.unwrap();
            // The first batch, never answered.
            read_message(&mut server).await;
        });
        let config = ironsql::Config::from_connection_string("Server=db;Encrypt=NotSupported").unwrap();
        let mut client = Client::connect_over(client, config).await.unwrap();
        let result = run_script(&mut client, &b"SELECT 1\nGO\nSELECT 2\nGO\n"[..]).await;
        assert!(result.is_err());
        server.await.unwrap();
    }

    #[test]
    fn debug_hides_the_connection_string() {
        let arguments = Arguments::parse(["Server=db;Password=secret".to_owned()])
            .unwrap()
            .unwrap();
        let text = format!("{arguments:?}");
        assert!(text.contains("connection") && !text.contains("secret"), "{text}");
    }
}
