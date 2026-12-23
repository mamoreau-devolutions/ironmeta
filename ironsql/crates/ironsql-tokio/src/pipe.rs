//! Named pipes of SQL Server, on Windows.
//!
//! A server has one for the clients of its own computer whether or not its Named Pipes protocol, which is about the
//! network, is on. It is the only way to reach a new SQL Server Express, whose TCP/IP is off, other than shared
//! memory, whose protocol is not public.

use std::io;

use ironsql_connector::Config;

use crate::transport::BoxedStream;

/// Opens the pipe `config` leads to: the one it names, or that of its instance.
///
/// It waits for as long as every instance of the pipe is busy, which is normal under load: the caller limits the
/// time.
#[cfg(windows)]
pub(crate) async fn connect(config: &Config) -> io::Result<BoxedStream> {
    use tokio::net::windows::named_pipe::ClientOptions;

    const ERROR_PIPE_BUSY: i32 = 231;
    const RETRY_DELAY: core::time::Duration = core::time::Duration::from_millis(20);

    let host = if is_local(&config.host) { "." } else { &config.host };
    let path = format!(r"\\{host}\pipe\{}", config.effective_pipe_name());
    loop {
        // Tokio opens it with the impersonation level Identification: whoever owns the pipe may know who the user
        // is, and no more. The login happens inside TDS.
        // Windows logs in to the computer of a remote pipe as the user of the thread.
        let open = || ClientOptions::new().open(&path);
        let opened = match config.windows_user() {
            Some(user) => user.run(open).map_err(io::Error::other)?,
            None => open(),
        };
        match opened {
            Ok(pipe) => return Ok(BoxedStream::new(pipe)),
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY) => tokio::time::sleep(RETRY_DELAY).await,
            Err(error) => return Err(io::Error::new(error.kind(), format!("named pipe {path}: {error}"))),
        }
    }
}

#[cfg(not(windows))]
pub(crate) async fn connect(_config: &Config) -> io::Result<BoxedStream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "named pipes of SQL Server need Windows",
    ))
}

/// Whether `host` names this computer.
pub(crate) fn is_local(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || std::env::var("COMPUTERNAME").is_ok_and(|name| host.eq_ignore_ascii_case(&name))
}

#[cfg(all(test, windows))]
mod tests {
    use core::time::Duration;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::windows::named_pipe::ServerOptions;

    use super::*;

    fn config(server: &str) -> Config {
        let mut config = Config::new();
        config.set_server(server).expect("a valid server");
        config
    }

    fn unique(name: &str) -> String {
        format!("IRONSQL{}{name}", std::process::id())
    }

    #[tokio::test]
    async fn waits_for_its_turn_when_every_instance_is_busy() {
        let instance = unique("BUSY");
        let path = format!(r"\\.\pipe\MSSQL${instance}\sql\query");
        let config = config(&format!(r"lpc:.\{instance}"));

        let mut server = ServerOptions::new().max_instances(1).create(&path).unwrap();
        let first = connect(&config).await.unwrap();
        server.connect().await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), connect(&config))
                .await
                .is_err()
        );

        let (second, ()) = tokio::join!(connect(&config), async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(first);
            server.disconnect().unwrap();
            server.connect().await.unwrap();
        });
        second.unwrap().write_all(b"x").await.unwrap();
        assert_eq!(server.read_u8().await.unwrap(), b'x');
    }

    #[tokio::test]
    async fn a_missing_pipe_fails_at_once() {
        let config = config(&format!(r"np:\\.\pipe\{}", unique("NONE")));
        let error = connect(&config).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }
}
