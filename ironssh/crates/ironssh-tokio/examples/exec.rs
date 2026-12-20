//! Runs one command over SSH and relays its output and exit status.
//!
//! ```sh
//! IRONSSH_SERVER=host:22 IRONSSH_USER=user IRONSSH_PASSWORD=... cargo run -p ironssh-tokio --example exec -- whoami
//! ```
//!
//! `IRONSSH_KEY` may name an OpenSSH private key file instead of (or as well as) the password. The host key is
//! not checked: this is an example.

use std::io::Write as _;
use std::process::ExitCode;

use ironssh_tokio::{Client, Config, Credentials, HostKeyPolicy, UserKey};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => code,
        Err(message) => {
            let _ = writeln!(std::io::stderr(), "error: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<ExitCode, String> {
    let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let server = var("IRONSSH_SERVER").ok_or("IRONSSH_SERVER is not set")?;
    let username = var("IRONSSH_USER").ok_or("IRONSSH_USER is not set")?;
    let command = std::env::args().skip(1).collect::<Vec<_>>().join(" ");
    if command.is_empty() {
        return Err("no command given".to_owned());
    }
    let mut private_keys = Vec::new();
    if let Some(path) = var("IRONSSH_KEY") {
        let pem = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
        private_keys.push(UserKey::from_openssh(&pem, None).map_err(|e| format!("{path}: {e}"))?);
    }
    let credentials = Credentials {
        username,
        password: var("IRONSSH_PASSWORD"),
        private_keys,
    };
    let server = if server.contains(':') {
        server
    } else {
        format!("{server}:22")
    };
    let client = Client::connect(&server, Config::new(credentials, HostKeyPolicy::AcceptAny))
        .await
        .map_err(|e| e.to_string())?;
    let output = client.exec(&command).await.map_err(|e| e.to_string())?;
    let _ = std::io::stdout().write_all(&output.stdout);
    let _ = std::io::stderr().write_all(&output.stderr);
    let _ = client.disconnect().await;
    Ok(ExitCode::from(
        output.exit_status.map_or(1, |s| u8::try_from(s).unwrap_or(1)),
    ))
}
