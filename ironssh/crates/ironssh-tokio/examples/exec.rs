//! Runs one command over SSH and relays its output and exit status.
//!
//! ```sh
//! IRONSSH_SERVER=host:22 IRONSSH_USER=user IRONSSH_PASSWORD=... cargo run -p ironssh-tokio --example exec -- whoami
//! ```
//!
//! `IRONSSH_KEY` may name an OpenSSH private key file instead of (or as well as) the password, and
//! `IRONSSH_AGENT=1` adds the keys of the SSH agent (`SSH_AUTH_SOCK`, or the Windows OpenSSH agent). The host
//! key is not checked: this is an example.
//!
//! With `IRONSSH_CONFIG` naming an OpenSSH client configuration file (such as `~/.ssh/config`),
//! `IRONSSH_SERVER` may be a `Host` alias: its `HostName`, `Port`, `User` (when `IRONSSH_USER` is unset),
//! `IdentityFile`s (unencrypted ones that exist), algorithm lists, `PreferredAuthentications`,
//! `ServerAliveInterval` and `RekeyLimit` apply.

use std::io::Write as _;
use std::process::ExitCode;

use ironssh_tokio::{Agent, Client, Config, Credentials, HostConfig, HostKeyPolicy, SshConfig, UserKey};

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
    let host_config = match var("IRONSSH_CONFIG") {
        Some(path) => {
            let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
            let (ssh_config, warnings) = SshConfig::parse(&text);
            for warning in warnings {
                let _ = writeln!(std::io::stderr(), "{path}:{}: {}", warning.line, warning.message);
            }
            Some(ssh_config.resolve(&server))
        }
        None => None,
    };
    let username = var("IRONSSH_USER")
        .or_else(|| host_config.as_ref().and_then(|h| h.user.clone()))
        .ok_or("IRONSSH_USER is not set")?;
    let command = std::env::args().skip(1).collect::<Vec<_>>().join(" ");
    if command.is_empty() {
        return Err("no command given".to_owned());
    }
    let mut private_keys = Vec::new();
    if let Some(path) = var("IRONSSH_KEY") {
        let pem = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
        private_keys.push(UserKey::from_openssh(&pem, None).map_err(|e| format!("{path}: {e}"))?);
    }
    for path in host_config.iter().flat_map(|h| &h.identity_files) {
        // Missing and passphrase-protected files are skipped, as ssh does for the default ones.
        let path = expand_home(path);
        if let Some(key) = std::fs::read_to_string(&path)
            .ok()
            .and_then(|pem| UserKey::from_openssh(&pem, None).ok())
        {
            private_keys.push(key);
        }
    }
    let credentials = Credentials {
        username,
        password: var("IRONSSH_PASSWORD"),
        private_keys,
        external_keys: Vec::new(),
    };
    let server = match &host_config {
        Some(HostConfig { host_name, port, .. }) => format!("{host_name}:{}", port.unwrap_or(22)),
        None if server.contains(':') => server,
        None => format!("{server}:22"),
    };
    let mut config = Config::new(credentials, HostKeyPolicy::AcceptAny);
    if let Some(host_config) = &host_config {
        host_config.apply(&mut config)?;
    }
    let client = if var("IRONSSH_AGENT").is_some() {
        let agent = Agent::connect_default().await.map_err(|e| e.to_string())?;
        Client::connect_with_agent(&server, config, agent).await
    } else {
        Client::connect(&server, config).await
    }
    .map_err(|e| e.to_string())?;
    let output = client.exec(&command).await.map_err(|e| e.to_string())?;
    let _ = std::io::stdout().write_all(&output.stdout);
    let _ = std::io::stderr().write_all(&output.stderr);
    let _ = client.disconnect().await;
    Ok(ExitCode::from(
        output.exit_status.map_or(1, |s| u8::try_from(s).unwrap_or(1)),
    ))
}

/// Replaces a leading `~` with the home directory (`HOME`, or `USERPROFILE` on Windows).
fn expand_home(path: &str) -> String {
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE"));
    match (path.strip_prefix('~'), home) {
        (Some(rest), Ok(home)) if rest.is_empty() || rest.starts_with(['/', '\\']) => format!("{home}{rest}"),
        _ => path.to_owned(),
    }
}
