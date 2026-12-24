//! `ironsmb`: a small SMB2/SMB3 command-line client.

#![expect(clippy::print_stdout, clippy::print_stderr, reason = "command-line tool")]

use std::process::ExitCode;

use ironsmb::connector::{SspiBackend, SspiPackage};
use ironsmb::pdu::fscc::FileAction;
use ironsmb::pdu::{CompletionFilter, Dialect};
use ironsmb::tokio::{Client, ClientConfig, Credentials, DfsResolver, EncryptionMode, KdcProxyOptions, Tree, UncPath};
use tokio::io::AsyncWriteExt as _;

const USAGE: &str = "\
Usage: ironsmb <command> <\\\\server\\share[\\path]> [local-path] [options]

Commands:
  info                 negotiate, authenticate and connect; print what was negotiated
  shares               list the shares of the server (\\\\server is enough)
  resolve              follow the DFS links of a path and print where it lives
  ls                   list a directory
  stat                 show the metadata of a file or directory
  cat                  print a file to stdout
  get <local>          download a file
  put <local>          upload a file
  mkdir                create a directory (and its parents)
  rm                   delete a file
  rmdir                delete an empty directory
  mv <new-path>        rename within the share (new path relative to the share)
  watch                print changes in a directory and its subdirectories until interrupted

Options:
  -u, --user <user>         user name (DOMAIN\\user or user@REALM); empty = current user (Windows)
  -p, --password <pass>     password (default: $IRONSMB_PASSWORD)
      --anonymous           log in as nobody, instead of --user
      --package <name>      negotiate (default), ntlm or kerberos
      --spn <name>          service principal name (default: cifs/<server>)
      --sspi <library>      auto (default), sspi-rs or system
      --kdc <url>           KDC URL, such as tcp://dc.example.com:88 or a KDC proxy
                            https://gateway.example.com/KdcProxy
      --kdc-ca <file>       extra trusted CA certificate (PEM or DER) for a KDC proxy
      --kdc-ca-only         trust only --kdc-ca for the KDC proxy, not the system's roots
      --host <host>         connect to this host or address instead of the server's name
      --min <dialect>       lowest dialect to offer (2.0.2)
      --max <dialect>       highest dialect to offer (3.1.1)
      --encrypt <mode>      auto (default), required or disabled
      --sign                require signing
      --compress            compress reads and writes on every share (SMB 3.1.1)
      --no-compression      do not negotiate compression
  -v, --verbose             log protocol details (RUST_LOG also works)
";

struct Args {
    command: String,
    target: String,
    extra: Option<String>,
    host: Option<String>,
    credentials: Credentials,
    config: ClientConfig,
    kdc_proxy: KdcProxyOptions,
    verbose: bool,
}

const COMMANDS: &[&str] = &[
    "resolve", "shares", "info", "watch", "ls", "dir", "stat", "cat", "get", "put", "mkdir", "rm", "del", "rmdir",
    "mv", "rename",
];

/// Reads the command line, without the name of the program.
fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut positional = Vec::new();
    let mut credentials = Credentials::default();
    let mut config = ClientConfig::default();
    let mut min = Dialect::SMB_2_0_2;
    let mut max = Dialect::SMB_3_1_1;
    let mut password = None;
    let mut anonymous = false;
    let mut host = None;
    let mut verbose = false;
    let mut kdc_proxy = KdcProxyOptions::default();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or_else(|| format!("{name} needs a value"));
        match arg.as_str() {
            "-u" | "--user" => credentials.username = value(&arg)?,
            "-p" | "--password" => password = Some(value(&arg)?),
            "--anonymous" => anonymous = true,
            "--package" => credentials.package = value(&arg)?.parse::<SspiPackage>().map_err(|e| e.to_string())?,
            "--spn" => credentials.spn = Some(value(&arg)?),
            "--host" => host = Some(value(&arg)?),
            "--sspi" => credentials.backend = value(&arg)?.parse::<SspiBackend>().map_err(|e| e.to_string())?,
            "--kdc" => credentials.kdc_url = Some(value(&arg)?),
            "--kdc-ca" => {
                let file = value(&arg)?;
                let ca = std::fs::read(&file).map_err(|e| format!("cannot read {file}: {e}"))?;
                kdc_proxy = kdc_proxy.with_ca_certificate(ca);
            }
            "--kdc-ca-only" => kdc_proxy = kdc_proxy.with_exclude_system_roots(true),
            "--min" => min = value(&arg)?.parse()?,
            "--max" => max = value(&arg)?.parse()?,
            "--encrypt" => config.encryption = value(&arg)?.parse::<EncryptionMode>().map_err(|e| e.to_string())?,
            "--sign" => config.require_signing = true,
            "--compress" => config.compress_data = true,
            "--no-compression" => config.compression.clear(),
            "-v" | "--verbose" => verbose = true,
            "-h" | "--help" => return Err(String::new()),
            other if other.starts_with('-') => return Err(format!("unknown option `{}`", name_of(other))),
            _ => positional.push(arg),
        }
    }
    credentials.password = password
        .or_else(|| std::env::var("IRONSMB_PASSWORD").ok())
        .unwrap_or_default();
    if anonymous {
        if !credentials.username.is_empty() {
            return Err(String::from("--anonymous takes no --user"));
        }
        credentials = Credentials::anonymous();
    }
    config = config.with_dialect_range(min, max);
    let mut positional = positional.into_iter();
    let command = positional.next().ok_or("missing command")?;
    if !COMMANDS.contains(&command.as_str()) {
        // Not named: it is the second word of the password in `-p my secret`.
        return Err(String::from("unknown command"));
    }
    let target = positional.next().ok_or("missing \\\\server\\share path")?;
    Ok(Args {
        command,
        target,
        extra: positional.next(),
        host,
        credentials,
        config,
        kdc_proxy,
        verbose,
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("error: {e}\n");
            }
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let filter = if args.verbose { "ironsmb=debug" } else { "warn" };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(filter)),
        )
        .with_writer(std::io::stderr)
        .init();

    match run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {}", printable(&e.to_string()));
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let path: UncPath = args.target.parse()?;
    if args.command == "resolve" {
        if args.host.is_some() {
            return Err("--host does not go with resolve: DFS links name other servers".into());
        }
        let port = path.port;
        let resolver = DfsResolver::new(args.credentials, args.config)
            .with_kdc_proxy(args.kdc_proxy)
            .with_address_resolver(move |host| match port {
                Some(port) => format!("{host}:{port}"),
                None => format!("{host}:445"),
            });
        let resolved = resolver.resolve(&args.target).await?;
        println!("{}", resolved.unc);
        return Ok(());
    }
    let address = match args.host {
        Some(host) => UncPath {
            server: host,
            ..path.clone()
        }
        .address(),
        None => path.address(),
    };
    let client = Client::connect(address, &path.server, args.config)
        .await?
        .with_kdc_proxy(args.kdc_proxy);
    let session = client.authenticate(&args.credentials).await?;
    if args.command == "shares" {
        let mut shares = session.list_shares().await?;
        shares.sort_by_key(|s| s.name.to_lowercase());
        for share in shares {
            let kind = match share.share_type & 0xFFFF {
                0 => "disk",
                1 => "printer",
                2 => "device",
                3 => "ipc",
                _ => "other",
            };
            println!("{:<24} {kind:<8} {}", printable(&share.name), printable(&share.remark));
        }
        return Ok(());
    }
    let tree = session.tree_connect(&path.share).await?;
    let extra = || args.extra.clone().ok_or("this command needs a second path");

    match args.command.as_str() {
        "info" => print_info(&client, &tree),
        "watch" => {
            let watcher = tree.watch(&path.path, CompletionFilter::all(), true).await?;
            eprintln!("watching {}, press Ctrl+C to stop", args.target);
            loop {
                let changes = tokio::select! {
                    changes = watcher.next() => changes?,
                    _ = tokio::signal::ctrl_c() => break,
                };
                if changes.overflow {
                    println!("(too many changes: list the directory again)");
                }
                for change in changes.changes {
                    let action = match change.action {
                        FileAction::ADDED => "added",
                        FileAction::REMOVED => "removed",
                        FileAction::MODIFIED => "modified",
                        FileAction::RENAMED_OLD_NAME => "renamed from",
                        FileAction::RENAMED_NEW_NAME => "renamed to",
                        _ => "changed",
                    };
                    println!("{action:<13} {}", printable(&change.file_name));
                }
            }
            watcher.close().await?;
        }
        "ls" | "dir" => {
            let mut entries = tree.list_directory(&path.path).await?;
            entries.sort_by_key(|e| e.file_name.to_lowercase());
            for e in entries {
                let kind = if e.is_directory() { "d" } else { "-" };
                println!("{kind} {:>14} {}", e.end_of_file, printable(&e.file_name));
            }
        }
        "stat" => {
            let m = tree.metadata(&path.path).await?;
            println!("type:        {}", if m.is_dir() { "directory" } else { "file" });
            println!("size:        {}", m.len());
            println!("allocated:   {}", m.allocation_size);
            println!("attributes:  {:?}", m.attributes);
            println!("created:     {:?}", m.created());
            println!("modified:    {:?}", m.modified());
            println!("accessed:    {:?}", m.accessed());
        }
        "cat" => {
            let data = tree.read_file(&path.path).await?;
            tokio::io::stdout().write_all(&data).await?;
        }
        "get" => {
            let data = tree.read_file(&path.path).await?;
            tokio::fs::write(extra()?, &data).await?;
            println!("{} bytes", data.len());
        }
        "put" => {
            let data = tokio::fs::read(extra()?).await?;
            tree.write_file(&path.path, &data).await?;
            println!("{} bytes", data.len());
        }
        "mkdir" => tree.create_directory_all(&path.path).await?,
        "rm" | "del" => tree.remove_file(&path.path).await?,
        "rmdir" => tree.remove_directory(&path.path).await?,
        "mv" | "rename" => tree.rename(&path.path, &extra()?, false).await?,
        _ => return Err("unknown command".into()),
    }
    Ok(())
}

fn print_info(client: &Client, tree: &Tree) {
    let info = client.connection_info();
    let session = tree.session().info();
    println!("dialect:       {}", info.dialect);
    println!("signing:       {:?}", info.signing_algorithm);
    println!("cipher:        {:?}", info.cipher);
    println!("server caps:   {:?}", info.server_capabilities);
    println!("max read:      {}", info.max_read_size);
    println!("max write:     {}", info.max_write_size);
    println!("session flags: {:?}", session.flags);
    println!("encrypted:     {}", tree.is_encrypted());
    println!("share type:    {:?}", tree.share_type());
    println!("share flags:   {:?}", tree.share_flags());
}

/// An unknown option as an error shows it: without a value that was put to it, as in `--password=secret` or `-psecret`.
fn name_of(option: &str) -> String {
    let end = if option.starts_with("--") {
        option.find('=')
    } else {
        option.char_indices().nth(2).map(|(end, _)| end)
    };
    end.map_or_else(
        || option.to_owned(),
        |end| format!("{}...", option.get(..end).unwrap_or_default()),
    )
}

/// The names and texts of the server must not steer the terminal: `?` for its control and format characters.
fn printable(text: &str) -> String {
    let steers = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{AD}'
                    | '\u{61C}'
                    | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{FEFF}'
                    | '\u{FFF9}'..='\u{FFFB}'
                    | '\u{E0000}'..='\u{E007F}'
            )
    };
    text.chars().map(|c| if steers(c) { '?' } else { c }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_of_the_server_are_printable() {
        assert_eq!(printable("a\u{1b}[2Jb\u{202e}é"), "a?[2Jb?é");
    }

    #[test]
    fn errors_do_not_show_the_value_of_an_option() {
        assert_eq!(name_of("--password=secret"), "--password...");
        assert_eq!(name_of("-psecret"), "-p...");
        assert_eq!(name_of("-p=secret"), "-p...");
        assert_eq!(name_of("-é"), "-é");
        assert_eq!(name_of("--verbos"), "--verbos");
        let words = ["-u", "me", "-p", "my", "secret", "ls", "\\\\files\\data"];
        let error = parse_args(words.map(String::from)).err();
        assert_eq!(error.as_deref(), Some("unknown command"));
        for command in COMMANDS {
            let parsed = parse_args([command, "\\\\files\\data"].map(String::from));
            assert!(parsed.is_ok_and(|args| args.command == *command));
        }
    }
}
