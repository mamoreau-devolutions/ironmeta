//! `ironldap`: a small LDAP command-line client.

#![expect(clippy::print_stderr, reason = "command-line tool")]

mod ldif;

use std::io::Write as _;
use std::process::ExitCode;

use ironldap::connector::{Credentials, SaslMechanism, SspiBackend, SspiPackage};
use ironldap::pdu::ad::{
    Asq, AsqResponse, DirSyncFlags, ExtendedDn, ExtendedDnFormat, GetStats, GetStatsFlags, GetStatsResponse,
    Notification, PermissiveModify, PolicyHints, SdFlags, SearchOptions, SearchOptionsFlags, SecurityInformation,
    ShowDeleted, StatName, StatValue, TreeDelete,
};
use ironldap::pdu::controls::{SortKey, SortRequest, VlvRequest, VlvResponse, VlvTarget};
use ironldap::pdu::{
    Control, DelRequest, Filter, LdapUrl, ModifyRequest, PartialAttribute, ProtocolOp, ResultCode, SearchRequest,
    SearchResultEntry, SearchScope, find_control,
};
use ironldap::tokio::{ClientCertificate, ReferralFollower, SearchItem};
use ironldap::{Auth, Client, ClientConfig, TlsMode};

/// Prints a line of results. Nothing is left to do when nobody reads them: a closed pipe (`| head`) ends the program
/// quietly, and another failure (a full disk) with an error.
macro_rules! out {
    ($($arg:tt)*) => {
        if let Err(error) = print_line(format_args!($($arg)*)) {
            if error.kind() == std::io::ErrorKind::BrokenPipe {
                std::process::exit(0);
            }
            eprintln!("error: standard output: {error}");
            std::process::exit(1);
        }
    };
}

/// Prints a line about something done, whose outcome does not depend on whether anybody reads it.
macro_rules! report {
    ($($arg:tt)*) => {
        let _ = print_line(format_args!($($arg)*));
    };
}

/// As `println!`, which panics when it fails.
fn print_line(line: core::fmt::Arguments<'_>) -> std::io::Result<()> {
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{line}")?;
    stdout.flush()
}

const USAGE: &str = "\
Usage: ironldap <command> <ldap-url> [attribute | file] [options]

The URL names the server and, for search, the base, attributes, scope and filter (RFC 4516):
  ldaps://dc.example.com/DC=example,DC=com?cn,mail?sub?(objectClass=user)

Commands:
  rootdse              print the rootDSE
  whoami               bind and print the identity the server sees
  search               search, printing LDIF (scope base when the URL has none)
  values <attribute>   print every value of an attribute of the URL's entry, in ranges if needed
  modify <file>        apply the change records of an LDIF file (add, delete, modify, modrdn), in order,
                       stopping at the first failure (with --atomic, all or nothing); `-` reads standard
                       input
  passwd               set the Active Directory password of the URL's entry to $IRONLDAP_NEW_PASSWORD: a
                       change from the bind password (your own), or with --reset a reset (needs the right);
                       the connection must be encrypted (TLS, or the default sealing layer)
  proxy                an LDAP proxy in front of the URL's server (see --listen, --read-only, --inject);
                       -v logs each message. With rules, the proxy closes connections whose bind set up a SASL
                       security layer, which would hide the messages from the rules: clients use TLS (LDAPS or
                       StartTLS to the proxy) or --plain
  adws-proxy           a proxy for Active Directory Web Services in front of the URL's server (port 9389 unless
                       the URL has one), with --listen (127.0.0.1:9389 by default) and the rules of proxy.
                       Clients log on with NTLM as PROXY\\proxy, whose password is $IRONLDAP_PROXY_TOKEN, and the
                       proxy logs on to the server as -u
  check                check the password of --user with a simple bind in Active Directory's fast bind mode,
                       which logs nothing in; prints valid or invalid (and fails)
  refresh <seconds>    refresh the time to live of the URL's dynamic object (RFC 2589) and print the
                       time to live the server granted

Options:
  -u, --user <user>        user name: a DN for simple binds, DOMAIN\\user or user@REALM otherwise
  -p, --password <pass>    password (default: $IRONLDAP_PASSWORD)
      --auth <method>      anonymous, simple, negotiate, ntlm, kerberos, gssapi, sicily or external
                           (default: negotiate with --user, anonymous without; negotiate without a user
                           logs in as the current Windows user)
      --starttls           run StartTLS on an ldap:// URL
      --insecure           accept any server certificate
      --ca <file>          trust this CA certificate (PEM or DER)
      --cert <file>        client certificate (PEM or DER), for --auth external
      --key <file>         its private key (PEM or PKCS#8 DER)
      --kdc <url>          KDC URL, such as tcp://dc.example.com:88 or a KDC proxy
                           (https://gateway.example.com/KdcProxy)
      --kdc-ca <file>      trust this CA certificate (PEM or DER) for an https:// KDC proxy; --insecure
                           accepts any proxy certificate
      --sspi <library>     auto (default), sspi-rs or system (that of Windows, which takes no --kdc)
      --page <size>        page the search with this page size
      --sort <keys>        sort on the server (RFC 2891): attributes separated by commas, `-` before one to
                           reverse its order, as in `--sort sn,-whenCreated`
      --dirsync <file>     a DirSync search (Active Directory's change tracking; the URL's DN must be a naming
                           context): only what changed since the cookie in <file> (everything when it does not
                           exist yet), then the new cookie goes back to <file>
      --vlv <b>,<a>,<target>
                           a virtual list view of the sorted results (needs --sort): <b> entries before the
                           target and <a> after it; the target is a 1-based position, or `=value` for the
                           first entry whose first sort key is at least the value
      --asq <attribute>    an attribute scoped query (Active Directory): search the entries that a DN-valued
                           attribute of the URL's DN names, such as the members of a group (scope base)
      --notify             keep the search open and print the entries of its scope as they change (Active
                           Directory's change notifications; the filter must be (objectClass=*))
      --show-deleted       search deleted objects too (Active Directory: under CN=Deleted Objects)
      --domain-scope       no continuation references to other naming contexts (Active Directory)
      --sd-flags <parts>   the parts of nTSecurityDescriptor to read: owner, group, dacl, sacl, comma-separated
                           (Active Directory; reading the SACL needs the security privilege)
      --decode             write SIDs (objectSid, tokenGroups, ...) as S-1-... strings, GUIDs (objectGUID,
                           schemaIDGUID, ...) as dashed strings and security descriptors (nTSecurityDescriptor,
                           ...) in SDDL, instead of base64 (the output is then no longer LDIF for those)
      --phantom-root       from the empty base, search every naming context (Active Directory; on port 389
                           that base holds nothing below it otherwise)
      --extended-dn        DNs as <GUID=…>;<SID=…>;dn (Active Directory's extended DN control)
      --stats              print, as comments after the entries, how the server ran the search: the time, the
                           entries visited, the filter and the indexes it used (Active Directory)
      --follow             follow referrals and continuation references, with the same credentials, and print
                           the entries of every server (not with --page, --vlv or --dirsync)
      --reset              passwd: reset the password instead of changing it
      --policy-hints       passwd --reset: enforce the password history and age (Active Directory)
      --tree-delete        modify: a delete removes the entry's whole subtree (Active Directory)
      --permissive         modify: adding a value an attribute has, or deleting one it lacks, is no error
                           (Active Directory)
      --atomic             modify: all or nothing; the adds, modifies and deletes go as one batch, which Active
                           Directory undoes when one fails (no modrdn)
      --plain              no SASL security layer on a connection without TLS
      --listen <address>   proxy: the address to listen on (127.0.0.1:3890 by default)
      --read-only          proxy: refuse adds, modifies, deletes, renames and extended operations (but StartTLS
                           and who am I)
      --subtree <dn>       proxy: allow only this entry and its subtree (repeatable); entries, references and
                           DNs in errors elsewhere are removed from responses
      --hide <attribute>   proxy: hide this attribute (repeatable), and those holding the same links (memberOf
                           and tokenGroups with member, directReports with manager): removed from entries,
                           refused in filters, compares, writes, sort keys and --asq; with it, attributes
                           named by OID and anr filters are refused too
      --deny-control <oid> proxy: refuse this control when critical, remove it otherwise (repeatable)
      --inject             proxy: credential injection; clients bind to the proxy with a simple bind whose
                           password is $IRONLDAP_PROXY_TOKEN, and the proxy binds to the server as -u
      --proxy-cert <file>  proxy: its certificate (PEM, or one DER certificate), for StartTLS from clients
      --proxy-key <file>   proxy: the certificate's key (PEM or PKCS#8 DER)
  -v, --verbose            log protocol details (RUST_LOG also works)
";

struct Args {
    command: String,
    url: LdapUrl,
    attribute: Option<String>,
    config: ClientConfig,
    page: Option<u32>,
    sort: Vec<SortKey>,
    vlv: Option<VlvRequest>,
    dirsync: Option<String>,
    /// The bind password: the old password for `passwd`.
    password: String,
    /// The user name, for `check`.
    user: Option<String>,
    listen: Option<String>,
    policy: ironldap::connector::Policy,
    inject: bool,
    proxy_cert: Option<Vec<u8>>,
    proxy_key: Option<Vec<u8>>,
    reset: bool,
    policy_hints: bool,
    verbose: bool,
    follow: bool,
    asq: Option<String>,
    extended_dn: bool,
    show_deleted: bool,
    domain_scope: bool,
    sd_flags: Option<SecurityInformation>,
    phantom_root: bool,
    notify: bool,
    tree_delete: bool,
    permissive: bool,
    atomic: bool,
    stats: bool,
}

fn read_file(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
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

fn parse_args() -> Result<Args, String> {
    let mut positional = Vec::new();
    let mut user = None;
    let mut password = std::env::var("IRONLDAP_PASSWORD").ok();
    let mut auth = None;
    let mut start_tls = false;
    let mut insecure = false;
    let mut ca = None;
    let mut cert = None;
    let mut key = None;
    let mut kdc = None;
    let mut kdc_ca = None;
    let mut listen = None;
    let mut policy = ironldap::connector::Policy::default();
    let mut inject = false;
    let mut proxy_cert = None;
    let mut proxy_key = None;
    let mut backend = SspiBackend::Auto;
    let mut page = None;
    let mut sort = Vec::new();
    let mut reset = false;
    let mut policy_hints = false;
    let mut vlv = None;
    let mut dirsync = None;
    let mut plain = false;
    let mut verbose = false;
    let mut follow = false;
    let mut asq = None;
    let mut extended_dn = false;
    let mut show_deleted = false;
    let mut domain_scope = false;
    let mut sd_flags = None;
    let mut phantom_root = false;
    let mut notify = false;
    let mut tree_delete = false;
    let mut permissive = false;
    let mut atomic = false;
    let mut stats = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or_else(|| format!("{name} needs a value"));
        match arg.as_str() {
            "-u" | "--user" => user = Some(value(&arg)?),
            "-p" | "--password" => password = Some(value(&arg)?),
            "--auth" => auth = Some(value(&arg)?.to_ascii_lowercase()),
            "--starttls" => start_tls = true,
            "--insecure" => insecure = true,
            "--ca" => ca = Some(read_file(&value(&arg)?)?),
            "--cert" => cert = Some(read_file(&value(&arg)?)?),
            "--key" => key = Some(read_file(&value(&arg)?)?),
            "--kdc" => kdc = Some(value(&arg)?),
            "--kdc-ca" => kdc_ca = Some(read_file(&value(&arg)?)?),
            "--listen" => listen = Some(value(&arg)?),
            "--read-only" => policy.read_only = true,
            "--subtree" => policy.subtrees.push(value(&arg)?),
            "--hide" => policy.hidden_attributes.push(value(&arg)?),
            "--deny-control" => policy.denied_controls.push(value(&arg)?),
            "--inject" => inject = true,
            "--proxy-cert" => proxy_cert = Some(read_file(&value(&arg)?)?),
            "--proxy-key" => proxy_key = Some(read_file(&value(&arg)?)?),
            "--sspi" => backend = value(&arg)?.parse().map_err(|e| format!("--sspi: {e}"))?,
            "--page" => page = Some(value(&arg)?.parse().map_err(|e| format!("--page: {e}"))?),
            "--sort" => {
                for key in value(&arg)?.split(',').filter(|k| !k.is_empty()) {
                    let (attribute, reverse) = match key.strip_prefix('-') {
                        Some(attribute) => (attribute, true),
                        None => (key, false),
                    };
                    sort.push(SortKey {
                        reverse_order: reverse,
                        ..SortKey::new(attribute)
                    });
                }
            }
            "--vlv" => vlv = Some(parse_vlv(&value(&arg)?)?),
            "--dirsync" => dirsync = Some(value(&arg)?),
            "--reset" => reset = true,
            "--policy-hints" => policy_hints = true,
            "--plain" => plain = true,
            "--follow" => follow = true,
            "--asq" => asq = Some(value(&arg)?),
            "--extended-dn" => extended_dn = true,
            "--show-deleted" => show_deleted = true,
            "--domain-scope" => domain_scope = true,
            "--sd-flags" => {
                let mut flags = SecurityInformation::empty();
                for part in value(&arg)?.split(',') {
                    flags |= match part.trim().to_ascii_lowercase().as_str() {
                        "owner" => SecurityInformation::OWNER,
                        "group" => SecurityInformation::GROUP,
                        "dacl" => SecurityInformation::DACL,
                        "sacl" => SecurityInformation::SACL,
                        other => return Err(format!("--sd-flags: unknown part {other:?}")),
                    };
                }
                sd_flags = Some(flags);
            }
            "--phantom-root" => phantom_root = true,
            "--decode" => DECODE.store(true, core::sync::atomic::Ordering::Relaxed),
            "--notify" => notify = true,
            "--tree-delete" => tree_delete = true,
            "--permissive" => permissive = true,
            "--atomic" => atomic = true,
            "--stats" => stats = true,
            "-v" | "--verbose" => verbose = true,
            "-h" | "--help" => return Err(String::new()),
            _ if arg.starts_with('-') && arg.len() > 1 => return Err(format!("unknown option {}", name_of(&arg))),
            _ => positional.push(arg),
        }
    }
    let mut positional = positional.into_iter();
    let command = positional.next().ok_or_else(String::new)?;
    let url = positional.next().ok_or("missing the LDAP URL")?;
    let attribute = positional.next();
    // An argument out of place may be a part of a password: these errors do not show it.
    if positional.next().is_some() {
        return Err(String::from("one argument too many"));
    }
    let url = LdapUrl::parse(&url).map_err(|e| e.to_string())?;
    if let Some(extension) = url.critical_extension() {
        return Err(format!("the URL has an unknown critical extension, {}", extension.name));
    }
    let host = url.host.clone().ok_or("the URL names no server")?;

    let tls = match (url.secure, start_tls) {
        (true, _) => TlsMode::Ldaps,
        (false, true) => TlsMode::StartTls,
        (false, false) => TlsMode::None,
    };
    let mut config = ClientConfig::new(host).with_port(url.port_or_default()).with_tls(tls);
    config.tls_options.trust_server_certificate = insecure;
    config.tls_options.ca_certificate = ca;
    config.kdc_proxy.trust_server_certificate = insecure;
    config.kdc_proxy.ca_certificate = kdc_ca;
    if plain {
        config.security_layer = ironldap::connector::SecurityLayer::None;
    }

    let password = password.unwrap_or_default();
    let credentials = |package: SspiPackage| {
        let mut credentials = match &user {
            Some(user) => Credentials::new(user, &password),
            None => Credentials::current_user(),
        };
        credentials = credentials.with_package(package).with_backend(backend);
        if let Some(kdc) = &kdc {
            credentials = credentials.with_kdc_url(kdc);
        }
        credentials
    };
    let method = auth.unwrap_or_else(|| String::from(if user.is_some() { "negotiate" } else { "anonymous" }));
    config.auth = match method.as_str() {
        "anonymous" => Auth::Anonymous,
        "simple" => {
            let name = user.clone().ok_or("--auth simple needs --user")?;
            if tls == TlsMode::None {
                config.allow_cleartext_password = true;
                eprintln!("warning: a simple bind without TLS sends the password in clear");
            }
            Auth::Simple {
                name,
                password: password.clone(),
            }
        }
        "negotiate" => Auth::Sasl(credentials(SspiPackage::Negotiate)),
        "ntlm" => Auth::Sasl(credentials(SspiPackage::Ntlm)),
        "kerberos" => Auth::Sasl(credentials(SspiPackage::Kerberos)),
        "gssapi" => {
            config.sasl_mechanism = SaslMechanism::Gssapi;
            Auth::Sasl(credentials(SspiPackage::Kerberos))
        }
        "sicily" => Auth::Sicily(credentials(SspiPackage::Ntlm)),
        "external" => {
            let (Some(certificates), Some(private_key)) = (cert, key) else {
                return Err(String::from("--auth external needs --cert and --key"));
            };
            config.tls_options.client_certificate = Some(ClientCertificate {
                certificates,
                private_key,
            });
            Auth::External { authorization_id: None }
        }
        other => return Err(format!("unknown authentication method {other}")),
    };
    Ok(Args {
        user,
        listen,
        policy,
        inject,
        proxy_cert,
        proxy_key,
        command,
        url,
        attribute,
        config,
        page,
        sort,
        vlv,
        dirsync,
        password,
        reset,
        policy_hints,
        verbose,
        follow,
        asq,
        extended_dn,
        show_deleted,
        domain_scope,
        sd_flags,
        phantom_root,
        notify,
        tree_delete,
        permissive,
        atomic,
        stats,
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(error) => {
            if !error.is_empty() {
                eprintln!("error: {error}\n");
            }
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    if args.verbose || std::env::var_os("RUST_LOG").is_some() {
        let filter = tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("debug"));
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .init();
    }
    match run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("error: {}", failure.message);
            if failure.is_usage {
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

/// Why a command failed.
struct Failure {
    message: String,
    /// The command line is wrong.
    is_usage: bool,
}

/// What went wrong while the command ran.
impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self {
            message,
            is_usage: false,
        }
    }
}

/// A fixed text says what the command line lacks.
impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        Self {
            message: message.to_owned(),
            is_usage: true,
        }
    }
}

async fn run(args: Args) -> Result<(), Failure> {
    if args.command == "check" {
        return check(&args).await;
    }
    if args.command == "proxy" {
        return proxy(&args).await;
    }
    if args.command == "adws-proxy" {
        return adws_proxy(&args).await;
    }
    let client = Client::connect(&args.config).await.map_err(|e| e.to_string())?;
    let result = command(&client, &args).await;
    let _ = client.unbind();
    client.closed().await;
    result
}

/// `check`: whether the user's password is right, through Active Directory's fast concurrent bind, which checks
/// the credentials without logging the connection in.
async fn check(args: &Args) -> Result<(), Failure> {
    let name = args.user.clone().ok_or("check needs --user")?;
    let mut config = args.config.clone();
    config.auth = Auth::None;
    if config.tls == TlsMode::None {
        config.allow_cleartext_password = true;
        eprintln!("warning: a simple bind without TLS sends the password in clear");
    }
    let client = Client::connect(&config).await.map_err(|e| e.to_string())?;
    let result = async {
        client.fast_bind().await.map_err(|e| format!("fast bind: {e}"))?;
        let auth = Auth::Simple {
            name,
            password: args.password.clone(),
        };
        match client.rebind(auth).await {
            Ok(()) => {
                report!("valid");
                Ok(())
            }
            Err(error) if error.result_code() == Some(ResultCode::INVALID_CREDENTIALS) => {
                report!("invalid");
                Err(Failure::from(String::from("invalid credentials")))
            }
            Err(error) => Err(Failure::from(error.to_string())),
        }
    }
    .await;
    let _ = client.unbind();
    client.closed().await;
    result
}

/// `proxy`: an LDAP proxy in front of the URL's server, until interrupted.
async fn proxy(args: &Args) -> Result<(), Failure> {
    use std::sync::Arc;

    use ironldap::connector::{Direction, Verdict};
    use ironldap::pdu::{Authentication, BindRequest, LdapMessage, LdapResult, ResultCode};
    use ironldap::tokio::proxy::{self, ProxyConfig};

    let mut config = ProxyConfig::new(args.config.clone());
    match (&args.proxy_cert, &args.proxy_key) {
        (Some(cert), Some(key)) => {
            let tls = ironldap::tokio::server_tls_config(std::slice::from_ref(cert), key)
                .map_err(|e| format!("--proxy-cert, --proxy-key: {e}"))?;
            config = config.with_tls(tls);
        }
        (None, None) => {}
        _ => return Err(Failure::from("--proxy-cert and --proxy-key go together")),
    }
    let token = if args.inject {
        if matches!(args.config.auth, Auth::Anonymous) {
            return Err(Failure::from("--inject needs the proxy's own credentials (-u)"));
        }
        Some(proxy_token("--inject needs $IRONLDAP_PROXY_TOKEN")?)
    } else {
        None
    };
    let listener = listen(args, "127.0.0.1:3890").await?;

    // Traffic under a SASL security layer passes the relay unseen, rules or not: with rules, refuse it. Clients
    // then bind over TLS, or without a layer (`--plain`). Credential injection terminates binds and sees all.
    if !args.inject && !args.policy.is_empty() {
        config.allow_sasl_layer = false;
    }
    let config = Arc::new(config);
    let (policy, verbose) = (args.policy.clone(), args.verbose);
    loop {
        let (stream, peer) = accept(&listener).await?;
        let config = Arc::clone(&config);
        let token = token.clone();
        let policy = policy.clone();
        let filter = move |direction: Direction, message: &LdapMessage| {
            let verdict = policy.check(direction, message);
            if verbose {
                let arrow = if direction == Direction::ClientToServer {
                    "->"
                } else {
                    "<-"
                };
                let fate = match &verdict {
                    Verdict::Forward => String::new(),
                    Verdict::Rewrite(_) => String::from(" (rewritten)"),
                    Verdict::Deny(result) => format!(" (denied: {})", result.result_code),
                    Verdict::Drop => String::from(" (dropped)"),
                    Verdict::Disconnect => String::from(" (disconnected)"),
                };
                eprintln!(
                    "{peer} {arrow} {} {}{fate}",
                    message.message_id,
                    message.protocol_op.name()
                );
            }
            verdict
        };
        tokio::spawn(async move {
            let result = match token {
                Some(token) => {
                    let authenticator = move |request: &BindRequest| match &request.authentication {
                        Authentication::Simple(password) if same_secret(password, token.as_bytes()) => Ok(()),
                        _ => Err(LdapResult::new(ResultCode::INVALID_CREDENTIALS, "wrong proxy token")),
                    };
                    proxy::terminate(stream, &config, authenticator, filter).await
                }
                None => proxy::relay(stream, &config, filter).await,
            };
            if let Err(error) = result {
                eprintln!("{peer}: {error}");
            }
        });
    }
}

/// `adws-proxy`: a proxy for Active Directory Web Services in front of the URL's server, until interrupted.
async fn adws_proxy(args: &Args) -> Result<(), Failure> {
    use ironldap::connector::acceptor::NtlmUser;
    use ironldap::tokio::adws::AdwsConfig;
    use ironldap::tokio::adws_proxy::{AdwsProxyConfig, serve};
    use ironldap::tokio::proxy::ClientSasl;

    let Auth::Sasl(credentials) = &args.config.auth else {
        return Err(Failure::from(
            "adws-proxy needs the proxy's own credentials (-u), for NTLM or Kerberos",
        ));
    };
    let mut upstream = AdwsConfig::new(&args.config.host, credentials.clone());
    upstream.port = args.url.port.unwrap_or(upstream.port);
    upstream.kdc_proxy = args.config.kdc_proxy.clone();
    let user = NtlmUser {
        account: String::from("proxy"),
        password: proxy_token("adws-proxy needs $IRONLDAP_PROXY_TOKEN")?,
    };
    let clients = ClientSasl::new("PROXY", "PROXY", vec![user]);
    let mut config = AdwsProxyConfig::new(upstream, clients).map_err(|e| e.to_string())?;
    config.policy = args.policy.clone();

    let listener = listen(args, "127.0.0.1:9389").await?;
    loop {
        let (stream, peer) = accept(&listener).await?;
        let config = config.clone();
        tokio::spawn(async move {
            if let Err(error) = serve(stream, &config, |_| Ok(None)).await {
                eprintln!("{peer}: {error}");
            }
        });
    }
}

/// What the clients of a proxy prove themselves with.
fn proxy_token(needed: &str) -> Result<String, Failure> {
    let token = std::env::var("IRONLDAP_PROXY_TOKEN").map_err(|_| needed)?;
    if token.is_empty() {
        return Err(Failure::from("$IRONLDAP_PROXY_TOKEN is empty"));
    }
    Ok(token)
}

/// Listens for the clients of a proxy, and prints where.
async fn listen(args: &Args, default: &str) -> Result<tokio::net::TcpListener, Failure> {
    let listen = args.listen.as_deref().unwrap_or(default);
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| format!("{listen}: {e}"))?;
    let address = listener.local_addr().map_err(|e| e.to_string())?;
    report!("listening on {address}");
    Ok(listener)
}

/// The next client. A connection reset before it was accepted, or no file handle left for now, does not end the proxy; a
/// listener that keeps failing does.
async fn accept(listener: &tokio::net::TcpListener) -> Result<(tokio::net::TcpStream, core::net::SocketAddr), Failure> {
    let mut failures = 0;
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                // The last segment of a message does not wait for the peer to acknowledge those before it.
                let _ = stream.set_nodelay(true);
                return Ok((stream, peer));
            }
            Err(error) if failures < 100 => {
                failures += 1;
                eprintln!("accepting a connection: {error}");
                tokio::time::sleep(core::time::Duration::from_millis(100)).await;
            }
            Err(error) => return Err(Failure::from(error.to_string())),
        }
    }
}

async fn command(client: &Client, args: &Args) -> Result<(), Failure> {
    let error = |e: ironldap::Error| e.to_string();
    match args.command.as_str() {
        "rootdse" => {
            let request = SearchRequest::root_dse(["*", "+"]);
            let (entries, _) = client
                .search(request, Vec::new())
                .await
                .map_err(error)?
                .collect()
                .await
                .map_err(error)?;
            entries.iter().for_each(print_entry);
        }
        "whoami" => {
            let identity = client.who_am_i().await.map_err(error)?;
            out!(
                "{}",
                if identity.is_empty() {
                    "anonymous"
                } else {
                    identity.as_str()
                }
            );
        }
        "search" => {
            let filter = match &args.url.filter {
                Some(filter) => Filter::parse(filter).map_err(|e| format!("filter: {e}"))?,
                None => Filter::default(),
            };
            let scope = args.url.scope.unwrap_or(SearchScope::BaseObject);
            let request = SearchRequest::new(args.url.dn.as_str(), scope, filter)
                .with_attributes(args.url.attributes.iter().cloned());
            let mut count = 0usize;
            let mut references = Vec::new();
            let mut controls = if args.sort.is_empty() {
                Vec::new()
            } else {
                let sort = SortRequest {
                    keys: args.sort.clone(),
                };
                vec![Control::from_value(&sort, true).map_err(|e| format!("--sort: {e}"))?]
            };
            if let Some(vlv) = &args.vlv {
                if args.sort.is_empty() || args.page.is_some() {
                    return Err(Failure::from("--vlv needs --sort, and does not go with --page"));
                }
                controls.push(Control::from_value(vlv, true).map_err(|e| format!("--vlv: {e}"))?);
            }
            let mut options = SearchOptionsFlags::empty();
            options.set(SearchOptionsFlags::DOMAIN_SCOPE, args.domain_scope);
            options.set(SearchOptionsFlags::PHANTOM_ROOT, args.phantom_root);
            if !options.is_empty() {
                let control = SearchOptions { flags: options };
                controls.push(Control::from_value(&control, true).map_err(|e| format!("search options: {e}"))?);
            }
            if let Some(flags) = args.sd_flags {
                controls.push(Control::from_value(&SdFlags { flags }, true).map_err(|e| format!("--sd-flags: {e}"))?);
            }
            if args.show_deleted {
                controls.push(Control::from_value(&ShowDeleted, true).map_err(|e| format!("--show-deleted: {e}"))?);
            }
            if args.extended_dn {
                let extended = ExtendedDn {
                    format: Some(ExtendedDnFormat::String),
                };
                controls.push(Control::from_value(&extended, true).map_err(|e| format!("--extended-dn: {e}"))?);
            }
            if let Some(attribute) = &args.asq {
                let asq = Asq {
                    source_attribute: attribute.clone(),
                };
                controls.push(Control::from_value(&asq, true).map_err(|e| format!("--asq: {e}"))?);
            }
            if args.stats {
                if args.page.is_some() || args.follow || args.dirsync.is_some() || args.notify {
                    return Err(Failure::from(
                        "--stats does not go with --page, --follow, --dirsync or --notify",
                    ));
                }
                // The named statistics of Windows Server 2012 and later, with the filter and indexes; not
                // critical, so that a server without it still searches.
                let stats = GetStats {
                    flags: Some(GetStatsFlags::STATS | GetStatsFlags::EXTENDED_FMT),
                };
                controls.push(Control::from_value(&stats, false).map_err(|e| format!("--stats: {e}"))?);
            }
            if args.notify {
                if !controls.is_empty() || args.page.is_some() || args.follow || args.dirsync.is_some() {
                    return Err(Failure::from("--notify goes alone"));
                }
                // Change notifications never end on their own: each changed entry is printed as it comes.
                let control = Control::from_value(&Notification, true).map_err(|e| format!("--notify: {e}"))?;
                let mut search = client.search(request, vec![control]).await.map_err(error)?;
                while let Some(item) = search.next().await.map_err(error)? {
                    handle_item(item, &mut count, &mut references);
                }
                return Ok(());
            }
            if args.follow {
                if args.page.is_some() || args.vlv.is_some() || args.dirsync.is_some() {
                    return Err(Failure::from("--follow does not go with --page, --vlv or --dirsync"));
                }
                let follower = ReferralFollower::new(args.config.clone());
                let followed = follower.search(client, request, controls).await.map_err(error)?;
                for entry in &followed.entries {
                    print_entry(entry);
                }
                for url in &followed.followed {
                    out!("# followed: {url}");
                }
                for (urls, error) in &followed.failed {
                    out!("# not followed: {} ({error})", urls.join(" "));
                }
                eprintln!("{} entries", followed.entries.len());
                return Ok(());
            }
            if let Some(path) = &args.dirsync {
                if !controls.is_empty() || args.page.is_some() {
                    return Err(Failure::from("--dirsync goes alone, without --sort, --vlv or --page"));
                }
                let cookie = match std::fs::read(path) {
                    Ok(cookie) => cookie,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                    Err(e) => return Err(Failure::from(format!("{path}: {e}"))),
                };
                // The cookie is saved only when every round went well.
                let (entries, cookie) = client
                    .dirsync(request, DirSyncFlags::empty(), cookie)
                    .await
                    .map_err(error)?;
                for entry in &entries {
                    print_entry(entry);
                }
                count = entries.len();
                std::fs::write(path, &cookie).map_err(|e| format!("{path}: {e}"))?;
                eprintln!("{count} changed entries");
                return Ok(());
            }
            match args.page {
                Some(page) => {
                    let mut search = client.search_paged(request, page, controls);
                    // As without pages: an attribute scoped query that could not see every entry says so.
                    let mut partial = None;
                    loop {
                        let item = search.next().await.map_err(error)?;
                        let end = search
                            .last_page()
                            .map(|done| find_control::<AsqResponse>(&done.controls));
                        if let Some(Ok(Some(asq))) = end
                            && asq.result != ResultCode::SUCCESS
                        {
                            partial = Some(asq.result);
                        }
                        let Some(item) = item else {
                            break;
                        };
                        handle_item(item, &mut count, &mut references);
                    }
                    if let Some(result) = partial {
                        out!("# asq: {result}");
                    }
                }
                None => {
                    let mut search = client.search(request, controls).await.map_err(error)?;
                    while let Some(item) = search.next().await.map_err(error)? {
                        handle_item(item, &mut count, &mut references);
                    }
                    let done = search.done();
                    let view = done.map(|done| find_control::<VlvResponse>(&done.controls));
                    if let Some(Ok(Some(view))) = view {
                        out!("# view: entry {} of {}", view.target_position, view.content_count);
                    }
                    // An attribute scoped query that could not see every entry says so in its response.
                    let asq = done.map(|done| find_control::<AsqResponse>(&done.controls));
                    if let Some(Ok(Some(asq))) = asq
                        && asq.result != ResultCode::SUCCESS
                    {
                        out!("# asq: {}", asq.result);
                    }
                    if args.stats {
                        match done.map(|done| find_control::<GetStatsResponse>(&done.controls)) {
                            Some(Ok(Some(stats))) => print_stats(&stats),
                            _ => out!("# stats: none returned"),
                        }
                    }
                }
            }
            for uris in references {
                out!("# reference: {}", uris.join(" "));
            }
            eprintln!("{count} entries");
        }
        "values" => {
            let attribute = args.attribute.as_deref().ok_or("values needs an attribute")?;
            let values = client
                .read_all_values(&args.url.dn, attribute, None)
                .await
                .map_err(error)?;
            for value in &values {
                print_value(attribute, value);
            }
            eprintln!("{} values", values.len());
        }
        "refresh" => {
            let ttl = args
                .attribute
                .as_deref()
                .and_then(|ttl| ttl.parse::<u32>().ok())
                .ok_or("refresh needs a time to live in seconds")?;
            let dn = args.url.dn.as_str();
            if dn.is_empty() {
                return Err(Failure::from("refresh needs the DN of the dynamic object in the URL"));
            }
            let granted = client.ttl_refresh(dn, ttl).await.map_err(error)?;
            report!("{granted}");
        }
        "passwd" => {
            let new_password = std::env::var("IRONLDAP_NEW_PASSWORD")
                .map_err(|_| "passwd takes the new password from $IRONLDAP_NEW_PASSWORD")?;
            let dn = args.url.dn.as_str();
            if dn.is_empty() {
                return Err(Failure::from("passwd needs the DN of the account in the URL"));
            }
            if !client.is_tls() && !client.has_sasl_layer() {
                return Err(Failure::from(String::from(
                    "passwd would send the new password in clear: use ldaps://, --starttls or a sealed bind",
                )));
            }
            if args.reset {
                let request = ModifyRequest::reset_password(dn, &new_password);
                let mut controls = Vec::new();
                if args.policy_hints {
                    let hints = PolicyHints {
                        flags: PolicyHints::ENFORCE,
                    };
                    controls.push(Control::from_value(&hints, true).map_err(|e| format!("--policy-hints: {e}"))?);
                }
                client.modify(request, controls).await.map_err(error)?;
                report!("reset the password of {dn}");
            } else {
                client
                    .change_password(dn, &args.password, &new_password)
                    .await
                    .map_err(error)?;
                report!("changed the password of {dn}");
            }
        }
        "modify" => {
            let path = args.attribute.as_deref().ok_or("modify needs an LDIF file")?;
            let text = if path == "-" {
                std::io::read_to_string(std::io::stdin()).map_err(|e| format!("standard input: {e}"))?
            } else {
                std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?
            };
            let records = ldif::parse(&text)?;
            let tree: Vec<Control> = if args.tree_delete {
                vec![Control::from_value(&TreeDelete, true).map_err(|e| format!("--tree-delete: {e}"))?]
            } else {
                Vec::new()
            };
            let permissive: Vec<Control> = if args.permissive {
                vec![Control::from_value(&PermissiveModify, false).map_err(|e| format!("--permissive: {e}"))?]
            } else {
                Vec::new()
            };
            if args.atomic {
                let mut names = Vec::new();
                let mut requests = Vec::new();
                for record in records {
                    names.push(record.dn().to_owned());
                    requests.push(match record {
                        ldif::Record::Add(request) => (ProtocolOp::AddRequest(request), Vec::new()),
                        ldif::Record::Delete(entry) => (ProtocolOp::DelRequest(DelRequest { entry }), tree.clone()),
                        ldif::Record::Modify(request) => (ProtocolOp::ModifyRequest(request), permissive.clone()),
                        ldif::Record::ModifyDn(request) => {
                            return Err(Failure::from(format!("{}: --atomic cannot rename", request.entry)));
                        }
                    });
                }
                let response = client.batch(requests).await.map_err(error)?;
                if let Some((id, result)) = response.failure() {
                    let dn = usize::try_from(id)
                        .ok()
                        .and_then(|id| names.get(id.wrapping_sub(1)))
                        .map_or("?", String::as_str);
                    let message = if result.diagnostic_message.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", result.diagnostic_message)
                    };
                    return Err(Failure::from(format!(
                        "{dn}: {}{message}; nothing was changed",
                        result.result_code
                    )));
                }
                for message in &response.messages {
                    let done = match message.protocol_op {
                        ProtocolOp::AddResponse(_) => "added",
                        ProtocolOp::DelResponse(_) => "deleted",
                        ProtocolOp::ModifyResponse(_) => "modified",
                        _ => continue,
                    };
                    let dn = usize::try_from(message.message_id)
                        .ok()
                        .and_then(|id| names.get(id.wrapping_sub(1)))
                        .map_or("?", String::as_str);
                    report!("{done} {dn}");
                }
                return Ok(());
            }
            for record in records {
                let dn = record.dn().to_owned();
                let done = match record {
                    ldif::Record::Add(request) => client.add(request, Vec::new()).await.map(|_| "added"),
                    ldif::Record::Delete(dn) => client.delete(dn, tree.clone()).await.map(|_| "deleted"),
                    ldif::Record::Modify(request) => {
                        client.modify(request, permissive.clone()).await.map(|_| "modified")
                    }
                    ldif::Record::ModifyDn(request) => client.modify_dn(request, Vec::new()).await.map(|_| "renamed"),
                };
                let done = done.map_err(|e| format!("{dn}: {e}"))?;
                report!("{done} {dn}");
            }
        }
        _ => {
            return Err(Failure {
                message: String::from("unknown command"),
                is_usage: true,
            });
        }
    }
    Ok(())
}

/// Compares a password with a secret in a time that does not depend on where they differ.
fn same_secret(password: &[u8], secret: &[u8]) -> bool {
    password.len() == secret.len() && password.iter().zip(secret).fold(0u8, |diff, (a, b)| diff | (a ^ b)) == 0
}

/// Prints the statistics of `LDAP_SERVER_GET_STATS_OID` as comments, named by the server (the extended format)
/// or, from a server that answers in the positional format, by [MS-ADTS] 3.1.1.3.4.1.6.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
fn print_stats(stats: &GetStatsResponse) {
    for stat in &stats.stats {
        let name = match &stat.name {
            StatName::Name(name) => name.clone(),
            StatName::Tag(tag) => match tag {
                1 => "Thread count",
                3 => "Call time (in ms)",
                5 => "Entries Returned",
                6 => "Entries Visited",
                7 => "Used Filter",
                8 => "Used Indexes",
                9 => "Pages Referenced",
                10 => "Pages Read From Disk",
                11 => "Pages Pre-read From Disk",
                12 => "Clean Pages Modified",
                13 => "Dirty Pages Modified",
                14 => "Log Records Generated",
                15 => "Log Record Bytes Generated",
                _ => "",
            }
            .to_owned(),
        };
        let name = if name.is_empty() {
            format!("statistic {:?}", stat.name)
        } else {
            name
        };
        let value = match &stat.value {
            StatValue::Integer(value) => value.to_string(),
            StatValue::String(value) => String::from_utf8_lossy(value)
                .trim_matches(|c: char| c == '\0' || c.is_whitespace())
                .to_owned(),
        };
        out!("# stats: {name}: {value}");
    }
}

fn handle_item(item: SearchItem, count: &mut usize, references: &mut Vec<Vec<String>>) {
    match item {
        SearchItem::Entry(entry) => {
            *count += 1;
            print_entry(&entry);
        }
        SearchItem::Reference(uris) => references.push(uris),
    }
}

fn print_entry(entry: &SearchResultEntry) {
    print_value("dn", entry.object_name.as_bytes());
    for PartialAttribute { attr_type, values } in &entry.attributes {
        for value in values {
            print_value(attr_type, value);
        }
    }
    out!("");
}

/// Whether `--decode` was given: values are printed by [`print_value`], far from the arguments.
static DECODE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The text of a binary Active Directory value: a SID, GUID or security descriptor, by attribute.
fn decoded(attribute: &str, value: &[u8]) -> Option<String> {
    use ironldap::pdu::ad::{guid_string, sid_string};
    use ironldap::pdu::sddl;

    const SIDS: &[&str] = &[
        "objectSid",
        "sIDHistory",
        "tokenGroups",
        "tokenGroupsGlobalAndUniversal",
        "tokenGroupsNoGCAcceptable",
        "securityIdentifier",
        "mS-DS-CreatorSID",
    ];
    const GUIDS: &[&str] = &[
        "objectGUID",
        "schemaIDGUID",
        "attributeSecurityGUID",
        "msDS-ConsistencyGuid",
        "mS-DS-ConsistencyGuid",
        "invocationId",
        "netbootGUID",
    ];
    const DESCRIPTORS: &[&str] = &[
        "nTSecurityDescriptor",
        "msDS-AllowedToActOnBehalfOfOtherIdentity",
        "msDS-GroupMSAMembership",
        "fRSRootSecurity",
    ];
    let name = attribute.split(';').next().unwrap_or_default();
    let is = |names: &[&str]| names.iter().any(|n| n.eq_ignore_ascii_case(name));
    if is(SIDS) {
        sid_string(value)
    } else if is(GUIDS) {
        guid_string(value)
    } else if is(DESCRIPTORS) {
        sddl::security_descriptor(value)
    } else {
        None
    }
}

/// An LDIF line (RFC 2849): the value as is when it is a safe string, else in base64 after `::`; with
/// `--decode`, a SID, GUID or security descriptor as text, and other text as it reads.
fn print_value(attribute: &str, value: &[u8]) {
    let decode = DECODE.load(core::sync::atomic::Ordering::Relaxed);
    if decode && let Some(text) = decoded(attribute, value) {
        out!("{attribute}: {text}");
        return;
    }
    match printable(value, decode) {
        Some(text) => out!("{attribute}: {text}"),
        None => out!("{attribute}:: {}", base64(value)),
    }
}

/// `value` as text when it can go on an LDIF line as is: a SAFE-STRING of RFC 2849, which is ASCII only. With
/// `unicode`, for people rather than programs, other characters pass.
fn printable(value: &[u8], unicode: bool) -> Option<&str> {
    core::str::from_utf8(value).ok().filter(|text| {
        (unicode || text.is_ascii())
            && !text.starts_with([' ', ':', '<'])
            && !text.ends_with(' ')
            && !text.chars().any(char::is_control)
    })
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> shift) & 0x3f) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Parses `--vlv <before>,<after>,<target>`: a 1-based offset, or `=value`.
fn parse_vlv(text: &str) -> Result<VlvRequest, String> {
    let mut parts = text.splitn(3, ',');
    let mut count = |what: &str| -> Result<u32, String> {
        let part = parts.next().ok_or_else(|| format!("--vlv: missing {what}"))?;
        part.trim().parse().map_err(|e| format!("--vlv {what}: {e}"))
    };
    let before_count = count("the count before")?;
    let after_count = count("the count after")?;
    let target = parts.next().ok_or("--vlv: missing the target")?;
    let target = match target.strip_prefix('=') {
        Some(value) => VlvTarget::GreaterThanOrEqual(value.as_bytes().to_vec()),
        None => VlvTarget::ByOffset {
            offset: target.trim().parse().map_err(|e| format!("--vlv target: {e}"))?,
            content_count: 0,
        },
    };
    Ok(VlvRequest {
        before_count,
        after_count,
        target,
        context_id: None,
    })
}

#[cfg(test)]
mod tests {
    use super::printable;

    #[test]
    fn safe_strings_are_ascii() {
        assert_eq!(printable(b"plain: text", false), Some("plain: text"));
        for value in ["Zo\u{eb}", "\u{c9}lise", " a", "a ", ":a", "<a", "a\nb"] {
            assert_eq!(printable(value.as_bytes(), false), None, "{value:?}");
        }
        assert_eq!(printable("Zo\u{eb}".as_bytes(), true), Some("Zo\u{eb}"));
        assert_eq!(printable(b"\xff", true), None);
    }
}
