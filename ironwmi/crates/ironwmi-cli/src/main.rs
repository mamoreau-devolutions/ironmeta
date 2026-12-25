//! `ironwmi`: a small WMI command-line client, over DCOM or WinRM.

#![expect(clippy::print_stdout, clippy::print_stderr, reason = "command-line tool")]

mod server;

use std::process::ExitCode;
use std::sync::Arc;

use ironwmi::connector::{Login, NotificationQuery, PutInstance};
use ironwmi::pdu::flags;
use ironwmi::wmio::{AssociationQuery, CimValue, InstanceType, PathParts};
use ironwmi::wsman::{AssociationFilter, ClassSchema, Instance, PropertySchema, Value, cim_type_name};
use ironwmi::{
    AuthPackage, ContextValue, Credentials, DcomClient, KdcProxyConfig, SspiBackend, WinRmClient, WinRmConnector,
    WmiClient,
};

const USAGE: &str = "\
Usage: ironwmi <command> <host> [arguments] [options]

Commands:
  query <wql>                       run a WQL query and print the instances
  get <path>                        print the instance at an object path, such as Win32_Service.Name=\"WinRM\"
  call <path> <method> [n=v ...]    call a method of a class (static) or an instance; values are integers,
                                    true/false, or text ('quoted' to force text), or an array of
                                    them, such as @(1,2) or @('a','b')
  watch <wql>                       print the events of a WQL event query as they arrive
  create <class> [n=v ...]          create an instance of a class with these property values
  set <path> n=v [n=v ...]          change properties of the instance at a path
  delete <path>                     delete the instance at a path
  associators <path>                print the instances associated with the instance at a path
  references <path>                 print the association instances that refer to the instance at a path
  classes [superclass]              list the classes of the namespace (the subclasses of superclass); DCOM
  class <name>                      print the properties and methods of a class
  identify                          ask a WinRM server what it is (WS-Management Identify); without -u,
                                    unauthenticated, which tells only the stack version
  overview                          print what a server is, its services that should run, and its updates
  shares                            print the SMB shares
  features                          print the roles and features of a Windows Server, installed or not
  disks                             print the disks, partitions and volumes
  dfs                               print the namespaces of DFS, with their folders and targets
  replication                       print the state of DFS replication, its folders and connections
  resources                         print the quotas, file screens, file groups and storage reports
  machines                          print the virtual machines of a Hyper-V host

Options:
  -u, --user <user>          DOMAIN\\user, user@REALM or user; none for the current user, with --sspi system
  -p, --password <pass>      password (default: $IRONWMI_PASSWORD, which is not used without -u)
  -n, --namespace <ns>       WMI namespace (default: root\\cimv2, or that of what overview to machines print)
  -t, --transport <t>        dcom (default), winrm (HTTP, port 5985, message encryption), https (port 5986)
                             or credssp (HTTP with CredSSP, which delegates the credentials)
      --allow-ntlm-delegation  credssp: delegate the credentials after NTLM too, which does not prove the
                             name of the server; by default only after Kerberos
      --auth <package>       negotiate (default), ntlm or kerberos
      --sspi <library>       the security library, auto (default), sspi-rs or system (that of Windows, which
                             finds the KDC itself); not system for credssp
      --kdc <url>            KDC URL for Kerberos, such as tcp://dc.example.com:88, or a KDC proxy
                             such as https://gateway.example.com/KdcProxy
      --kdc-ca <file>        trust this CA certificate (PEM or DER) for an https:// KDC proxy
      --ca <file>            HTTPS: trust this CA certificate (PEM or DER)
      --insecure             HTTPS: accept any server certificate
      --count <n>            watch: stop after n events
      --shallow              classes: only the immediate subclasses
      --json                 overview to machines: print one line of JSON
      --timeout <seconds>    WinRM: the operation timeout the server applies (default 60)
      --context <n=v>        a WMI context property sent with every call (repeatable), such as a provider's
                             option; values as for call (integers fit in 32 bits). An IWbemContext over
                             DCOM, a typed wmi: option over WinRM
      --arch <32|64>         the provider architecture: __ProviderArchitecture and __RequiredArchitecture
                             (--arch 32 reaches the 32-bit registry view, WOW6432Node)
      --assoc-class <class>  associators: only through this association class
      --result-class <class> associators, references: only results of this class
      --role <role>          associators, references: only where the instance plays this role
      --result-role <role>   associators: only results that play this role
  -v, --verbose              log protocol details (RUST_LOG also works)

The host may carry a port (host:port): the WinRM port, or over DCOM the endpoint mapper's (default 135).
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    Dcom,
    WinRm,
    Https,
    CredSsp,
}

struct Args {
    command: String,
    host: String,
    rest: Vec<String>,
    namespace: String,
    credentials: Credentials,
    transport: Transport,
    ca: Option<Vec<u8>>,
    /// The CA of an `https://` KDC proxy.
    kdc_ca: Option<Vec<u8>>,
    insecure: bool,
    /// credssp: the credentials go to the server after NTLM too.
    allows_ntlm_delegation: bool,
    count: Option<usize>,
    /// WinRM operation timeout, in seconds.
    timeout: Option<u64>,
    /// identify without credentials.
    anonymous: bool,
    association: AssociationFilter,
    /// classes: only the immediate subclasses.
    shallow: bool,
    /// overview to machines: JSON instead of text.
    json: bool,
    /// The WMI context of every call.
    context: Vec<(String, ContextValue)>,
    verbose: bool,
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut positional = Vec::new();
    let mut user = None;
    let mut password = None;
    let mut namespace = None;
    let mut transport = Transport::Dcom;
    let mut package = AuthPackage::Negotiate;
    let mut backend = SspiBackend::Auto;
    let mut kdc = None;
    let mut kdc_ca = None;
    let mut ca = None;
    let mut insecure = false;
    let mut allows_ntlm_delegation = false;
    let mut count = None;
    let mut timeout = None;
    let mut association = AssociationFilter::default();
    let mut verbose = false;
    let mut shallow = false;
    let mut json = false;
    let mut context: Vec<(String, ContextValue)> = Vec::new();
    let mut set = |name: &str, value: ContextValue| {
        context.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        context.push((name.to_owned(), value));
    };
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or_else(|| format!("{name} needs a value"));
        match arg.as_str() {
            "-u" | "--user" => user = Some(value(&arg)?),
            "-p" | "--password" => password = Some(value(&arg)?),
            "-n" | "--namespace" => namespace = Some(value(&arg)?),
            "-t" | "--transport" => {
                transport = match value(&arg)?.to_ascii_lowercase().as_str() {
                    "dcom" => Transport::Dcom,
                    "winrm" | "http" => Transport::WinRm,
                    "https" => Transport::Https,
                    "credssp" => Transport::CredSsp,
                    other => return Err(format!("unknown transport {other}")),
                }
            }
            "--auth" => {
                package = match value(&arg)?.to_ascii_lowercase().as_str() {
                    "negotiate" => AuthPackage::Negotiate,
                    "ntlm" => AuthPackage::Ntlm,
                    "kerberos" => AuthPackage::Kerberos,
                    other => return Err(format!("unknown authentication package {other}")),
                }
            }
            "--sspi" => {
                backend = match value(&arg)?.to_ascii_lowercase().as_str() {
                    "sspi-rs" => SspiBackend::Portable,
                    "system" => SspiBackend::System,
                    "auto" => SspiBackend::Auto,
                    other => return Err(format!("--sspi is one of auto, sspi-rs, system, not {other}")),
                }
            }
            "--kdc" => kdc = Some(value(&arg)?),
            "--kdc-ca" => {
                let path = value(&arg)?;
                kdc_ca = Some(std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?);
            }
            "--ca" => {
                let path = value(&arg)?;
                ca = Some(std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?);
            }
            "--insecure" => insecure = true,
            "--allow-ntlm-delegation" => allows_ntlm_delegation = true,
            "--count" => count = Some(value(&arg)?.parse().map_err(|_| "--count needs a number".to_owned())?),
            "--assoc-class" => association.association_class = Some(value(&arg)?),
            "--result-class" => association.result_class = Some(value(&arg)?),
            "--role" => association.role = Some(value(&arg)?),
            "--result-role" => association.result_role = Some(value(&arg)?),
            "--timeout" => {
                timeout = Some(
                    value(&arg)?
                        .parse()
                        .ok()
                        .filter(|&t| t > 0)
                        .ok_or("--timeout needs a number of seconds")?,
                );
            }
            "-v" | "--verbose" => verbose = true,
            "--shallow" => shallow = true,
            "--json" => json = true,
            "--context" => {
                let (name, value) = parse_argument(&value(&arg)?)?;
                set(&name, context_value(&name, value)?);
            }
            "--arch" => {
                let bits = match value(&arg)?.as_str() {
                    "32" => 32,
                    "64" => 64,
                    other => return Err(format!("--arch is 32 or 64, not {other}")),
                };
                set("__ProviderArchitecture", ContextValue::I4(bits));
                set("__RequiredArchitecture", ContextValue::Bool(true));
            }
            "-h" | "--help" => return Err(String::new()),
            flag if flag.starts_with('-') && flag.len() > 1 => return Err(format!("unknown option {}", name_of(flag))),
            _ => positional.push(arg),
        }
    }
    let mut positional = positional.into_iter();
    let command = positional.next().ok_or("no command")?;
    let host = positional.next().ok_or("no host")?;
    // identify needs no credentials: without --user it asks unauthenticated.
    let anonymous = command == "identify" && user.is_none();
    if command == "identify" && transport == Transport::Dcom {
        transport = Transport::WinRm;
    }
    if transport == Transport::CredSsp && backend == SspiBackend::System {
        return Err("credssp works with --sspi sspi-rs only".to_owned());
    }
    if user.is_none() && password.is_some() {
        return Err("--password needs --user".to_owned());
    }
    let own_namespace = server::namespace(&command);
    let rest: Vec<_> = positional.collect();
    let most = match command.as_str() {
        "query" | "get" | "watch" | "associators" | "references" | "delete" | "classes" | "class" => 1,
        "identify" => 0,
        _ if own_namespace.is_some() => 0,
        _ => usize::MAX,
    };
    if rest.len() > most {
        return Err("too many arguments: one with spaces needs quotes".to_owned());
    }
    if json && own_namespace.is_none() {
        return Err("--json is for the commands from overview to machines".to_owned());
    }
    let namespace = namespace.unwrap_or_else(|| own_namespace.unwrap_or("root\\cimv2").to_owned());
    let password = password.or_else(|| std::env::var("IRONWMI_PASSWORD").ok());
    let credentials = match user {
        Some(user) if user.is_empty() => return Err("--user is empty".to_owned()),
        Some(user) => Credentials::new(user, password.ok_or("--password or $IRONWMI_PASSWORD is required")?),
        None if anonymous || backend == SspiBackend::System => Credentials::new("", ""),
        None => return Err("--user is required".to_owned()),
    };
    let mut credentials = credentials.with_package(package).with_backend(backend);
    if let Some(kdc) = kdc {
        credentials = credentials.with_kdc_url(kdc);
    }
    Ok(Args {
        command,
        host,
        rest,
        namespace,
        credentials,
        transport,
        ca,
        kdc_ca,
        insecure,
        allows_ntlm_delegation,
        count,
        timeout,
        anonymous,
        association,
        shallow,
        json,
        context,
        verbose,
    })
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

/// A `--context` value as a context property value: a 32-bit integer, a boolean, text or an array of one of them.
fn context_value(name: &str, value: CimValue) -> Result<ContextValue, String> {
    Ok(match value {
        CimValue::Sint64(n) => {
            ContextValue::I4(i32::try_from(n).map_err(|_| format!("--context {name}: {n} does not fit in 32 bits"))?)
        }
        CimValue::Uint64(n) => return Err(format!("--context {name}: {n} does not fit in 32 bits")),
        CimValue::Boolean(b) => ContextValue::Bool(b),
        CimValue::String(s) => ContextValue::Bstr(s),
        CimValue::Array(items) => {
            let items = items.into_iter().map(|item| context_value(name, item));
            let items = items.collect::<Result<Vec<_>, _>>()?;
            let kind = items.first().map(std::mem::discriminant);
            if kind.is_none() || items.iter().any(|i| Some(std::mem::discriminant(i)) != kind) {
                return Err(format!(
                    "--context {name}: an array holds one or more values of one type"
                ));
            }
            ContextValue::Array(items)
        }
        other => return Err(format!("--context {name}: unexpected value {other:?}")),
    })
}

/// `Class.Key="value",Other=5`, `Class=@` or `Class` → the class and the keys (as text).
fn parse_path(path: &str) -> Result<(String, Vec<(String, String)>), String> {
    let parts = PathParts::parse(path).ok_or("not an object path")?;
    Ok((parts.class, parts.keys))
}

/// A method argument `name=value`: an integer, `true` / `false`, or text (`'quoted'` or `"quoted"` to force
/// text), or an array of them, `@(1,2)`. Integers and text are converted to the parameter type by the client.
fn parse_argument(argument: &str) -> Result<(String, CimValue), String> {
    let (name, value) = argument.split_once('=').ok_or("expected name=value")?;
    let items = value.strip_prefix("@(").and_then(|v| v.strip_suffix(')'));
    let value = match items {
        Some(items) => CimValue::Array(
            split_items(items)
                .iter()
                .map(|item| parse_scalar(item.trim()))
                .collect(),
        ),
        None => parse_scalar(value),
    };
    Ok((name.to_owned(), value))
}

/// The items between the parentheses of an array: a comma in quotes does not end an item.
fn split_items(text: &str) -> Vec<String> {
    if text.trim().is_empty() {
        return Vec::new();
    }
    let mut items = Vec::new();
    let mut item = String::new();
    let mut quote = None;
    for c in text.chars() {
        if quote.is_none() && c == ',' {
            items.push(std::mem::take(&mut item));
            continue;
        }
        quote = match quote {
            Some(q) if q == c => None,
            None if matches!(c, '\'' | '"') && item.trim().is_empty() => Some(c),
            other => other,
        };
        item.push(c);
    }
    items.push(item);
    items
}

/// An integer, `true` / `false`, or text.
fn parse_scalar(value: &str) -> CimValue {
    let quoted = ['\'', '"']
        .iter()
        .find_map(|q| value.strip_prefix(*q).and_then(|v| v.strip_suffix(*q)));
    if let Some(text) = quoted {
        CimValue::String(text.to_owned())
    } else if let Ok(n) = value.parse::<i64>() {
        CimValue::Sint64(n)
    } else if let Ok(n) = value.parse::<u64>() {
        CimValue::Uint64(n)
    } else if value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("false") {
        CimValue::Boolean(value.eq_ignore_ascii_case("true"))
    } else {
        CimValue::String(value.to_owned())
    }
}

fn show_cim(value: Option<&CimValue>) -> String {
    match value {
        None | Some(CimValue::Null) => "NULL".to_owned(),
        Some(CimValue::Array(items)) => {
            let items: Vec<_> = items.iter().map(|item| show_cim(Some(item))).collect();
            format!("{{{}}}", items.join(", "))
        }
        Some(CimValue::Object(object)) => match object.as_instance() {
            Some(instance) => format!("<instance of {}>", instance.class_name()),
            None => "<class>".to_owned(),
        },
        Some(value) => match value.as_str() {
            Some(s) => s.to_owned(),
            None => match value {
                CimValue::Boolean(b) => b.to_string(),
                CimValue::Real32(f) => f.to_string(),
                CimValue::Real64(f) => f.to_string(),
                CimValue::Char16(c) => char::from_u32(u32::from(*c)).map_or_else(|| c.to_string(), String::from),
                other => other.as_i64().map_or_else(
                    || other.as_u64().map_or_else(|| format!("{other:?}"), |n| n.to_string()),
                    |n| n.to_string(),
                ),
            },
        },
    }
}

fn show_value(value: &Value) -> String {
    match value {
        Value::Null => "NULL".to_owned(),
        Value::Text(s) | Value::DateTime(s) | Value::Interval(s) => s.clone(),
        Value::Reference(r) => r.to_path(),
        Value::Instance(i) => format!("<instance of {}>", i.class_name.as_deref().unwrap_or("?")),
        Value::Array(items) => format!("{{{}}}", items.iter().map(show_value).collect::<Vec<_>>().join(", ")),
    }
}

fn print_instance(instance: &InstanceType) {
    println!(
        "{}",
        instance
            .relative_path()
            .as_deref()
            .unwrap_or_else(|| instance.class_name())
    );
    for (name, value) in instance.properties() {
        println!("  {name} = {}", show_cim(value));
    }
}

/// The type of a property or parameter as MOF writes it: `uint32`, `string[]`, `Win32_Process ref`, or the
/// class of an embedded instance (an `object` over DCOM, a `string` with `EmbeddedInstance` over WinRM).
fn type_text(property: &PropertySchema) -> String {
    use ironwmi::wmio::CimBaseType;

    let ty = property.ty;
    let base = match (ty.base, property.class.as_deref()) {
        (CimBaseType::Reference, Some(class)) => format!("{class} ref"),
        (CimBaseType::Object, Some(class)) => class.to_owned(),
        (_, Some(class)) if property.embedded => class.to_owned(),
        _ => return cim_type_name(ty),
    };
    if ty.array { format!("{base}[]") } else { base }
}

fn print_schema(schema: &ClassSchema) {
    match &schema.superclass {
        Some(superclass) => println!("class {} : {superclass}", schema.name),
        None => println!("class {}", schema.name),
    }
    // By name, as Windows lists them, whatever order the server gave.
    let mut properties: Vec<&PropertySchema> = schema.properties.iter().collect();
    properties.sort_by_key(|p| p.name.to_ascii_lowercase());
    for property in properties {
        let key = if property.key { "[key] " } else { "" };
        println!("  {key}{} {}", type_text(property), property.name);
    }
    for method in &schema.methods {
        let parameters: Vec<String> = method
            .parameters
            .iter()
            .map(|p| {
                let direction = match (p.input, p.output) {
                    (true, true) => "[in, out] ",
                    (false, true) => "[out] ",
                    _ => "[in] ",
                };
                format!("{direction}{} {}", type_text(p), p.name)
            })
            .collect();
        let returns = method.return_type.map_or_else(|| "void".to_owned(), cim_type_name);
        let modifier = if method.is_static { "static " } else { "" };
        println!("  {modifier}{returns} {}({})", method.name, parameters.join(", "));
    }
}

/// The `name=value` arguments from position `from` on.
fn values(args: &Args, from: usize) -> Result<Vec<(String, CimValue)>, String> {
    args.rest.iter().skip(from).map(|a| parse_argument(a)).collect()
}

/// Values for WinRM, in their text form.
fn winrm_values(values: &[(String, CimValue)]) -> Result<Vec<(String, Value)>, String> {
    values
        .iter()
        .map(|(name, value)| {
            Value::from_cim(value)
                .map(|v| (name.clone(), v))
                .ok_or_else(|| format!("{name}: this value cannot be sent over WinRM"))
        })
        .collect()
}

fn print_identity(identity: &ironwmi::wsman::response::Identity) {
    println!("ProductVendor = {}", identity.product_vendor);
    println!("ProductVersion = {}", identity.product_version);
    for version in &identity.protocol_versions {
        println!("ProtocolVersion = {version}");
    }
    for profile in &identity.security_profiles {
        println!("SecurityProfile = {profile}");
    }
}

/// The query of an association command.
fn association_query(references: bool, path: &str, filter: &AssociationFilter) -> AssociationQuery {
    let mut query = if references {
        AssociationQuery::references(path)
    } else {
        AssociationQuery::associators(path)
    };
    if let Some(class) = &filter.association_class {
        query = query.association_class(class);
    }
    if let Some(class) = &filter.result_class {
        query = query.result_class(class);
    }
    if let Some(role) = &filter.role {
        query = query.role(role);
    }
    if let Some(role) = &filter.result_role {
        query = query.result_role(role);
    }
    query
}

/// The object path of a WinRM instance from the keys of its class: `Class.Key="value"`, `Class=@` for a
/// singleton (reference keys hold the path of the instance they refer to); `None` when a key has no value.
fn instance_path(class: &str, keys: &[&str], instance: &Instance) -> Option<String> {
    if keys.is_empty() {
        return Some(format!("{class}=@"));
    }
    let mut path = class.to_owned();
    for (i, key) in keys.iter().enumerate() {
        let value = match instance.get(key)? {
            Value::Reference(reference) => reference.to_path(),
            _ => instance.text(key)?.to_owned(),
        };
        path.push(if i == 0 { '.' } else { ',' });
        path.push_str(&format!(
            "{key}=\"{}\"",
            value.replace('\\', "\\\\").replace('"', "\\\"")
        ));
    }
    Some(path)
}

/// Prints a WinRM instance, headed by its object path: the one the server gave, or one built from the keys of
/// the class definition.
async fn print_winrm(client: &mut WinRmClient, instance: &Instance) {
    let header = match instance.class_name.as_deref() {
        // The server gave the object path (EnumerateObjectAndEPR).
        _ if instance.reference.is_some() => instance.reference.as_ref().map(|r| r.to_path()).unwrap_or_default(),
        None => "(selected properties)".to_owned(),
        Some(class) => match client.class_schema(class).await {
            Ok(schema) => {
                let keys: Vec<&str> = schema.keys().collect();
                instance_path(class, &keys, instance).unwrap_or_else(|| class.to_owned())
            }
            // No class definition (a server without the CIM-XML resource): the class name alone.
            Err(_) => class.to_owned(),
        },
    };
    println!("{header}");
    for (name, value) in &instance.properties {
        println!("  {name} = {}", show_value(value));
    }
}

/// Accepts any server certificate (`--insecure`), still checking the handshake signatures.
#[derive(Debug)]
struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn tls_config(ca: Option<&[u8]>, insecure: bool) -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    let config = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
            .with_no_client_auth()
    } else {
        let ca = ca.ok_or("https needs --ca <file> or --insecure")?;
        let ca = if ca.starts_with(b"-----BEGIN") {
            CertificateDer::from_pem_slice(ca).map_err(|e| format!("CA certificate: {e}"))?
        } else {
            CertificateDer::from(ca.to_vec())
        };
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca).map_err(|e| format!("CA certificate: {e}"))?;
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    Ok(Arc::new(config))
}

enum Client {
    Dcom(Box<WmiClient>),
    WinRm(Box<WinRmClient>),
}

async fn connect(args: &Args) -> Result<Client, Box<dyn std::error::Error>> {
    let credentials = args.credentials.clone();
    let kdc_proxy = KdcProxyConfig {
        ca_certificate: args.kdc_ca.clone(),
        ..KdcProxyConfig::default()
    };
    let mut client = match args.transport {
        Transport::Dcom => {
            // host:port names the endpoint mapper's port (default 135).
            let (host, port) = match args.host.rsplit_once(':') {
                Some((host, port)) if !host.contains(':') => (
                    host,
                    Some(port.parse::<u16>().map_err(|_| format!("bad port in {}", args.host))?),
                ),
                _ => (args.host.as_str(), None),
            };
            let mut dcom = DcomClient::new(host, credentials).with_network_client(kdc_proxy.network_client());
            if let Some(port) = port {
                dcom = dcom.with_resolver_port(port);
            }
            Client::Dcom(Box::new(
                WmiClient::connect_with(dcom, Login::new(&args.namespace)).await?,
            ))
        }
        Transport::WinRm | Transport::Https | Transport::CredSsp => {
            let connector = match args.transport {
                Transport::Https => {
                    WinRmConnector::https(&args.host, credentials, tls_config(args.ca.as_deref(), args.insecure)?)
                }
                Transport::CredSsp => {
                    let connector = WinRmConnector::credssp(&args.host, credentials);
                    if args.allows_ntlm_delegation {
                        connector.allow_ntlm_delegation()
                    } else {
                        connector
                    }
                }
                _ => WinRmConnector::http(&args.host, credentials),
            };
            let connector = match server::max_envelope_size(&args.command) {
                Some(octets) => connector.with_max_envelope_size(octets),
                None => connector,
            };
            Client::WinRm(Box::new(
                connector.with_kdc_proxy(kdc_proxy).connect(&args.namespace).await?,
            ))
        }
    };
    if let (Some(seconds), Client::WinRm(client)) = (args.timeout, &mut client) {
        client.set_operation_timeout(std::time::Duration::from_secs(seconds));
    }
    if !args.context.is_empty() {
        match &mut client {
            Client::Dcom(client) => {
                let mut context = ironwmi::new_context();
                context.properties = args.context.clone();
                client.set_context(Some(context));
            }
            Client::WinRm(client) => client.set_options(ironwmi::winrm::context_options(&args.context)),
        }
    }
    Ok(client)
}

fn argument<'a>(args: &'a Args, index: usize, what: &str) -> Result<&'a str, String> {
    args.rest
        .get(index)
        .map(String::as_str)
        .ok_or_else(|| format!("{} needs {what}", args.command))
}

async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    if !matches!(
        args.command.as_str(),
        "query"
            | "get"
            | "call"
            | "watch"
            | "associators"
            | "references"
            | "identify"
            | "create"
            | "set"
            | "delete"
            | "classes"
            | "class"
    ) && server::namespace(&args.command).is_none()
    {
        return Err("unknown command".into());
    }
    if args.anonymous {
        let identity = match args.transport {
            Transport::Https => {
                ironwmi::identify_https(&args.host, tls_config(args.ca.as_deref(), args.insecure)?).await?
            }
            _ => ironwmi::identify(&args.host).await?,
        };
        print_identity(&identity);
        return Ok(());
    }
    let mut client = connect(&args).await?;
    match (args.command.as_str(), &mut client) {
        ("query", Client::Dcom(client)) => {
            for instance in client.query_instances(argument(&args, 0, "a WQL query")?).await? {
                print_instance(&instance);
            }
        }
        ("query", Client::WinRm(client)) => {
            for instance in client.query_with_references(argument(&args, 0, "a WQL query")?).await? {
                print_winrm(client, &instance).await;
            }
        }
        ("get", Client::Dcom(client)) => print_instance(&client.get_instance(argument(&args, 0, "a path")?).await?),
        ("get", Client::WinRm(client)) => {
            let (class, keys) = parse_path(argument(&args, 0, "a path")?)?;
            let selectors: Vec<(&str, &str)> = keys.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
            let instance = client.get(&class, &selectors).await?;
            print_winrm(client, &instance).await;
        }
        ("call", client) => {
            let path = argument(&args, 0, "a path")?;
            let method = argument(&args, 1, "a method")?;
            let arguments = args
                .rest
                .iter()
                .skip(2)
                .map(|a| parse_argument(a))
                .collect::<Result<Vec<_>, _>>()?;
            match client {
                Client::Dcom(client) => {
                    let output = client
                        .call_method(path, method, arguments.iter().map(|(n, v)| (n.as_str(), v.clone())))
                        .await?;
                    if let Some(output) = output {
                        for (name, value) in output.properties() {
                            println!("{name} = {}", show_cim(value));
                        }
                    }
                }
                Client::WinRm(client) => {
                    let (class, keys) = parse_path(path)?;
                    let selectors: Vec<(&str, &str)> = keys.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
                    let parameters: Vec<(&str, CimValue)> =
                        arguments.iter().map(|(n, v)| (n.as_str(), v.clone())).collect();
                    for (name, value) in client.invoke_typed(&class, &selectors, method, &parameters).await? {
                        println!("{name} = {}", show_cim(value.as_ref()));
                    }
                }
            }
        }
        ("watch", Client::Dcom(client)) => {
            let query = NotificationQuery::new(argument(&args, 0, "a WQL event query")?);
            let mut subscription = client.exec_notification_query(&query).await?;
            let mut seen = 0;
            while args.count.is_none_or(|count| seen < count) {
                for event in subscription.next_events(10, 1000).await? {
                    if let Some(instance) = event.object.as_instance() {
                        print_instance(instance);
                    }
                    seen += 1;
                }
            }
            subscription.close().await?;
        }
        ("watch", Client::WinRm(client)) => {
            let mut subscription = client.subscribe(argument(&args, 0, "a WQL event query")?).await?;
            let mut seen = 0;
            while args.count.is_none_or(|count| seen < count) {
                for event in client.next_events(&mut subscription, 10, 5000).await? {
                    print_winrm(client, &event).await;
                    seen += 1;
                }
            }
            client.unsubscribe(subscription).await?;
        }
        (command @ ("associators" | "references"), client) => {
            let references = command == "references";
            let path = argument(&args, 0, "a path")?;
            match client {
                Client::Dcom(client) => {
                    for instance in client
                        .query_associations(&association_query(references, path, &args.association))
                        .await?
                    {
                        print_instance(&instance);
                    }
                }
                Client::WinRm(client) => {
                    let (class, keys) = parse_path(path)?;
                    let selectors: Vec<(&str, &str)> = keys.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
                    let instances = if references {
                        client.references(&class, &selectors, &args.association).await?
                    } else {
                        client.associators(&class, &selectors, &args.association).await?
                    };
                    for instance in &instances {
                        print_winrm(client, instance).await;
                    }
                }
            }
        }
        ("create", client) => {
            let class = argument(&args, 0, "a class")?;
            let values = values(&args, 1)?;
            match client {
                Client::Dcom(client) => {
                    let mut instance = client.get_class(class).await?.spawn_instance();
                    for (name, value) in &values {
                        instance.set(name, value.clone())?;
                    }
                    let mut request = PutInstance::new(instance);
                    request.flags = flags::CREATE_ONLY;
                    client.put_instance(&request).await?;
                    println!("created");
                }
                Client::WinRm(client) => {
                    let properties = winrm_values(&values)?;
                    let properties: Vec<(&str, Value)> =
                        properties.iter().map(|(n, v)| (n.as_str(), v.clone())).collect();
                    let reference = client.create(class, &properties).await?;
                    println!("created {}", reference.to_path());
                }
            }
        }
        ("set", client) => {
            let path = argument(&args, 0, "a path")?;
            let values = values(&args, 1)?;
            if values.is_empty() {
                return Err("set needs name=value arguments".into());
            }
            match client {
                Client::Dcom(client) => {
                    let mut instance = client.get_instance(path).await?;
                    for (name, value) in &values {
                        instance.set(name, value.clone())?;
                    }
                    let mut request = PutInstance::new(instance);
                    request.flags = flags::UPDATE_ONLY;
                    client.put_instance(&request).await?;
                }
                Client::WinRm(client) => {
                    let (class, keys) = parse_path(path)?;
                    let selectors: Vec<(&str, &str)> = keys.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
                    // As `winrm set`: the whole instance, with the new values, goes back.
                    let mut instance = client.get(&class, &selectors).await?;
                    for (name, value) in winrm_values(&values)? {
                        match instance
                            .properties
                            .iter_mut()
                            .find(|(n, _)| n.eq_ignore_ascii_case(&name))
                        {
                            Some((_, existing)) => *existing = value,
                            None => return Err(format!("{class} has no property {name}").into()),
                        }
                    }
                    let properties: Vec<(&str, Value)> = instance
                        .properties
                        .iter()
                        .map(|(n, v)| (n.as_str(), v.clone()))
                        .collect();
                    client.put(&class, &selectors, &properties).await?;
                }
            }
            println!("updated");
        }
        ("delete", client) => {
            let path = argument(&args, 0, "a path")?;
            match client {
                Client::Dcom(client) => client.delete_instance(path).await?,
                Client::WinRm(client) => {
                    let (class, keys) = parse_path(path)?;
                    let selectors: Vec<(&str, &str)> = keys.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
                    client.delete(&class, &selectors).await?;
                }
            }
            println!("deleted");
        }
        ("classes", Client::Dcom(client)) => {
            let mut request = ironwmi::connector::ClassEnum::new(args.rest.first().map_or("", String::as_str));
            if args.shallow {
                request.flags |= flags::SHALLOW;
            }
            let mut results = client.class_enum(&request, 64).await?;
            let mut names = Vec::new();
            while let Some(page) = results.next_page().await? {
                names.extend(
                    page.objects
                        .iter()
                        .filter_map(|unit| unit.object.as_class()?.name().map(str::to_owned)),
                );
            }
            names.sort_by_key(|name| name.to_ascii_lowercase());
            for name in names {
                println!("{name}");
            }
        }
        ("classes", Client::WinRm(_)) => {
            return Err("classes needs DCOM: WS-Management does not enumerate WMI classes".into());
        }
        ("class", Client::Dcom(client)) => {
            print_schema(&ClassSchema::from_class(
                &client.get_class(argument(&args, 0, "a class")?).await?,
            ));
        }
        ("class", Client::WinRm(client)) => print_schema(&client.class_schema(argument(&args, 0, "a class")?).await?),
        ("identify", Client::WinRm(client)) => print_identity(&client.identify().await?),
        ("identify", Client::Dcom(_)) => unreachable!("identify uses WinRM"),
        (command, client) => {
            let sections = match client {
                Client::Dcom(client) => server::read(command, &**client).await?,
                Client::WinRm(client) => server::read(command, &mut **client).await?,
            };
            print!(
                "{}",
                if args.json {
                    server::json(&sections)
                } else {
                    server::text(&sections)
                }
            );
        }
    }
    match client {
        Client::Dcom(client) => client.close().await?,
        Client::WinRm(client) => client.close().await?,
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(error) => {
            if !error.is_empty() {
                eprintln!("ironwmi: {error}\n");
            }
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    if args.verbose {
        tracing_subscriber::fmt()
            .with_max_level(tracing_subscriber::filter::LevelFilter::DEBUG)
            .with_writer(std::io::stderr)
            .init();
    } else if std::env::var_os("RUST_LOG").is_some() {
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .init();
    }
    match run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ironwmi: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(
            parse_path(r#"Win32_Service.Name="Win\"RM",Other=5"#).unwrap(),
            (
                "Win32_Service".to_owned(),
                vec![
                    ("Name".to_owned(), "Win\"RM".to_owned()),
                    ("Other".to_owned(), "5".to_owned())
                ]
            )
        );
        assert_eq!(parse_path("Win32_OperatingSystem=@").unwrap().1, []);
        assert_eq!(
            parse_path(r#"\\.\root\cimv2:Win32_Process.Handle="4""#).unwrap().0,
            "Win32_Process"
        );
        assert!(parse_path(r#"X.Name="open"#).is_err());
        // Colons in key values: these named class `"` and `\Windows"`.
        assert_eq!(
            parse_path(r#"Win32_LogicalDisk.DeviceID="C:""#).unwrap(),
            (
                "Win32_LogicalDisk".to_owned(),
                vec![("DeviceID".to_owned(), "C:".to_owned())]
            )
        );
        assert_eq!(
            parse_path(r#"\\.\root\cimv2:Win32_Directory.Name="C:\\Windows""#).unwrap(),
            (
                "Win32_Directory".to_owned(),
                vec![("Name".to_owned(), "C:\\Windows".to_owned())]
            )
        );
    }

    #[test]
    fn arguments() {
        assert_eq!(parse_argument("Priority=32").unwrap().1, CimValue::Sint64(32));
        assert_eq!(parse_argument("Name='32'").unwrap().1, CimValue::String("32".into()));
        assert_eq!(parse_argument("Flag=TRUE").unwrap().1, CimValue::Boolean(true));
        assert_eq!(
            parse_argument("CommandLine=cmd.exe /c x=1").unwrap().1,
            CimValue::String("cmd.exe /c x=1".into())
        );
        assert!(parse_argument("nothing").is_err());
    }

    #[test]
    fn associations() {
        let filter = AssociationFilter {
            association_class: Some("Win32_DependentService".into()),
            role: Some("Dependent".into()),
            result_class: Some("Win32_Service".into()),
            result_role: Some("Antecedent".into()),
        };
        assert_eq!(
            association_query(false, "X=@", &filter).to_wql().as_deref(),
            Some(
                "ASSOCIATORS OF {X=@} WHERE AssocClass=Win32_DependentService ResultClass=Win32_Service Role=Dependent ResultRole=Antecedent"
            )
        );
        assert_eq!(
            association_query(true, "X=@", &filter).to_wql().as_deref(),
            Some("REFERENCES OF {X=@} WHERE ResultClass=Win32_Service Role=Dependent")
        );

        let service = Instance::new("Win32_Service", "").with("Name", Value::Text(r#"a"b\c"#.into()));
        assert_eq!(
            instance_path("Win32_Service", &["Name"], &service).unwrap(),
            r#"Win32_Service.Name="a\"b\\c""#
        );
        assert_eq!(
            instance_path("Win32_OperatingSystem", &[], &service).unwrap(),
            "Win32_OperatingSystem=@"
        );
        assert!(instance_path("Win32_Service", &["Missing"], &service).is_none());
        let dependency = Instance::new("Win32_DependentService", "").with(
            "Antecedent",
            Value::Reference(ironwmi::wsman::Reference::new(
                "root\\cimv2",
                "Win32_Service",
                &[("Name", "RpcSs")],
            )),
        );
        assert_eq!(
            instance_path("Win32_DependentService", &["Antecedent"], &dependency).unwrap(),
            r#"Win32_DependentService.Antecedent="Win32_Service.Name=\"RpcSs\"""#
        );
    }

    #[test]
    fn options() {
        let args = parse_args(
            [
                "query",
                "host",
                "SELECT * FROM X",
                "-u",
                "D\\u",
                "-p",
                "pw",
                "-t",
                "https",
                "--insecure",
            ]
            .map(String::from),
        )
        .unwrap();
        assert_eq!(args.transport, Transport::Https);
        assert_eq!(args.rest, ["SELECT * FROM X"]);
        assert!(parse_args(["query", "host", "-t", "smoke"].map(String::from)).is_err());
        let with_timeout =
            parse_args(["query", "h", "-u", "u", "-p", "p", "--timeout", "300"].map(String::from)).unwrap();
        assert_eq!(with_timeout.timeout, Some(300));
        assert!(parse_args(["query", "h", "-u", "u", "-p", "p", "--timeout", "0"].map(String::from)).is_err());
    }

    /// What may be a password stays out of the errors, which a script may log.
    #[tokio::test]
    async fn errors_do_not_show_what_was_mistyped() {
        for (expected, args) in [
            ("unknown option --password...", &["query", "h", "--password=secret"][..]),
            ("unknown option -p...", &["query", "h", "-psecret"]),
            ("unknown option -p...", &["query", "h", "-p=secret"]),
            ("unknown option -é", &["query", "h", "-é"]),
            ("unknown option --frobnicate", &["query", "h", "--frobnicate"]),
            ("expected name=value", &["query", "h", "--context", "secret"]),
            ("unknown command", &["-u", "u", "-p", "my", "secret", "query", "h"]),
            (
                "--json is for the commands from overview to machines",
                &["query", "h", "-u", "u", "-p", "p", "--json"],
            ),
            (
                "too many arguments: one with spaces needs quotes",
                &["query", "h", "SELECT", "*", "-u", "u", "-p", "p"],
            ),
            (
                "too many arguments: one with spaces needs quotes",
                &["shares", "h", "secret", "-u", "u", "-p", "p"],
            ),
        ] {
            let error = match parse_args(args.iter().copied().map(String::from)) {
                Ok(args) => run(args).await.expect_err("a wrong command line").to_string(),
                Err(error) => error,
            };
            assert_eq!(error, expected);
        }
        assert_eq!(parse_argument("secret").expect_err("no name"), "expected name=value");
        assert_eq!(
            parse_path("X.Name=\"secret").expect_err("no path"),
            "not an object path"
        );
    }

    #[test]
    fn security_library() {
        let parse = |options: &[&str]| parse_args(["query", "h"].iter().chain(options).map(|&arg| arg.to_owned()));
        let account = ["-u", "u", "-p", "p"];
        for (name, expected) in [
            ("auto", SspiBackend::Auto),
            ("SSPI-RS", SspiBackend::Portable),
            ("system", SspiBackend::System),
        ] {
            let args = parse(&[&account[..], &["--sspi", name]].concat()).unwrap();
            assert_eq!(args.credentials.backend, expected);
        }
        assert_eq!(parse(&account).unwrap().credentials.backend, SspiBackend::Auto);
        let current = parse(&["--sspi", "system"]).unwrap().credentials;
        assert_eq!((current.username.as_str(), current.password.as_str()), ("", ""));
        assert_eq!(parse(&[]).err().unwrap(), "--user is required");
        // Not somebody else than whom the password is for.
        let error = parse(&["--sspi", "system", "-p", "p"]).err().unwrap();
        assert_eq!(error, "--password needs --user");
        let error = parse(&["--sspi", "system", "-u", "", "-p", "p"]).err().unwrap();
        assert_eq!(error, "--user is empty");
        assert!(parse(&["--sspi", "windows"]).is_err());
        assert!(parse(&["--sspi", "system", "-t", "credssp"]).is_err());
    }

    #[test]
    fn ntlm_delegation_is_off_by_default() {
        let parse = |options: &[&str]| {
            let args = ["query", "h", "-t", "credssp", "-u", "u", "-p", "p"];
            parse_args(args.iter().chain(options).map(|&arg| arg.to_owned())).unwrap()
        };
        assert!(!parse(&[]).allows_ntlm_delegation);
        assert!(parse(&["--allow-ntlm-delegation"]).allows_ntlm_delegation);
    }

    #[test]
    fn context() {
        let parse = |extra: &[&str]| {
            let mut args = vec!["query", "h", "-u", "u", "-p", "p"];
            args.extend_from_slice(extra);
            parse_args(args.into_iter().map(String::from))
        };
        let args = parse(&[
            "--arch",
            "64",
            "--context",
            "Tag='7'",
            "--context",
            "__ProviderArchitecture=32",
        ])
        .unwrap();
        assert_eq!(
            args.context,
            [
                ("__RequiredArchitecture".to_owned(), ContextValue::Bool(true)),
                ("Tag".to_owned(), ContextValue::Bstr("7".into())),
                ("__ProviderArchitecture".to_owned(), ContextValue::I4(32)),
            ]
        );
        let ports = parse(&["--context", "LocalPort=@('51433','51434')", "--context", "Ids=@(1, 2)"]).unwrap();
        let expected = [
            ("LocalPort".to_owned(), vec!["51433", "51434"].into()),
            ("Ids".to_owned(), vec![1, 2].into()),
        ];
        assert_eq!(ports.context, expected);
        for bad in ["A=@()", "A=@(1,'x')", "A=@(5000000000)"] {
            assert!(parse(&["--context", bad]).is_err(), "{bad}");
        }
        assert!(parse(&["--arch", "16"]).is_err());
        assert!(parse(&["--context", "Big=5000000000"]).is_err());
        assert!(parse(&["--context", "novalue"]).is_err());
    }
}
