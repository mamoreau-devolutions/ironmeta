//! A WinRM proxy that terminates CredSSP, for checking a Windows client against it. It listens on
//! `<address>:<port>` for `<seconds>` (arguments: port, seconds, address; 15985, 120 and `127.0.0.1` by
//! default), accepts the account `TEST\alice` / `proxy-secret` with CredSSP (and NTLM), prints each request
//! and each client identity it verified, and relays to an in-process ironwmi-server with other credentials.
//!
//! Kerberos inside CredSSP instead, for a domain user: see [`kerberos`].
//!
//! The Windows client must be allowed to delegate fresh credentials to `wsman/*` (the
//! `AllowFreshCredentials` and `AllowFreshCredentialsWhenNTLMOnly` policies), its WinRM client must allow
//! CredSSP (`Set-Item WSMan:\localhost\Client\Auth\CredSSP $true`), and it must name the server by host
//! name (its FQDN was checked), not `localhost`:
//!
//! ```powershell
//! $c = New-Object PSCredential('TEST\alice', (ConvertTo-SecureString 'proxy-secret' -AsPlainText -Force))
//! $s = New-CimSession -ComputerName $env:COMPUTERNAME -Port 15985 -Authentication CredSsp -Credential $c
//! Get-CimInstance -CimSession $s -ClassName Win32_Process
//! winrm enumerate wmi/root/cimv2/Win32_Process -r:http://$($env:COMPUTERNAME):15985/wsman -auth:credssp `
//!     -u:TEST\alice -p:proxy-secret
//! ```

#![allow(clippy::unwrap_used, clippy::print_stdout)]

use ironwmi_proxy::{ClientIdentity, Decision, Upstream, WinRmProxy};
use ironwmi_server::{CredSspService, KerberosService, Repository, ServerConfig, WinRmServer};
use ironwmi_tokio::wsman::inspect::RequestInfo;
use ironwmi_tokio::wsman::{Instance, Value};
use ironwmi_tokio::{Credentials, WinRmConnector};

struct Printing(WinRmConnector);

impl Upstream for Printing {
    fn connector(&self, user: &str) -> Option<WinRmConnector> {
        println!("client: {user}");
        Some(self.0.clone())
    }

    fn connector_for(&self, identity: &ClientIdentity) -> Option<WinRmConnector> {
        println!("client: {identity} ({:?})", identity.method);
        Some(self.0.clone())
    }
}

/// A self-signed certificate, as WinRM's CredSSP listener uses.
fn certificate() -> CredSspService {
    use picky::hash::HashAlgorithm;
    use picky::key::PrivateKey;
    use picky::signature::SignatureAlgorithm;
    use picky::x509::certificate::CertificateBuilder;
    use picky::x509::date::UtcDate;
    use picky::x509::name::DirectoryName;

    // RSA, as Windows' own CredSSP certificate.
    let key = PrivateKey::generate_rsa(2048).unwrap();
    let certificate = CertificateBuilder::new()
        .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap())
        .self_signed(DirectoryName::new_common_name("WSMan"), &key)
        .signature_hash_type(SignatureAlgorithm::RsaPkcs1v15(HashAlgorithm::SHA2_256))
        .build()
        .unwrap();
    CredSspService::new(vec![certificate.to_der().unwrap()], key.to_pkcs8().unwrap()).unwrap()
}

/// With `IRONWMI_STANDIN_SPN_HOST`, `IRONWMI_STANDIN_SPN_ACCOUNT`, `IRONWMI_STANDIN_SPN_PASSWORD` (a domain
/// account with the SPNs `HTTP/<host>` and `WSMAN/<host>`), `IRONWMI_STANDIN_REALM`, `IRONWMI_STANDIN_KDC`
/// (`tcp://dc:88`) and `IRONWMI_STANDIN_USER`: Kerberos inside CredSSP for that user, with the account's key,
/// instead of the `TEST\alice` account. With `IRONWMI_STANDIN_GATEWAY_SHAPE` as well, the configuration has the
/// shape Devolutions Gateway gives it: a first service name no client asks for, the others added with their keys.
fn kerberos() -> Option<(String, KerberosService)> {
    let var = |name: &str| std::env::var(format!("IRONWMI_STANDIN_{name}")).ok();
    let (host, account, password) = (var("SPN_HOST")?, var("SPN_ACCOUNT")?, var("SPN_PASSWORD")?);
    let (realm, user, kdc) = (var("REALM")?.to_uppercase(), var("USER")?, var("KDC")?);
    let key = KerberosService::aes256_key(&password, &format!("{realm}{account}")).unwrap();
    // Windows CredSSP clients ask for a ticket for `WSMAN/<host>`, other clients for `HTTP/<host>`. Both ask
    // for user-to-user: the acceptor gets a ticket-granting ticket of its own, for the account, from the KDC.
    let alias = format!("alias-{host}");
    let (first, added): (&[&str], Vec<&str>) = if var("GATEWAY_SHAPE").is_some() {
        (&["HTTP", &alias], vec!["HTTP", "WSMAN"])
    } else {
        (&["HTTP", &host], vec!["WSMAN"])
    };
    let mut properties = ironwmi_server::sspi::kerberos::ServerProperties::new(
        first,
        Some(ironwmi_server::sspi::CredentialsBuffers::AuthIdentity(
            ironwmi_server::sspi::AuthIdentityBuffers::from_utf8(&account, &realm, &password),
        )),
        std::time::Duration::from_secs(300),
        Some(key.clone().into()),
        std::sync::Arc::default(),
    )
    .unwrap();
    for service in &added {
        properties
            .add_service_key(&[service, &host], key.clone().into())
            .unwrap();
    }
    let config = ironwmi_server::sspi::KerberosServerConfig {
        kerberos_config: ironwmi_server::sspi::KerberosConfig::new(
            ironwmi_server::sspi::KdcResolution::KdcUrl(Some(kdc.parse().unwrap())),
            "PROXY".to_owned(),
        ),
        server_properties: properties,
    };
    println!(
        "Kerberos: {} first, then {added:?} for {host}, for {user}",
        first.join("/")
    );
    let kdc_client = ironwmi_tokio::KdcProxyConfig::default().network_client();
    Some((user, KerberosService::from_config(config).with_kdc_client(kdc_client)))
}

/// Forwards every request, printing what it is.
fn log(user: &str, request: &RequestInfo, _envelope: &str) -> Decision {
    println!("{user}: {:?} {}", request.operation, request.resource_uri);
    Decision::Allow
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_max_level(if std::env::var_os("IRONWMI_STANDIN_DEBUG").is_some() {
            tracing::Level::DEBUG
        } else {
            tracing::Level::INFO
        })
        .with_writer(std::io::stderr)
        .init();
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().and_then(|p| p.parse().ok()).unwrap_or(15985);
    let seconds: u64 = args.next().and_then(|s| s.parse().ok()).unwrap_or(120);
    let address: std::net::IpAddr = args
        .next()
        .and_then(|a| a.parse().ok())
        .unwrap_or_else(|| [127, 0, 0, 1].into());

    let mut repository = Repository::new();
    for (name, handle) in [("System", "4"), ("standin.exe", "100")] {
        repository.add(
            "root\\cimv2",
            Instance::new("Win32_Process", "")
                .with("Name", Value::Text(name.into()))
                .with("Handle", Value::Text(handle.into())),
        );
    }
    let server = WinRmServer::start(ServerConfig::with_user("service", "server secret"), repository)
        .await
        .unwrap();
    let upstream = Printing(WinRmConnector::http(
        &server.address().to_string(),
        Credentials::new("service".to_owned(), "server secret".to_owned()),
    ));
    let config = match kerberos() {
        Some((user, service)) => ServerConfig::with_user(user, "not used for Kerberos").with_kerberos(service),
        None => ServerConfig::with_user("alice", "proxy-secret"),
    }
    .with_credssp(certificate());
    let proxy = WinRmProxy::bind((address, port).into(), config, upstream, log)
        .await
        .unwrap();
    println!("listening on {}", proxy.address());
    tokio::time::sleep(std::time::Duration::from_secs(seconds)).await;
}
