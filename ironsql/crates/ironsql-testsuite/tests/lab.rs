//! Live tests against a domain-joined SQL Server, with Windows authentication.
//!
//! Skipped unless these are set:
//!
//! - `IRONSQL_LAB_SERVER`: the server's fully qualified name (`host` or `host,port`);
//! - `RDP_USERNAME` (`DOMAIN\user`) and `RDP_PASSWORD`: a domain account that can log in.
//!
//! Optional:
//!
//! - `IRONSQL_LAB_REALM`: the Kerberos realm (defaults to the server's DNS domain, upper-cased);
//! - `IRONSQL_LAB_KDC_PROXY`: a KDC proxy URL (MS-KKDCP), such as `https://dc.example.com/KdcProxy`;
//! - `IRONSQL_LAB_KDC_PROXY_CA`: path to the KDC proxy's root CA (PEM or DER).

#![expect(clippy::unwrap_used, reason = "tests")]
#![expect(clippy::print_stderr, reason = "skip notices")]

use ironsql_tokio::{Client, Config, Credentials, SspiBackend, SspiCredentials, SspiPackage};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

struct Lab {
    server: String,
    /// `DOMAIN\user`.
    username: String,
    password: String,
}

impl Lab {
    fn get(test: &str) -> Option<Self> {
        let lab = (|| {
            Some(Self {
                server: env("IRONSQL_LAB_SERVER")?,
                username: env("RDP_USERNAME")?,
                password: env("RDP_PASSWORD")?,
            })
        })();
        if lab.is_none() {
            eprintln!("skipping {test}: IRONSQL_LAB_SERVER, RDP_USERNAME or RDP_PASSWORD is not set");
        }
        lab
    }

    fn host(&self) -> &str {
        self.server.split(',').next().unwrap_or_default()
    }

    fn account(&self) -> &str {
        self.username.rsplit('\\').next().unwrap_or_default()
    }

    fn realm(&self) -> String {
        env("IRONSQL_LAB_REALM").unwrap_or_else(|| {
            self.host()
                .split_once('.')
                .map(|(_, domain)| domain.to_ascii_uppercase())
                .unwrap_or_default()
        })
    }

    fn config(&self, credentials: SspiCredentials) -> Config {
        let mut config = Config::from_connection_string(&format!(
            "Server={};Encrypt=true;TrustServerCertificate=true;Connect Timeout=30",
            self.server
        ))
        .unwrap();
        config.credentials = Credentials::Sspi(credentials);
        config
    }

    fn sspi(&self, package: SspiPackage) -> SspiCredentials {
        let username = match package {
            SspiPackage::Kerberos => format!("{}@{}", self.account(), self.realm()),
            _ => self.username.clone(),
        };
        SspiCredentials {
            package,
            backend: SspiBackend::Portable,
            username,
            password: self.password.clone(),
            ..SspiCredentials::default()
        }
    }
}

/// The authentication scheme of the session, as SQL Server saw it.
async fn auth_scheme(client: &mut Client) -> String {
    client
        .query(
            "SELECT auth_scheme FROM sys.dm_exec_connections WHERE session_id = @@SPID",
            &[],
        )
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap()
        .get::<String>(0)
        .unwrap()
}

#[tokio::test]
async fn ntlm_login() {
    let Some(lab) = Lab::get("ntlm_login") else { return };
    let mut client = Client::connect(lab.config(lab.sspi(SspiPackage::Ntlm))).await.unwrap();
    assert_eq!(auth_scheme(&mut client).await, "NTLM");
    client.close().await.unwrap();
}

#[tokio::test]
async fn kerberos_login() {
    let Some(lab) = Lab::get("kerberos_login") else { return };
    let mut credentials = lab.sspi(SspiPackage::Kerberos);
    // Through the KDC proxy when one is given, else the KDC is found from the realm.
    credentials.kdc_url = env("IRONSQL_LAB_KDC_PROXY");
    credentials.kdc_proxy_certificate = env("IRONSQL_LAB_KDC_PROXY_CA");
    let mut client = Client::connect(lab.config(credentials)).await.unwrap();
    assert_eq!(auth_scheme(&mut client).await, "KERBEROS");
    client.close().await.unwrap();
}

/// Kerberos through a KDC proxy that is trusted through its CA only, and refused without it.
#[tokio::test]
async fn kerberos_through_kdc_proxy_with_its_ca_only() {
    let Some(lab) = Lab::get("kerberos_through_kdc_proxy_with_its_ca_only") else {
        return;
    };
    let (Some(proxy), Some(ca)) = (env("IRONSQL_LAB_KDC_PROXY"), env("IRONSQL_LAB_KDC_PROXY_CA")) else {
        eprintln!("skipping: IRONSQL_LAB_KDC_PROXY or IRONSQL_LAB_KDC_PROXY_CA is not set");
        return;
    };

    for package in [SspiPackage::Kerberos, SspiPackage::Negotiate] {
        let mut credentials = lab.sspi(package);
        // Negotiate with a UPN picks Kerberos.
        credentials.username = format!("{}@{}", lab.account(), lab.realm());
        credentials.kdc_url = Some(proxy.clone());
        credentials.kdc_proxy_certificate = Some(ca.clone());
        credentials.kdc_proxy_exclude_system_roots = true;
        let mut client = Client::connect(lab.config(credentials)).await.unwrap();
        assert_eq!(auth_scheme(&mut client).await, "KERBEROS", "{package:?}");
        client.close().await.unwrap();
    }

    // The proxy's certificate chains to the lab CA only: without it, and without the system roots, nothing
    // reaches the KDC.
    let mut credentials = lab.sspi(SspiPackage::Kerberos);
    credentials.kdc_url = Some(proxy);
    credentials.kdc_proxy_exclude_system_roots = true;
    let error = Client::connect(lab.config(credentials)).await.unwrap_err();
    assert!(error.to_string().contains("KDC proxy"), "{error}");
}

/// The connection string keys give the same result.
#[tokio::test]
async fn kdc_proxy_from_the_connection_string() {
    let Some(lab) = Lab::get("kdc_proxy_from_the_connection_string") else {
        return;
    };
    let (Some(proxy), Some(ca)) = (env("IRONSQL_LAB_KDC_PROXY"), env("IRONSQL_LAB_KDC_PROXY_CA")) else {
        eprintln!("skipping: IRONSQL_LAB_KDC_PROXY or IRONSQL_LAB_KDC_PROXY_CA is not set");
        return;
    };
    let quote = |v: &str| format!("\"{}\"", v.replace('"', "\"\""));
    let connection_string = format!(
        "Server={};Encrypt=true;TrustServerCertificate=true;Authentication=Kerberos;SSPI Library=sspi-rs;\
         User Id={};Password={};KDC Proxy={proxy};KDC Proxy Certificate={};KDC Proxy Exclude System Roots=true",
        lab.server,
        quote(&format!("{}@{}", lab.account(), lab.realm())),
        quote(&lab.password),
        quote(&ca),
    );
    let mut client = Client::connect_str(&connection_string).await.unwrap();
    assert_eq!(auth_scheme(&mut client).await, "KERBEROS");
    client.close().await.unwrap();
}
