//! Users, computers and groups that a typed name may mean, over streams in memory.

use ironldap_pdu::ad::{Principal, PrincipalKind};
use ironldap_server::{Directory, Server, ServerConfig};
use ironldap_tokio::{Auth, Client, ClientConfig, Error};

const BASE: &str = "DC=example,DC=com";
const ADMIN: &str = "CN=Admin,DC=example,DC=com";
const PASSWORD: &str = "P@ssw0rd";

fn directory() -> Directory {
    let mut directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["domain"])])
        .with_entry(ADMIN, [("userPassword", vec![PASSWORD])]);
    for (cn, account_type, account, more) in [
        ("Alice Martin", "805306368", "amartin", ("givenName", "Alice")),
        (
            "Martin Roy",
            "805306368",
            "mroy",
            ("userPrincipalName", "roy@example.com"),
        ),
        ("MARTIN-PC", "805306369", "MARTIN-PC$", ("displayName", "MARTIN-PC$")),
        ("Martins", "268435456", "Martins", ("description", "global")),
        (
            "Local Martins",
            "536870912",
            "Martins L",
            ("displayName", "Martins, local"),
        ),
        ("Martin news", "268435457", "Martin news", ("description", "mail")),
        ("OTHER$", "805306370", "Martin-trust$", ("description", "a trust")),
    ] {
        directory = directory.with_entry(
            format!("CN={cn},{BASE}"),
            [
                ("sAMAccountType", vec![account_type]),
                ("sAMAccountName", vec![account]),
                ("sn", vec!["Martin"]),
                (more.0, vec![more.1]),
            ],
        );
    }
    directory
}

#[tokio::test]
async fn principals() {
    let (stream, end) = tokio::io::duplex(64 * 1024);
    let server = Server::new(directory(), ServerConfig::default());
    tokio::spawn(async move { server.serve(end).await });
    let mut config = ClientConfig::new("dc.example.com").with_auth(Auth::Simple {
        name: ADMIN.to_owned(),
        password: PASSWORD.to_owned(),
    });
    config.allow_cleartext_password = true;
    let client = Client::connect_over(stream, &config).await.unwrap();
    let find = async |text: &str, kinds: &[PrincipalKind]| {
        let found = client.find_principals(BASE, text, kinds, 0).await.unwrap();
        assert!(!found.has_more);
        let mut names: Vec<_> = found.principals.into_iter().map(|p| p.account_name).collect();
        names.sort();
        names
    };
    use PrincipalKind::{Computer, DistributionGroup, SecurityGroup, User};
    // By any of the names, but not the trust.
    assert_eq!(find("mart", &[User]).await, ["amartin", "mroy"]);
    assert_eq!(find("mart", &[Computer]).await, ["MARTIN-PC$"]);
    assert_eq!(find("mart", &[SecurityGroup]).await, ["Martins", "Martins L"]);
    assert_eq!(find("mart", &[DistributionGroup]).await, ["Martin news"]);
    assert_eq!(find("mart", &PrincipalKind::ALL).await.len(), 6);
    assert_eq!(find("mar ali", &[User]).await, ["amartin"]);
    assert_eq!(find("ROY@ex", &[User]).await, ["mroy"]);
    assert_eq!(find("*", &PrincipalKind::ALL).await, [""; 0]);
    assert_eq!(find("x)(sn=*", &PrincipalKind::ALL).await, [""; 0]);

    let one = client.find_principals(BASE, "=amartin", &[User], 1).await.unwrap();
    assert!(!one.has_more);
    assert!(matches!(&one.principals[..], [Principal { kind: User, dn, .. }] if dn.starts_with("CN=Alice Martin,")));
    let some = client.find_principals(BASE, "mart", &[User], 1).await.unwrap();
    assert_eq!((some.principals.len(), some.has_more), (1, true));
    let error = client.find_principals(BASE, "", &[User], 1).await.unwrap_err();
    assert!(matches!(error, Error::Config(_)), "{error}");
}
