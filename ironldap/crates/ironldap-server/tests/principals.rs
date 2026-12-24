//! Users, computers and groups that a typed name may mean, and the password of a computer, over streams in memory.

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

async fn connect(directory: Directory) -> Client {
    let (stream, end) = tokio::io::duplex(64 * 1024);
    let server = Server::new(directory, ServerConfig::default());
    tokio::spawn(async move { server.serve(end).await });
    let mut config = ClientConfig::new("dc.example.com").with_auth(Auth::Simple {
        name: ADMIN.to_owned(),
        password: PASSWORD.to_owned(),
    });
    config.allow_cleartext_password = true;
    Client::connect_over(stream, &config)
        .await
        .expect("the server accepts the password")
}

/// The domains of a forest, its trusts, and names with a domain.
#[tokio::test]
async fn names_with_a_domain() {
    use ironldap_pdu::ad::{ForestDomain, TrustAttributes};

    const CONFIGURATION: &str = "CN=Configuration,DC=example,DC=com";
    const CHILD: &str = "DC=child,DC=example,DC=com";
    let partition = |name: &str, dns: &str, context: &str, flags: &str| {
        (
            format!("CN={name},CN=Partitions,{CONFIGURATION}"),
            [
                ("objectClass", vec![String::from("crossRef")]),
                ("dnsRoot", vec![dns.to_owned()]),
                ("nETBIOSName", vec![name.to_owned()]),
                ("nCName", vec![context.to_owned()]),
                ("systemFlags", vec![flags.to_owned()]),
            ],
        )
    };
    let trust = |partner: &str, flat: &str, direction: &str, attributes: &str| {
        (
            format!("CN={partner},CN=System,{BASE}"),
            [
                ("objectClass", vec![String::from("trustedDomain")]),
                ("trustPartner", vec![partner.to_owned()]),
                ("flatName", vec![flat.to_owned()]),
                ("trustDirection", vec![direction.to_owned()]),
                ("trustAttributes", vec![attributes.to_owned()]),
            ],
        )
    };
    let mut directory = directory()
        .with_naming_context(CONFIGURATION, [("objectClass", vec!["configuration"])])
        .with_naming_context(CHILD, [("objectClass", vec!["domain"])])
        .with_entry(
            format!("CN=Partitions,{CONFIGURATION}"),
            [("objectClass", vec!["crossRefContainer"])],
        )
        .with_entry(format!("CN=System,{BASE}"), [("objectClass", vec!["container"])])
        // The same name as in the first domain, and a name of its own.
        .with_entry(
            format!("CN=Alice,{CHILD}"),
            [
                ("sAMAccountType", vec!["805306368"]),
                ("sAMAccountName", vec!["amartin"]),
                ("userPrincipalName", vec!["alice@other.example"]),
            ],
        );
    for (dn, attributes) in [
        partition("EXAMPLE", "example.com", BASE, "3"),
        partition("CHILD", "child.example.com", CHILD, "3"),
        partition("Schema", "example.com", "CN=Schema", "1"),
        trust("child.example.com", "CHILD", "3", "32"),
        trust("partner.test", "PARTNER", "2", "8"),
    ] {
        directory = directory.with_entry(dn, attributes);
    }
    let client = connect(directory).await;

    let mut domains = client.forest_domains().await.unwrap();
    domains.sort_by(|a, b| a.dns_name.cmp(&b.dns_name));
    let child = ForestDomain {
        dns_name: String::from("child.example.com"),
        netbios_name: String::from("CHILD"),
        naming_context: CHILD.to_owned(),
    };
    assert_eq!(domains.len(), 2, "{domains:?}");
    assert_eq!(domains[0], child);

    assert_eq!(ForestDomain::of_entry(&domains, &format!("CN=x,{CHILD}")), Some(&child));

    // As the port of a global catalog: the objects are there, without what they say.
    let hidden = Directory::new()
        .with_naming_context(CONFIGURATION, [("objectClass", vec!["configuration"])])
        .with_entry(
            format!("CN=Partitions,{CONFIGURATION}"),
            [("objectClass", vec!["crossRefContainer"])],
        )
        .with_entry(
            format!("CN=EXAMPLE,CN=Partitions,{CONFIGURATION}"),
            [("objectClass", vec!["crossRef"])],
        )
        .with_entry(ADMIN, [("userPassword", vec![PASSWORD])]);
    let error = connect(hidden).await.forest_domains().await.unwrap_err();
    assert!(error.to_string().contains("global catalog"), "{error}");

    let mut trusts = client.domain_trusts().await.unwrap();
    trusts.sort_by(|a, b| a.partner.cmp(&b.partner));
    assert_eq!(trusts.len(), 2);
    assert!(trusts[0].is_inbound && trusts[0].is_outbound);
    assert_eq!(trusts[0].attributes, TrustAttributes::WITHIN_FOREST);
    assert!(!trusts[1].is_inbound && trusts[1].is_outbound);
    assert_eq!(trusts[1].netbios_name.as_deref(), Some("PARTNER"));
    assert_eq!(trusts[1].attributes, TrustAttributes::FOREST_TRANSITIVE);

    let first = format!("CN=Alice Martin,{BASE}");
    let second = format!("CN=Alice,{CHILD}");
    for (name, expected) in [
        (r"EXAMPLE\AMartin", vec![&first]),
        (r"example.com\amartin", vec![&first]),
        (r"child\amartin", vec![&second]),
        (r"child.example.com.\amartin", vec![&second]),
        ("Alice@Other.example", vec![&second]),
        // Without a userPrincipalName, and with another one.
        ("amartin@example.com", vec![&first]),
        ("amartin@child.example.com", vec![&second]),
        (r"PARTNER\amartin", vec![]),
        ("amartin@partner.test", vec![]),
        // Exact, and only text.
        (r"EXAMPLE\amart", vec![]),
        (r"EXAMPLE\*", vec![]),
        ("amartin", vec![&first]),
    ] {
        // The child is below the first domain in DNS, not in the search of this one.
        let base = if name == "amartin" { &first } else { BASE };
        let found = client.find_principals_by_name(base, name, &domains).await.unwrap();
        let found: Vec<&String> = found.iter().map(|p| &p.dn).collect();
        assert_eq!(found, expected, "{name}");
    }
    for name in ["", r"EXAMPLE\", "@example.com"] {
        let error = client.find_principals_by_name(BASE, name, &domains).await.unwrap_err();
        assert!(matches!(error, Error::Config(_)), "{error}");
    }
}

#[tokio::test]
async fn principals() {
    let client = connect(directory()).await;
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

/// From the attribute to the clear password, with a decryption made up here: DPAPI-NG is the application's.
#[tokio::test]
async fn laps_password() {
    let json = r#"{"n":"Administrator","t":"1d8161b41c41cde","p":"A6a3#7%eb!5"}"#;
    let encrypted = |blob: &[u8]| {
        let mut value = vec![0; 16];
        value[8] = u8::try_from(blob.len()).unwrap();
        value.extend_from_slice(blob);
        value
    };
    let directory = directory()
        .with_entry(format!("CN=Clear,{BASE}"), [("msLAPS-Password", vec![json])])
        .with_entry(
            format!("CN=Encrypted,{BASE}"),
            [("msLAPS-EncryptedPassword", vec![encrypted(&[7, 8, 9])])],
        )
        .with_entry(
            format!("CN=Cut,{BASE}"),
            [("msLAPS-EncryptedPassword", vec![vec![0_u8; 15]])],
        )
        .with_entry(format!("CN=None,{BASE}"), [("cn", vec!["None"])]);
    let client = connect(directory).await;
    let unused = async |_: Vec<u8>| -> Result<Vec<u8>, Error> { panic!("nothing to decrypt") };

    let clear = client
        .read_laps_password(&format!("CN=Clear,{BASE}"), unused)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(clear.password, "A6a3#7%eb!5");
    let name = format!("CN=Encrypted,{BASE}");
    let decrypted = client
        .read_laps_password(&name, async |blob| {
            assert_eq!(blob, [7, 8, 9]);
            Ok(json.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect())
        })
        .await
        .unwrap();
    assert_eq!(decrypted, Some(clear));

    let error = client
        .read_laps_password(&name, async |_| Err(std::io::Error::other("no key").into()))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("no key"), "{error}");
    let error = client.read_laps_password(&format!("CN=Cut,{BASE}"), unused).await;
    assert!(matches!(error, Err(Error::Decode(_))), "{error:?}");
    let none = client.read_laps_password(&format!("CN=None,{BASE}"), unused).await;
    assert_eq!(none.unwrap(), None);
}

/// The groups of a login: nested ones, in a circle too, and the primary one.
#[tokio::test]
async fn logon_identity() {
    use ironldap_pdu::ad::sid_from_string;

    let sid = |rid: u32| sid_from_string(&format!("S-1-5-21-1-2-3-{rid}")).unwrap();
    let group = |name: &str, sid: Vec<u8>, member: String| {
        let mut members = vec![member.into_bytes()];
        if name == "Inner" {
            members.push(format!("CN=Circle,{BASE}").into_bytes());
        }
        (
            format!("CN={name},{BASE}"),
            [("objectSid", vec![sid]), ("member", members)],
        )
    };
    let mut directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["domain"])])
        .with_entry(
            ADMIN,
            [
                ("userPassword", vec![PASSWORD.as_bytes().to_vec()]),
                ("objectSid", vec![sid(1105)]),
                ("primaryGroupID", vec![b"513".to_vec()]),
            ],
        );
    for (dn, attributes) in [
        group("Inner", sid(1201), String::from("cn=admin, dc=example, dc=com")),
        group("Outer", sid(1202), format!("CN=Inner,{BASE}")),
        group("Circle", sid(1203), format!("CN=Outer,{BASE}")),
        group("Other", sid(1204), format!("CN=Somebody,{BASE}")),
        group(
            "Administrators",
            sid_from_string("S-1-5-32-544").unwrap(),
            format!("CN=Circle,{BASE}"),
        ),
    ] {
        directory = directory.with_entry(dn, attributes);
    }
    let client = connect(directory).await;

    let mut identity = client.logon_identity().await.unwrap().unwrap();
    identity.group_sids.sort();
    assert_eq!(identity.user_sid, "S-1-5-21-1-2-3-1105");
    let groups = ["1201", "1202", "1203", "513"].map(|rid| format!("S-1-5-21-1-2-3-{rid}"));
    assert_eq!(identity.group_sids, groups);
    assert_eq!(identity.server_sids, ["S-1-5-32-544"]);

    // Bound as nobody, and a user without a SID.
    client.rebind(Auth::Anonymous).await.unwrap();
    assert_eq!(client.logon_identity().await.unwrap(), None);
    let client = connect(self::directory()).await;
    assert!(matches!(client.logon_identity().await, Err(Error::Decode(_))));
}
