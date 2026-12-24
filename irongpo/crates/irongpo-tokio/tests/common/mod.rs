//! The test servers of ironldap and ironsmb, which stand for one domain controller.

#![allow(dead_code)]

use irongpo_tokio::core::*;
use irongpo_tokio::ldap::Connector;
use irongpo_tokio::ldap::pdu::ad::NetlogonResponse;
use irongpo_tokio::smb::connector::SspiPackage;
use irongpo_tokio::{Client, Config};
use ironldap_server::Directory;
use ironsmb_server::{DfsDomain, ServerHandle, Share, User};
use tempfile::TempDir;

pub(crate) const BASE: &str = "DC=example,DC=com";
pub(crate) const CONTROLLER: &str = "dc1.example.com";
pub(crate) const PASSWORD: &str = "P@ssw0rd";
const APPLY: [u8; 16] = [
    0x8F, 0xFD, 0xAC, 0xED, 0xB3, 0xFF, 0xD1, 0x11, 0xB4, 0x1D, 0, 0xA0, 0xC9, 0x68, 0xF9, 0x39,
];

pub(crate) fn id(number: u32) -> Guid {
    Guid::new(u128::from(number))
}

pub(crate) fn policy_dn(number: u32) -> String {
    format!("CN={},CN=Policies,CN=System,{BASE}", id(number))
}

pub(crate) fn sid(parts: &[u32]) -> Vec<u8> {
    let mut sid = vec![1, u8::try_from(parts.len()).unwrap(), 0, 0, 0, 0, 0, 5];
    sid.extend(parts.iter().flat_map(|part| part.to_le_bytes()));
    sid
}

/// Owned by the administrators. All who have logged in may read, and `applies_to` gets the policy.
pub(crate) fn descriptor(applies_to: &[u32]) -> Vec<u8> {
    let mut entries = Vec::new();
    let mut add = |kind: u8, mask: u32, object: &[u8], sid: &[u8]| {
        let size = u16::try_from(8 + object.len() + sid.len()).unwrap();
        entries.extend([kind, 0]);
        entries.extend(size.to_le_bytes());
        entries.extend(mask.to_le_bytes());
        entries.extend([object, sid].concat());
    };
    add(5, 0x100, &[&[1, 0, 0, 0][..], &APPLY].concat(), &sid(applies_to));
    add(0, 0x0002_0094, &[], &sid(&[11]));
    add(0, 0x000F_00FF, &[], &sid(&[32, 544]));
    let owner = sid(&[32, 544]);
    let mut bytes = vec![1, 0, 4, 0x80, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    bytes.extend(u32::try_from(20 + owner.len()).unwrap().to_le_bytes());
    bytes.extend(owner);
    bytes.extend([4, 0]);
    bytes.extend(u16::try_from(entries.len() + 8).unwrap().to_le_bytes());
    bytes.extend([3, 0, 0, 0]);
    bytes.extend(entries);
    bytes
}

pub(crate) struct Domain {
    pub(crate) directory: Directory,
    pub(crate) sysvol: TempDir,
    /// What DFS says.
    pub(crate) targets: Vec<String>,
    pub(crate) is_writable: bool,
}

pub(crate) fn link(numbers: &[(u32, u32)]) -> Vec<u8> {
    let links = numbers.iter().map(|(number, options)| GpoLink {
        gpo: policy_dn(*number),
        options: *options,
    });
    GpoLinks { links: links.collect() }.to_string().into_bytes()
}

impl Domain {
    pub(crate) fn new() -> Self {
        let configuration = format!("CN=Configuration,{BASE}");
        let account = |name: &str, last: u32, group: u32| {
            [
                ("objectClass", vec![b"user".to_vec()]),
                ("sAMAccountName", vec![name.into()]),
                ("userPassword", vec![PASSWORD.into()]),
                ("objectSid", vec![sid(&[21, 1, 2, 3, last])]),
                ("tokenGroups", vec![sid(&[21, 1, 2, 3, group]), sid(&[32, 545])]),
            ]
        };
        let directory = Directory::new()
            .with_naming_context(
                BASE,
                [
                    ("objectClass", vec![b"domainDNS".to_vec()]),
                    ("gPLink", vec![link(&[(1, 0)])]),
                ],
            )
            .with_naming_context(configuration.as_str(), [("objectClass", vec!["configuration"])])
            .with_entry(
                format!("CN=HQ,CN=Sites,{configuration}"),
                [
                    ("objectClass", vec![b"site".to_vec()]),
                    ("gPLink", vec![link(&[(5, 0)])]),
                ],
            )
            .with_entry(
                format!("CN=10.0.0.0/8,CN=Subnets,CN=Sites,{configuration}"),
                [
                    ("cn", vec!["10.0.0.0/8".to_owned()]),
                    ("siteObject", vec![format!("CN=HQ,CN=Sites,{configuration}")]),
                ],
            )
            .with_entry(
                format!("OU=Staff,{BASE}"),
                [
                    ("objectClass", vec![b"organizationalUnit".to_vec()]),
                    ("gPLink", vec![link(&[(2, 0), (3, 1)])]),
                ],
            )
            .with_entry(
                format!("OU=Kiosks,{BASE}"),
                [
                    ("objectClass", vec![b"organizationalUnit".to_vec()]),
                    ("gPLink", vec![link(&[(4, 0), (99, 0)])]),
                ],
            )
            .with_entry(
                format!("OU=Empty,{BASE}"),
                [("objectClass", vec!["organizationalUnit"]), ("gPLink", vec![" "])],
            )
            .with_entry(format!("CN=Alice,OU=Staff,{BASE}"), account("alice", 1101, 1200))
            .with_entry(format!("CN=PC1,OU=Kiosks,{BASE}"), account("PC1$", 1102, 515));
        let mut domain = Self {
            directory,
            sysvol: tempfile::tempdir().unwrap(),
            targets: vec![format!(r"\{CONTROLLER}\SYSVOL")],
            is_writable: false,
        };
        for container in [
            format!("CN=Policies,CN=System,{BASE}"),
            format!("CN=Sites,{configuration}"),
            format!("CN=Subnets,CN=Sites,{configuration}"),
        ] {
            let entry = [("objectClass", vec!["container"])];
            domain.directory = std::mem::take(&mut domain.directory).with_entry(container, entry);
        }
        domain.add(1, "Default", (3, 3), &descriptor(&[11]), Some(1));
        domain.add(2, "staff", (0, 5), &descriptor(&[21, 1, 2, 3, 1200]), None);
        domain.add(3, "Off", (1, 1), &descriptor(&[11]), None);
        domain.add(4, "Kiosk", (2, 7), &descriptor(&[11]), Some(2));
        domain.add(5, "Site", (1, 1), &descriptor(&[21, 1, 2, 3, 9999]), None);
        domain
    }

    /// A policy, whose registry settings may turn on loopback processing.
    pub(crate) fn add(
        &mut self,
        number: u32,
        name: &str,
        version: (u16, u16),
        descriptor: &[u8],
        loopback: Option<u32>,
    ) {
        let path = format!(r"\\example.com\sysvol\example.com\Policies\{}", id(number));
        self.add_at(number, name, version, descriptor, &path);
        let folder = self.folder(number);
        for side in ["Machine", "User"] {
            std::fs::create_dir_all(folder.join(side)).unwrap();
        }
        let version = GpoVersion {
            machine: version.0,
            user: version.1,
        };
        std::fs::write(
            folder.join("gpt.ini"),
            format!("[General]\r\nVersion={}\r\n", version.to_attribute()),
        )
        .unwrap();
        if let Some(mode) = loopback {
            let policy = RegistryPolicy {
                entries: vec![
                    RegistryEntry::set(
                        r"Software\Policies\Microsoft\Windows\System",
                        "UserPolicyMode",
                        &RegistryValue::DWord(mode),
                    )
                    .unwrap(),
                ],
            };
            std::fs::write(folder.join("Machine/registry.pol"), policy.to_bytes().unwrap()).unwrap();
        }
    }

    pub(crate) fn add_at(&mut self, number: u32, name: &str, version: (u16, u16), descriptor: &[u8], path: &str) {
        let version = GpoVersion {
            machine: version.0,
            user: version.1,
        };
        self.directory = std::mem::take(&mut self.directory).with_entry(
            policy_dn(number),
            [
                ("objectClass", vec![b"top".to_vec(), b"groupPolicyContainer".to_vec()]),
                ("cn", vec![id(number).to_string().into_bytes()]),
                ("displayName", vec![name.into()]),
                ("gPCFileSysPath", vec![path.into()]),
                ("gPCFunctionalityVersion", vec![b"2".to_vec()]),
                ("versionNumber", vec![version.to_attribute().into_bytes()]),
                ("nTSecurityDescriptor", vec![descriptor.to_vec()]),
            ],
        );
    }

    pub(crate) fn folder(&self, number: u32) -> std::path::PathBuf {
        self.sysvol.path().join(format!("example.com/Policies/{}", id(number)))
    }

    pub(crate) async fn start(&self) -> (ServerHandle, Config) {
        let share = Share::new("SYSVOL", self.sysvol.path());
        let config = ironsmb_server::ServerConfig::default()
            .with_user(User::new("alice", PASSWORD).with_domain("EXAMPLE"))
            .with_share(if self.is_writable { share } else { share.read_only() })
            .with_dfs_domain(
                DfsDomain::new("example.com", [CONTROLLER]).with_namespace("SYSVOL", self.targets.clone()),
            );
        let smb = ironsmb_server::Server::bind("127.0.0.1:0", config)
            .await
            .unwrap()
            .spawn();

        let config = ironldap_server::ServerConfig {
            netlogon: Some(NetlogonResponse {
                dns_domain_name: "example.com".into(),
                dns_host_name: CONTROLLER.into(),
                ..NetlogonResponse::default()
            }),
            ..ironldap_server::ServerConfig::default()
        };
        let ldap = ironldap_server::Server::new(self.directory.clone(), config);
        let mut config = Config::new(CONTROLLER, "EXAMPLE\\alice", PASSWORD).with_package(SspiPackage::Ntlm);
        config.ldap.connector = Some(Connector::new(move |_, _| {
            let (near, far) = tokio::io::duplex(64 * 1024);
            let ldap = ldap.clone();
            tokio::spawn(async move { ldap.serve(far).await });
            async move { Ok(near) }
        }));
        config.smb_address = Some(("127.0.0.1".into(), smb.local_addr().port()));
        (smb, config)
    }

    pub(crate) async fn connect(&self) -> (ServerHandle, Client) {
        let (server, config) = self.start().await;
        // A loaded machine can take long to accept a connection to itself.
        for _ in 0..3 {
            if let Ok(client) = Client::connect(&config).await {
                return (server, client);
            }
        }
        (server, Client::connect(&config).await.unwrap())
    }
}
