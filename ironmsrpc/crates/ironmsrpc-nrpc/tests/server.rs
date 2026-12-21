//! The Netlogon client against an in-memory domain controller on the test server of ironmsrpc-server, with NTLM packet
//! privacy in NDR20 and NDR64: a forest root and a child domain, and a forest trust; DC location by DNS and flat name
//! with the requirement and return-name flags, the site, and trusts filtered by flags.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use ironmsrpc_connector::{AuthPackage, BindConfig, Credentials};
use ironmsrpc_core::{DecodeError, Uuid};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrSyntax, RpcSid, WideString};
use ironmsrpc_nrpc::{
    DomainControllerInfoNdr, DsDomainTrusts, NETLOGON, NetlogonClient, OPNUM_DSR_ENUMERATE_DOMAIN_TRUSTS,
    OPNUM_DSR_GET_DC_NAME_EX2, OPNUM_DSR_GET_SITE_NAME, TrustedDomainArray, dc_flags, dc_info_flags, error,
    trust_flags,
};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, Transport, sspi_binder};

const SITE: &str = "Default-First-Site-Name";
/// `TRUST_TYPE_UPLEVEL`.
const UPLEVEL: u32 = 2;
/// `TRUST_ATTRIBUTE_WITHIN_FOREST`.
const WITHIN_FOREST: u32 = 0x20;
/// `TRUST_ATTRIBUTE_FOREST_TRANSITIVE`.
const FOREST_TRANSITIVE: u32 = 0x08;

struct Domain {
    flat: &'static str,
    dns: &'static str,
    guid: Uuid,
    sid: [u32; 3],
    dc: &'static str,
    address: &'static str,
    /// The flags of its DC: the root's is the PDC and a global catalog, the child's neither.
    dc_flags: u32,
    trust_flags: u32,
    parent_index: u32,
    trust_attributes: u32,
}

fn guid(n: u32) -> Uuid {
    Uuid::new(n, 0x4E52, 0x5043, [0x80, 0, 0, 0, 0, 0, 0, 5])
}

const BASE: u32 = dc_info_flags::LDAP
    | dc_info_flags::DS
    | dc_info_flags::KDC
    | dc_info_flags::TIMESERV
    | dc_info_flags::WRITABLE
    | dc_info_flags::DNS_CONTROLLER
    | dc_info_flags::DNS_DOMAIN
    | dc_info_flags::DNS_FOREST;

fn domains() -> Vec<Domain> {
    vec![
        Domain {
            flat: "CONTOSO",
            dns: "contoso.example",
            guid: guid(1),
            sid: [1_111, 2_222, 3_333],
            dc: "dc1",
            address: "10.0.0.3",
            dc_flags: BASE | dc_info_flags::PDC | dc_info_flags::GC,
            trust_flags: trust_flags::PRIMARY
                | trust_flags::IN_FOREST
                | trust_flags::TREE_ROOT
                | trust_flags::NATIVE_MODE,
            parent_index: 0,
            trust_attributes: 0,
        },
        Domain {
            flat: "EMEA",
            dns: "emea.contoso.example",
            guid: guid(2),
            sid: [4_444, 5_555, 6_666],
            dc: "emea-dc1",
            address: "10.1.0.3",
            dc_flags: BASE,
            trust_flags: trust_flags::IN_FOREST | trust_flags::DIRECT_OUTBOUND | trust_flags::DIRECT_INBOUND,
            parent_index: 0,
            trust_attributes: WITHIN_FOREST,
        },
        Domain {
            flat: "FABRIKAM",
            dns: "fabrikam.example",
            guid: Uuid::NIL,
            sid: [7_777, 8_888, 9_999],
            dc: "",
            address: "",
            dc_flags: 0,
            trust_flags: trust_flags::DIRECT_OUTBOUND,
            parent_index: 0,
            trust_attributes: FOREST_TRANSITIVE,
        },
    ]
}

struct Netlogon {
    domains: Vec<Domain>,
}

impl Netlogon {
    fn locate(&self, domain: Option<&str>, site: Option<&str>, flags: u32) -> Result<DomainControllerInfoNdr, u32> {
        let domain = match domain {
            None => &self.domains[0],
            Some(name) => self
                .domains
                .iter()
                .filter(|d| !d.dc.is_empty())
                .find(|d| {
                    let flat = flags & dc_flags::IS_DNS_NAME == 0 && d.flat.eq_ignore_ascii_case(name);
                    let dns = flags & dc_flags::IS_FLAT_NAME == 0 && d.dns.eq_ignore_ascii_case(name);
                    flat || dns
                })
                .ok_or(error::NO_SUCH_DOMAIN)?,
        };
        let required = [
            (dc_flags::GC_SERVER_REQUIRED, dc_info_flags::GC),
            (dc_flags::PDC_REQUIRED, dc_info_flags::PDC),
            (dc_flags::KDC_REQUIRED, dc_info_flags::KDC),
            (dc_flags::DIRECTORY_SERVICE_REQUIRED, dc_info_flags::DS),
        ];
        if required
            .iter()
            .any(|&(asked, has)| flags & asked != 0 && domain.dc_flags & has == 0)
        {
            return Err(error::NO_SUCH_DOMAIN);
        }
        if site.is_some_and(|s| !s.eq_ignore_ascii_case(SITE)) {
            return Err(error::NO_SUCH_DOMAIN);
        }
        let flat = flags & dc_flags::RETURN_FLAT_NAME != 0;
        let wide = |s: String| Some(WideString::from(s));
        Ok(DomainControllerInfoNdr {
            domain_controller_name: wide(if flat {
                format!("\\\\{}", domain.dc.to_uppercase())
            } else {
                format!("\\\\{}.{}", domain.dc, domain.dns)
            }),
            domain_controller_address: wide(format!("\\\\{}", domain.address)),
            domain_controller_address_type: 1,
            domain_guid: domain.guid,
            domain_name: wide((if flat { domain.flat } else { domain.dns }).to_owned()),
            dns_forest_name: wide("contoso.example".to_owned()),
            flags: domain.dc_flags,
            dc_site_name: wide(SITE.to_owned()),
            client_site_name: wide(SITE.to_owned()),
        })
    }

    fn dispatch(&self, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut d = NdrDecoder::new(syntax, stub);
        let mut e = NdrEncoder::new(syntax);
        let _server: Option<WideString> = d.read_value()?;
        match opnum {
            OPNUM_DSR_GET_DC_NAME_EX2 => {
                let _account: Option<WideString> = d.read_value()?;
                let _account_control: u32 = d.read_value()?;
                let domain: Option<WideString> = d.read_value()?;
                let _guid: Option<Uuid> = d.read_value()?;
                let site: Option<WideString> = d.read_value()?;
                let flags: u32 = d.read_value()?;
                let located = self.locate(
                    domain.as_ref().map(|s| s.0.as_str()),
                    site.as_ref().map(|s| s.0.as_str()),
                    flags,
                );
                match located {
                    Ok(info) => {
                        e.write_value(&Some(info)).unwrap();
                        e.write_value(&error::SUCCESS).unwrap();
                    }
                    Err(status) => {
                        e.write_value(&None::<DomainControllerInfoNdr>).unwrap();
                        e.write_value(&status).unwrap();
                    }
                }
            }
            OPNUM_DSR_GET_SITE_NAME => {
                e.write_value(&Some(WideString::from(SITE))).unwrap();
                e.write_value(&error::SUCCESS).unwrap();
            }
            OPNUM_DSR_ENUMERATE_DOMAIN_TRUSTS => {
                let flags: u32 = d.read_value()?;
                let domains: Vec<DsDomainTrusts> = self
                    .domains
                    .iter()
                    .filter(|t| t.trust_flags & flags != 0)
                    .map(|t| DsDomainTrusts {
                        netbios_domain_name: Some(WideString::from(t.flat)),
                        dns_domain_name: Some(WideString::from(t.dns)),
                        flags: t.trust_flags,
                        parent_index: t.parent_index,
                        trust_type: UPLEVEL,
                        trust_attributes: t.trust_attributes,
                        domain_sid: Some(RpcSid::new(5, vec![21, t.sid[0], t.sid[1], t.sid[2]])),
                        domain_guid: t.guid,
                    })
                    .collect();
                e.write_value(&TrustedDomainArray {
                    domain_count: u32::try_from(domains.len()).unwrap(),
                    domains: Some(domains),
                })
                .unwrap();
                e.write_value(&error::SUCCESS).unwrap();
            }
            _ => unreachable!("filtered by call"),
        }
        Ok(e.into_inner())
    }
}

impl Service for Netlogon {
    fn interface(&self) -> SyntaxId {
        NETLOGON
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        if ![
            OPNUM_DSR_GET_DC_NAME_EX2,
            OPNUM_DSR_GET_SITE_NAME,
            OPNUM_DSR_ENUMERATE_DOMAIN_TRUSTS,
        ]
        .contains(&opnum)
        {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        self.dispatch(call.syntax, opnum, stub)
            .map_err(|_| status::RPC_X_BAD_STUB_DATA)
    }
}

fn status_of(error: Error) -> u32 {
    match error {
        Error::Status { status, .. } => status,
        other => panic!("expected a status, got {other:?}"),
    }
}

async fn exercise<T: Transport>(client: &NetlogonClient<T>) {
    // The server's own domain.
    let dc = client.get_dc_name(None, None, 0).await.unwrap();
    assert_eq!(dc.name, "\\\\dc1.contoso.example");
    assert_eq!((dc.address.as_str(), dc.address_type), ("\\\\10.0.0.3", 1));
    assert_eq!(dc.domain_name, "contoso.example");
    assert_eq!(dc.domain_guid, guid(1));
    assert_ne!(dc.flags & dc_info_flags::PDC, 0);
    assert_eq!(dc.dc_site_name, SITE);

    // By flat name, returning flat names.
    let dc = client
        .get_dc_name(Some("emea"), None, dc_flags::IS_FLAT_NAME | dc_flags::RETURN_FLAT_NAME)
        .await
        .unwrap();
    assert_eq!((dc.name.as_str(), dc.domain_name.as_str()), ("\\\\EMEA-DC1", "EMEA"));
    assert_eq!(dc.dns_forest_name, "contoso.example");
    // A flat name is not a DNS name.
    let wrong = client
        .get_dc_name(Some("EMEA"), None, dc_flags::IS_DNS_NAME)
        .await
        .unwrap_err();
    assert_eq!(status_of(wrong), error::NO_SUCH_DOMAIN);
    let dc = client
        .get_dc_name(
            Some("emea.contoso.example"),
            Some(SITE),
            dc_flags::KDC_REQUIRED | dc_flags::RETURN_DNS_NAME,
        )
        .await
        .unwrap();
    assert_eq!(dc.address, "\\\\10.1.0.3");
    // The child's DC is not a global catalog, the root's is.
    let no_gc = client
        .get_dc_name(Some("emea.contoso.example"), None, dc_flags::GC_SERVER_REQUIRED)
        .await;
    assert_eq!(status_of(no_gc.unwrap_err()), error::NO_SUCH_DOMAIN);
    let gc = client
        .get_dc_name(Some("contoso.example"), None, dc_flags::GC_SERVER_REQUIRED)
        .await
        .unwrap();
    assert_ne!(gc.flags & dc_info_flags::GC, 0);
    // No DC in another site, and none for a domain of another forest.
    let elsewhere = client.get_dc_name(Some("contoso.example"), Some("Paris"), 0).await;
    assert_eq!(status_of(elsewhere.unwrap_err()), error::NO_SUCH_DOMAIN);
    let foreign = client.get_dc_name(Some("fabrikam.example"), None, 0).await;
    assert_eq!(status_of(foreign.unwrap_err()), error::NO_SUCH_DOMAIN);

    assert_eq!(client.site_name().await.unwrap(), SITE);

    let all = client.domain_trusts(trust_flags::ALL).await.unwrap();
    let names: Vec<_> = all.iter().map(|t| t.dns_name.as_str()).collect();
    assert_eq!(names, ["contoso.example", "emea.contoso.example", "fabrikam.example"]);
    assert_eq!(all[1].sid, Some(RpcSid::new(5, vec![21, 4_444, 5_555, 6_666])));
    assert_eq!(all[1].trust_attributes, WITHIN_FOREST);
    assert_eq!(all[2].guid, Uuid::NIL);
    let forest = client.domain_trusts(trust_flags::IN_FOREST).await.unwrap();
    let names: Vec<_> = forest.iter().map(|t| t.netbios_name.as_str()).collect();
    assert_eq!(names, ["CONTOSO", "EMEA"]);
    let primary = client.domain_trusts(trust_flags::PRIMARY).await.unwrap();
    assert_eq!(primary.len(), 1);
    assert_eq!(primary[0].trust_type, UPLEVEL);
    assert!(client.domain_trusts(0).await.unwrap().is_empty());

    match client.rpc().call(&NETLOGON, 2, None, &[]).await {
        Err(Error::Fault { status, .. }) => assert_eq!(status, status::NCA_S_OP_RNG_ERROR),
        other => panic!("expected a fault, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn locate_site_and_trusts() {
    let netlogon = Netlogon { domains: domains() };
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let (address, _task) = Server::new(Services::new(vec![Arc::new(netlogon)]), config)
        .spawn_local()
        .await
        .unwrap();
    for ndr64 in [false, true] {
        let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
        credentials.package = AuthPackage::Ntlm;
        let config = BindConfig::new(vec![NETLOGON])
            .with_ndr64(ndr64)
            .with_auth_level(AuthLevel::PKT_PRIVACY);
        let binder = sspi_binder(config, &credentials, "host/testserver").unwrap();
        let rpc = RpcClient::connect_tcp("127.0.0.1", address.port(), binder)
            .await
            .unwrap();
        let client = NetlogonClient::new(rpc);
        exercise(&client).await;
        client.into_rpc().close().await.unwrap();
    }
}
