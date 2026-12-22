//! The DRS client against an in-memory directory on the test server of ironmsrpc-server, with NTLM packet privacy in
//! NDR20 and NDR64: `IDL_DRSBind` with the extensions both ways, `IDL_DRSCrackNames` between the account, principal,
//! DN, canonical, GUID and display formats with per-name errors, `IDL_DRSDomainControllerInfo` at levels 1 and 2,
//! and `IDL_DRSUnbind`, with every DRS handle checked.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_core::{DecodeError, Uuid};
use ironmsrpc_drsr::{
    CrackReply, CrackReplyV1, CrackRequest, DRSUAPI, DcInfo1, DcInfo2, DcInfoReply, DcInfoReplyV1, DcInfoReplyV2,
    DcInfoRequest, DcInfoRequestV1, DrsBinding, DrsClient, DrsExtensions, NTDSAPI_CLIENT_GUID, NameResult,
    NameResultItem, OPNUM_BIND, OPNUM_CRACK_NAMES, OPNUM_DOMAIN_CONTROLLER_INFO, OPNUM_UNBIND,
    domain_controller_info_response, ext, name_error, name_format,
};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, NdrSyntax, WideString};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport, Transport, sspi_binder};
use tokio::io::DuplexStream;

const DOMAIN: &str = "contoso.example";
const SITE: &str = "Default-First-Site-Name";
const SITE_DN: &str = "CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=contoso,DC=example";
/// `ERROR_INVALID_HANDLE`.
const INVALID_HANDLE: u32 = 6;
/// `ERROR_INVALID_PARAMETER`.
const INVALID_PARAMETER: u32 = 87;
/// `ERROR_NO_SUCH_DOMAIN`.
const NO_SUCH_DOMAIN: u32 = 1355;
const SERVER_FLAGS: u32 =
    ext::BASE | ext::ASYNCREPL | ext::REMOVEAPI | ext::DCINFO_V1 | ext::DCINFO_V2 | ext::GET_REPL_INFO;
const REPL_EPOCH: u32 = 3;

fn guid(n: u32) -> Uuid {
    Uuid::new(n, 0x4452, 0x5352, [0x80, 0, 0, 0, 0, 0, 0, 6])
}

/// A directory object, by every name it can be cracked from or to.
struct Object {
    account: &'static str,
    principal: Option<&'static str>,
    dn: &'static str,
    canonical: &'static str,
    display: &'static str,
    guid: Uuid,
    spn: Option<&'static str>,
}

const OBJECTS: &[Object] = &[
    Object {
        account: "CONTOSO\\alice",
        principal: Some("alice@contoso.example"),
        dn: "CN=Alice Smith,CN=Users,DC=contoso,DC=example",
        canonical: "contoso.example/Users/Alice Smith",
        display: "Alice Smith",
        guid: Uuid::new(0xA11C_E000, 1, 1, [1; 8]),
        spn: None,
    },
    Object {
        account: "CONTOSO\\bob",
        principal: Some("bob@contoso.example"),
        dn: "CN=Bob,OU=Sales,DC=contoso,DC=example",
        canonical: "contoso.example/Sales/Bob",
        display: "Front desk",
        guid: Uuid::new(0xB0B0_0000, 2, 2, [2; 8]),
        spn: None,
    },
    Object {
        account: "CONTOSO\\frontdesk",
        principal: None,
        dn: "CN=Front desk,OU=Sales,DC=contoso,DC=example",
        canonical: "contoso.example/Sales/Front desk",
        display: "Front desk",
        guid: Uuid::new(0xF00D_0000, 3, 3, [3; 8]),
        spn: None,
    },
    Object {
        account: "CONTOSO\\DC1$",
        principal: None,
        dn: "CN=DC1,OU=Domain Controllers,DC=contoso,DC=example",
        canonical: "contoso.example/Domain Controllers/DC1",
        display: "DC1",
        guid: Uuid::new(0xDC10_0000, 4, 4, [4; 8]),
        spn: Some("ldap/dc1.contoso.example"),
    },
];

fn braced(guid: Uuid) -> String {
    format!("{{{guid}}}")
}

impl Object {
    fn name(&self, format: u32) -> Option<String> {
        match format {
            name_format::NT4_ACCOUNT => Some(self.account.to_owned()),
            name_format::USER_PRINCIPAL => self.principal.map(str::to_owned),
            name_format::FQDN_1779 => Some(self.dn.to_owned()),
            name_format::CANONICAL => Some(self.canonical.to_owned()),
            name_format::DISPLAY => Some(self.display.to_owned()),
            name_format::UNIQUE_ID => Some(braced(self.guid)),
            name_format::SERVICE_PRINCIPAL => self.spn.map(str::to_owned),
            _ => None,
        }
    }
}

const FORMATS: &[u32] = &[
    name_format::NT4_ACCOUNT,
    name_format::USER_PRINCIPAL,
    name_format::FQDN_1779,
    name_format::CANONICAL,
    name_format::UNIQUE_ID,
    name_format::DISPLAY,
    name_format::SERVICE_PRINCIPAL,
];

fn crack(offered: u32, desired: u32, name: &str) -> NameResultItem {
    let formats: &[u32] = if offered == name_format::UNKNOWN {
        FORMATS
    } else {
        &[offered]
    };
    let matches: Vec<&Object> = OBJECTS
        .iter()
        .filter(|o| {
            formats
                .iter()
                .any(|&f| o.name(f).is_some_and(|n| n.eq_ignore_ascii_case(name)))
        })
        .collect();
    let item = |status, domain: Option<&str>, name: Option<String>| NameResultItem {
        status,
        domain: domain.map(WideString::from),
        name: name.map(WideString::from),
    };
    match matches.as_slice() {
        [] if name.to_ascii_uppercase().starts_with("FABRIKAM\\") => {
            item(name_error::TRUST_REFERRAL, Some("fabrikam.example"), None)
        }
        [] => item(name_error::NOT_FOUND, None, None),
        [object] => match object.name(desired) {
            Some(cracked) => item(name_error::NO_ERROR, Some(DOMAIN), Some(cracked)),
            None => item(name_error::NO_MAPPING, Some(DOMAIN), None),
        },
        _ => item(name_error::NOT_UNIQUE, None, None),
    }
}

struct DomainController {
    netbios: &'static str,
    pdc: bool,
    gc: bool,
    n: u32,
}

const DCS: &[DomainController] = &[
    DomainController {
        netbios: "DC1",
        pdc: true,
        gc: true,
        n: 10,
    },
    DomainController {
        netbios: "DC2",
        pdc: false,
        gc: false,
        n: 20,
    },
];

impl DomainController {
    fn server_dn(&self) -> String {
        format!("CN={},CN=Servers,{SITE_DN}", self.netbios)
    }

    fn info1(&self) -> DcInfo1 {
        let wide = |s: String| Some(WideString::from(s));
        DcInfo1 {
            netbios_name: wide(self.netbios.to_owned()),
            dns_host_name: wide(format!("{}.{DOMAIN}", self.netbios.to_lowercase())),
            site_name: wide(SITE.to_owned()),
            computer_object_name: wide(format!(
                "CN={},OU=Domain Controllers,DC=contoso,DC=example",
                self.netbios
            )),
            server_object_name: wide(self.server_dn()),
            is_pdc: u32::from(self.pdc),
            ds_enabled: 1,
        }
    }

    fn info2(&self) -> DcInfo2 {
        let one = self.info1();
        DcInfo2 {
            netbios_name: one.netbios_name,
            dns_host_name: one.dns_host_name,
            site_name: one.site_name,
            site_object_name: Some(WideString::from(SITE_DN)),
            computer_object_name: one.computer_object_name,
            server_object_name: one.server_object_name,
            ntds_dsa_object_name: Some(WideString::from(format!("CN=NTDS Settings,{}", self.server_dn()))),
            is_pdc: one.is_pdc,
            ds_enabled: 1,
            is_gc: u32::from(self.gc),
            site_object_guid: guid(1),
            computer_object_guid: guid(self.n),
            server_object_guid: guid(self.n + 1),
            ntds_dsa_object_guid: guid(self.n + 2),
        }
    }
}

#[derive(Default)]
struct Drs {
    handles: Mutex<HashSet<Uuid>>,
    next: AtomicU32,
    /// The `dwFlags` of the extensions of the last client that bound.
    client_flags: AtomicU32,
}

impl Drs {
    fn server_extensions() -> DrsExtensions {
        let mut rgb = SERVER_FLAGS.to_le_bytes().to_vec();
        rgb.extend(guid(1).to_le_bytes());
        rgb.extend(4242u32.to_le_bytes());
        rgb.extend(REPL_EPOCH.to_le_bytes());
        DrsExtensions {
            cb: u32::try_from(rgb.len()).unwrap(),
            rgb,
        }
    }

    fn valid(&self, handle: &ContextHandle) -> bool {
        self.handles.lock().unwrap().contains(&handle.uuid)
    }

    fn dispatch(&self, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut d = NdrDecoder::new(syntax, stub);
        let mut e = NdrEncoder::new(syntax);
        match opnum {
            OPNUM_BIND => {
                let client_dsa: Option<Uuid> = d.read_value()?;
                let extensions: Option<DrsExtensions> = d.read_value()?;
                let flags = extensions.as_ref().map_or(0, DrsExtensions::flags);
                self.client_flags.store(flags, Ordering::Relaxed);
                if client_dsa != Some(NTDSAPI_CLIENT_GUID) || flags & ext::BASE == 0 {
                    e.write_value(&None::<DrsExtensions>).unwrap();
                    e.write_value(&ContextHandle::default()).unwrap();
                    e.write_value(&INVALID_PARAMETER).unwrap();
                } else {
                    let n = self.next.fetch_add(1, Ordering::Relaxed) + 1;
                    let uuid = Uuid::new(n, 0x4452, 0x5348, [0x80, 0, 0, 0, 0, 0, 0, 7]);
                    self.handles.lock().unwrap().insert(uuid);
                    e.write_value(&Some(Self::server_extensions())).unwrap();
                    e.write_value(&ContextHandle { attributes: 0, uuid }).unwrap();
                    e.write_value(&0u32).unwrap();
                }
            }
            OPNUM_UNBIND => {
                let handle: ContextHandle = d.read_value()?;
                let closed = self.handles.lock().unwrap().remove(&handle.uuid);
                e.write_value(&if closed { ContextHandle::default() } else { handle })
                    .unwrap();
                e.write_value(&if closed { 0 } else { INVALID_HANDLE }).unwrap();
            }
            OPNUM_CRACK_NAMES => {
                let handle: ContextHandle = d.read_value()?;
                let version: u32 = d.read_value()?;
                let CrackRequest::V1(request) = d.read_value()?;
                let result = (self.valid(&handle) && version == 1).then(|| {
                    let items: Vec<NameResultItem> = request
                        .names
                        .unwrap_or_default()
                        .into_iter()
                        .map(|name| {
                            let name = name.map(|n| n.0).unwrap_or_default();
                            crack(request.format_offered, request.format_desired, &name)
                        })
                        .collect();
                    NameResult {
                        count: u32::try_from(items.len()).unwrap(),
                        items: Some(items),
                    }
                });
                let status = if result.is_some() { 0 } else { INVALID_HANDLE };
                e.write_value(&1u32).unwrap();
                e.write_value(&CrackReply::V1(CrackReplyV1 { result })).unwrap();
                e.write_value(&status).unwrap();
            }
            OPNUM_DOMAIN_CONTROLLER_INFO => {
                let handle: ContextHandle = d.read_value()?;
                let _version: u32 = d.read_value()?;
                let DcInfoRequest::V1(request) = d.read_value()?;
                let domain = request.domain.map(|s| s.0).unwrap_or_default();
                let status = if !self.valid(&handle) {
                    INVALID_HANDLE
                } else if !(domain.eq_ignore_ascii_case(DOMAIN) || domain.eq_ignore_ascii_case("CONTOSO")) {
                    NO_SUCH_DOMAIN
                } else if !matches!(request.info_level, 1 | 2) {
                    INVALID_PARAMETER
                } else {
                    0
                };
                let found = status == 0;
                let reply = if request.info_level == 1 {
                    let items: Vec<DcInfo1> = if found {
                        DCS.iter().map(DomainController::info1).collect()
                    } else {
                        Vec::new()
                    };
                    DcInfoReply::V1(DcInfoReplyV1 {
                        count: u32::try_from(items.len()).unwrap(),
                        items: found.then_some(items),
                    })
                } else {
                    let items: Vec<DcInfo2> = if found {
                        DCS.iter().map(DomainController::info2).collect()
                    } else {
                        Vec::new()
                    };
                    DcInfoReply::V2(DcInfoReplyV2 {
                        count: u32::try_from(items.len()).unwrap(),
                        items: found.then_some(items),
                    })
                };
                let out_version = if request.info_level == 1 { 1u32 } else { 2 };
                e.write_value(&out_version).unwrap();
                e.write_value(&reply).unwrap();
                e.write_value(&status).unwrap();
            }
            _ => unreachable!("filtered by call"),
        }
        Ok(e.into_inner())
    }
}

impl Service for Drs {
    fn interface(&self) -> SyntaxId {
        DRSUAPI
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        if ![
            OPNUM_BIND,
            OPNUM_UNBIND,
            OPNUM_CRACK_NAMES,
            OPNUM_DOMAIN_CONTROLLER_INFO,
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

/// A cracked name as `(status, domain, name)`.
fn tuple(name: &ironmsrpc_drsr::CrackedName) -> (u32, Option<&str>, Option<&str>) {
    (name.status, name.domain.as_deref(), name.name.as_deref())
}

async fn exercise<T: Transport>(client: &DrsClient<T>, drs: &Drs) {
    let binding = client.bind().await.unwrap();
    let server = &binding.server_extensions;
    assert_eq!(server.flags(), SERVER_FLAGS);
    assert_eq!(server.site_object_guid(), Some(guid(1)));
    assert_eq!(server.repl_epoch(), Some(REPL_EPOCH));
    let client_flags = drs.client_flags.load(Ordering::Relaxed);
    assert_ne!(client_flags & ext::DCINFO_V2, 0);
    assert_ne!(client_flags & ext::STRONG_ENCRYPTION, 0);

    let names = client
        .crack_names(
            &binding,
            name_format::NT4_ACCOUNT,
            name_format::FQDN_1779,
            &["CONTOSO\\alice", "contoso\\BOB", "CONTOSO\\nobody", "FABRIKAM\\carol"],
        )
        .await
        .unwrap();
    let names: Vec<_> = names.iter().map(tuple).collect();
    assert_eq!(
        names,
        [
            (
                name_error::NO_ERROR,
                Some(DOMAIN),
                Some("CN=Alice Smith,CN=Users,DC=contoso,DC=example")
            ),
            (
                name_error::NO_ERROR,
                Some(DOMAIN),
                Some("CN=Bob,OU=Sales,DC=contoso,DC=example")
            ),
            (name_error::NOT_FOUND, None, None),
            (name_error::TRUST_REFERRAL, Some("fabrikam.example"), None),
        ]
    );

    // Any format in, a GUID and a principal name out; a computer has no UPN, a user no SPN.
    let alice = braced(OBJECTS[0].guid);
    let names = client
        .crack_names(
            &binding,
            name_format::UNKNOWN,
            name_format::UNIQUE_ID,
            &["alice@contoso.example", "contoso.example/Sales/Bob"],
        )
        .await
        .unwrap();
    assert_eq!(names[0].name.as_deref(), Some(alice.as_str()));
    assert_eq!(names[1].name, Some(braced(OBJECTS[1].guid)));
    let names = client
        .crack_names(
            &binding,
            name_format::UNIQUE_ID,
            name_format::USER_PRINCIPAL,
            &[&alice, &braced(OBJECTS[3].guid)],
        )
        .await
        .unwrap();
    let names: Vec<_> = names.iter().map(tuple).collect();
    assert_eq!(
        names,
        [
            (name_error::NO_ERROR, Some(DOMAIN), Some("alice@contoso.example")),
            (name_error::NO_MAPPING, Some(DOMAIN), None),
        ]
    );
    let spn = client
        .crack_names(
            &binding,
            name_format::SERVICE_PRINCIPAL,
            name_format::NT4_ACCOUNT,
            &["ldap/dc1.contoso.example"],
        )
        .await
        .unwrap();
    assert_eq!(spn[0].name.as_deref(), Some("CONTOSO\\DC1$"));
    // Two objects share a display name.
    let shared = client
        .crack_names(
            &binding,
            name_format::DISPLAY,
            name_format::CANONICAL,
            &["Front desk", "Alice Smith"],
        )
        .await
        .unwrap();
    assert_eq!(shared[0].status, name_error::NOT_UNIQUE);
    assert_eq!(shared[1].name.as_deref(), Some("contoso.example/Users/Alice Smith"));
    assert!(
        client
            .crack_names(&binding, name_format::NT4_ACCOUNT, name_format::DISPLAY, &[])
            .await
            .unwrap()
            .is_empty()
    );

    let dcs = client.domain_controllers(&binding, DOMAIN).await.unwrap();
    assert_eq!(dcs.len(), 2);
    assert_eq!(dcs[0].dns_host_name.as_deref(), Some("dc1.contoso.example"));
    assert!(dcs[0].is_pdc && dcs[0].is_gc && dcs[0].ds_enabled);
    assert!(!dcs[1].is_pdc && !dcs[1].is_gc);
    assert_eq!(dcs[1].site_object_name.as_deref(), Some(SITE_DN));
    assert_eq!(
        dcs[1].ntds_dsa_object_name.as_deref(),
        Some(
            "CN=NTDS Settings,CN=DC2,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=contoso,DC=example"
        )
    );
    assert_eq!(dcs[1].ntds_dsa_object_guid, guid(22));
    let by_flat = client.domain_controllers(&binding, "CONTOSO").await.unwrap();
    assert_eq!(by_flat, dcs);
    let other = client.domain_controllers(&binding, "fabrikam.example").await;
    assert_eq!(status_of(other.unwrap_err()), NO_SUCH_DOMAIN);

    // Level 1, asked by hand: no site object, nTDSDSA or GC flag.
    let syntax = client.rpc().context(&DRSUAPI).unwrap().syntax;
    let mut request = NdrEncoder::new(syntax);
    request.write_value(&binding.handle).unwrap();
    request.write_value(&1u32).unwrap();
    request
        .write_value(&DcInfoRequest::V1(DcInfoRequestV1 {
            domain: Some(WideString::from(DOMAIN)),
            info_level: 1,
        }))
        .unwrap();
    let response = client
        .rpc()
        .call(&DRSUAPI, OPNUM_DOMAIN_CONTROLLER_INFO, None, &request.into_inner())
        .await
        .unwrap();
    let (level1, status) = domain_controller_info_response(syntax, &response).unwrap();
    assert_eq!(status, 0);
    assert_eq!(level1[0].server_object_name, dcs[0].server_object_name);
    assert!(level1[0].is_pdc && !level1[0].is_gc);
    assert_eq!(level1[0].ntds_dsa_object_name, None);

    client.unbind(&binding).await.unwrap();
    // The handle is gone.
    let stale = client
        .crack_names(
            &binding,
            name_format::NT4_ACCOUNT,
            name_format::DISPLAY,
            &["CONTOSO\\alice"],
        )
        .await;
    assert_eq!(status_of(stale.unwrap_err()), INVALID_HANDLE);
    let stale = client.domain_controllers(&binding, DOMAIN).await;
    assert_eq!(status_of(stale.unwrap_err()), INVALID_HANDLE);
    assert_eq!(status_of(client.unbind(&binding).await.unwrap_err()), INVALID_HANDLE);
    let forged = DrsBinding {
        handle: ContextHandle {
            attributes: 0,
            uuid: guid(99),
        },
        server_extensions: DrsExtensions::default(),
    };
    assert_eq!(
        status_of(client.domain_controllers(&forged, DOMAIN).await.unwrap_err()),
        INVALID_HANDLE
    );
    assert!(drs.handles.lock().unwrap().is_empty());

    match client.rpc().call(&DRSUAPI, 3, None, &[]).await {
        Err(Error::Fault { status, .. }) => assert_eq!(status, status::NCA_S_OP_RNG_ERROR),
        other => panic!("expected a fault, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn bind_crack_names_and_domain_controllers() {
    let drs = Arc::new(Drs::default());
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let services = Services::new(vec![Arc::clone(&drs) as Arc<dyn Service>]);
    let server = Server::new(services, config);
    for ndr64 in [false, true] {
        let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
        credentials.package = AuthPackage::Ntlm;
        let config = BindConfig::new(vec![DRSUAPI])
            .with_ndr64(ndr64)
            .with_auth_level(AuthLevel::PKT_PRIVACY);
        let binder = sspi_binder(config, &credentials, "host/testserver").unwrap();
        let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
        let client = DrsClient::new(rpc);
        exercise(&client, &drs).await;
        client.into_rpc().close().await.unwrap();
    }
}

/// Answers every call with the stub that a function makes of the request, and counts them.
struct Scripted {
    calls: AtomicU32,
    answer: fn(&mut NdrDecoder<'_>, &mut NdrEncoder),
}

impl Service for Scripted {
    fn interface(&self) -> SyntaxId {
        DRSUAPI
    }

    fn call(&self, call: &CallInfo<'_>, _opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let mut e = NdrEncoder::new(call.syntax);
        (self.answer)(&mut NdrDecoder::new(call.syntax, stub), &mut e);
        Ok(e.into_inner())
    }
}

async fn scripted(
    answer: fn(&mut NdrDecoder<'_>, &mut NdrEncoder),
) -> (DrsClient<StreamTransport<DuplexStream>>, Arc<Scripted>) {
    let service = Arc::new(Scripted {
        calls: AtomicU32::new(0),
        answer,
    });
    let services = Services::new(vec![Arc::clone(&service) as Arc<dyn Service>]);
    let server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let binder = Binder::new(BindConfig::new(vec![DRSUAPI])).unwrap();
    let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
    (DrsClient::new(rpc), service)
}

/// The results are for the names by position: a server that leaves one out gave them to other names.
#[tokio::test(flavor = "multi_thread")]
async fn crack_names_with_another_number_of_results() {
    let (client, service) = scripted(|_, e| {
        let item = NameResultItem {
            status: 0,
            domain: None,
            name: Some(WideString::from("bob")),
        };
        let result = NameResult {
            count: 1,
            items: Some(vec![item]),
        };
        e.write_value(&1u32).unwrap();
        e.write_value(&CrackReply::V1(CrackReplyV1 { result: Some(result) }))
            .unwrap();
        e.write_value(&0u32).unwrap();
    })
    .await;
    let binding = DrsBinding {
        handle: ContextHandle::default(),
        server_extensions: DrsExtensions::default(),
    };
    let crack = async |names: &[&str]| client.crack_names(&binding, 0, 1, names).await;
    assert_eq!(crack(&["bob"]).await.unwrap().len(), 1);
    assert!(matches!(crack(&["alice", "bob"]).await, Err(Error::Protocol(_))));

    // The protocol has no request without a name.
    assert!(crack(&[]).await.unwrap().is_empty());
    assert_eq!(service.calls.load(Ordering::Relaxed), 2);
}
