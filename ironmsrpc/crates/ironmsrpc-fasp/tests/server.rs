//! The client against a firewall in memory, which keeps what the calls change. All over NTLM with privacy, in both
//! transfer syntaxes, with servers of several versions, and through a proxy that filters.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_core::Uuid;
use ironmsrpc_fasp::*;
use ironmsrpc_ndr::{ContextHandle, NdrSyntax};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_proxy::reoriginate_to;
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport, Transport, sspi_binder};

/// The one without a firewall.
const INTERFACE: Uuid = Uuid::new(0x0403_0201, 0x0605, 0x0807, [9, 10, 11, 12, 13, 14, 15, 16]);

/// What the server does wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Fault {
    #[default]
    None,
    /// It says that there is one more rule than it gives.
    Count,
    /// It asks for a larger buffer again and again.
    MoreData,
    /// It opens a store without a handle.
    NoHandle,
    /// It takes a rule, and says that it ignores a part of it.
    PartlyIgnored,
}

struct State {
    version: u16,
    rules: Vec<Rule>,
    settings: BTreeMap<(u32, u16), SettingValue>,
    open: Vec<(ContextHandle, StoreKind, Access)>,
    fault: Fault,
    calls: usize,
}

type Answer = Result<Vec<u8>, u32>;

fn answer(syntax: NdrSyntax, reply: &impl Reply) -> Answer {
    reply.encode(syntax).map_err(|_| status::RPC_X_BAD_STUB_DATA)
}

impl State {
    fn new(version: u16) -> Self {
        let mut settings = BTreeMap::new();
        for profile in Profiles::EACH {
            let on = SettingValue::Number(u32::from(profile != Profiles::PRIVATE));
            settings.insert((profile.0, ProfileSetting::EnableFirewall.id()), on);
        }
        let log = SettingValue::Text(format!(r"C:\{}", r"long\".repeat(300)));
        settings.insert((Profiles::PUBLIC.0, ProfileSetting::LogFilePath.id()), log);
        for (profile, ids) in [(Profiles::PUBLIC, vec![INTERFACE]), (Profiles::DOMAIN, Vec::new())] {
            let key = (profile.0, ProfileSetting::DisabledInterfaces.id());
            settings.insert(key, SettingValue::Interfaces(ids));
        }
        Self {
            version,
            rules: Vec::new(),
            settings,
            open: Vec::new(),
            fault: Fault::None,
            calls: 0,
        }
    }

    fn setting(&self, value: Option<&SettingValue>, size: u32, with_origin: bool) -> SettingResponse {
        let mut bytes = value.map(SettingValue::encode).unwrap_or_default();
        let mut required = u32::try_from(bytes.len()).unwrap();
        if self.fault == Fault::MoreData {
            required = size + 1;
        }
        let status = match value {
            None => error::FILE_NOT_FOUND,
            Some(_) if required > size => error::MORE_DATA,
            Some(_) => error::SUCCESS,
        };
        // As Windows does.
        if matches!(value, Some(SettingValue::Interfaces(_))) {
            bytes.resize(usize::try_from(size).unwrap(), 0);
        }
        SettingResponse {
            size,
            value: if status == error::SUCCESS { bytes } else { Vec::new() },
            required,
            origin: with_origin.then_some(Origin::LOCAL),
            status,
        }
    }

    fn access(&self, handle: ContextHandle) -> Result<Access, u32> {
        self.open
            .iter()
            .find(|(open, ..)| *open == handle)
            .map(|(_, _, access)| *access)
            .ok_or(status::NCA_S_FAULT_CONTEXT_MISMATCH)
    }

    fn write(&mut self, handle: ContextHandle, rule: Rule, is_new: bool) -> Result<RuleResponse, u32> {
        let access = self.access(handle)?;
        let format = rule.reading.unwrap().format;
        let position = self.rules.iter().position(|stored| stored.id == rule.id);
        let mut rule_status = RuleStatus::OK;
        let status = if access != Access::READ_WRITE {
            error::ACCESS_DENIED
        } else if rule.direction == Direction::OUTBOUND
            && rule
                .protocol
                .ports()
                .is_some_and(|(local, _)| !local.keywords.is_empty())
        {
            rule_status = RuleStatus(0x0010_0021);
            error::INVALID_PARAMETER
        } else {
            match (position, is_new) {
                (Some(_), true) => error::ALREADY_EXISTS,
                (None, false) => error::FILE_NOT_FOUND,
                (None, true) => {
                    self.rules.push(rule);
                    error::SUCCESS
                }
                (Some(position), false) => {
                    self.rules[position] = rule;
                    error::SUCCESS
                }
            }
        };
        if self.fault == Fault::PartlyIgnored {
            rule_status = RuleStatus::PARTIALLY_IGNORED;
        }
        Ok(RuleResponse {
            rule_status: (format != RuleFormat::V2_0).then_some(rule_status),
            status,
        })
    }

    fn list(&self, request: &ListRules) -> RulesResponse {
        let rules = self
            .rules
            .iter()
            .filter(|rule| rule.profiles.0 & request.profiles.0 != 0)
            .map(|rule| {
                let mut rule = rule.clone();
                if rule.format() > request.format {
                    // What this server does for an older client: it leaves out what the client would not know.
                    rule.local_users = None;
                    rule.package_family_name = None;
                }
                if request.flags.contains(ListFlags::INCLUDE_METADATA) {
                    rule.reserved = 1;
                    rule.metadata = Some(Metadata {
                        filter_context: 7,
                        states: vec![EnforcementState::DISABLED_OBJECT],
                    });
                }
                rule
            })
            .collect();
        RulesResponse {
            format: request.format,
            rules,
            status: error::SUCCESS,
        }
    }

    fn serve(&mut self, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Answer {
        self.calls += 1;
        let request = Request::decode(opnum, syntax, stub)
            .map_err(|_| status::RPC_X_BAD_STUB_DATA)?
            .ok_or(status::NCA_S_OP_RNG_ERROR)?;
        let done = |status| answer(syntax, &StatusResponse { status });
        match request {
            Request::OpenPolicyStore(request) => {
                let number = u32::try_from(self.calls).unwrap();
                let handle = ContextHandle {
                    attributes: 0,
                    uuid: Uuid::new(number, 1, 2, [3; 8]),
                };
                let is_valid = request.version <= self.version && self.fault != Fault::NoHandle;
                if is_valid {
                    self.open.push((handle, request.store, request.access));
                }
                answer(
                    syntax,
                    &HandleResponse {
                        handle: if is_valid { handle } else { ContextHandle::default() },
                        status: error::SUCCESS,
                    },
                )
            }
            Request::ClosePolicyStore(request) => {
                self.access(request.handle)?;
                self.open.retain(|(open, ..)| *open != request.handle);
                answer(
                    syntax,
                    &HandleResponse {
                        handle: ContextHandle::default(),
                        status: error::SUCCESS,
                    },
                )
            }
            Request::GetGlobalSetting(request) => {
                let value = match request.setting {
                    global_setting::BINARY_VERSION_SUPPORTED if self.version == 0x0200 => {
                        let mut refused = self.setting(None, request.size, request.with_origin);
                        refused.status = error::INVALID_PARAMETER;
                        return answer(syntax, &refused);
                    }
                    global_setting::BINARY_VERSION_SUPPORTED | global_setting::POLICY_VERSION_SUPPORTED => {
                        Some(SettingValue::Number(self.version.into()))
                    }
                    global_setting::CURRENT_PROFILE if request.store == StoreKind::DYNAMIC => {
                        Some(SettingValue::Number(Profiles::PUBLIC.0))
                    }
                    _ => None,
                };
                answer(syntax, &self.setting(value.as_ref(), request.size, request.with_origin))
            }
            Request::GetProfileSetting(request) => {
                self.access(request.handle)?;
                let value = self.settings.get(&(request.profile.0, request.setting));
                answer(syntax, &self.setting(value, request.size, request.with_origin))
            }
            Request::SetProfileSetting(request) => {
                if self.access(request.handle)? != Access::READ_WRITE {
                    return done(error::ACCESS_DENIED);
                }
                let key = (request.profile.0, request.setting.id());
                match request.value {
                    Some(value) => self.settings.insert(key, value),
                    None => self.settings.remove(&key),
                };
                done(error::SUCCESS)
            }
            Request::AddRule(request) => answer(syntax, &self.write(request.handle, request.rule, true)?),
            Request::SetRule(request) => answer(syntax, &self.write(request.handle, request.rule, false)?),
            Request::DeleteRule(request) => {
                if self.access(request.handle)? != Access::READ_WRITE {
                    return done(error::ACCESS_DENIED);
                }
                let before = self.rules.len();
                self.rules.retain(|rule| rule.id != request.id);
                done(if self.rules.len() == before {
                    error::FILE_NOT_FOUND
                } else {
                    error::SUCCESS
                })
            }
            Request::ListRules(request) => {
                self.access(request.handle)?;
                let mut bytes = answer(syntax, &self.list(&request))?;
                if self.fault == Fault::Count {
                    bytes[0] += 1;
                }
                Ok(bytes)
            }
            Request::ListProducts(_) => answer(
                syntax,
                &ArrayResponse {
                    items: vec![Product {
                        name: "Other firewall".into(),
                        categories: vec![RuleCategory::FIREWALL],
                        ..Product::default()
                    }],
                    status: error::SUCCESS,
                },
            ),
            Request::ListNetworks(_) => answer(
                syntax,
                &ArrayResponse {
                    items: vec![Network {
                        name: Some("Café".into()),
                        profile: Profiles::PUBLIC,
                    }],
                    status: error::SUCCESS,
                },
            ),
            Request::ListAdapters(_) => answer(
                syntax,
                &ArrayResponse::<Adapter> {
                    items: Vec::new(),
                    status: error::SUCCESS,
                },
            ),
        }
    }
}

struct Interface(Arc<Mutex<State>>);

impl Service for Interface {
    fn interface(&self) -> SyntaxId {
        FASP
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Answer {
        self.0.lock().unwrap().serve(call.syntax, opnum, stub)
    }
}

struct TestServer {
    state: Arc<Mutex<State>>,
    server: Arc<Server>,
}

fn inbound() -> ConnectionConfig {
    let users = vec![User::new("alice", "EXAMPLE", "Passw0rd!")];
    ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(SspiAuthenticator::new("TESTSERVER", users)))
}

fn binder(interfaces: Vec<SyntaxId>, ndr64: bool) -> Binder {
    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    let config = BindConfig::new(interfaces)
        .with_ndr64(ndr64)
        .with_auth_level(AuthLevel::PKT_PRIVACY);
    sspi_binder(config, &credentials, "host/testserver").unwrap()
}

impl TestServer {
    fn new(version: u16) -> Self {
        let state = Arc::new(Mutex::new(State::new(version)));
        let services: Vec<Arc<dyn Service>> = vec![Arc::new(Interface(Arc::clone(&state)))];
        let server = Arc::new(Server::new(Services::new(services), inbound()));
        Self { state, server }
    }

    async fn rpc(&self, ndr64: bool) -> RpcClient<impl Transport> {
        RpcClient::bind(self.server.connect_in_memory(), binder(vec![FASP], ndr64))
            .await
            .unwrap()
    }

    async fn connect(&self, ndr64: bool) -> FirewallClient<impl Transport> {
        FirewallClient::new(self.rpc(ndr64).await).await.unwrap()
    }

    /// Through a proxy that ends the authentication of the client and opens its own to the server.
    async fn connect_through(&self, mut policy: ironmsrpc_proxy::Policy) -> FirewallClient<impl Transport> {
        let (near, far) = tokio::io::duplex(1 << 16);
        let server = Arc::clone(&self.server);
        tokio::spawn(async move {
            let connect = move |_, interfaces| async move {
                RpcClient::bind(server.connect_in_memory(), binder(interfaces, false)).await
            };
            reoriginate_to(StreamTransport::new(far), connect, inbound(), &mut policy).await
        });
        let rpc = RpcClient::bind(StreamTransport::new(near), binder(vec![FASP], false))
            .await
            .unwrap();
        FirewallClient::new(rpc).await.unwrap()
    }

    fn fault(&self, fault: Fault) {
        let mut state = self.state.lock().unwrap();
        state.fault = fault;
        state.calls = 0;
    }
}

fn web() -> Rule {
    let mut rule = Rule::new("{web}", "Web", Direction::INBOUND, Action::ALLOW).enabled();
    rule.protocol = Protocol::tcp(vec![80.into(), 443.into()]);
    rule.profiles = Profiles::DOMAIN;
    rule.remote_addresses.v4_ranges = vec![Ipv4Range {
        first: Ipv4Addr::new(192, 0, 2, 1),
        last: Ipv4Addr::new(192, 0, 2, 20),
    }];
    rule.application = Some(r"C:\web\web.exe".into());
    rule
}

fn refusal(result: Result<(), RuleError>) -> (u32, Option<RuleStatus>) {
    match result {
        Err(RuleError::Refused { status, rule_status }) => (status, rule_status),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

async fn exercise_settings(firewall: &FirewallClient<impl Transport>) {
    let state = firewall.state().await.unwrap();
    assert_eq!(state.iter().map(|s| s.enabled).collect::<Vec<_>>(), [true, false, true]);
    assert_eq!(state.iter().map(|s| s.in_use).collect::<Vec<_>>(), [false, false, true]);
    assert_eq!(
        firewall
            .global_setting(StoreKind::LOCAL, global_setting::CRL_CHECK)
            .await
            .unwrap(),
        None
    );

    let store = firewall.open(StoreKind::LOCAL, Access::READ_WRITE).await.unwrap();
    let settings = firewall.profile_settings(&store, Profiles::PUBLIC).await.unwrap();
    assert_eq!((settings.enabled, settings.default_inbound), (Some(true), None));
    // Longer than the first buffer.
    assert_eq!(settings.log_file_path.unwrap().len(), 1503);
    assert_eq!(settings.disabled_interfaces, Some(vec![INTERFACE]));
    let settings = firewall.profile_settings(&store, Profiles::DOMAIN).await.unwrap();
    assert_eq!(settings.disabled_interfaces, Some(Vec::new()));

    let setting = ProfileSetting::DefaultInboundAction;
    let block = Some(SettingValue::Number(1));
    firewall
        .set_profile_setting(&store, Profiles::PUBLIC, setting, block)
        .await
        .unwrap();
    let settings = firewall.profile_settings(&store, Profiles::PUBLIC).await.unwrap();
    assert_eq!(settings.default_inbound, Some(DefaultAction::Block));
    let (_, origin) = firewall
        .profile_setting(&store, Profiles::PUBLIC, setting)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(origin, Some(Origin::LOCAL));
    firewall
        .set_profile_setting(&store, Profiles::PUBLIC, setting, None)
        .await
        .unwrap();
    assert_eq!(
        firewall
            .profile_setting(&store, Profiles::PUBLIC, setting)
            .await
            .unwrap(),
        None
    );
    firewall.close(store).await.unwrap();
}

async fn exercise_rules(firewall: &FirewallClient<impl Transport>) {
    let store = firewall.open(StoreKind::LOCAL, Access::READ_WRITE).await.unwrap();
    assert_eq!(firewall.rules(&store, &RuleFilter::default()).await.unwrap(), []);
    firewall.add_rule(&store, &web()).await.unwrap();
    let twice = refusal(firewall.add_rule(&store, &web()).await);
    assert_eq!(twice.0, error::ALREADY_EXISTS);
    let mut out = Rule::new("{out}", "Out", Direction::OUTBOUND, Action::BLOCK);
    out.protocol = Protocol::udp(PortKeywords::TEREDO);
    let wrong = refusal(firewall.add_rule(&store, &out).await);
    assert_eq!(wrong, (error::INVALID_PARAMETER, Some(RuleStatus(0x0010_0021))));
    out.protocol = Protocol::Any;
    firewall.add_rule(&store, &out).await.unwrap();

    let stored = firewall.rule(&store, "{WEB}").await.unwrap().unwrap();
    assert_eq!(stored.schema_version, firewall.version());
    assert_eq!(stored.protocol, web().protocol);
    assert_eq!(stored.remote_addresses, web().remote_addresses);
    assert_eq!(stored.unseen(), Vec::<String>::new());

    let ids = |rules: Vec<Rule>| rules.into_iter().map(|rule| rule.id).collect::<Vec<_>>();
    for (filter, expected) in [
        (RuleFilter::default(), &["{web}", "{out}"][..]),
        (
            RuleFilter {
                direction: Some(Direction::OUTBOUND),
                ..RuleFilter::default()
            },
            &["{out}"],
        ),
        (
            RuleFilter {
                enabled: Some(true),
                ..RuleFilter::default()
            },
            &["{web}"],
        ),
        (
            RuleFilter {
                profiles: Profiles::PUBLIC,
                ..RuleFilter::default()
            },
            &["{out}"],
        ),
    ] {
        assert_eq!(ids(firewall.rules(&store, &filter).await.unwrap()), expected);
    }

    assert!(firewall.set_rule_enabled(&store, "{web}", false).await.unwrap());
    assert!(!firewall.set_rule_enabled(&store, "{none}", false).await.unwrap());
    let mut changed = firewall.rule(&store, "{web}").await.unwrap().unwrap();
    assert!(!changed.is_enabled());
    assert_eq!(changed.remote_addresses, web().remote_addresses);
    changed.service = Some("web".into());
    firewall.set_rule(&store, &changed).await.unwrap();
    assert_eq!(firewall.rule(&store, "{web}").await.unwrap(), Some(changed));

    // Not to be written back.
    let shown = firewall.rules(&store, &RuleFilter::readable()).await.unwrap();
    let result = firewall.set_rule(&store, &shown[0]).await;
    assert!(matches!(result, Err(RuleError::NotWritable(_))), "{result:?}");

    let filter = RuleFilter {
        flags: ListFlags::INCLUDE_METADATA,
        ..RuleFilter::default()
    };
    let rules = firewall.rules(&store, &filter).await.unwrap();
    let metadata = rules[0].metadata.as_ref().unwrap();
    assert_eq!(metadata.states, [EnforcementState::DISABLED_OBJECT]);

    assert!(firewall.delete_rule(&store, "{web}").await.unwrap());
    assert!(!firewall.delete_rule(&store, "{web}").await.unwrap());
    assert!(firewall.delete_rule(&store, "{out}").await.unwrap());

    assert_eq!(firewall.products(&store).await.unwrap()[0].name, "Other firewall");
    let networks = firewall.networks(&store).await.unwrap();
    assert_eq!(networks[0].name.as_deref(), Some("Café"));
    assert_eq!(firewall.adapters(&store).await.unwrap(), []);
    firewall.close(store).await.unwrap();

    let store = firewall.open(StoreKind::LOCAL, Access::READ).await.unwrap();
    let refused = refusal(firewall.add_rule(&store, &web()).await);
    assert_eq!(refused.0, error::ACCESS_DENIED);
    firewall.close(store).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn manages_a_firewall_in_ndr20() {
    let server = TestServer::new(0x0221);
    let firewall = server.connect(false).await;
    exercise_settings(&firewall).await;
    exercise_rules(&firewall).await;
    assert!(server.state.lock().unwrap().open.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn manages_a_firewall_in_ndr64() {
    let server = TestServer::new(0x021F);
    let firewall = server.connect(true).await;
    exercise_settings(&firewall).await;
    exercise_rules(&firewall).await;
    assert!(server.state.lock().unwrap().open.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn versions_of_the_server() {
    for (server_version, version, format) in [
        (0x0200, 0x0200, RuleFormat::V2_0),
        (0x020A, 0x020A, RuleFormat::V2_10),
        (0x0216, 0x0216, RuleFormat::V2_20),
        (0x021D, 0x021D, RuleFormat::V2_27),
        // A later one than this crate knows.
        (0x0230, 0x0221, RuleFormat::V2_33),
    ] {
        let server = TestServer::new(server_version);
        let firewall = server.connect(true).await;
        assert_eq!(firewall.server_version(), server_version);
        assert_eq!((firewall.version(), firewall.format()), (version, format));
        let store = firewall.open(StoreKind::LOCAL, Access::READ_WRITE).await.unwrap();
        firewall.add_rule(&store, &web()).await.unwrap();
        assert!(firewall.set_rule_enabled(&store, "{web}", false).await.unwrap());

        // A condition that the server does not have is not left out.
        let mut rule = web();
        rule.id = "{users}".into();
        rule.local_users = Some("O:LSD:(A;;CC;;;S-1-5-3)".into());
        let result = firewall.add_rule(&store, &rule).await;
        if format < RuleFormat::V2_20 {
            assert!(matches!(result, Err(RuleError::NotWritable(_))), "{result:?}");
            assert_eq!(server.state.lock().unwrap().rules.len(), 1);
        } else {
            result.unwrap();
        }
    }
    for version in [0x0100, 0x0300] {
        let server = TestServer::new(version);
        let result = FirewallClient::new(server.rpc(false).await).await;
        assert!(matches!(result, Err(Error::Protocol(_))), "{version:#x}");
    }
}

/// An older client sees a rule without a condition that it does not know. It says so, and does not write it back.
#[tokio::test(flavor = "multi_thread")]
async fn a_rule_with_conditions_that_are_not_seen() {
    let server = TestServer::new(0x0221);
    let new = server.connect(true).await;
    let store = new.open(StoreKind::LOCAL, Access::READ_WRITE).await.unwrap();
    let mut rule = web();
    rule.local_users = Some("O:LSD:(A;;CC;;;S-1-5-3)".into());
    new.add_rule(&store, &rule).await.unwrap();

    let old = FirewallClient::with_lower_version(server.rpc(true).await, 0x020A)
        .await
        .unwrap();
    let store = old.open(StoreKind::LOCAL, Access::READ_WRITE).await.unwrap();
    let seen = old.rule(&store, "{web}").await.unwrap().unwrap();
    assert_eq!(seen.local_users, None);
    assert_eq!(seen.unseen(), ["a rule of version 2.33, read as version 2.10"]);
    let result = old.set_rule_enabled(&store, "{web}", false).await;
    assert!(matches!(result, Err(RuleError::NotWritable(_))), "{result:?}");
    assert!(server.state.lock().unwrap().rules[0].is_enabled());
}

#[tokio::test(flavor = "multi_thread")]
async fn hostile_servers() {
    let server = TestServer::new(0x021F);
    let firewall = server.connect(true).await;
    let store = firewall.open(StoreKind::LOCAL, Access::READ_WRITE).await.unwrap();
    firewall.add_rule(&store, &web()).await.unwrap();

    server.fault(Fault::Count);
    let result = firewall.rules(&store, &RuleFilter::default()).await;
    assert!(matches!(result, Err(Error::Decode(_))), "{result:?}");

    server.fault(Fault::MoreData);
    let setting = ProfileSetting::EnableFirewall;
    let result = firewall.profile_setting(&store, Profiles::PUBLIC, setting).await;
    assert!(
        matches!(
            result,
            Err(Error::Status {
                status: error::MORE_DATA,
                ..
            })
        ),
        "{result:?}"
    );
    assert_eq!(server.state.lock().unwrap().calls, 2);

    server.fault(Fault::NoHandle);
    let result = firewall.open(StoreKind::LOCAL, Access::READ).await;
    assert!(matches!(result, Err(Error::Protocol(_))), "{result:?}");

    server.fault(Fault::PartlyIgnored);
    let result = firewall.set_rule_enabled(&store, "{web}", false).await;
    assert!(
        matches!(result, Err(RuleError::Altered(RuleStatus::PARTIALLY_IGNORED))),
        "{result:?}"
    );

    // The connection goes on.
    server.fault(Fault::None);
    assert_eq!(firewall.rules(&store, &RuleFilter::default()).await.unwrap().len(), 1);
}

/// The policies that a gateway may have for a console that only looks, and for an administrator.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_policies() {
    fn is_denied(error: &Error) -> bool {
        matches!(error, Error::Fault { status, .. } if *status == status::ERROR_ACCESS_DENIED)
    }

    let read_only = ironmsrpc_proxy::Policy::new()
        .require_auth_level(AuthLevel::PKT_PRIVACY)
        .allow_operations(FASP, FASP_READS.iter().copied());
    let full = ironmsrpc_proxy::Policy::new()
        .require_auth_level(AuthLevel::PKT_PRIVACY)
        .allow_interface(FASP);

    let server = TestServer::new(0x0221);
    let administrator = server.connect_through(full).await;
    exercise_settings(&administrator).await;
    exercise_rules(&administrator).await;
    let store = administrator.open(StoreKind::LOCAL, Access::READ_WRITE).await.unwrap();
    administrator.add_rule(&store, &web()).await.unwrap();

    let reader = server.connect_through(read_only).await;
    assert_eq!(reader.state().await.unwrap().len(), 3);
    let store = reader.open(StoreKind::LOCAL, Access::READ_WRITE).await.unwrap();
    assert_eq!(reader.rules(&store, &RuleFilter::readable()).await.unwrap().len(), 1);
    let mut other = web();
    other.id = "{other}".into();
    for result in [
        reader.add_rule(&store, &other).await,
        reader.set_rule(&store, &web()).await,
        reader.set_rule_enabled(&store, "{web}", false).await.map(drop),
    ] {
        assert!(
            matches!(&result, Err(RuleError::Rpc(error)) if is_denied(error)),
            "{result:?}"
        );
    }
    assert!(is_denied(&reader.delete_rule(&store, "{web}").await.unwrap_err()));
    let setting = ProfileSetting::EnableFirewall;
    let off = Some(SettingValue::Number(0));
    let result = reader.set_profile_setting(&store, Profiles::PUBLIC, setting, off).await;
    assert!(is_denied(&result.unwrap_err()));
    let rules = reader.rules(&store, &RuleFilter::default()).await.unwrap();
    assert!(rules.len() == 1 && rules[0].is_enabled());
}
