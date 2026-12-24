//! The client against a DHCP server in memory, which keeps what the calls change and gives small pages. All over NTLM
//! with privacy, in both transfer syntaxes, and through a proxy that filters.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_dhcpm::*;
use ironmsrpc_ndr::{NdrEnum, NdrSyntax, WideString};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_proxy::reoriginate_to;
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport, Transport, sspi_binder};

/// Elements per page.
const PAGE: usize = 2;
const SERVER_NAME: &str = "testserver";
const SCOPE: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 0);
const OTHER_SCOPE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 0);

/// What the server does wrong when it lists leases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Fault {
    #[default]
    None,
    /// More follows, from where the client already was.
    SameHandle,
    /// More follows, from the start.
    ZeroHandle,
    /// More follows, and there is nothing in the page.
    EmptyPage,
    /// Two handles in turn.
    Circle,
    NullPointer,
    /// It never ends.
    Endless,
}

struct StoredScope {
    info: SubnetInfo,
    elements: Vec<SubnetElement>,
}

#[derive(Default)]
struct State {
    scopes: BTreeMap<Address, StoredScope>,
    clients: BTreeMap<Address, ClientInfoPb>,
    superscopes: BTreeMap<Address, WideString>,
    definitions: Vec<OptionInfo>,
    options: Vec<(OptionScopeInfo, OptionValue)>,
    filters: Vec<FilterAddInfo>,
    filter_settings: FilterGlobalInfo,
    policies: Vec<PolicyInfo>,
    enforced: u32,
    ping_retries: u32,
    scopes6: BTreeMap<Address6, (SubnetInfo6, Vec<SubnetElement6>)>,
    clients6: BTreeMap<Address6, ClientInfo6>,
    options6: Vec<(OptionScopeInfo6, OptionValue)>,
    fault: Fault,
    calls: usize,
}

type Answer = Result<Vec<u8>, u32>;

fn done(result: Result<(), u32>) -> StatusResponse {
    StatusResponse {
        status: result.err().unwrap_or(error::SUCCESS),
    }
}

fn found<T: Default>(value: Option<T>, status: u32) -> ValueResponse<Option<T>>
where
    ValueResponse<Option<T>>: Reply,
{
    value.map_or_else(|| Reply::failure(status), |value| Some(value).into())
}

/// A page of the elements from the index in the handle.
fn page<T: Clone>(all: &[T], handle: u32) -> PageResponse<Option<SizedArray<T>>>
where
    PageResponse<Option<SizedArray<T>>>: Reply,
{
    let start = handle as usize;
    if start >= all.len() {
        return Reply::failure(error::NO_MORE_ITEMS);
    }
    let end = all.len().min(start + PAGE);
    PageResponse {
        resume_handle: end as u32,
        elements: Some(all[start..end].to_vec().into()),
        read: (end - start) as u32,
        total: (all.len() - end) as u32,
        status: if end < all.len() {
            error::MORE_DATA
        } else {
            error::SUCCESS
        },
    }
}

/// A page of what comes after a key.
fn page_after<K: Ord + Copy + Default, V: Clone>(
    all: &BTreeMap<K, V>,
    handle: K,
) -> PageResponse<Option<SizedArray<Option<V>>>, K>
where
    PageResponse<Option<SizedArray<Option<V>>>, K>: Reply,
{
    let rest: Vec<_> = all.iter().filter(|(key, _)| **key > handle).collect();
    if rest.is_empty() {
        return Reply::failure(error::NO_MORE_ITEMS);
    }
    let count = rest.len().min(PAGE);
    let has_more = count < rest.len();
    let elements: Vec<_> = rest[..count].iter().map(|(_, value)| Some((*value).clone())).collect();
    PageResponse {
        resume_handle: if has_more { *rest[count - 1].0 } else { K::default() },
        elements: Some(elements.into()),
        read: count as u32,
        total: if has_more { 0x7FFF_FFFF } else { count as u32 },
        status: if has_more { error::MORE_DATA } else { error::SUCCESS },
    }
}

fn relationship() -> FailoverRelationshipInfo {
    FailoverRelationshipInfo {
        primary_server: Ipv4Addr::new(192, 168, 1, 2).into(),
        secondary_server: Ipv4Addr::new(192, 168, 1, 3).into(),
        state: NdrEnum(failover_state::NORMAL),
        name: Some("pair".into()),
        scopes: Some(vec![SCOPE.into()].into()),
        percentage: 50,
        shared_secret: Some("secret".into()),
        ..FailoverRelationshipInfo::default()
    }
}

impl State {
    fn scope(&mut self, scope: Address) -> Result<&mut StoredScope, u32> {
        self.scopes.get_mut(&scope).ok_or(error::SUBNET_NOT_PRESENT)
    }

    fn create_scope(&mut self, request: CreateSubnet) -> Result<(), u32> {
        let (address, mask) = (request.subnet.0, request.info.mask.0);
        if address & mask != address || request.info.address != request.subnet {
            return Err(error::INVALID_PARAMETER);
        }
        if self.scopes.contains_key(&request.subnet) {
            return Err(error::SUBNET_EXISTS);
        }
        let scope = StoredScope {
            info: request.info,
            elements: Vec::new(),
        };
        self.scopes.insert(request.subnet, scope);
        Ok(())
    }

    fn delete_scope(&mut self, request: &DeleteSubnet) -> Result<(), u32> {
        let mask = self.scope(request.subnet)?.info.mask.0;
        let is_inside = |address: &Address| address.0 & mask == request.subnet.0;
        if request.force.0 == force::NONE && self.clients.keys().any(is_inside) {
            return Err(error::ELEMENT_CANT_REMOVE);
        }
        self.clients.retain(|address, _| !is_inside(address));
        self.scopes.remove(&request.subnet);
        Ok(())
    }

    fn add_element(&mut self, request: AddSubnetElement) -> Result<(), u32> {
        let mut element = request.element;
        let scope = self.scope(request.subnet)?;
        match &mut element.data {
            SubnetElementData::Range(Some(range)) => {
                if range.end < range.start {
                    return Err(error::INVALID_RANGE);
                }
                scope
                    .elements
                    .retain(|element| !matches!(element.data, SubnetElementData::Range(_)));
            }
            SubnetElementData::Exclusion(Some(_)) => {}
            SubnetElementData::Reservation(Some(reservation)) => {
                if scope.elements.iter().any(|other| {
                    matches!(&other.data, SubnetElementData::Reservation(Some(other)) if other.address == reservation.address)
                }) {
                    return Err(error::RESERVED_IP_EXISTS);
                }
                // The server keeps, and gives back, the unique ID.
                let id = ClientId(reservation.client.clone().unwrap().into_vec()).unique(request.subnet.0);
                reservation.client = Some((&id).into());
                let client = ClientInfoPb {
                    address: reservation.address,
                    mask: scope.info.mask,
                    client_id: (&id).into(),
                    client_type: client_type::RESERVATION,
                    address_state: 1,
                    ..ClientInfoPb::default()
                };
                scope.elements.push(element.clone());
                self.clients.insert(client.address, client);
                return Ok(());
            }
            _ => return Err(error::INVALID_PARAMETER),
        }
        scope.elements.push(element);
        Ok(())
    }

    fn remove_element(&mut self, request: &RemoveSubnetElement) -> Result<(), u32> {
        let elements = &mut self.scope(request.subnet)?.elements;
        let index = elements
            .iter()
            .position(|element| match (&element.data, &request.element.data) {
                (SubnetElementData::Reservation(Some(a)), SubnetElementData::Reservation(Some(b))) => {
                    a.address == b.address
                }
                (a, b) => a == b,
            });
        let element = elements.remove(index.ok_or(error::ELEMENT_CANT_REMOVE)?);
        if let SubnetElementData::Reservation(Some(reservation)) = element.data {
            assert_eq!(request.force.0, force::FULL);
            self.clients.remove(&reservation.address);
        }
        Ok(())
    }

    fn find(&self, search: &SearchInfo) -> Option<&ClientInfoPb> {
        self.clients.values().find(|client| match &search.data {
            SearchData::Address(address) => client.address == *address,
            SearchData::Hardware(id) => client.client_id == *id,
            SearchData::Name(name) => client.name == *name,
        })
    }

    fn clients(&self, request: &EnumClients) -> <EnumClients as Method>::Response {
        assert!((1024..=65536).contains(&request.preferred_maximum));
        let clients: BTreeMap<u32, _> = self
            .clients
            .iter()
            .filter(|(address, _)| {
                request.subnet == Address::default()
                    || self
                        .scopes
                        .get(&request.subnet)
                        .is_some_and(|scope| address.0 & scope.info.mask.0 == request.subnet.0)
            })
            .map(|(address, client)| (address.0.into(), client.clone()))
            .collect();
        if clients.is_empty() {
            // A server says so for a scope that it does not have.
            return Reply::failure(error::SUCCESS);
        }
        let mut page = page_after(&clients, request.resume_handle);
        if self.fault == Fault::None {
            return page;
        }
        page = page_after(&clients, 0);
        page.status = error::MORE_DATA;
        page.resume_handle = match self.fault {
            Fault::ZeroHandle => 0,
            Fault::Circle => 1 + request.resume_handle % 2,
            Fault::Endless => request.resume_handle + 1,
            _ => 7,
        };
        match self.fault {
            Fault::EmptyPage => page.elements = None,
            Fault::NullPointer => page.elements = Some(vec![None].into()),
            Fault::Endless => {
                page.elements = Some(vec![clients.values().next().cloned(); 5000].into());
            }
            _ => {}
        }
        page
    }

    fn set_option(&mut self, request: SetOptionValue) -> Result<(), u32> {
        if !self.definitions.iter().any(|option| option.id == request.id) {
            return Err(error::OPTION_NOT_PRESENT);
        }
        self.options
            .retain(|(scope, option)| (scope, option.id) != (&request.scope, request.id));
        let value = OptionValue {
            id: request.id,
            value: request.value,
        };
        self.options.push((request.scope, value));
        Ok(())
    }

    fn add_filter(&mut self, request: AddFilter) -> Result<(), u32> {
        let has_pattern = |filter: &FilterAddInfo| filter.pattern == request.filter.pattern;
        if request.force == 0 && self.filters.iter().any(has_pattern) {
            return Err(error::LINKLAYER_ADDRESS_EXISTS);
        }
        self.filters.retain(|filter| !has_pattern(filter));
        self.filters.push(request.filter);
        Ok(())
    }

    fn filters(&self, request: &EnumFilters) -> <EnumFilters as Method>::Response {
        let list: Vec<_> = self
            .filters
            .iter()
            .filter(|filter| filter.list == request.list)
            .map(|filter| FilterRecord {
                pattern: filter.pattern.clone(),
                comment: filter.comment.clone(),
            })
            .collect();
        let start = list
            .iter()
            .position(|filter| filter.pattern == request.resume_handle)
            .map_or(0, |index| index + 1);
        let page = page(&list, start as u32);
        PageResponse {
            resume_handle: page
                .elements
                .as_ref()
                .and_then(|elements| elements.as_slice().last())
                .map(|filter| filter.pattern.clone())
                .unwrap_or_default(),
            elements: page.elements,
            read: page.read,
            total: page.total,
            status: page.status,
        }
    }

    fn serve(&mut self, interface: SyntaxId, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Answer {
        fn on<M: Method>(syntax: NdrSyntax, stub: &[u8], f: impl FnOnce(M) -> M::Response) -> Answer {
            let request = M::decode(syntax, stub).map_err(|_| status::RPC_X_BAD_STUB_DATA)?;
            // The server writes what the client wrote. The transport adds zeros for its alignment.
            let written = request.encode(syntax, Some(SERVER_NAME)).unwrap();
            let padding = stub.strip_prefix(written.as_slice()).expect("the same request");
            assert!(padding.len() < 16 && padding.iter().all(|byte| *byte == 0));
            Ok(f(request).encode(syntax).unwrap())
        }
        macro_rules! serve {
            ($($method:ident => $f:expr,)*) => {
                match opnum {
                    $($method::OPNUM if interface == $method::INTERFACE => on::<$method>(syntax, stub, $f),)*
                    _ => Err(status::NCA_S_OP_RNG_ERROR),
                }
            };
        }
        self.calls += 1;
        serve! {
            GetVersion => |_| ServerVersion { major: 10, minor: 0 }.into(),
            GetConfig => |_| Some(ServerConfig {
                database_name: Some("dhcp.mdb".into()),
                backup_interval: 60,
                ping_retries: self.ping_retries,
                boot_table: "a,b,c\0".encode_utf16().collect::<Vec<_>>().into(),
                audit_log: 1,
                ..ServerConfig::default()
            }).into(),
            SetConfig => |request| {
                assert_eq!(request.fields, config_fields::PING_RETRIES);
                self.ping_retries = request.config.ping_retries;
                done(Ok(()))
            },
            QueryAttributes => |request| {
                let attribute = ServerAttribute {
                    id: request.ids[0],
                    attribute_type: 1,
                    data: AttributeData::Bool(1),
                };
                Some(vec![attribute].into()).into()
            },
            GetStatistics => |_| Some(MibInfo {
                acks: 7,
                scopes: self.scopes.keys().map(|scope| ScopeMibInfo {
                    subnet: *scope,
                    in_use: 1,
                    free: 2,
                    pending_offers: 3,
                }).collect::<Vec<_>>().into(),
                ..MibInfo::default()
            }).into(),
            GetAuditLog => |_| AuditLog {
                folder: Some(r"C:\Windows\System32\dhcp".into()),
                disk_check_interval: 50,
                max_size: 70,
                min_space_on_disk: 20,
            }.into(),
            GetBindings => |_| Some(vec![Binding {
                is_bound: 1,
                address: Ipv4Addr::new(192, 168, 1, 2).into(),
                description: Some("Ethernet".into()),
                interface_id: vec![1; 16].into(),
                ..Binding::default()
            }].into()).into(),
            EnumSubnets => |request| {
                let scopes: Vec<_> = self.scopes.keys().copied().collect();
                let mut page = page(&scopes, request.resume_handle);
                // The method says so even when more scopes follow.
                if page.status == error::MORE_DATA {
                    page.status = error::SUCCESS;
                }
                page
            },
            GetSubnetInfo => |request| {
                found(self.scopes.get(&request.subnet).map(|scope| scope.info.clone()), error::SUBNET_NOT_PRESENT)
            },
            CreateSubnet => |request| done(self.create_scope(request)),
            SetSubnetInfo => |request| done(self.scope(request.subnet).map(|scope| scope.info = request.info)),
            DeleteSubnet => |request| done(self.delete_scope(&request)),
            AddSubnetElement => |request| done(self.add_element(request)),
            RemoveSubnetElement => |request| done(self.remove_element(&request)),
            EnumSubnetElements => |request| {
                let element_type = request.element_type.0;
                if !matches!(element_type, 0 | 2 | 3 | 6) {
                    return Reply::failure(error::INVALID_PARAMETER);
                }
                match self.scope(request.subnet) {
                    Ok(scope) => {
                        let elements: Vec<_> = scope.elements.iter().filter(|element| {
                            element.element_type.0 == element_type
                                || element_type == 6 && matches!(element.data, SubnetElementData::Range(_))
                        }).cloned().collect();
                        page(&elements, request.resume_handle)
                    }
                    Err(status) => Reply::failure(status),
                }
            },
            SetSuperScope => |request| {
                match request.name {
                    Some(name) => self.superscopes.insert(request.subnet, name),
                    None => self.superscopes.remove(&request.subnet),
                };
                done(Ok(()))
            },
            GetSuperScopes => |_| Some(self.scopes.keys().map(|scope| SuperScopeEntry {
                subnet: *scope,
                number: self.superscopes.contains_key(scope).into(),
                next: 0,
                name: self.superscopes.get(scope).cloned(),
            }).collect::<Vec<_>>().into()).into(),
            DeleteSuperScope => |request| {
                self.superscopes.retain(|_, name| *name != request.name);
                done(Ok(()))
            },
            GetFreeAddresses => |request| {
                let first = u32::from(request.subnet.0) + 1;
                let free: Vec<Address> = (first..first + 4)
                    .map(|address| Address(address.into()))
                    .filter(|address| !self.clients.contains_key(address))
                    .take(request.count as usize)
                    .collect();
                let status = if free.len() < request.count as usize {
                    error::REACHED_END_OF_SELECTION
                } else {
                    error::SUCCESS
                };
                ValueResponse { value: Some(free.into()), status }
            },
            EnumClients => |request| self.clients(&request),
            EnumClientsV5 => |request| {
                let clients = self.clients.iter().map(|(address, client)| (u32::from(address.0), ClientInfoV5 {
                    address: client.address,
                    mask: client.mask,
                    client_id: client.client_id.clone(),
                    address_state: client.address_state,
                    ..ClientInfoV5::default()
                })).collect();
                page_after(&clients, request.resume_handle)
            },
            GetClient => |request| found(self.find(&request.search).cloned(), error::JET_ERROR),
            GetClientV4 => |request| {
                let client = self.find(&request.search).map(|client| ClientInfoV4 {
                    address: client.address,
                    mask: client.mask,
                    client_id: client.client_id.clone(),
                    name: client.name.clone(),
                    comment: client.comment.clone(),
                    expires: client.expires,
                    owner: client.owner.clone(),
                    client_type: client.client_type,
                });
                found(client, error::JET_ERROR)
            },
            SetClientV4 => |request| {
                let client = self.clients.get_mut(&request.client.address).unwrap();
                assert_eq!(client.client_id, request.client.client_id);
                client.name = request.client.name;
                client.comment = request.client.comment;
                done(Ok(()))
            },
            DeleteClient => |request| {
                let client = self.find(&request.search).cloned();
                done(match client {
                    None => Err(error::JET_ERROR),
                    Some(client) if client.client_type & client_type::RESERVATION != 0 => Err(error::RESERVED_CLIENT),
                    Some(client) => {
                        self.clients.remove(&client.address);
                        Ok(())
                    }
                })
            },
            CreateOption => |request| {
                if self.definitions.iter().any(|option| option.id == request.id) {
                    return done(Err(error::OPTION_EXISTS));
                }
                self.definitions.push(request.option);
                done(Ok(()))
            },
            RemoveOption => |request| {
                self.definitions.retain(|option| option.id != request.id);
                done(Ok(()))
            },
            EnumOptions => |request| page(&self.definitions, request.resume_handle),
            SetOptionValue => |request| done(self.set_option(request)),
            GetOptionValue => |request| {
                let option = self.options.iter().find(|(scope, option)| {
                    (scope, option.id) == (&request.scope, request.id)
                });
                found(option.map(|(_, value)| value.clone()), error::FILE_NOT_FOUND)
            },
            EnumOptionValues => |request| {
                let options: Vec<_> = self.options.iter()
                    .filter(|(scope, _)| *scope == request.scope)
                    .map(|(_, value)| value.clone())
                    .collect();
                page(&options, request.resume_handle)
            },
            RemoveOptionValue => |request| {
                let before = self.options.len();
                self.options.retain(|(scope, option)| (scope, option.id) != (&request.scope, request.id));
                done(if self.options.len() < before { Ok(()) } else { Err(error::OPTION_NOT_PRESENT) })
            },
            EnumClasses => |request| page(&[ClassInfo {
                name: Some("Default Routing and Remote Access Class".into()),
                data_length: 4,
                data: Some(b"RRAS".to_vec()),
                ..ClassInfo::default()
            }], request.resume_handle),
            AddFilter => |request| done(self.add_filter(request)),
            DeleteFilter => |request| {
                self.filters.retain(|filter| filter.pattern != request.pattern);
                done(Ok(()))
            },
            SetFilterSettings => |request| {
                self.filter_settings = request.settings;
                done(Ok(()))
            },
            GetFilterSettings => |_| self.filter_settings.into(),
            EnumFilters => |request| self.filters(&request),
            EnumFailoverRelationships => |request| page(&[relationship()], request.resume_handle),
            GetFailoverRelationship => |request| {
                let relationship = relationship();
                found((relationship.name == request.name).then_some(relationship), error::FILE_NOT_FOUND)
            },
            GetScopeFailoverRelationship => |_| Some(relationship()).into(),
            GetFailoverStatistics => |_| Some(FailoverStatistics { addresses: 11, ..Default::default() }).into(),
            GetPolicyEnforcement => |_| self.enforced.into(),
            SetPolicyEnforcement => |request| {
                self.enforced = request.enable;
                done(Ok(()))
            },
            CreatePolicy => |request| {
                self.policies.push(request.policy);
                done(Ok(()))
            },
            GetPolicy => |request| {
                let policy = self.policies.iter().find(|policy| policy.name == request.name);
                found(policy.cloned(), error::POLICY_NOT_FOUND)
            },
            DeletePolicy => |request| {
                self.policies.retain(|policy| policy.name != request.name);
                done(Ok(()))
            },
            EnumPolicies => |request| {
                let page = page(&self.policies, request.resume_handle);
                PageResponse {
                    resume_handle: page.resume_handle,
                    elements: page.elements.unwrap_or_default(),
                    read: page.read,
                    total: page.total,
                    status: page.status,
                }
            },
            CreateSubnet6 => |request| {
                self.scopes6.insert(request.prefix, (request.info, Vec::new()));
                done(Ok(()))
            },
            EnumSubnets6 => |request| {
                page(&self.scopes6.keys().copied().collect::<Vec<_>>(), request.resume_handle)
            },
            GetSubnetInfo6 => |request| {
                found(self.scopes6.get(&request.prefix).map(|scope| scope.0.clone()), error::SUBNET_NOT_PRESENT)
            },
            SetSubnetInfo6 => |request| {
                self.scopes6.get_mut(&request.prefix).unwrap().0 = request.info;
                done(Ok(()))
            },
            DeleteSubnet6 => |request| {
                done(self.scopes6.remove(&request.prefix).map(drop).ok_or(error::SUBNET_NOT_PRESENT))
            },
            AddSubnetElement6 => |request| {
                if let SubnetElementData6::Reservation(Some(reservation)) = &request.element.data {
                    self.clients6.insert(reservation.address, ClientInfo6 {
                        address: reservation.address,
                        duid: reservation.client.clone().unwrap(),
                        iaid: reservation.interface_id,
                        ..ClientInfo6::default()
                    });
                }
                self.scopes6.get_mut(&request.prefix).unwrap().1.push(request.element);
                done(Ok(()))
            },
            EnumSubnetElements6 => |request| {
                let elements: Vec<_> = self.scopes6[&request.prefix].1.iter()
                    .filter(|element| element.element_type == request.element_type)
                    .cloned()
                    .collect();
                page(&elements, request.resume_handle)
            },
            RemoveSubnetElement6 => |request| {
                self.scopes6.get_mut(&request.prefix).unwrap().1.retain(|element| *element != request.element);
                done(Ok(()))
            },
            EnumClients6 => |request| page_after(&self.clients6, request.resume_handle),
            GetClient6 => |request| {
                let SearchData6::Address(address) = request.search.data else { panic!() };
                found(self.clients6.get(&address).cloned(), error::JET_ERROR)
            },
            DeleteClient6 => |request| {
                let SearchData6::Address(address) = request.search.data else { panic!() };
                done(self.clients6.remove(&address).map(drop).ok_or(error::JET_ERROR))
            },
            GetConfig6 => |_| Some(ServerConfig6 { valid_lifetime: 1_036_800, ..Default::default() }).into(),
            GetStatistics6 => |_| Some(MibInfo6 {
                scopes: self.scopes6.keys().map(|scope| ScopeMibInfo6 {
                    prefix: *scope,
                    in_use: 1,
                    free: u64::MAX,
                    pending_advertises: 0,
                }).collect::<Vec<_>>().into(),
                ..MibInfo6::default()
            }).into(),
            SetOptionValue6 => |request| {
                self.options6.push((request.scope, OptionValue { id: request.id, value: request.value }));
                done(Ok(()))
            },
            EnumOptionValues6 => |request| {
                let options: Vec<_> = self.options6.iter()
                    .filter(|(scope, _)| *scope == request.scope)
                    .map(|(_, value)| value.clone())
                    .collect();
                page(&options, request.resume_handle)
            },
            RemoveOptionValue6 => |request| {
                self.options6.retain(|(scope, option)| (scope, option.id) != (&request.scope, request.id));
                done(Ok(()))
            },
        }
    }
}

struct Interface(SyntaxId, Arc<Mutex<State>>);

impl Service for Interface {
    fn interface(&self) -> SyntaxId {
        self.0
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Answer {
        self.1.lock().unwrap().serve(self.0, call.syntax, opnum, stub)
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
    fn new() -> Self {
        let state = Arc::new(Mutex::new(State::default()));
        let services = [DHCPSRV, DHCPSRV2].map(|id| Arc::new(Interface(id, Arc::clone(&state))) as Arc<dyn Service>);
        let server = Arc::new(Server::new(Services::new(services.to_vec()), inbound()));
        Self { state, server }
    }

    async fn connect(&self, ndr64: bool) -> DhcpClient<impl Transport> {
        let binder = binder(vec![DHCPSRV, DHCPSRV2], ndr64);
        let rpc = RpcClient::bind(self.server.connect_in_memory(), binder).await.unwrap();
        DhcpClient::new(rpc).with_server_name(SERVER_NAME)
    }

    /// Through a proxy that ends the authentication of the client and opens its own to the server.
    async fn connect_through(&self, mut policy: ironmsrpc_proxy::Policy) -> DhcpClient<impl Transport> {
        let (near, far) = tokio::io::duplex(1 << 16);
        let server = Arc::clone(&self.server);
        tokio::spawn(async move {
            let connect = move |_, interfaces| async move {
                RpcClient::bind(server.connect_in_memory(), binder(interfaces, false)).await
            };
            reoriginate_to(StreamTransport::new(far), connect, inbound(), &mut policy).await
        });
        let rpc = RpcClient::bind(StreamTransport::new(near), binder(vec![DHCPSRV, DHCPSRV2], false))
            .await
            .unwrap();
        DhcpClient::new(rpc).with_server_name(SERVER_NAME)
    }

    /// Gives a machine a lease.
    fn lease(&self, address: Ipv4Addr, name: &str) {
        let client = ClientInfoPb {
            address: address.into(),
            mask: Ipv4Addr::new(255, 255, 255, 0).into(),
            client_id: (&ClientId::from(mac(address.octets()[3])).unique(SCOPE)).into(),
            name: Some(name.into()),
            expires: end_of_lease().into(),
            client_type: client_type::DHCP,
            address_state: 1,
            ..ClientInfoPb::default()
        };
        self.state.lock().unwrap().clients.insert(address.into(), client);
    }
}

fn end_of_lease() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

fn mac(last: u8) -> [u8; 6] {
    [0x00, 0x15, 0x5D, 0, 0, last]
}

fn host(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 168, 1, last)
}

fn status_of<R: std::fmt::Debug>(result: ironmsrpc_tokio::Result<R>) -> u32 {
    match result {
        Err(Error::Status { status, .. }) => status,
        other => panic!("expected a status, got {other:?}"),
    }
}

async fn exercise_server(dhcp: &DhcpClient<impl Transport>) {
    assert_eq!(dhcp.version().await.unwrap().release(), Some("Windows Server 2016"));
    dhcp.set_conflict_detection_attempts(2).await.unwrap();
    let settings = dhcp.settings().await.unwrap();
    assert_eq!(settings.conflict_detection_attempts, 2);
    assert_eq!(settings.database_name.as_deref(), Some("dhcp.mdb"));
    assert!(settings.audit_log);
    assert_eq!(dhcp.attribute(attribute_id::IS_ADMINISTRATOR).await.unwrap(), Some(1));
    assert_eq!(dhcp.audit_log().await.unwrap().max_size, 70);
    assert_eq!(dhcp.bindings().await.unwrap()[0].interface_id.as_slice().len(), 16);
}

async fn exercise_scopes(server: &TestServer, dhcp: &DhcpClient<impl Transport>) {
    let mask = Ipv4Addr::new(255, 255, 255, 0);
    assert_eq!(dhcp.scopes().await.unwrap(), []);
    let scope = NewScope::new(host(77), mask, "Office").with_comment("First floor");
    assert_eq!(scope.address(), SCOPE);
    dhcp.create_scope(&scope).await.unwrap();
    assert_eq!(status_of(dhcp.create_scope(&scope).await), error::SUBNET_EXISTS);
    for i in 0..4 {
        let scope = NewScope::new(Ipv4Addr::new(10, 0, i, 0), mask, format!("Lab {i}")).active();
        dhcp.create_scope(&scope).await.unwrap();
    }
    // Three pages.
    let scopes = dhcp.scopes().await.unwrap();
    assert_eq!(scopes.len(), 5);
    assert_eq!(scopes[4].name.as_deref(), Some("Office"));
    assert_eq!(scopes[4].comment.as_deref(), Some("First floor"));
    assert_eq!((scopes[0].is_active(), scopes[4].is_active()), (true, false));

    dhcp.set_scope_active(SCOPE, true).await.unwrap();
    assert!(dhcp.scope(SCOPE).await.unwrap().is_active());
    let range = AddressRange::new(host(10), host(200));
    dhcp.set_range(SCOPE, range, RangeKind::Both).await.unwrap();
    assert_eq!(dhcp.ranges(SCOPE).await.unwrap(), [(range, RangeKind::Both)]);
    dhcp.remove_range(SCOPE, range, RangeKind::Both).await.unwrap();
    dhcp.set_range(SCOPE, range, RangeKind::Dhcp).await.unwrap();
    let backwards = AddressRange::new(host(10), host(9));
    let result = dhcp.set_range(SCOPE, backwards, RangeKind::Dhcp).await;
    assert_eq!(status_of(result), error::INVALID_RANGE);

    let exclusions: Vec<_> = (2..7)
        .map(|i| AddressRange::new(host(i * 10), host(i * 10 + 1)))
        .collect();
    for exclusion in &exclusions {
        dhcp.add_exclusion(SCOPE, *exclusion).await.unwrap();
    }
    assert_eq!(dhcp.exclusions(SCOPE).await.unwrap(), exclusions);
    dhcp.remove_exclusion(SCOPE, exclusions[0]).await.unwrap();
    assert_eq!(dhcp.exclusions(SCOPE).await.unwrap(), exclusions[1..]);

    dhcp.set_superscope(SCOPE, Some("Building")).await.unwrap();
    dhcp.set_superscope(OTHER_SCOPE, Some("Building")).await.unwrap();
    let superscopes = dhcp.superscopes().await.unwrap();
    assert_eq!(superscopes[0].name, "Building");
    assert_eq!(superscopes[0].scopes, [OTHER_SCOPE, SCOPE]);
    dhcp.set_superscope(SCOPE, None).await.unwrap();
    assert_eq!(dhcp.superscopes().await.unwrap()[0].scopes, [OTHER_SCOPE]);
    dhcp.delete_superscope("Building").await.unwrap();
    assert_eq!(dhcp.superscopes().await.unwrap(), []);

    assert_eq!(dhcp.statistics().await.unwrap().scopes.len(), 5);
    server.lease(Ipv4Addr::new(10, 0, 3, 1), "lab");
    let lab = Ipv4Addr::new(10, 0, 3, 0);
    assert_eq!(
        status_of(dhcp.delete_scope(lab, false).await),
        error::ELEMENT_CANT_REMOVE
    );
    dhcp.delete_scope(lab, true).await.unwrap();
    assert_eq!(status_of(dhcp.scope(lab).await), error::SUBNET_NOT_PRESENT);
}

async fn exercise_leases(server: &TestServer, dhcp: &DhcpClient<impl Transport>) {
    let reservation = Reservation::new(host(50), mac(50));
    dhcp.add_reservation(SCOPE, &reservation).await.unwrap();
    let result = dhcp.add_reservation(SCOPE, &reservation).await;
    assert_eq!(status_of(result), error::RESERVED_IP_EXISTS);
    dhcp.describe_client(host(50), Some("printer"), None).await.unwrap();
    // Without the scope that the server puts in front of the identifier.
    assert_eq!(
        dhcp.reservations(SCOPE).collect().await.unwrap(),
        std::slice::from_ref(&reservation)
    );

    for i in 1..=4 {
        server.lease(host(i), &format!("host{i}"));
    }
    let mut pages = dhcp.leases(Some(SCOPE));
    let mut sizes = Vec::new();
    let mut leases = Vec::new();
    while let Some(page) = pages.next().await.unwrap() {
        sizes.push(page.len());
        leases.extend(page);
    }
    assert_eq!(sizes, [2, 2, 1]);
    assert!(pages.next().await.unwrap().is_none());
    assert_eq!(leases[0].address, host(1));
    assert_eq!(leases[0].name.as_deref(), Some("host1"));
    assert_eq!(leases[0].client.hardware_address(), Some(mac(1)));
    assert_eq!(leases[0].ends, LeaseEnd::At(end_of_lease()));
    assert_eq!(leases[4].name.as_deref(), Some("printer"));
    assert_eq!(leases[4].ends, LeaseEnd::Inactive);
    assert!(leases[4].is_reservation() && !leases[0].is_reservation());
    assert_eq!(dhcp.leases(None).collect().await.unwrap().len(), 5);
    assert_eq!(dhcp.leases_v5(None).collect().await.unwrap().len(), 5);
    let unknown = dhcp.leases(Some(Ipv4Addr::new(172, 16, 0, 0))).collect().await;
    assert_eq!(unknown.unwrap(), []);

    assert_eq!(dhcp.lease(host(2)).await.unwrap().as_ref(), Some(&leases[1]));
    let found = dhcp.lease_of(SCOPE, &mac(3).into()).await.unwrap();
    assert_eq!(found.as_ref(), Some(&leases[2]));
    dhcp.delete_lease(host(2)).await.unwrap();
    assert_eq!(dhcp.lease(host(2)).await.unwrap(), None);
    assert_eq!(status_of(dhcp.delete_lease(host(2)).await), error::JET_ERROR);
    assert_eq!(status_of(dhcp.delete_lease(host(50)).await), error::RESERVED_CLIENT);
    assert_eq!(dhcp.free_addresses(SCOPE, None, 1).await.unwrap(), [host(2)]);
    assert_eq!(dhcp.free_addresses(SCOPE, None, u32::MAX).await.unwrap(), [host(2)]);

    dhcp.remove_reservation(SCOPE, &reservation).await.unwrap();
    assert_eq!(dhcp.reservations(SCOPE).collect().await.unwrap(), []);
    assert_eq!(dhcp.lease(host(50)).await.unwrap(), None);
}

async fn exercise_hostile_pages(server: &TestServer, dhcp: &DhcpClient<impl Transport>) {
    for (fault, most_calls) in [
        (Fault::SameHandle, 2),
        (Fault::ZeroHandle, 1),
        (Fault::EmptyPage, 1),
        (Fault::Circle, 3),
        (Fault::NullPointer, 1),
        (Fault::Endless, 1 + ironmsrpc_tokio::MAX_ENTRIES / 5000),
    ] {
        {
            let mut state = server.state.lock().unwrap();
            state.fault = fault;
            state.calls = 0;
        }
        let mut pages = dhcp.leases(Some(SCOPE));
        let error = loop {
            match pages.next().await {
                Ok(Some(_)) => {}
                Ok(None) => panic!("{fault:?} ends"),
                Err(error) => break error,
            }
        };
        assert!(matches!(error, Error::Protocol(_)), "{fault:?}: {error:?}");
        assert!(pages.next().await.unwrap().is_none(), "{fault:?}");
        assert_eq!(server.state.lock().unwrap().calls, most_calls, "{fault:?}");
    }
    server.state.lock().unwrap().fault = Fault::None;
}

async fn exercise_options(dhcp: &DhcpClient<impl Transport>) {
    let define = |id, name: &str, default_value| OptionDefinition {
        id,
        name: Some(name.into()),
        comment: None,
        is_array: matches!(id, 3 | 6),
        default_value: vec![default_value],
    };
    let definitions = [
        define(3, "Router", OptionItem::Address(Ipv4Addr::UNSPECIFIED)),
        define(6, "DNS Servers", OptionItem::Address(Ipv4Addr::UNSPECIFIED)),
        define(15, "DNS Domain Name", OptionItem::Text(String::new())),
        define(51, "Lease", OptionItem::Dword(0)),
        define(121, "Classless Static Routes", OptionItem::Binary(vec![0])),
        define(200, "Site", OptionItem::Byte(0)),
    ];
    for definition in &definitions {
        dhcp.define_option(None, definition).await.unwrap();
    }
    assert_eq!(dhcp.option_definitions(None).collect().await.unwrap(), definitions);
    dhcp.undefine_option(None, 200).await.unwrap();
    let result = dhcp
        .set_option(OptionLevel::Server, &OptionSetting::new(200, vec![OptionItem::Byte(1)]))
        .await;
    assert_eq!(status_of(result), error::OPTION_NOT_PRESENT);

    let classes = dhcp.classes().collect().await.unwrap();
    assert_eq!(classes[0].data.as_deref(), Some(b"RRAS".as_slice()));

    let scope = OptionLevel::Scope(SCOPE);
    let reservation = OptionLevel::Reservation {
        scope: SCOPE,
        address: host(50),
    };
    let route = ClasslessRoute {
        destination: OTHER_SCOPE,
        prefix_length: 8,
        router: host(1),
    };
    let options = [
        OptionSetting::routers(&[host(1)]),
        OptionSetting::dns_servers(&[host(2), host(3)]),
        OptionSetting::domain_name("example.com"),
        OptionSetting::lease_time(Some(86400)),
        OptionSetting::classless_routes(&[route]),
    ];
    for option in &options {
        dhcp.set_option(scope, option).await.unwrap();
    }
    dhcp.set_option(OptionLevel::Server, &options[2]).await.unwrap();
    let other = OptionSetting::routers(&[host(254)]);
    dhcp.set_option(reservation, &other).await.unwrap();
    assert_eq!(dhcp.options(scope).collect().await.unwrap(), options);
    assert_eq!(
        dhcp.options(OptionLevel::Server).collect().await.unwrap(),
        options[2..3]
    );
    assert_eq!(dhcp.options(reservation).collect().await.unwrap(), [other]);
    let routers = dhcp.option(scope, option_id::ROUTERS).await.unwrap().unwrap();
    assert_eq!(routers.addresses(), Some(vec![host(1)]));
    dhcp.remove_option(scope, option_id::ROUTERS).await.unwrap();
    assert_eq!(dhcp.option(scope, option_id::ROUTERS).await.unwrap(), None);
    let result = dhcp.remove_option(scope, option_id::ROUTERS).await;
    assert_eq!(status_of(result), error::OPTION_NOT_PRESENT);
}

async fn exercise_filters_policies_and_failover(dhcp: &DhcpClient<impl Transport>) {
    let on = FilterSettings {
        allow: false,
        deny: true,
    };
    dhcp.set_filter_settings(on).await.unwrap();
    assert_eq!(dhcp.filter_settings().await.unwrap(), on);
    let filters: Vec<_> = (0..5)
        .map(|i| AddressFilter {
            pattern: HardwarePattern::address(mac(i)),
            comment: Some(format!("machine {i}")),
        })
        .collect();
    for filter in &filters {
        dhcp.add_filter(FilterList::Deny, filter).await.unwrap();
    }
    assert_eq!(dhcp.filters(FilterList::Deny).collect().await.unwrap(), filters);
    dhcp.add_filter(FilterList::Allow, &filters[0]).await.unwrap();
    assert_eq!(dhcp.filters(FilterList::Deny).collect().await.unwrap(), filters[1..]);
    dhcp.delete_filter(&filters[0].pattern).await.unwrap();
    assert_eq!(dhcp.filters(FilterList::Allow).collect().await.unwrap(), []);

    dhcp.set_policies_enforced(None, true).await.unwrap();
    assert!(dhcp.are_policies_enforced(None).await.unwrap());
    let policy = Policy {
        name: "Phones".into(),
        scope: Some(SCOPE),
        processing_order: 1,
        conditions: vec![PolicyCondition {
            parent: 0,
            attribute: policy_attribute::HARDWARE_ADDRESS,
            option_id: 0,
            sub_option_id: 0,
            vendor_name: None,
            operator: policy_operator::BEGINS_WITH,
            value: vec![0, 0x15, 0x5D],
        }],
        expressions: vec![PolicyExpression {
            parent: 0,
            operator: NdrEnum(policy_logic::OR),
        }],
        ranges: vec![AddressRange::new(host(10), host(20))],
        description: None,
        is_enabled: true,
    };
    dhcp.create_policy(&policy).await.unwrap();
    assert_eq!(dhcp.policy(Some(SCOPE), "Phones").await.unwrap(), policy);
    assert_eq!(dhcp.policies(Some(SCOPE)).collect().await.unwrap(), [policy]);
    dhcp.delete_policy(Some(SCOPE), "Phones").await.unwrap();
    assert_eq!(dhcp.policies(Some(SCOPE)).collect().await.unwrap(), []);
    let result = dhcp.policy(Some(SCOPE), "Phones").await;
    assert_eq!(status_of(result), error::POLICY_NOT_FOUND);

    let relationship = dhcp.failover_relationship("pair").await.unwrap();
    assert_eq!(relationship.scopes, [SCOPE]);
    assert_eq!(relationship.state, failover_state::NORMAL);
    assert!(relationship.is_primary);
    assert_eq!(dhcp.scope_failover_relationship(SCOPE).await.unwrap(), relationship);
    assert_eq!(dhcp.failover_relationships().collect().await.unwrap(), [relationship]);
    assert_eq!(dhcp.failover_statistics(SCOPE).await.unwrap().addresses, 11);
}

async fn exercise_ipv6(dhcp: &DhcpClient<impl Transport>) {
    let address = |text: &str| text.parse::<Ipv6Addr>().unwrap();
    let new = NewScope6::new(address("2001:db8:0:1::5"), "Office").with_preference(3);
    let prefix = new.prefix();
    assert_eq!(prefix, address("2001:db8:0:1::"));
    dhcp.create_scope6(&new).await.unwrap();
    dhcp.set_scope6_active(prefix, true).await.unwrap();
    let scopes = dhcp.scopes6().await.unwrap();
    assert_eq!(
        (scopes.len(), scopes[0].preference, scopes[0].prefix_length),
        (1, 3, 64)
    );
    assert!(scopes[0].is_active);

    let exclusion = AddressRange::new(address("2001:db8:0:1::1"), address("2001:db8:0:1::ff"));
    dhcp.add_exclusion6(prefix, exclusion).await.unwrap();
    assert_eq!(dhcp.exclusions6(prefix).await.unwrap(), [exclusion]);
    dhcp.remove_exclusion6(prefix, exclusion).await.unwrap();
    assert_eq!(dhcp.exclusions6(prefix).await.unwrap(), []);
    let reservations: Vec<_> = (0..5)
        .map(|i| Reservation6 {
            address: address(&format!("2001:db8:0:1::1:{i}")),
            client: vec![0, 1, 0, 1, i].into(),
            iaid: 7,
        })
        .collect();
    for reservation in &reservations {
        dhcp.add_reservation6(prefix, reservation).await.unwrap();
    }
    assert_eq!(dhcp.reservations6(prefix).collect().await.unwrap(), reservations);
    dhcp.remove_reservation6(prefix, &reservations[4]).await.unwrap();
    assert_eq!(dhcp.reservations6(prefix).collect().await.unwrap(), reservations[..4]);
    let leases = dhcp.leases6(prefix).collect().await.unwrap();
    assert_eq!(leases.len(), 5);
    assert_eq!((leases[3].address, leases[3].iaid), (reservations[3].address, 7));
    dhcp.delete_lease6(leases[0].address).await.unwrap();
    assert_eq!(dhcp.lease6(leases[0].address).await.unwrap(), None);
    assert_eq!(dhcp.lease6(leases[1].address).await.unwrap().as_ref(), Some(&leases[1]));

    let level = OptionLevel6::Scope(prefix);
    let option = OptionSetting::dns_servers6(&[Ipv6Addr::LOCALHOST]);
    dhcp.set_option6(level, &option).await.unwrap();
    assert_eq!(dhcp.options6(level).collect().await.unwrap(), [option]);
    assert_eq!(dhcp.options6(OptionLevel6::Server).collect().await.unwrap(), []);
    dhcp.remove_option6(level, option_id::DNS_SERVERS6).await.unwrap();
    assert_eq!(dhcp.options6(level).collect().await.unwrap(), []);
    assert_eq!(
        dhcp.settings6(OptionLevel6::Server).await.unwrap().valid_lifetime,
        1_036_800
    );
    assert_eq!(dhcp.statistics6().await.unwrap().scopes[0].free, u64::MAX);
    dhcp.delete_scope6(prefix, true).await.unwrap();
    assert_eq!(dhcp.scopes6().await.unwrap(), []);
}

async fn exercise(ndr64: bool) {
    let server = TestServer::new();
    let dhcp = server.connect(ndr64).await;
    exercise_server(&dhcp).await;
    exercise_scopes(&server, &dhcp).await;
    exercise_leases(&server, &dhcp).await;
    exercise_hostile_pages(&server, &dhcp).await;
    exercise_options(&dhcp).await;
    exercise_filters_policies_and_failover(&dhcp).await;
    exercise_ipv6(&dhcp).await;
    // An older server does not have a call. The connection goes on.
    let result = dhcp.option_definitions6(None).next().await;
    assert!(matches!(result, Err(Error::Fault { .. })), "{result:?}");
    dhcp.version().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn manages_a_server_in_ndr20() {
    exercise(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn manages_a_server_in_ndr64() {
    exercise(true).await;
}

/// The policies that a gateway may have for a console that only looks, and for an administrator.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_policies() {
    fn refused<R: std::fmt::Debug>(result: ironmsrpc_tokio::Result<R>) {
        match result {
            Err(Error::Fault { status, .. }) => assert_eq!(status, status::ERROR_ACCESS_DENIED),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    let read_only = ironmsrpc_proxy::Policy::new()
        .require_auth_level(AuthLevel::PKT_PRIVACY)
        .allow_operations(DHCPSRV, DHCPSRV_READS.iter().copied())
        .allow_operations(DHCPSRV2, DHCPSRV2_READS.iter().copied());
    let full = ironmsrpc_proxy::Policy::new()
        .require_auth_level(AuthLevel::PKT_PRIVACY)
        .allow_interface(DHCPSRV)
        .allow_interface(DHCPSRV2);

    let server = TestServer::new();
    let scope = NewScope::new(SCOPE, Ipv4Addr::new(255, 255, 255, 0), "Office");
    let administrator = server.connect_through(full).await;
    administrator.create_scope(&scope).await.unwrap();
    server.lease(host(1), "host1");
    assert_eq!(administrator.failover_relationships().collect().await.unwrap().len(), 1);

    let reader = server.connect_through(read_only).await;
    assert_eq!(reader.scopes().await.unwrap().len(), 1);
    assert_eq!(reader.leases(Some(SCOPE)).collect().await.unwrap().len(), 1);
    assert_eq!(reader.options(OptionLevel::Server).collect().await.unwrap(), []);
    refused(reader.create_scope(&scope).await);
    refused(reader.delete_scope(SCOPE, true).await);
    refused(reader.delete_lease(host(1)).await);
    let reservation = Reservation::new(host(5), mac(5));
    refused(reader.add_reservation(SCOPE, &reservation).await);
    // These answers have a secret.
    refused(reader.failover_relationships().next().await);
    assert_eq!(reader.scopes().await.unwrap().len(), 1);

    administrator.delete_scope(SCOPE, true).await.unwrap();
    assert_eq!(reader.scopes().await.unwrap(), []);
}
