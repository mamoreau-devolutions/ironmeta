//! The calls on an `ironmsrpc-tokio` connection: the server and DHCPv4.

use std::net::Ipv4Addr;

use ironmsrpc_ndr::{NdrEnum, WideString};
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::array::SizedArray;
use crate::lease::{ClientId, Lease};
use crate::message::{
    AddFilter, AddSubnetElement, CreateOption, CreatePolicy, CreateSubnet, DeleteClient, DeleteFilter, DeletePolicy,
    DeleteSubnet, DeleteSuperScope, EnumClasses, EnumClients, EnumClientsV5, EnumFailoverRelationships, EnumFilters,
    EnumOptionValues, EnumOptions, EnumPolicies, EnumSubnetElements, EnumSubnets, GetAuditLog, GetBindings, GetClient,
    GetClientV4, GetConfig, GetFailoverRelationship, GetFailoverStatistics, GetFilterSettings, GetFreeAddresses,
    GetOptionValue, GetPolicy, GetPolicyEnforcement, GetScopeFailoverRelationship, GetStatistics, GetSubnetInfo,
    GetSuperScopes, GetVersion, Method, QueryAttributes, RemoveOption, RemoveOptionValue, RemoveSubnetElement, Reply,
    SetClientV4, SetConfig, SetFilterSettings, SetOptionInfo, SetOptionValue, SetPolicyEnforcement, SetSubnetInfo,
    SetSuperScope, ValueResponse,
};
use crate::option::{OptionDefinition, OptionItem, OptionLevel, OptionSetting, option_data};
use crate::pages::Pages;
use crate::policy::{AddressFilter, FailoverRelationship, FilterList, FilterSettings, HardwarePattern, Policy};
use crate::scope::{
    AddressRange, NewScope, RangeKind, Reservation, Scope, ServerSettings, ServerStatistics, Superscope,
};
use crate::structures::{
    Address, AddressPattern, AttributeData, AuditLog, Binding, ClassInfo, FailoverStatistics, FilterAddInfo,
    SearchInfo, ServerConfig, ServerVersion, SubnetElement, config_fields, element_type, error, force,
};

/// The most that the server puts in a page, in bytes.
pub(crate) const PAGE_BYTES: u32 = 0x1_0000;
/// For the methods that count elements.
pub(crate) const PAGE_ELEMENTS: u32 = 1000;
/// The most free addresses that the server gives in one call.
const MAX_FREE_ADDRESSES: u32 = 1024;

/// The whole range of a scope.
const ANY: AddressRange = AddressRange {
    start: Ipv4Addr::UNSPECIFIED,
    end: Ipv4Addr::UNSPECIFIED,
};

/// A DHCP server management client on a connection bound to [`DHCPSRV`](crate::DHCPSRV) and
/// [`DHCPSRV2`](crate::DHCPSRV2).
///
/// A call that the server refuses gives an [`Error::Status`] with one of the codes of [`error`]. A call that the
/// version of the server does not have gives an [`Error::Fault`].
#[derive(Debug)]
pub struct DhcpClient<T: Transport> {
    rpc: RpcClient<T>,
    server_name: Option<String>,
}

pub(crate) fn missing(operation: &str) -> Error {
    Error::Protocol(format!("{operation} returned nothing"))
}

/// The elements of a page, whose array may be null.
pub(crate) fn elements<E, I>(array: Option<SizedArray<E>>, convert: impl Fn(E) -> Result<I>) -> Result<Vec<I>> {
    array.unwrap_or_default().into_vec().into_iter().map(convert).collect()
}

/// The elements of an array of pointers, which a server has no reason to leave null.
pub(crate) fn pointers<E, I: From<E>>(operation: &str, array: Option<SizedArray<Option<E>>>) -> Result<Vec<I>> {
    elements(array, |element| element.map(I::from).ok_or_else(|| missing(operation)))
}

impl<T: Transport> DhcpClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc, server_name: None }
    }

    /// Names the server in the calls. It ignores the name.
    #[must_use]
    pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = Some(name.into());
        self
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    /// Calls a method and gives what it answers, whatever its status.
    pub async fn send<M: Method>(&self, request: &M) -> Result<M::Response> {
        let syntax = self.rpc.context(&M::INTERFACE)?.syntax;
        let stub = request.encode(syntax, self.server_name.as_deref())?;
        let stub = self.rpc.call(&M::INTERFACE, M::OPNUM, None, &stub).await?;
        Ok(M::Response::decode(syntax, &stub)?)
    }

    /// Calls a method, and fails when its status is not a success.
    pub async fn call<M: Method>(&self, request: &M) -> Result<M::Response> {
        let response = self.send(request).await?;
        match response.status() {
            error::SUCCESS => Ok(response),
            status => Err(Error::Status {
                operation: M::NAME,
                status,
            }),
        }
    }

    /// Calls a method that gives a pointer, and fails when it is null.
    pub(crate) async fn get<M, V>(&self, request: &M) -> Result<V>
    where
        M: Method<Response = ValueResponse<Option<V>>>,
    {
        self.call(request).await?.value.ok_or_else(|| missing(M::NAME))
    }

    // The server.

    pub async fn version(&self) -> Result<ServerVersion> {
        Ok(self.call(&GetVersion {}).await?.value)
    }

    pub async fn settings(&self) -> Result<ServerSettings> {
        Ok(self.get(&GetConfig {}).await?.into())
    }

    /// How many times the server pings an address before it offers it: 0 to 5.
    pub async fn set_conflict_detection_attempts(&self, attempts: u32) -> Result<()> {
        let config = ServerConfig {
            ping_retries: attempts,
            ..ServerConfig::default()
        };
        self.set_config(config_fields::PING_RETRIES, config).await
    }

    /// Whether the server writes an audit log.
    pub async fn set_audit_log(&self, enabled: bool) -> Result<()> {
        let config = ServerConfig {
            audit_log: enabled.into(),
            ..ServerConfig::default()
        };
        self.set_config(config_fields::AUDIT_LOG, config).await
    }

    /// Changes some fields of the configuration: see [`config_fields`].
    pub async fn set_config(&self, fields: u32, config: ServerConfig) -> Result<()> {
        self.call(&SetConfig { fields, config }).await?;
        Ok(())
    }

    /// One of the flags of [`attribute_id`](crate::attribute_id), `None` when the server does not have it.
    pub async fn attribute(&self, id: u32) -> Result<Option<u32>> {
        let request = QueryAttributes {
            reserved: 0,
            count: 1,
            ids: vec![id],
        };
        let attributes = self.call(&request).await?.value.unwrap_or_default().into_vec();
        Ok(attributes
            .into_iter()
            .find(|attribute| attribute.id == id)
            .map(|attribute| match attribute.data {
                AttributeData::Bool(value) | AttributeData::Number(value) => value,
            }))
    }

    /// Windows Server 2008 R2 and later.
    pub async fn statistics(&self) -> Result<ServerStatistics> {
        Ok(self.get(&GetStatistics {}).await?.into())
    }

    /// Where the audit log is, and its limits.
    pub async fn audit_log(&self) -> Result<AuditLog> {
        Ok(self.call(&GetAuditLog { flags: 0 }).await?.value)
    }

    /// The network connections of the server, and whether it answers DHCPv4 on them.
    pub async fn bindings(&self) -> Result<Vec<Binding>> {
        let bindings = self.call(&GetBindings { flags: 0 }).await?.value;
        Ok(bindings.unwrap_or_default().into_vec())
    }

    // Scopes.

    /// The addresses of the scopes.
    pub fn scope_addresses(&self) -> Pages<'_, T, EnumSubnets, Ipv4Addr> {
        let request = EnumSubnets {
            resume_handle: 0,
            preferred_maximum: PAGE_ELEMENTS,
        };
        Pages::new(self, request, |page| elements(page, |address| Ok(address.0)))
    }

    /// All the scopes, with one call for each.
    pub async fn scopes(&self) -> Result<Vec<Scope>> {
        let mut scopes = Vec::new();
        for address in self.scope_addresses().collect().await? {
            match self.scope(address).await {
                Ok(scope) => scopes.push(scope),
                // Deleted since.
                Err(Error::Status { status, .. }) if status == error::SUBNET_NOT_PRESENT => {}
                Err(error) => return Err(error),
            }
        }
        Ok(scopes)
    }

    pub async fn scope(&self, scope: Ipv4Addr) -> Result<Scope> {
        let request = GetSubnetInfo { subnet: scope.into() };
        Ok(self.get(&request).await?.into())
    }

    pub async fn create_scope(&self, scope: &NewScope) -> Result<()> {
        let request = CreateSubnet {
            subnet: scope.0.address.into(),
            info: (&scope.0).into(),
        };
        self.call(&request).await?;
        Ok(())
    }

    /// Changes the name, the comment and the state of a scope. The mask of a scope never changes.
    pub async fn update_scope(&self, scope: &Scope) -> Result<()> {
        let request = SetSubnetInfo {
            subnet: scope.address.into(),
            info: scope.into(),
        };
        self.call(&request).await?;
        Ok(())
    }

    /// Whether the server gives addresses of a scope.
    pub async fn set_scope_active(&self, scope: Ipv4Addr, active: bool) -> Result<()> {
        let mut scope = self.scope(scope).await?;
        scope.set_active(active);
        self.update_scope(&scope).await
    }

    /// Deletes a scope. Without `with_leases` the server refuses when it has leases.
    pub async fn delete_scope(&self, scope: Ipv4Addr, with_leases: bool) -> Result<()> {
        let request = DeleteSubnet {
            subnet: scope.into(),
            force: NdrEnum(if with_leases { force::FULL } else { force::NONE }),
        };
        self.call(&request).await?;
        Ok(())
    }

    /// The elements of a scope of a type: see [`element_type`].
    pub fn scope_elements(
        &self,
        scope: Ipv4Addr,
        element_type: u16,
    ) -> Pages<'_, T, EnumSubnetElements, SubnetElement> {
        Pages::new(self, enum_elements(scope, element_type), |page| elements(page, Ok))
    }

    pub async fn add_scope_element(&self, scope: Ipv4Addr, element: SubnetElement) -> Result<()> {
        let request = AddSubnetElement {
            subnet: scope.into(),
            element,
        };
        self.call(&request).await?;
        Ok(())
    }

    pub async fn remove_scope_element(&self, scope: Ipv4Addr, element: SubnetElement, force: u16) -> Result<()> {
        let request = RemoveSubnetElement {
            subnet: scope.into(),
            element,
            force: NdrEnum(force),
        };
        self.call(&request).await?;
        Ok(())
    }

    /// The addresses that a scope gives. A Windows server has one range for each scope.
    pub async fn ranges(&self, scope: Ipv4Addr) -> Result<Vec<(AddressRange, RangeKind)>> {
        // This type stands for all the ranges, which say their own.
        let request = enum_elements(scope, element_type::IP_RANGES_DHCP_BOOTP);
        Pages::new(self, request, |page| elements(page, |element| Ok(element.as_range()?)))
            .collect()
            .await
    }

    /// Gives a scope its range, or changes it.
    pub async fn set_range(&self, scope: Ipv4Addr, range: AddressRange, kind: RangeKind) -> Result<()> {
        self.add_scope_element(scope, SubnetElement::range(range, kind)).await
    }

    pub async fn remove_range(&self, scope: Ipv4Addr, range: AddressRange, kind: RangeKind) -> Result<()> {
        self.remove_scope_element(scope, SubnetElement::range(range, kind), force::NONE)
            .await
    }

    /// The addresses of the range that the scope does not give.
    pub async fn exclusions(&self, scope: Ipv4Addr) -> Result<Vec<AddressRange>> {
        let request = enum_elements(scope, element_type::EXCLUDED_IP_RANGES);
        Pages::new(self, request, |page| {
            elements(page, |element| Ok(element.as_exclusion()?))
        })
        .collect()
        .await
    }

    pub async fn add_exclusion(&self, scope: Ipv4Addr, range: AddressRange) -> Result<()> {
        self.add_scope_element(scope, SubnetElement::exclusion(range)).await
    }

    pub async fn remove_exclusion(&self, scope: Ipv4Addr, range: AddressRange) -> Result<()> {
        self.remove_scope_element(scope, SubnetElement::exclusion(range), force::NONE)
            .await
    }

    /// The reservations of a scope. Their names are in its [leases](Self::leases).
    pub fn reservations(&self, scope: Ipv4Addr) -> Pages<'_, T, EnumSubnetElements, Reservation> {
        let request = enum_elements(scope, element_type::RESERVED_IPS);
        Pages::new(self, request, move |page| {
            elements(page, |element| Ok(Reservation::from_element(element, scope)?))
        })
    }

    pub async fn add_reservation(&self, scope: Ipv4Addr, reservation: &Reservation) -> Result<()> {
        self.add_scope_element(scope, reservation.element()).await
    }

    /// Deletes a reservation and the lease of its client.
    pub async fn remove_reservation(&self, scope: Ipv4Addr, reservation: &Reservation) -> Result<()> {
        self.remove_scope_element(scope, reservation.element(), force::FULL)
            .await
    }

    /// Changes the name and the comment of the client at an address. A reservation has none until this gives them.
    pub async fn describe_client(&self, address: Ipv4Addr, name: Option<&str>, comment: Option<&str>) -> Result<()> {
        let request = GetClientV4 { search: address.into() };
        let mut client = self.get(&request).await?;
        client.name = name.map(WideString::from);
        client.comment = comment.map(WideString::from);
        self.call(&SetClientV4 { client }).await?;
        Ok(())
    }

    pub async fn superscopes(&self) -> Result<Vec<Superscope>> {
        let table = self.call(&GetSuperScopes {}).await?.value;
        Ok(Superscope::from_table(table.unwrap_or_default().into_vec()))
    }

    /// Puts a scope in a superscope, which comes to be with its first scope and ends with its last one. `None` takes
    /// the scope out.
    pub async fn set_superscope(&self, scope: Ipv4Addr, superscope: Option<&str>) -> Result<()> {
        let request = SetSuperScope {
            subnet: scope.into(),
            name: superscope.map(WideString::from),
            // Also when the scope is in another one.
            change_existing: 1,
        };
        self.call(&request).await?;
        Ok(())
    }

    /// Deletes a superscope and leaves its scopes.
    pub async fn delete_superscope(&self, name: &str) -> Result<()> {
        self.call(&DeleteSuperScope { name: name.into() }).await?;
        Ok(())
    }

    /// Up to `count` addresses that nobody has, 1024 at most, in a scope or in a part of its range. Windows Server
    /// 2012 and later.
    pub async fn free_addresses(
        &self,
        scope: Ipv4Addr,
        within: Option<AddressRange>,
        count: u32,
    ) -> Result<Vec<Ipv4Addr>> {
        let range = within.unwrap_or(ANY);
        let request = GetFreeAddresses {
            subnet: scope.into(),
            start: range.start.into(),
            end: range.end.into(),
            count: count.min(MAX_FREE_ADDRESSES),
        };
        let response = self.send(&request).await?;
        match response.status {
            // The second one when there are fewer.
            error::SUCCESS | error::REACHED_END_OF_SELECTION => elements(response.value, |address| Ok(address.0)),
            status => Err(Error::Status {
                operation: GetFreeAddresses::NAME,
                status,
            }),
        }
    }

    // Leases.

    /// The leases of a scope, or of all scopes, reservations without a lease included. A scope that does not exist
    /// has none. Windows Server 2012 and later: see [`leases_v5`](Self::leases_v5).
    pub fn leases(&self, scope: Option<Ipv4Addr>) -> Pages<'_, T, EnumClients, Lease> {
        let request = EnumClients {
            subnet: scope.map_or_else(Address::default, Address),
            resume_handle: 0,
            preferred_maximum: PAGE_BYTES,
        };
        Pages::new(self, request, |page| pointers(EnumClients::NAME, page))
    }

    /// As [`leases`](Self::leases), with the call of older servers.
    pub fn leases_v5(&self, scope: Option<Ipv4Addr>) -> Pages<'_, T, EnumClientsV5, Lease> {
        let request = EnumClientsV5 {
            subnet: scope.map_or_else(Address::default, Address),
            resume_handle: 0,
            preferred_maximum: PAGE_BYTES,
        };
        Pages::new(self, request, |page| pointers(EnumClientsV5::NAME, page))
    }

    /// The lease at an address, `None` when there is none. Windows Server 2012 and later.
    pub async fn lease(&self, address: Ipv4Addr) -> Result<Option<Lease>> {
        self.find_lease(address.into()).await
    }

    /// The lease of a client in a scope, `None` when there is none. Windows Server 2012 and later.
    pub async fn lease_of(&self, scope: Ipv4Addr, client: &ClientId) -> Result<Option<Lease>> {
        self.find_lease(SearchInfo::client(client, scope)).await
    }

    async fn find_lease(&self, search: SearchInfo) -> Result<Option<Lease>> {
        let response = self.send(&GetClient { search }).await?;
        match response.status {
            error::SUCCESS => Ok(Some(response.value.ok_or_else(|| missing(GetClient::NAME))?.into())),
            error::JET_ERROR => Ok(None),
            status => Err(Error::Status {
                operation: GetClient::NAME,
                status,
            }),
        }
    }

    /// Deletes the lease at an address. The server refuses for a reservation.
    pub async fn delete_lease(&self, address: Ipv4Addr) -> Result<()> {
        let request = DeleteClient { search: address.into() };
        self.call(&request).await?;
        Ok(())
    }

    // Options.

    /// The definitions of the standard options, or those of a vendor class.
    pub fn option_definitions(&self, vendor_class: Option<&str>) -> Pages<'_, T, EnumOptions, OptionDefinition> {
        let request = EnumOptions {
            flags: vendor_flags(vendor_class),
            class_name: None,
            vendor_name: vendor_class.map(WideString::from),
            resume_handle: 0,
            preferred_maximum: PAGE_BYTES,
        };
        Pages::new(self, request, |page| elements(page, |info| Ok(info.try_into()?)))
    }

    pub async fn define_option(&self, vendor_class: Option<&str>, definition: &OptionDefinition) -> Result<()> {
        let request = CreateOption {
            flags: vendor_flags(vendor_class),
            id: definition.id,
            class_name: None,
            vendor_name: vendor_class.map(WideString::from),
            option: definition.into(),
        };
        self.call(&request).await?;
        Ok(())
    }

    pub async fn update_option(&self, vendor_class: Option<&str>, definition: &OptionDefinition) -> Result<()> {
        let request = SetOptionInfo {
            flags: vendor_flags(vendor_class),
            id: definition.id,
            class_name: None,
            vendor_name: vendor_class.map(WideString::from),
            option: definition.into(),
        };
        self.call(&request).await?;
        Ok(())
    }

    /// Deletes the definition of an option.
    pub async fn undefine_option(&self, vendor_class: Option<&str>, id: u32) -> Result<()> {
        let request = RemoveOption {
            flags: vendor_flags(vendor_class),
            id,
            class_name: None,
            vendor_name: vendor_class.map(WideString::from),
        };
        self.call(&request).await?;
        Ok(())
    }

    /// The standard options that have a value at a level, for clients without a user class. Those of the levels
    /// around it are not in there.
    pub fn options(&self, level: OptionLevel) -> Pages<'_, T, EnumOptionValues, OptionSetting> {
        self.class_options(level, None, None)
    }

    /// The options for a user class, a vendor class or both.
    pub fn class_options(
        &self,
        level: OptionLevel,
        user_class: Option<&str>,
        vendor_class: Option<&str>,
    ) -> Pages<'_, T, EnumOptionValues, OptionSetting> {
        let request = EnumOptionValues {
            flags: vendor_flags(vendor_class),
            class_name: user_class.map(WideString::from),
            vendor_name: vendor_class.map(WideString::from),
            scope: level.into(),
            resume_handle: 0,
            preferred_maximum: PAGE_BYTES,
        };
        Pages::new(self, request, |page| elements(page, |value| Ok(value.try_into()?)))
    }

    /// The value of a standard option at a level, `None` when it has none there.
    pub async fn option(&self, level: OptionLevel, id: u32) -> Result<Option<OptionSetting>> {
        let request = GetOptionValue {
            flags: 0,
            id,
            class_name: None,
            vendor_name: None,
            scope: level.into(),
        };
        let response = self.send(&request).await?;
        match response.status {
            error::SUCCESS => {
                let value = response.value.ok_or_else(|| missing(GetOptionValue::NAME))?;
                Ok(Some(value.try_into()?))
            }
            error::FILE_NOT_FOUND | error::OPTION_NOT_PRESENT => Ok(None),
            status => Err(Error::Status {
                operation: GetOptionValue::NAME,
                status,
            }),
        }
    }

    /// Gives a standard option its value at a level.
    pub async fn set_option(&self, level: OptionLevel, option: &OptionSetting) -> Result<()> {
        self.set_class_option(level, None, None, option.id, &option.value).await
    }

    /// Gives an option its value for a user class, a vendor class or both.
    pub async fn set_class_option(
        &self,
        level: OptionLevel,
        user_class: Option<&str>,
        vendor_class: Option<&str>,
        id: u32,
        value: &[OptionItem],
    ) -> Result<()> {
        let request = SetOptionValue {
            flags: vendor_flags(vendor_class),
            id,
            class_name: user_class.map(WideString::from),
            vendor_name: vendor_class.map(WideString::from),
            scope: level.into(),
            value: option_data(value),
        };
        self.call(&request).await?;
        Ok(())
    }

    /// Takes the value of a standard option away from a level.
    pub async fn remove_option(&self, level: OptionLevel, id: u32) -> Result<()> {
        let request = RemoveOptionValue {
            flags: 0,
            id,
            class_name: None,
            vendor_name: None,
            scope: level.into(),
        };
        self.call(&request).await?;
        Ok(())
    }

    /// The user classes and the vendor classes that the server knows.
    pub fn classes(&self) -> Pages<'_, T, EnumClasses, ClassInfo> {
        let request = EnumClasses {
            reserved: 0,
            resume_handle: 0,
            preferred_maximum: PAGE_BYTES,
        };
        Pages::new(self, request, |page| elements(page, Ok))
    }

    // Link-layer filters.

    /// Whether the server uses its lists of filters. Windows Server 2008 R2 and later, as the other calls on filters.
    pub async fn filter_settings(&self) -> Result<FilterSettings> {
        Ok(self.call(&GetFilterSettings {}).await?.value.into())
    }

    /// With the list that allows, the server answers only the clients in it.
    pub async fn set_filter_settings(&self, settings: FilterSettings) -> Result<()> {
        let request = SetFilterSettings {
            settings: settings.into(),
        };
        self.call(&request).await?;
        Ok(())
    }

    pub fn filters(&self, list: FilterList) -> Pages<'_, T, EnumFilters, AddressFilter> {
        let request = EnumFilters {
            resume_handle: AddressPattern::default(),
            preferred_maximum: PAGE_BYTES,
            list: list.into(),
        };
        Pages::new(self, request, |page| elements(page, |record| Ok(record.into())))
    }

    /// Adds a filter, or moves the one with the same pattern to this list.
    pub async fn add_filter(&self, list: FilterList, filter: &AddressFilter) -> Result<()> {
        let request = AddFilter {
            filter: FilterAddInfo {
                pattern: (&filter.pattern).try_into()?,
                comment: filter.comment.as_deref().map(WideString::from),
                list: list.into(),
            },
            force: 1,
        };
        self.call(&request).await?;
        Ok(())
    }

    /// Deletes a filter from the list that has it.
    pub async fn delete_filter(&self, pattern: &HardwarePattern) -> Result<()> {
        let request = DeleteFilter {
            pattern: pattern.try_into()?,
        };
        self.call(&request).await?;
        Ok(())
    }

    // Failover.

    /// The relationships with other servers. Windows Server 2012 and later, as the other calls on failover.
    pub fn failover_relationships(&self) -> Pages<'_, T, EnumFailoverRelationships, FailoverRelationship> {
        let request = EnumFailoverRelationships {
            resume_handle: 0,
            preferred_maximum: PAGE_BYTES,
        };
        Pages::new(self, request, |page| elements(page, |info| Ok(info.into())))
    }

    pub async fn failover_relationship(&self, name: &str) -> Result<FailoverRelationship> {
        let request = GetFailoverRelationship {
            name: Some(name.into()),
        };
        Ok(self.get(&request).await?.into())
    }

    /// The relationship that a scope is in. The server refuses for a scope that is in none.
    pub async fn scope_failover_relationship(&self, scope: Ipv4Addr) -> Result<FailoverRelationship> {
        let request = GetScopeFailoverRelationship { subnet: scope.into() };
        Ok(self.get(&request).await?.into())
    }

    /// How the partners share the addresses of a scope.
    pub async fn failover_statistics(&self, scope: Ipv4Addr) -> Result<FailoverStatistics> {
        self.get(&GetFailoverStatistics { subnet: scope.into() }).await
    }

    // Policies. `None` for the scope stands for the policies of the server.

    /// Whether the server uses the policies of a scope, or its own. Windows Server 2012 and later, as the other calls
    /// on policies.
    pub async fn are_policies_enforced(&self, scope: Option<Ipv4Addr>) -> Result<bool> {
        let (is_server, subnet) = policy_scope(scope);
        Ok(self.call(&GetPolicyEnforcement { is_server, subnet }).await?.value != 0)
    }

    pub async fn set_policies_enforced(&self, scope: Option<Ipv4Addr>, enforced: bool) -> Result<()> {
        let (is_server, subnet) = policy_scope(scope);
        let request = SetPolicyEnforcement {
            is_server,
            subnet,
            enable: enforced.into(),
        };
        self.call(&request).await?;
        Ok(())
    }

    pub fn policies(&self, scope: Option<Ipv4Addr>) -> Pages<'_, T, EnumPolicies, Policy> {
        let (is_server, subnet) = policy_scope(scope);
        let request = EnumPolicies {
            resume_handle: 0,
            preferred_maximum: PAGE_ELEMENTS,
            is_server,
            subnet,
        };
        Pages::new(self, request, |page| {
            elements(Some(page), |info| Ok(Policy::try_from(info)?))
        })
    }

    pub async fn policy(&self, scope: Option<Ipv4Addr>, name: &str) -> Result<Policy> {
        let (is_server, subnet) = policy_scope(scope);
        let request = GetPolicy {
            is_server,
            subnet,
            name: Some(name.into()),
        };
        Ok(self.get(&request).await?.try_into()?)
    }

    pub async fn create_policy(&self, policy: &Policy) -> Result<()> {
        let request = CreatePolicy {
            policy: policy.try_into()?,
        };
        self.call(&request).await?;
        Ok(())
    }

    pub async fn delete_policy(&self, scope: Option<Ipv4Addr>, name: &str) -> Result<()> {
        let (is_server, subnet) = policy_scope(scope);
        let request = DeletePolicy {
            is_server,
            subnet,
            name: Some(name.into()),
        };
        self.call(&request).await?;
        Ok(())
    }
}

fn enum_elements(scope: Ipv4Addr, element_type: u16) -> EnumSubnetElements {
    EnumSubnetElements {
        subnet: scope.into(),
        element_type: NdrEnum(element_type),
        resume_handle: 0,
        preferred_maximum: PAGE_BYTES,
    }
}

pub(crate) fn vendor_flags(vendor_class: Option<&str>) -> u32 {
    vendor_class.map_or(0, |_| crate::structures::OPTION_IS_VENDOR)
}

fn policy_scope(scope: Option<Ipv4Addr>) -> (u32, Address) {
    (scope.is_none().into(), scope.map_or_else(Address::default, Address))
}
