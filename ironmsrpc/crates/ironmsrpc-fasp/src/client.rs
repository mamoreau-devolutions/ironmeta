//! The calls on an `ironmsrpc-tokio` connection.

use core::fmt;

use ironmsrpc_ndr::ContextHandle;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::message::{
    Adapter, AddRule, ClosePolicyStore, DeleteRule, GetGlobalSetting, GetProfileSetting, ListAdapters, ListNetworks,
    ListProducts, ListRules, MAX_SETTING, Method, Network, OpenPolicyStore, Product, Reply, RuleResponse, SetRule,
    SettingResponse,
};
use crate::rule::{Rule, RuleFormat, version_text};
use crate::settings::{DEFAULT_IF_NOT_SET, ProfileSetting, ProfileSettings, SettingValue, global_setting};
use crate::status::{RuleStatus, error};
use crate::values::{Access, Direction, FASP, ListFlags, Origin, Profiles, StoreKind};

/// The first version of the protocol.
const FIRST_VERSION: u16 = 0x0200;
/// The first version that has the binary version as a setting.
const BINARY_VERSION_SINCE: u16 = 0x0201;
/// The latest version whose structures are here.
const LATEST_VERSION: u16 = RuleFormat::V2_33.version();
/// The buffer that settings are first read with.
const SETTING_SIZE: u32 = 1024;
/// The buffer that the interfaces without a firewall are first read with: that of none, on a 32-bit server. Windows fills
/// a larger buffer to its end, but says how much it needs when it is too small.
const INTERFACES_SIZE: u32 = 8;

/// A firewall client on a connection bound to [`FASP`].
///
/// A call that the server refuses gives an [`Error::Status`] with one of the codes of [`error`].
#[derive(Debug)]
pub struct FirewallClient<T: Transport> {
    rpc: RpcClient<T>,
    server_version: u16,
    version: u16,
    format: RuleFormat,
}

/// An open store. [`FirewallClient::close`] closes it, as does the end of the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyStore {
    handle: ContextHandle,
    kind: StoreKind,
}

impl PolicyStore {
    pub const fn handle(&self) -> ContextHandle {
        self.handle
    }

    pub const fn kind(&self) -> StoreKind {
        self.kind
    }
}

/// Which rules to list, and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleFilter {
    /// Rules for at least one of these profiles.
    pub profiles: Profiles,
    /// The classes of the status. By default all, also the rules that the server does not understand.
    pub statuses: RuleStatus,
    pub direction: Option<Direction>,
    pub enabled: Option<bool>,
    pub flags: ListFlags,
}

impl Default for RuleFilter {
    fn default() -> Self {
        Self {
            profiles: Profiles::ALL,
            statuses: RuleStatus::ALL,
            direction: None,
            enabled: None,
            flags: ListFlags::default(),
        }
    }
}

impl RuleFilter {
    /// All rules, with their names and descriptions as texts instead of references. To show, not to write back.
    pub fn readable() -> Self {
        Self {
            flags: ListFlags::RESOLVE_NAME | ListFlags::RESOLVE_DESCRIPTION | ListFlags::RESOLVE_GPO_NAME,
            ..Self::default()
        }
    }

    fn takes(&self, rule: &Rule) -> bool {
        // A direction that is neither is not a reason to hide a rule.
        self.direction
            .is_none_or(|direction| rule.direction == direction || rule.direction.name().is_none())
            && self.enabled.is_none_or(|enabled| rule.is_enabled() == enabled)
    }
}

/// Whether the firewall is on in a profile, as the computer enforces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileState {
    pub profile: Profiles,
    pub enabled: bool,
    /// Whether the computer is in this profile now.
    pub in_use: bool,
}

/// Why a rule was not written.
#[derive(Debug)]
#[non_exhaustive]
pub enum RuleError {
    /// The client did not send the rule, because the server would have kept another one.
    NotWritable(String),
    /// The server refused the rule.
    Refused {
        /// A Win32 error.
        status: u32,
        /// What is wrong with the rule, when the server says it.
        rule_status: Option<RuleStatus>,
    },
    /// The server took the rule, but ignores a part of it: what it enforces is another rule. It is in the store.
    Altered(RuleStatus),
    Rpc(Error),
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotWritable(reason) => f.write_str(reason),
            Self::Refused { status, rule_status } => {
                write!(f, "the server refused the rule with status 0x{status:08X}")?;
                match rule_status {
                    Some(rule_status) => write!(f, " ({rule_status})"),
                    None => Ok(()),
                }
            }
            Self::Altered(rule_status) => {
                write!(f, "the server took the rule, but not all of it ({rule_status})")
            }
            Self::Rpc(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for RuleError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Rpc(error) => Some(error),
            _ => None,
        }
    }
}

impl From<Error> for RuleError {
    fn from(error: Error) -> Self {
        Self::Rpc(error)
    }
}

async fn send<T: Transport, M: Method>(rpc: &RpcClient<T>, request: &M) -> Result<M::Response> {
    let syntax = rpc.context(&FASP)?.syntax;
    let stub = request.encode(syntax)?;
    let stub = rpc.call(&FASP, request.opnum(), None, &stub).await?;
    Ok(request.decode_response(syntax, &stub)?)
}

async fn call<T: Transport, M: Method>(rpc: &RpcClient<T>, request: &M) -> Result<M::Response> {
    let response = send(rpc, request).await?;
    match response.status() {
        error::SUCCESS => Ok(response),
        status => Err(Error::Status {
            operation: request.name(),
            status,
        }),
    }
}

/// `None` for a setting that is not set.
fn if_set<R>(result: Result<R>) -> Result<Option<R>> {
    match result {
        Ok(response) => Ok(Some(response)),
        Err(Error::Status {
            status: error::FILE_NOT_FOUND,
            ..
        }) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Reads a setting, again with a larger buffer when the server asks for it.
async fn read_setting<T, M>(
    rpc: &RpcClient<T>,
    mut request: M,
    size: u32,
    resize: fn(&mut M, u32),
) -> Result<SettingResponse>
where
    T: Transport,
    M: Method<Response = SettingResponse>,
{
    let response = send(rpc, &request).await?;
    let response = if response.status == error::MORE_DATA && (size + 1..=MAX_SETTING).contains(&response.required) {
        resize(&mut request, response.required);
        send(rpc, &request).await?
    } else {
        response
    };
    match response.status {
        error::SUCCESS => Ok(response),
        status => Err(Error::Status {
            operation: request.name(),
            status,
        }),
    }
}

async fn global_number<T: Transport>(
    rpc: &RpcClient<T>,
    version: u16,
    store: StoreKind,
    setting: u16,
    flags: u32,
) -> Result<u32> {
    let request = GetGlobalSetting {
        with_origin: false,
        version,
        store,
        setting,
        flags,
        size: SETTING_SIZE,
    };
    let response = read_setting(rpc, request, SETTING_SIZE, |request, size| request.size = size).await?;
    response
        .value
        .as_slice()
        .try_into()
        .map(u32::from_le_bytes)
        .map_err(|_| Error::Protocol(format!("global setting {setting} has {} bytes", response.value.len())))
}

/// The version of the structures of the server.
async fn read_server_version<T: Transport>(rpc: &RpcClient<T>) -> Result<u16> {
    let read = |version, setting| global_number(rpc, version, StoreKind::LOCAL, setting, 0);
    let version = match read(BINARY_VERSION_SINCE, global_setting::BINARY_VERSION_SUPPORTED).await {
        Ok(version) => version,
        // The first version does not have this setting.
        Err(Error::Status { status, .. }) if status != error::ACCESS_DENIED => {
            read(FIRST_VERSION, global_setting::POLICY_VERSION_SUPPORTED).await?
        }
        Err(error) => return Err(error),
    };
    // Another major version may have other structures.
    u16::try_from(version)
        .ok()
        .filter(|version| version >> 8 == FIRST_VERSION >> 8)
        .ok_or_else(|| Error::Protocol(format!("the server has version {version:#x} of the firewall protocol")))
}

impl<T: Transport> FirewallClient<T> {
    /// Asks the server for its version, and uses the latest one that both sides have.
    pub async fn new(rpc: RpcClient<T>) -> Result<Self> {
        let server_version = read_server_version(&rpc).await?;
        Self::with_version(rpc, server_version, server_version.min(LATEST_VERSION))
    }

    /// Uses a lower version than the server has. Rules may then have conditions that are not seen: see
    /// [`Rule::unseen`].
    pub async fn with_lower_version(rpc: RpcClient<T>, version: u16) -> Result<Self> {
        let server_version = read_server_version(&rpc).await?;
        Self::with_version(rpc, server_version, server_version.min(LATEST_VERSION).min(version))
    }

    fn with_version(rpc: RpcClient<T>, server_version: u16, version: u16) -> Result<Self> {
        let format = RuleFormat::for_version(version)
            .ok_or_else(|| Error::Protocol(format!("there is no version {version:#x} of the firewall protocol")))?;
        Ok(Self {
            rpc,
            server_version,
            version,
            format,
        })
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    /// The version of the server, such as 0x021F for 2.31.
    pub const fn server_version(&self) -> u16 {
        self.server_version
    }

    /// The version that both sides use.
    pub const fn version(&self) -> u16 {
        self.version
    }

    /// The structure of the rules.
    pub const fn format(&self) -> RuleFormat {
        self.format
    }

    /// Calls a method and gives what it answers, whatever its status.
    pub async fn send<M: Method>(&self, request: &M) -> Result<M::Response> {
        send(&self.rpc, request).await
    }

    /// Calls a method, and fails when its status is not a success.
    pub async fn call<M: Method>(&self, request: &M) -> Result<M::Response> {
        call(&self.rpc, request).await
    }

    /// Opens a store. A group policy object cannot be opened: the protocol has no parameter to name it.
    pub async fn open(&self, kind: StoreKind, access: Access) -> Result<PolicyStore> {
        let request = OpenPolicyStore {
            version: self.version,
            store: kind,
            access,
            flags: 0,
        };
        let handle = self.call(&request).await?.handle;
        if handle.is_null() {
            return Err(Error::Protocol("RRPC_FWOpenPolicyStore returned no handle".to_owned()));
        }
        Ok(PolicyStore { handle, kind })
    }

    pub async fn close(&self, store: PolicyStore) -> Result<()> {
        self.call(&ClosePolicyStore { handle: store.handle }).await?;
        Ok(())
    }

    // The settings.

    /// A setting of the whole computer that is a number (see [`global_setting`]). `None` when the store does not set it.
    pub async fn global_setting(&self, store: StoreKind, setting: u16) -> Result<Option<u32>> {
        if_set(global_number(&self.rpc, self.version, store, setting, 0).await)
    }

    /// The profiles that the computer is in now.
    pub async fn current_profiles(&self) -> Result<Profiles> {
        let setting = global_setting::CURRENT_PROFILE;
        global_number(&self.rpc, self.version, StoreKind::DYNAMIC, setting, 0)
            .await
            .map(Profiles)
    }

    /// Whether the firewall is on, in each profile, as the computer enforces it.
    pub async fn state(&self) -> Result<Vec<ProfileState>> {
        let current = self.current_profiles().await?;
        let store = self.open(StoreKind::DYNAMIC, Access::READ).await?;
        let mut states = Vec::new();
        let mut result = Ok(());
        for profile in Profiles::EACH {
            match self.is_enabled(&store, profile).await {
                Ok(enabled) => states.push(ProfileState {
                    profile,
                    enabled,
                    in_use: current.contains(profile),
                }),
                Err(error) => {
                    result = Err(error);
                    break;
                }
            }
        }
        let closed = self.close(store).await;
        result.and(closed).map(|()| states)
    }

    async fn is_enabled(&self, store: &PolicyStore, profile: Profiles) -> Result<bool> {
        let setting = ProfileSetting::EnableFirewall;
        let value = self
            .read_profile_setting(store, profile, setting, DEFAULT_IF_NOT_SET)
            .await?;
        value
            .and_then(|(value, _)| value.number())
            .map(|number| number != 0)
            .ok_or_else(|| Error::Protocol("the server does not say whether the firewall is on".to_owned()))
    }

    async fn read_profile_setting(
        &self,
        store: &PolicyStore,
        profile: Profiles,
        setting: ProfileSetting,
        flags: u32,
    ) -> Result<Option<(SettingValue, Option<Origin>)>> {
        let size = match setting {
            ProfileSetting::DisabledInterfaces => INTERFACES_SIZE,
            _ => SETTING_SIZE,
        };
        let request = GetProfileSetting {
            with_origin: self.version >= RuleFormat::V2_10.version(),
            handle: store.handle,
            setting: setting.id(),
            profile,
            flags,
            size,
        };
        let response = read_setting(&self.rpc, request, size, |request, size| request.size = size).await;
        let Some(response) = if_set(response)? else {
            return Ok(None);
        };
        let value = SettingValue::decode(setting, &response.value).ok_or_else(|| {
            Error::Protocol(format!(
                "{setting:?} has a value of {} bytes that is not one",
                response.value.len()
            ))
        })?;
        Ok(Some((value, response.origin)))
    }

    /// One setting of one profile, and where it comes from when the version of the server says it. `None` when the store
    /// does not set it.
    pub async fn profile_setting(
        &self,
        store: &PolicyStore,
        profile: Profiles,
        setting: ProfileSetting,
    ) -> Result<Option<(SettingValue, Option<Origin>)>> {
        self.read_profile_setting(store, profile, setting, 0).await
    }

    /// The settings that a store has for one profile. The dynamic store has those that the computer enforces.
    pub async fn profile_settings(&self, store: &PolicyStore, profile: Profiles) -> Result<ProfileSettings> {
        let mut settings = ProfileSettings::default();
        for setting in ProfileSetting::ALL {
            match self.read_profile_setting(store, profile, setting, 0).await {
                Ok(Some((value, _))) => settings.set(setting, value),
                Ok(None) => {}
                // An older server does not have the later settings.
                Err(Error::Status {
                    status: error::INVALID_PARAMETER | error::NOT_SUPPORTED,
                    ..
                }) if setting == ProfileSetting::DisableStealthModeIpsecExemption => {}
                Err(error) => return Err(error),
            }
        }
        Ok(settings)
    }

    /// Changes one setting of one profile, or takes it out of the store with `None`.
    ///
    /// This can cut the computer off, and the connection of this client with it.
    pub async fn set_profile_setting(
        &self,
        store: &PolicyStore,
        profile: Profiles,
        setting: ProfileSetting,
        value: Option<SettingValue>,
    ) -> Result<()> {
        let request = crate::message::SetProfileSetting {
            handle: store.handle,
            setting,
            profile,
            value,
        };
        self.call(&request).await?;
        Ok(())
    }

    // The rules.

    /// The firewall rules of a store.
    pub async fn rules(&self, store: &PolicyStore, filter: &RuleFilter) -> Result<Vec<Rule>> {
        let request = ListRules {
            format: self.format,
            handle: store.handle,
            statuses: filter.statuses,
            profiles: filter.profiles,
            flags: filter.flags,
        };
        let mut rules = self.call(&request).await?.rules;
        rules.retain(|rule| filter.takes(rule));
        Ok(rules)
    }

    /// The rule with this identifier, as it is stored. Reads all rules of the store.
    pub async fn rule(&self, store: &PolicyStore, id: &str) -> Result<Option<Rule>> {
        let rules = self.rules(store, &RuleFilter::default()).await?;
        Ok(rules.into_iter().find(|rule| rule.id.eq_ignore_ascii_case(id)))
    }

    fn check_written(response: RuleResponse) -> core::result::Result<(), RuleError> {
        if response.status != error::SUCCESS {
            return Err(RuleError::Refused {
                status: response.status,
                rule_status: response.rule_status,
            });
        }
        match response.rule_status {
            Some(status) if !status.is_ok() && status.0 != 0 => Err(RuleError::Altered(status)),
            _ => Ok(()),
        }
    }

    /// Adds a rule. The identifier must be new.
    ///
    /// A rule with a condition that the version of the server does not have is refused here, rather than written without
    /// it. A rule can cut the computer off, and the connection of this client with it.
    pub async fn add_rule(&self, store: &PolicyStore, rule: &Rule) -> core::result::Result<(), RuleError> {
        let request = AddRule {
            format: self.format,
            handle: store.handle,
            rule: self.writable(rule)?,
        };
        Self::check_written(self.send(&request).await?)
    }

    /// Replaces the rule with the same identifier. Start from what [`rule`](Self::rule) gives: a rule that may not be
    /// whole ([`Rule::unseen`]) is refused.
    pub async fn set_rule(&self, store: &PolicyStore, rule: &Rule) -> core::result::Result<(), RuleError> {
        let request = SetRule {
            format: self.format,
            handle: store.handle,
            rule: self.writable(rule)?,
        };
        Self::check_written(self.send(&request).await?)
    }

    fn writable(&self, rule: &Rule) -> core::result::Result<Rule, RuleError> {
        if rule.format() > self.format {
            return Err(RuleError::NotWritable(format!(
                "the rule needs version {}, and the server has {}",
                rule.format(),
                version_text(self.version)
            )));
        }
        rule.to_write(self.version).map_err(RuleError::NotWritable)
    }

    /// Enables or disables a rule. Gives `false` when there is no such rule.
    pub async fn set_rule_enabled(
        &self,
        store: &PolicyStore,
        id: &str,
        enabled: bool,
    ) -> core::result::Result<bool, RuleError> {
        let Some(mut rule) = self.rule(store, id).await? else {
            return Ok(false);
        };
        if rule.is_enabled() != enabled {
            rule.set_enabled(enabled);
            self.set_rule(store, &rule).await?;
        }
        Ok(true)
    }

    /// Deletes a rule. Gives `false` when there is no such rule.
    pub async fn delete_rule(&self, store: &PolicyStore, id: &str) -> Result<bool> {
        let request = DeleteRule {
            handle: store.handle,
            id: id.to_owned(),
        };
        Ok(if_set(self.call(&request).await)?.is_some())
    }

    // What is around the firewall, from the dynamic store.

    /// The other firewalls that registered themselves.
    pub async fn products(&self, store: &PolicyStore) -> Result<Vec<Product>> {
        Ok(self.call(&ListProducts { handle: store.handle }).await?.items)
    }

    /// The networks that the computer is connected to, each with its profile.
    pub async fn networks(&self, store: &PolicyStore) -> Result<Vec<Network>> {
        Ok(self.call(&ListNetworks { handle: store.handle }).await?.items)
    }

    /// The network adapters that the firewall can be off for.
    pub async fn adapters(&self, store: &PolicyStore) -> Result<Vec<Adapter>> {
        Ok(self.call(&ListAdapters { handle: store.handle }).await?.items)
    }
}
