//! The requests and responses of the methods, which both sides can write and read ([MS-FASP] 3.1.4).
//!
//! The parameters are separate values on the wire: each one is complete, with the referents of its pointers, before the
//! next one starts. Every response ends with a Win32 error.

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, Uuid};
use ironmsrpc_ndr::{
    ConformantVaryingArray, ContextHandle, NdrDecode, NdrDecoder, NdrEncoder, NdrEnum, NdrSyntax, Ref, WideString,
    ndr_struct,
};

use crate::list::{List, MAX_ELEMENTS};
use crate::rule::{Reading, Rule, RuleFormat, decode_rules, encode_rules};
use crate::settings::{ProfileSetting, SettingValue};
use crate::status::RuleStatus;
use crate::values::{Access, ListFlags, Origin, Profiles, RuleCategory, StoreKind};

/// The largest buffer that a setting may take, in bytes.
pub const MAX_SETTING: u32 = 0x1_0000;

/// A method: its request, with the number to call it by and how to read its response.
pub trait Method {
    type Response: Reply;

    fn opnum(&self) -> u16;

    /// The name in the specification.
    fn name(&self) -> &'static str;

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>>;

    fn decode_response(&self, syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self::Response>;
}

/// What a method answers.
pub trait Reply {
    /// A Win32 error, see [`error`](crate::error).
    fn status(&self) -> u32;

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>>;
}

/// `RRPC_FWOpenPolicyStore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenPolicyStore {
    /// The version of the structures that the client takes, not above that of the server.
    pub version: u16,
    pub store: StoreKind,
    pub access: Access,
    /// Must be 0.
    pub flags: u32,
}

/// `RRPC_FWClosePolicyStore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClosePolicyStore {
    pub handle: ContextHandle,
}

/// `RRPC_FWGetGlobalConfig`, or `RRPC_FWGetGlobalConfig2_10` to know where the setting comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetGlobalSetting {
    pub with_origin: bool,
    pub version: u16,
    pub store: StoreKind,
    /// See [`global_setting`](crate::global_setting).
    pub setting: u16,
    /// 0, or [`DEFAULT_IF_NOT_SET`](crate::DEFAULT_IF_NOT_SET).
    pub flags: u32,
    /// The size of the buffer for the answer.
    pub size: u32,
}

/// `RRPC_FWGetConfig`, or `RRPC_FWGetConfig2_10` to know where the setting comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetProfileSetting {
    pub with_origin: bool,
    pub handle: ContextHandle,
    /// See [`ProfileSetting`].
    pub setting: u16,
    /// One profile.
    pub profile: Profiles,
    /// 0, or [`DEFAULT_IF_NOT_SET`](crate::DEFAULT_IF_NOT_SET).
    pub flags: u32,
    /// The size of the buffer for the answer.
    pub size: u32,
}

/// `RRPC_FWSetConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetProfileSetting {
    pub handle: ContextHandle,
    pub setting: ProfileSetting,
    /// One profile.
    pub profile: Profiles,
    /// `None` takes the setting out of the store.
    pub value: Option<SettingValue>,
}

/// `RRPC_FWAddFirewallRule`, in the format of the version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddRule {
    pub format: RuleFormat,
    pub handle: ContextHandle,
    pub rule: Rule,
}

/// `RRPC_FWSetFirewallRule`, in the format of the version: replaces the rule with the same identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetRule {
    pub format: RuleFormat,
    pub handle: ContextHandle,
    pub rule: Rule,
}

/// `RRPC_FWDeleteFirewallRule`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteRule {
    pub handle: ContextHandle,
    pub id: String,
}

/// `RRPC_FWEnumFirewallRules`, in the format of the version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListRules {
    pub format: RuleFormat,
    pub handle: ContextHandle,
    /// The classes of the rules to list, as bits.
    pub statuses: RuleStatus,
    pub profiles: Profiles,
    pub flags: ListFlags,
}

/// `RRPC_FWEnumProducts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListProducts {
    pub handle: ContextHandle,
}

/// `RRPC_FWEnumNetworks`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListNetworks {
    pub handle: ContextHandle,
}

/// `RRPC_FWEnumAdapters`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListAdapters {
    pub handle: ContextHandle,
}

// The responses.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusResponse {
    pub status: u32,
}

/// The handle of a store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandleResponse {
    /// Null when the call failed, and when a store is closed.
    pub handle: ContextHandle,
    pub status: u32,
}

/// The buffer of a setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingResponse {
    /// The size of the buffer in the request.
    pub size: u32,
    pub value: Vec<u8>,
    /// How large the buffer must be, with [`MORE_DATA`](crate::error::MORE_DATA).
    pub required: u32,
    /// Only when the request asks for it.
    pub origin: Option<Origin>,
    pub status: u32,
}

/// What the server thinks of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleResponse {
    /// `None` in the first version, which does not say it.
    pub rule_status: Option<RuleStatus>,
    pub status: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesResponse {
    pub format: RuleFormat,
    pub rules: Vec<Rule>,
    pub status: u32,
}

/// An array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArrayResponse<T> {
    pub items: Vec<T>,
    pub status: u32,
}

/// A network that the computer is connected to (`FW_NETWORK`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Network {
    pub name: Option<String>,
    pub profile: Profiles,
}

/// A network adapter (`FW_ADAPTER`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Adapter {
    pub name: Option<String>,
    pub id: Uuid,
}

/// Another firewall that registered itself (`FW_PRODUCT`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Product {
    pub flags: u32,
    /// What it does in place of the firewall of Windows.
    pub categories: Vec<RuleCategory>,
    pub name: String,
    pub path: Option<String>,
}

macro_rules! stub {
    ($syntax:expr, $($value:expr),+ $(,)?) => {{
        let mut e = NdrEncoder::new($syntax);
        $(e.write_value(&$value)?;)+
        Ok(e.into_inner())
    }};
}

impl Method for OpenPolicyStore {
    type Response = HandleResponse;

    fn opnum(&self) -> u16 {
        0
    }

    fn name(&self) -> &'static str {
        "RRPC_FWOpenPolicyStore"
    }

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        stub!(
            syntax,
            self.version,
            NdrEnum(self.store.0),
            NdrEnum(self.access.0),
            self.flags
        )
    }

    fn decode_response(&self, syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<HandleResponse> {
        HandleResponse::decode(syntax, stub)
    }
}

impl Method for ClosePolicyStore {
    type Response = HandleResponse;

    fn opnum(&self) -> u16 {
        1
    }

    fn name(&self) -> &'static str {
        "RRPC_FWClosePolicyStore"
    }

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        stub!(syntax, self.handle)
    }

    fn decode_response(&self, syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<HandleResponse> {
        HandleResponse::decode(syntax, stub)
    }
}

type Buffer = Option<ConformantVaryingArray<u8>>;

/// The buffer for the answer, of which nothing is sent, its size and how much of it is sent.
fn write_buffer(size: u32, e: &mut NdrEncoder) -> EncodeResult<()> {
    let max_count =
        usize::try_from(size).map_err(|_| EncodeError::invalid_field("Setting", "size", "does not fit in memory"))?;
    let buffer: Buffer = Some(ConformantVaryingArray {
        max_count,
        offset: 0,
        items: Vec::new(),
    });
    e.write_value(&buffer)?;
    e.write_value(&size)?;
    e.write_value(&0u32)
}

fn read_buffer_size(d: &mut NdrDecoder<'_>) -> DecodeResult<u32> {
    let _: Buffer = d.read_value()?;
    let size = d.read_value()?;
    let _sent: u32 = d.read_value()?;
    Ok(size)
}

impl Method for GetGlobalSetting {
    type Response = SettingResponse;

    fn opnum(&self) -> u16 {
        if self.with_origin { 44 } else { 3 }
    }

    fn name(&self) -> &'static str {
        "RRPC_FWGetGlobalConfig"
    }

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&self.version)?;
        e.write_value(&NdrEnum(self.store.0))?;
        e.write_value(&NdrEnum(self.setting))?;
        e.write_value(&self.flags)?;
        write_buffer(self.size, &mut e)?;
        Ok(e.into_inner())
    }

    fn decode_response(&self, syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<SettingResponse> {
        SettingResponse::decode(self.size, self.with_origin, syntax, stub)
    }
}

impl Method for GetProfileSetting {
    type Response = SettingResponse;

    fn opnum(&self) -> u16 {
        if self.with_origin { 45 } else { 10 }
    }

    fn name(&self) -> &'static str {
        "RRPC_FWGetConfig"
    }

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&self.handle)?;
        e.write_value(&NdrEnum(self.setting))?;
        e.write_value(&self.profile.0)?;
        e.write_value(&self.flags)?;
        write_buffer(self.size, &mut e)?;
        Ok(e.into_inner())
    }

    fn decode_response(&self, syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<SettingResponse> {
        SettingResponse::decode(self.size, self.with_origin, syntax, stub)
    }
}

impl SetProfileSetting {
    /// The setting again, as the discriminant of a union, then a pointer to the value.
    fn write_union(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        let align = e.syntax().pointer_size();
        e.align_ndr64(align);
        e.write_enum(self.setting.id());
        e.align_ndr64(align);
        match (self.setting, &self.value) {
            (_, None) => {
                e.write_pointer(false);
                Ok(())
            }
            (ProfileSetting::LogFilePath, Some(SettingValue::Text(text))) => {
                if text.contains('\0') {
                    return Err(EncodeError::invalid_field("Setting", "value", "a text with a NUL"));
                }
                e.write_value(&Some(WideString(text.clone())))
            }
            (ProfileSetting::DisabledInterfaces, Some(SettingValue::Interfaces(ids))) => {
                e.write_value(&Some(List::from(ids.clone())))
            }
            (ProfileSetting::LogFilePath | ProfileSetting::DisabledInterfaces, _) => Err(self.mismatch()),
            (_, Some(SettingValue::Number(number))) => e.write_value(&Some(*number)),
            _ => Err(self.mismatch()),
        }
    }

    fn mismatch(&self) -> EncodeError {
        EncodeError::invalid_field(
            "Setting",
            "value",
            format!("{:?} does not take this kind of value", self.setting),
        )
    }

    fn read_union(setting: ProfileSetting, d: &mut NdrDecoder<'_>) -> DecodeResult<Option<SettingValue>> {
        let align = d.syntax().pointer_size();
        d.align_ndr64(align)?;
        let discriminant = d.read_enum()?;
        if discriminant != setting.id() {
            return Err(DecodeError::invalid_field(
                "Setting",
                "discriminant",
                format!("{discriminant}, for setting {}", setting.id()),
            ));
        }
        d.align_ndr64(align)?;
        Ok(match setting {
            ProfileSetting::LogFilePath => {
                let text: Option<WideString> = d.read_value()?;
                text.map(|text| SettingValue::Text(text.0))
            }
            ProfileSetting::DisabledInterfaces => {
                let ids: Option<List<Uuid>> = d.read_value()?;
                ids.map(|ids| SettingValue::Interfaces(ids.into_vec()))
            }
            _ => {
                let number: Option<u32> = d.read_value()?;
                number.map(SettingValue::Number)
            }
        })
    }
}

impl Method for SetProfileSetting {
    type Response = StatusResponse;

    fn opnum(&self) -> u16 {
        11
    }

    fn name(&self) -> &'static str {
        "RRPC_FWSetConfig"
    }

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&self.handle)?;
        e.write_value(&NdrEnum(self.setting.id()))?;
        e.write_value(&self.profile.0)?;
        self.write_union(&mut e)?;
        let size = self.value.as_ref().map_or(0, |value| value.encode().len());
        let size = u32::try_from(size)
            .ok()
            .filter(|size| *size <= 10 * 1024)
            .ok_or_else(|| EncodeError::invalid_field("Setting", "value", "it is above 10 KiB"))?;
        e.write_value(&size)?;
        Ok(e.into_inner())
    }

    fn decode_response(&self, syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<StatusResponse> {
        StatusResponse::decode(syntax, stub)
    }
}

macro_rules! write_rule {
    ($($method:ident $member:ident $name:literal;)*) => {$(
        impl Method for $method {
            type Response = RuleResponse;

            fn opnum(&self) -> u16 {
                self.format.operations().$member
            }

            fn name(&self) -> &'static str {
                $name
            }

            fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
                let mut e = NdrEncoder::new(syntax);
                e.write_value(&self.handle)?;
                encode_rules(core::slice::from_ref(&self.rule), self.format, &mut e)?;
                Ok(e.into_inner())
            }

            fn decode_response(&self, syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<RuleResponse> {
                let mut d = NdrDecoder::new(syntax, stub);
                Ok(RuleResponse {
                    rule_status: match self.format {
                        RuleFormat::V2_0 => None,
                        _ => Some(RuleStatus(d.read_value()?)),
                    },
                    status: d.read_value()?,
                })
            }
        }
    )*};
}

write_rule! {
    AddRule add "RRPC_FWAddFirewallRule";
    SetRule set "RRPC_FWSetFirewallRule";
}

impl Method for DeleteRule {
    type Response = StatusResponse;

    fn opnum(&self) -> u16 {
        7
    }

    fn name(&self) -> &'static str {
        "RRPC_FWDeleteFirewallRule"
    }

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        // The server would delete the rule whose identifier ends there.
        if self.id.contains(['\0', char::REPLACEMENT_CHARACTER]) {
            return Err(EncodeError::invalid_field(
                "Rule",
                "identifier",
                "it has a character that cannot be written",
            ));
        }
        stub!(syntax, self.handle, WideString(self.id.clone()))
    }

    fn decode_response(&self, syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<StatusResponse> {
        StatusResponse::decode(syntax, stub)
    }
}

impl Method for ListRules {
    type Response = RulesResponse;

    fn opnum(&self) -> u16 {
        self.format.operations().list
    }

    fn name(&self) -> &'static str {
        "RRPC_FWEnumFirewallRules"
    }

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        stub!(syntax, self.handle, self.statuses.0, self.profiles.0, self.flags.0)
    }

    fn decode_response(&self, syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<RulesResponse> {
        let mut d = NdrDecoder::new(syntax, stub);
        let count = array_count(d.read_value()?)?;
        let reading = Reading {
            format: self.format,
            flags: self.flags,
        };
        let rules = match (d.read_pointer()? != 0, count) {
            (true, _) => decode_rules(count, reading, &mut d)?,
            (false, 0) => Vec::new(),
            (false, _) => {
                return Err(DecodeError::invalid_field(
                    "Rule",
                    "list",
                    format!("no rules, instead of {count}"),
                ));
            }
        };
        Ok(RulesResponse {
            format: self.format,
            rules,
            status: d.read_value()?,
        })
    }
}

fn array_count(count: u32) -> DecodeResult<usize> {
    usize::try_from(count).map_err(|_| DecodeError::invalid_field("Array", "count", format!("{count} is too large")))
}

macro_rules! list_method {
    ($($method:ident $opnum:literal $name:literal $item:ident $layout:ident;)*) => {$(
        impl Method for $method {
            type Response = ArrayResponse<$item>;

            fn opnum(&self) -> u16 {
                $opnum
            }

            fn name(&self) -> &'static str {
                $name
            }

            fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
                stub!(syntax, self.handle)
            }

            fn decode_response(&self, syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self::Response> {
                read_array::<$layout, $item>(syntax, stub)
            }
        }

        impl Reply for ArrayResponse<$item> {
            fn status(&self) -> u32 {
                self.status
            }

            fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
                let items: Vec<$layout> = self.items.iter().map($layout::from).collect();
                let count = u32::try_from(items.len())
                    .map_err(|_| EncodeError::invalid_field("Array", "count", "too many elements"))?;
                stub!(syntax, count, (!items.is_empty()).then_some(items), self.status)
            }
        }
    )*};
}

list_method! {
    ListProducts 31 "RRPC_FWEnumProducts" Product ProductLayout;
    ListNetworks 42 "RRPC_FWEnumNetworks" Network NetworkLayout;
    ListAdapters 43 "RRPC_FWEnumAdapters" Adapter AdapterLayout;
}

fn read_array<L, T>(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<ArrayResponse<T>>
where
    L: NdrDecode + Default,
    T: TryFrom<L, Error = DecodeError>,
{
    let mut d = NdrDecoder::new(syntax, stub);
    let count = array_count(d.read_value()?)?;
    let items: Option<Vec<L>> = d.read_value()?;
    let items = items.unwrap_or_default();
    if items.len() != count || count > MAX_ELEMENTS {
        return Err(DecodeError::invalid_field(
            "Array",
            "count",
            format!("{count} for {} elements", items.len()),
        ));
    }
    Ok(ArrayResponse {
        items: items.into_iter().map(T::try_from).collect::<DecodeResult<_>>()?,
        status: d.read_value()?,
    })
}

ndr_struct! {
    #[derive(Debug, Clone, Default)]
    struct NetworkLayout {
        name: Option<WideString>,
        profile: u32,
    }
}

ndr_struct! {
    #[derive(Debug, Clone, Default)]
    struct AdapterLayout {
        name: Option<WideString>,
        id: Uuid,
    }
}

ndr_struct! {
    #[derive(Debug, Clone, Default)]
    struct ProductLayout {
        flags: u32,
        count: u32,
        categories: Option<Vec<u32>>,
        name: Ref<WideString>,
        path: Option<WideString>,
    }
}

fn wide(text: &Option<String>) -> Option<WideString> {
    text.clone().map(WideString)
}

impl From<&Network> for NetworkLayout {
    fn from(network: &Network) -> Self {
        Self {
            name: wide(&network.name),
            profile: network.profile.0,
        }
    }
}

impl TryFrom<NetworkLayout> for Network {
    type Error = DecodeError;

    fn try_from(layout: NetworkLayout) -> DecodeResult<Self> {
        Ok(Self {
            name: layout.name.map(|name| name.0),
            profile: Profiles(layout.profile),
        })
    }
}

impl From<&Adapter> for AdapterLayout {
    fn from(adapter: &Adapter) -> Self {
        Self {
            name: wide(&adapter.name),
            id: adapter.id,
        }
    }
}

impl TryFrom<AdapterLayout> for Adapter {
    type Error = DecodeError;

    fn try_from(layout: AdapterLayout) -> DecodeResult<Self> {
        Ok(Self {
            name: layout.name.map(|name| name.0),
            id: layout.id,
        })
    }
}

impl From<&Product> for ProductLayout {
    fn from(product: &Product) -> Self {
        let categories: Vec<u32> = product.categories.iter().map(|category| category.0).collect();
        Self {
            flags: product.flags,
            count: u32::try_from(categories.len()).unwrap_or(u32::MAX),
            categories: (!categories.is_empty()).then_some(categories),
            name: Ref(WideString(product.name.clone())),
            path: wide(&product.path),
        }
    }
}

impl TryFrom<ProductLayout> for Product {
    type Error = DecodeError;

    fn try_from(layout: ProductLayout) -> DecodeResult<Self> {
        let categories = layout.categories.unwrap_or_default();
        if u32::try_from(categories.len()) != Ok(layout.count) {
            return Err(DecodeError::invalid_field(
                "Product",
                "categories",
                format!("{} for {} elements", layout.count, categories.len()),
            ));
        }
        Ok(Self {
            flags: layout.flags,
            categories: categories.into_iter().map(RuleCategory).collect(),
            name: layout.name.0.0,
            path: layout.path.map(|path| path.0),
        })
    }
}

impl StatusResponse {
    fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let status = NdrDecoder::new(syntax, stub).read_value()?;
        Ok(Self { status })
    }
}

impl Reply for StatusResponse {
    fn status(&self) -> u32 {
        self.status
    }

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        stub!(syntax, self.status)
    }
}

impl HandleResponse {
    fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        Ok(Self {
            handle: d.read_value()?,
            status: d.read_value()?,
        })
    }
}

impl Reply for HandleResponse {
    fn status(&self) -> u32 {
        self.status
    }

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        stub!(syntax, self.handle, self.status)
    }
}

impl SettingResponse {
    fn decode(size: u32, with_origin: bool, syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let buffer: Buffer = d.read_value()?;
        let sent: u32 = d.read_value()?;
        let required = d.read_value()?;
        let origin = if with_origin {
            Some(Origin(d.read_enum()?))
        } else {
            None
        };
        let status = d.read_value()?;
        let value = buffer.map(|buffer| buffer.items).unwrap_or_default();
        if u32::try_from(value.len()) != Ok(sent) || sent > size {
            return Err(DecodeError::invalid_field(
                "Setting",
                "length",
                format!("{sent} for {} bytes, in a buffer of {size}", value.len()),
            ));
        }
        Ok(Self {
            size,
            value,
            required,
            origin,
            status,
        })
    }
}

impl Reply for SettingResponse {
    fn status(&self) -> u32 {
        self.status
    }

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let refuse = || EncodeError::invalid_field("Setting", "value", "it is larger than the buffer");
        let sent = u32::try_from(self.value.len()).map_err(|_| refuse())?;
        let buffer: Buffer = Some(ConformantVaryingArray {
            max_count: usize::try_from(self.size).map_err(|_| refuse())?,
            offset: 0,
            items: self.value.clone(),
        });
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&buffer)?;
        e.write_value(&sent)?;
        e.write_value(&self.required)?;
        if let Some(origin) = self.origin {
            e.write_enum(origin.0);
        }
        e.write_value(&self.status)?;
        Ok(e.into_inner())
    }
}

impl Reply for RuleResponse {
    fn status(&self) -> u32 {
        self.status
    }

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        if let Some(rule_status) = self.rule_status {
            e.write_value(&rule_status.0)?;
        }
        e.write_value(&self.status)?;
        Ok(e.into_inner())
    }
}

impl Reply for RulesResponse {
    fn status(&self) -> u32 {
        self.status
    }

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let count = u32::try_from(self.rules.len())
            .map_err(|_| EncodeError::invalid_field("Rule", "list", "too many rules"))?;
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&count)?;
        e.write_pointer(count != 0);
        encode_rules(&self.rules, self.format, &mut e)?;
        e.write_value(&self.status)?;
        Ok(e.into_inner())
    }
}

/// A request, as a server or a filter reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    OpenPolicyStore(OpenPolicyStore),
    ClosePolicyStore(ClosePolicyStore),
    GetGlobalSetting(GetGlobalSetting),
    GetProfileSetting(GetProfileSetting),
    SetProfileSetting(SetProfileSetting),
    AddRule(Box<AddRule>),
    SetRule(Box<SetRule>),
    DeleteRule(DeleteRule),
    ListRules(ListRules),
    ListProducts(ListProducts),
    ListNetworks(ListNetworks),
    ListAdapters(ListAdapters),
}

impl Request {
    /// Reads the request of an operation. `None` for an operation that is not here.
    pub fn decode(opnum: u16, syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Option<Self>> {
        let mut d = NdrDecoder::new(syntax, stub);
        Ok(Some(match opnum {
            0 => Self::OpenPolicyStore(OpenPolicyStore {
                version: d.read_value()?,
                store: StoreKind(d.read_enum()?),
                access: Access(d.read_enum()?),
                flags: d.read_value()?,
            }),
            1 => Self::ClosePolicyStore(ClosePolicyStore {
                handle: d.read_value()?,
            }),
            3 | 44 => Self::GetGlobalSetting(GetGlobalSetting {
                with_origin: opnum == 44,
                version: d.read_value()?,
                store: StoreKind(d.read_enum()?),
                setting: d.read_enum()?,
                flags: d.read_value()?,
                size: read_buffer_size(&mut d)?,
            }),
            10 | 45 => Self::GetProfileSetting(GetProfileSetting {
                with_origin: opnum == 45,
                handle: d.read_value()?,
                setting: d.read_enum()?,
                profile: Profiles(d.read_value()?),
                flags: d.read_value()?,
                size: read_buffer_size(&mut d)?,
            }),
            11 => {
                let handle = d.read_value()?;
                let id = d.read_enum()?;
                let setting = ProfileSetting::from_id(id)
                    .ok_or_else(|| DecodeError::invalid_field("Setting", "id", format!("{id} is unknown")))?;
                let profile = Profiles(d.read_value()?);
                let value = SetProfileSetting::read_union(setting, &mut d)?;
                let _size: u32 = d.read_value()?;
                Self::SetProfileSetting(SetProfileSetting {
                    handle,
                    setting,
                    profile,
                    value,
                })
            }
            7 => {
                let handle = d.read_value()?;
                let id: WideString = d.read_value()?;
                Self::DeleteRule(DeleteRule { handle, id: id.0 })
            }
            31 => Self::ListProducts(ListProducts {
                handle: d.read_value()?,
            }),
            42 => Self::ListNetworks(ListNetworks {
                handle: d.read_value()?,
            }),
            43 => Self::ListAdapters(ListAdapters {
                handle: d.read_value()?,
            }),
            _ => return Self::decode_rule_request(opnum, &mut d),
        }))
    }

    fn decode_rule_request(opnum: u16, d: &mut NdrDecoder<'_>) -> DecodeResult<Option<Self>> {
        let Some(format) = RuleFormat::ALL.into_iter().find(|format| {
            let operations = format.operations();
            [operations.add, operations.set, operations.list].contains(&opnum)
        }) else {
            return Ok(None);
        };
        let handle = d.read_value()?;
        if opnum == format.operations().list {
            return Ok(Some(Self::ListRules(ListRules {
                format,
                handle,
                statuses: RuleStatus(d.read_value()?),
                profiles: Profiles(d.read_value()?),
                flags: ListFlags(d.read_value()?),
            })));
        }
        let reading = Reading {
            format,
            flags: ListFlags::default(),
        };
        let mut rules = decode_rules(1, reading, d)?;
        let Some(rule) = rules.pop() else {
            return Ok(None);
        };
        Ok(Some(if opnum == format.operations().add {
            Self::AddRule(Box::new(AddRule { format, handle, rule }))
        } else {
            Self::SetRule(Box::new(SetRule { format, handle, rule }))
        }))
    }
}
