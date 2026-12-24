//! The custom actions of Active Directory Web Services ([MS-ADCAP]): members of a group, groups of an account, names, and
//! what the domain, the forest and their domain controllers are; passwords, operation master roles and optional features.
//!
//! Each action is a type, whose [`Action`] says its service and its answer. The same types write and read both sides.
//!
//! [MS-ADCAP]: https://learn.microsoft.com/openspecs/windows_protocols/ms-adcap/

use core::fmt;
use core::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ironldap_core::{DecodeError, DecodeResult};

use crate::AdwsResult;
use crate::operations::{SCHEMA_INSTANCE, Service};
use crate::soap::{DirectoryError, Fault, Message, SOAP};
use crate::xml::{Element, Text, XmlStr};

/// The namespace of the custom actions.
pub const CUSTOM_ACTIONS: &str = "http://schemas.microsoft.com/2008/1/ActiveDirectory/CustomActions";
const ARRAYS: &str = "http://schemas.microsoft.com/2003/10/Serialization/Arrays";

fn ca(name: &'static str) -> Element {
    Element::new(
        XmlStr::from_static("ca"),
        XmlStr::from_static(CUSTOM_ACTIONS),
        XmlStr::from_static(name),
    )
}

fn invalid(reason: impl Into<String>) -> DecodeError {
    DecodeError::invalid_field("custom action", "message", reason)
}

/// A type of the protocol: an element that has one for each field.
pub trait Contract: Sized {
    /// The name of the element, alone or in an array.
    const NAME: &'static str;
    /// Whether it has no field.
    const IS_EMPTY: bool = false;

    fn read(element: &Element) -> DecodeResult<Self>;

    fn write(&self) -> Element;
}

/// A request, and what answers it.
pub trait Action: Contract {
    /// The last part of its URI.
    const ACTION: &'static str;
    const SERVICE: Service;
    type Response: Contract;

    /// The URI of the action.
    fn uri() -> String {
        let service = match Self::SERVICE {
            Service::TopologyManagement => "TopologyManagement",
            _ => "AccountManagement",
        };
        format!("{CUSTOM_ACTIONS}/{service}/{}", Self::ACTION)
    }

    /// The message for a server. `port` says which directory of the server, by its LDAP port.
    fn to_message(&self, to: &str, message_id: &str, port: u16) -> Message {
        let mut message = Message::request(Self::uri(), to, message_id);
        message.headers.push(
            ca("Server")
                .with_attribute("s", XmlStr::from_static(SOAP), "mustUnderstand", 1_i64)
                .with_text(format!("ldap:{port}")),
        );
        message.body.push(self.write());
        message
    }

    /// Reads the request of this kind; `None` when `message` is another one.
    fn from_message(message: &Message) -> DecodeResult<Option<Self>> {
        if message.action != Self::uri() {
            return Ok(None);
        }
        let body = message.body.iter().find(|body| body.is(CUSTOM_ACTIONS, Self::NAME));
        body.map(Self::read)
            .transpose()?
            .map(Some)
            .ok_or_else(|| invalid(format!("its body has no {}", Self::NAME)))
    }

    /// The answer to `request`.
    fn respond(request: &Message, response: &Self::Response) -> Message {
        let mut message = Message::response(format!("{}Response", request.action), request.message_id.clone());
        message.body.push(response.write());
        message
    }

    /// Reads the answer.
    fn read_response(message: &Message) -> AdwsResult<Self::Response> {
        if Self::Response::IS_EMPTY {
            // The change was made, whatever the name of the element that says so.
            message.check()?;
            return Ok(Self::Response::read(&ca(Self::Response::NAME))?);
        }
        Ok(Self::Response::read(
            message.result(CUSTOM_ACTIONS, Self::Response::NAME)?,
        )?)
    }

    /// The refusal of a server.
    fn fault(error: &ActionError) -> Fault {
        let null = |name| nil(ca(name));
        let (mut argument, mut directory, mut other) = (null("ArgumentError"), null("DirectoryError"), null("Error"));
        let reason = match error {
            ActionError::Argument { name, message } => {
                argument = ca("ArgumentError")
                    .with_child(message.write(ca("Message")))
                    .with_child(name.write(ca("ParameterName")))
                    .with_child(null("ShortMessage"));
                "The operation failed because of a bad parameter."
            }
            ActionError::Directory(error) => {
                directory = ca("DirectoryError")
                    .with_child(error.result_code.write(ca("ErrorCode")))
                    .with_child(error.diagnostic_message.write(ca("ExtendedErrorMessage")))
                    .with_child(error.matched_dn.write(ca("MatchedDN")))
                    .with_child(error.message.write(ca("Message")))
                    .with_child(error.referrals.write(ca("Referral")))
                    .with_child(null("ShortMessage"))
                    .with_child(error.win32_error.write(ca("Win32ErrorCode")));
                "Active Directory returned an error processing the operation."
            }
            ActionError::Other(message) => {
                other = message.write(ca("Error"));
                "The operation failed because of a bad parameter."
            }
        };
        let name = format!("{}Fault", Self::ACTION);
        let details = Element::new(
            XmlStr::from_static("ca"),
            XmlStr::from_static(CUSTOM_ACTIONS),
            name.as_str(),
        )
        .with_child(argument)
        .with_child(directory)
        .with_child(other)
        .with_child(null("ShortError"));
        let detail = Element::new(
            XmlStr::from_static("s"),
            XmlStr::from_static(SOAP),
            XmlStr::from_static("Detail"),
        );
        Fault {
            code: "Sender".to_owned(),
            subcode: name,
            reason: reason.to_owned(),
            detail: Some(detail.with_child(details)),
        }
    }
}

/// Why a custom action was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionError {
    /// A value of the request is not valid.
    Argument { name: String, message: String },
    /// The directory refused an operation.
    Directory(DirectoryError),
    /// Such as an object that was not found.
    Other(String),
}

/// The LDAP port that says which directory of the server a custom action is for.
pub fn directory_port(message: &Message) -> DecodeResult<u16> {
    let server = message
        .headers
        .iter()
        .find(|header| header.is(CUSTOM_ACTIONS, "Server"));
    server
        .and_then(|server| server.text().trim().strip_prefix("ldap:")?.parse().ok())
        .ok_or_else(|| invalid("it does not say for which directory it is"))
}

/// The error of a custom action that is in the detail of a fault.
pub(crate) fn action_error(detail: &Element) -> Option<ActionError> {
    let child = |parent: &Element, name| {
        let child = parent.child(CUSTOM_ACTIONS, name);
        child.filter(|child| !is_nil(child)).cloned()
    };
    let text = |parent: &Element, name| {
        let text = child(parent, name).map(|child| child.text().trim().to_owned());
        text.unwrap_or_default()
    };
    detail.elements().find_map(|fault| {
        if let Some(error) = child(fault, "DirectoryError") {
            return Some(ActionError::Directory(DirectoryError {
                result_code: text(&error, "ErrorCode").parse().ok(),
                win32_error: text(&error, "Win32ErrorCode").parse().ok(),
                message: text(&error, "Message"),
                diagnostic_message: text(&error, "ExtendedErrorMessage"),
                matched_dn: text(&error, "MatchedDN"),
                referrals: Field::read(error.child(CUSTOM_ACTIONS, "Referral")).unwrap_or_default(),
            }));
        }
        if let Some(error) = child(fault, "ArgumentError") {
            return Some(ActionError::Argument {
                name: text(&error, "ParameterName"),
                message: text(&error, "Message"),
            });
        }
        child(fault, "Error").map(|error| ActionError::Other(error.text().trim().to_owned()))
    })
}

fn nil(element: Element) -> Element {
    element.with_attribute("xsi", XmlStr::from_static(SCHEMA_INSTANCE), "nil", "true")
}

fn is_nil(element: &Element) -> bool {
    let nil = element.attribute(SCHEMA_INSTANCE, "nil").map(Text::to_text);
    matches!(nil.as_deref().map(str::trim), Some("true" | "1"))
}

/// The value of a field. An element that is absent or null reads as the default.
trait Field: Sized {
    fn read(element: Option<&Element>) -> DecodeResult<Self>;

    fn write(&self, element: Element) -> Element;
}

impl Field for String {
    fn read(element: Option<&Element>) -> DecodeResult<Self> {
        Ok(element.map(|element| element.text().into_owned()).unwrap_or_default())
    }

    fn write(&self, element: Element) -> Element {
        element.with_text(self.as_str())
    }
}

impl Field for Option<String> {
    fn read(element: Option<&Element>) -> DecodeResult<Self> {
        Ok(element.map(|element| element.text().into_owned()))
    }

    fn write(&self, element: Element) -> Element {
        match self {
            Some(text) => element.with_text(text.as_str()),
            None => nil(element),
        }
    }
}

macro_rules! numbers {
    ($($number:ty),*) => {$(
        impl Field for $number {
            fn read(element: Option<&Element>) -> DecodeResult<Self> {
                let number = element.map(|element| element.text().trim().parse());
                number.unwrap_or(Ok(0)).map_err(|_| invalid("a number is not valid"))
            }

            fn write(&self, element: Element) -> Element {
                element.with_text(self.to_string())
            }
        }

        impl Field for Option<$number> {
            fn read(element: Option<&Element>) -> DecodeResult<Self> {
                element.map(|element| Field::read(Some(element))).transpose()
            }

            fn write(&self, element: Element) -> Element {
                match self {
                    Some(number) => number.write(element),
                    None => nil(element),
                }
            }
        }
    )*};
}

numbers!(i32, u32);

impl Field for bool {
    fn read(element: Option<&Element>) -> DecodeResult<Self> {
        match element.map(Element::text).as_deref().map(str::trim) {
            Some("true" | "1") => Ok(true),
            Some("false" | "0") | None => Ok(false),
            Some(_) => Err(invalid("a boolean is not valid")),
        }
    }

    fn write(&self, element: Element) -> Element {
        element.with_text(if *self { "true" } else { "false" })
    }
}

/// Bytes in base64.
impl Field for Option<Vec<u8>> {
    fn read(element: Option<&Element>) -> DecodeResult<Self> {
        element.map(Element::bytes).transpose()
    }

    fn write(&self, element: Element) -> Element {
        match self {
            Some(bytes) => element.with_text(BASE64.encode(bytes)),
            None => nil(element),
        }
    }
}

impl Field for Vec<String> {
    fn read(element: Option<&Element>) -> DecodeResult<Self> {
        let items = element.into_iter().flat_map(Element::elements);
        Ok(items
            .filter(|item| item.is(ARRAYS, "string"))
            .map(|item| item.text().into_owned())
            .collect())
    }

    fn write(&self, element: Element) -> Element {
        self.iter().fold(element, |element, text| {
            let item = Element::new("sera", XmlStr::from_static(ARRAYS), "string");
            element.with_child(item.with_text(text.as_str()))
        })
    }
}

/// An `xs:duration` that has no years nor months, whose length is not fixed.
impl Field for Option<Duration> {
    fn read(element: Option<&Element>) -> DecodeResult<Self> {
        element
            .map(|element| duration(element.text().trim()).ok_or_else(|| invalid("a duration is not valid")))
            .transpose()
    }

    fn write(&self, element: Element) -> Element {
        match self {
            Some(duration) => element.with_text(format!("PT{}S", duration.as_secs())),
            None => nil(element),
        }
    }
}

fn duration(text: &str) -> Option<Duration> {
    let text = text.strip_prefix('P')?;
    let (days, time) = text.split_once('T').unwrap_or((text, ""));
    let mut seconds = 0_u64;
    for (mut part, units) in [(days, &[('D', 86400)][..]), (time, &[('H', 3600), ('M', 60), ('S', 1)])] {
        for (unit, length) in units {
            let Some((number, rest)) = part.split_once(*unit) else {
                continue;
            };
            // A fraction of a second does not matter here.
            let number = number.split_once('.').map_or(number, |(whole, _)| whole);
            seconds = seconds.checked_add(number.parse::<u64>().ok()?.checked_mul(*length)?)?;
            part = rest;
        }
        if !part.is_empty() {
            return None;
        }
    }
    Some(Duration::from_secs(seconds))
}

impl<T: Contract> Field for Vec<T> {
    fn read(element: Option<&Element>) -> DecodeResult<Self> {
        let items = element.into_iter().flat_map(Element::elements);
        items
            .filter(|item| item.is(CUSTOM_ACTIONS, T::NAME) && !is_nil(item))
            .map(T::read)
            .collect()
    }

    fn write(&self, element: Element) -> Element {
        self.iter()
            .fold(element, |element, item| element.with_child(item.write()))
    }
}

/// One object of a type.
struct One;

impl One {
    fn read<T: Contract>(element: Option<&Element>) -> DecodeResult<T> {
        T::read(element.ok_or_else(|| invalid(format!("it has no {}", T::NAME)))?)
    }

    fn read_or_default<T: Contract + Default>(element: Option<&Element>) -> DecodeResult<T> {
        element.map(T::read).transpose().map(Option::unwrap_or_default)
    }

    /// The object, under the name that its field has.
    fn write<T: Contract>(value: &T, element: Element) -> Element {
        let mut written = value.write();
        written.name = element.name;
        written
    }
}

/// A type with its element, and its fields with theirs, in the order of the protocol.
macro_rules! contract {
    (
        $(#[$meta:meta])*
        pub struct $type:ident: $element:literal {
            $($(#[$field_meta:meta])* $field:ident: $kind:ty = $name:literal $($via:ident)?,)*
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Default, PartialEq, Eq)]
        pub struct $type {
            $($(#[$field_meta])* pub $field: $kind,)*
        }

        impl Contract for $type {
            const NAME: &'static str = $element;
            const IS_EMPTY: bool = { let fields: &[&str] = &[$($name),*]; fields.is_empty() };

            fn read(element: &Element) -> DecodeResult<Self> {
                let _find = |name| element.child(CUSTOM_ACTIONS, name).filter(|child| !is_nil(child));
                Ok(Self {
                    $($field: contract!(@read $($via)?)(_find($name))?,)*
                })
            }

            fn write(&self) -> Element {
                let element = ca($element);
                $(let element = element.with_child(contract!(@write $($via)?)(&self.$field, ca($name)));)*
                element
            }
        }
    };
    (@read) => { Field::read };
    (@read one) => { One::read };
    (@read or_default) => { One::read_or_default };
    (@write or_default) => { One::write };
    (@write) => { Field::write };
    (@write one) => { One::write };
}

macro_rules! names {
    ($(#[$meta:meta])* pub enum $type:ident: $element:literal { $($(#[$value_meta:meta])* $value:ident = $name:literal,)* }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $type { $($(#[$value_meta])* $value,)* }

        impl $type {
            /// The value with this name.
            fn of_name(name: &str) -> Option<Self> {
                match name.trim() {
                    $($name => Some(Self::$value),)*
                    _ => None,
                }
            }

            const fn name(self) -> &'static str {
                match self { $(Self::$value => $name,)* }
            }
        }

        impl Contract for $type {
            const NAME: &'static str = $element;

            fn read(element: &Element) -> DecodeResult<Self> {
                Self::of_name(&element.text()).ok_or_else(|| invalid(concat!("not a valid ", $element)))
            }

            fn write(&self) -> Element {
                ca($element).with_text(self.name())
            }
        }
    };
}

macro_rules! actions {
    ($($request:ty => $response:ty: $service:ident $action:literal;)*) => {$(
        impl Action for $request {
            const ACTION: &'static str = $action;
            const SERVICE: Service = Service::$service;
            type Response = $response;
        }
    )*};
}

names! {
    /// Where a group can be used, and what can be in it.
    #[derive(Default)]
    pub enum GroupScope: "ActiveDirectoryGroupScope" {
        #[default]
        Unknown = "Unknown",
        DomainLocal = "DomainLocal",
        Global = "Global",
        Universal = "Universal",
    }
}

names! {
    /// Whether a group gives rights.
    #[derive(Default)]
    pub enum GroupKind: "ActiveDirectoryGroupType" {
        #[default]
        Unknown = "Unknown",
        /// It is for mail only.
        Distribution = "Distribution",
        Security = "Security",
    }
}

names! {
    /// What one domain controller only does, of a domain or of the forest.
    #[derive(Default)]
    pub enum OperationMasterRole: "ActiveDirectoryOperationMasterRole" {
        #[default]
        PdcEmulator = "PDCEmulator",
        RidMaster = "RIDMaster",
        InfrastructureMaster = "InfrastructureMaster",
        /// Of the forest.
        SchemaMaster = "SchemaMaster",
        /// Of the forest.
        DomainNamingMaster = "DomainNamingMaster",
    }
}

names! {
    /// A form of a name.
    #[derive(Default)]
    pub enum NameFormat: "ActiveDirectoryNameFormat" {
        /// `CN=Alice,OU=Paris,DC=example,DC=com`.
        #[default]
        DistinguishedName = "DistinguishedName",
        /// `example.com/Paris/Alice`.
        CanonicalName = "CanonicalName",
    }
}

contract! {
    /// Asks for the members of a group.
    #[derive(Debug)]
    pub struct GetGroupMembers: "GetADGroupMemberRequest" {
        /// The DN of the group.
        group: String = "GroupDN",
        /// The DN of the naming context that it is in.
        partition: String = "PartitionDN",
        /// Those of the groups in it too, instead of these groups.
        recursive: bool = "Recursive",
    }
}

contract! {
    #[derive(Debug)]
    pub struct GroupMembers: "GetADGroupMemberResponse" {
        members: Vec<PrincipalInfo> = "Members",
    }
}

contract! {
    /// A user, a computer or a group.
    #[derive(Debug)]
    pub struct PrincipalInfo: "ActiveDirectoryPrincipal" {
        dn: String = "DistinguishedName",
        name: String = "Name",
        /// The most specific class.
        class: String = "ObjectClass",
        /// `objectGUID`, as text.
        guid: String = "ObjectGuid",
        /// All its classes.
        classes: Vec<String> = "ObjectTypes",
        /// Its domain, in DNS.
        domain: Option<String> = "ReferenceServer",
        /// `objectSid`, which [`sid_string`](ironldap_pdu::ad::sid_string) gives as text.
        sid: Option<Vec<u8>> = "SID",
        /// `sAMAccountName`.
        account_name: Option<String> = "SamAccountName",
    }
}

contract! {
    #[derive(Debug)]
    pub struct GroupInfo: "ActiveDirectoryGroup" {
        dn: String = "DistinguishedName",
        name: String = "Name",
        /// The most specific class.
        class: String = "ObjectClass",
        /// `objectGUID`, as text.
        guid: String = "ObjectGuid",
        /// All its classes.
        classes: Vec<String> = "ObjectTypes",
        /// Its domain, in DNS.
        domain: Option<String> = "ReferenceServer",
        /// `objectSid`, which [`sid_string`](ironldap_pdu::ad::sid_string) gives as text.
        sid: Option<Vec<u8>> = "SID",
        /// `sAMAccountName`.
        account_name: Option<String> = "SamAccountName",
        scope: GroupScope = "GroupScope" or_default,
        kind: GroupKind = "GroupType" or_default,
    }
}

contract! {
    /// Asks for the groups that an account is a direct member of, with its primary group, whether they give rights or not.
    #[derive(Debug)]
    pub struct GetDirectGroups: "GetADPrincipalGroupMembershipRequest" {
        /// The DN of the naming context that the account is in.
        partition: String = "PartitionDN",
        /// The DN of the account.
        principal: String = "PrincipalDN",
        /// With `resource_server`: the DN of another naming context, whose groups are given instead.
        resource_partition: Option<String> = "ResourceContextPartition",
        /// The domain controller that has it.
        resource_server: Option<String> = "ResourceContextServer",
    }
}

contract! {
    #[derive(Debug)]
    pub struct DirectGroups: "GetADPrincipalGroupMembershipResponse" {
        groups: Vec<GroupInfo> = "MemberOf",
    }
}

contract! {
    /// Asks for the security groups that an account is a member of, directly or through others.
    #[derive(Debug)]
    pub struct GetAuthorizationGroups: "GetADPrincipalAuthorizationGroupRequest" {
        /// The DN of the naming context that the account is in.
        partition: String = "PartitionDN",
        /// The DN of the account.
        principal: String = "PrincipalDN",
    }
}

contract! {
    #[derive(Debug)]
    pub struct AuthorizationGroups: "GetADPrincipalAuthorizationGroupResponse" {
        groups: Vec<GroupInfo> = "MemberOf",
    }
}

contract! {
    /// Asks for names in another form.
    #[derive(Debug)]
    pub struct TranslateNames: "TranslateNameRequest" {
        desired: NameFormat = "FormatDesired" one,
        offered: NameFormat = "FormatOffered" one,
        names: Vec<String> = "Names",
    }
}

contract! {
    #[derive(Debug)]
    pub struct TranslatedNames: "TranslateNameResponse" {
        /// One for each name, in the same order.
        results: Vec<TranslatedName> = "NameTranslateResult",
    }
}

contract! {
    #[derive(Debug)]
    pub struct TranslatedName: "ActiveDirectoryNameTranslateResult" {
        name: Option<String> = "Name",
        /// Why there is no name ([MS-DRSR] 4.1.4.1.8, `DS_NAME_ERROR`): 0 when there is one, 2 when it was not found.
        ///
        /// [MS-DRSR]: https://learn.microsoft.com/openspecs/windows_protocols/ms-drsr/
        result: u32 = "Result",
    }
}

contract! {
    /// Asks for the domain of the domain controller.
    #[derive(Debug)]
    pub struct GetDomain: "GetADDomainRequest" {}
}

contract! {
    #[derive(Debug)]
    pub struct GetDomainResponse: "GetADDomainResponse" {
        domain: DomainInfo = "Domain" one,
    }
}

contract! {
    /// A domain. The domain controllers are given by their names in DNS.
    #[derive(Debug)]
    pub struct DomainInfo: "ActiveDirectoryDomain" {
        dn: String = "DistinguishedName",
        name: String = "Name",
        class: String = "ObjectClass",
        /// `objectGUID`, as text.
        guid: String = "ObjectGuid",
        classes: Vec<String> = "ObjectTypes",
        reference_server: Option<String> = "ReferenceServer",
        dns_root: Option<String> = "DNSRoot",
        deleted_objects_container: Option<String> = "DeletedObjectsContainer",
        lost_and_found_container: Option<String> = "LostAndFoundContainer",
        quotas_container: Option<String> = "QuotasContainer",
        read_only_controllers: Vec<String> = "ReadOnlyReplicaDirectoryServer",
        controllers: Vec<String> = "ReplicaDirectoryServer",
        /// The DNs of the naming contexts below it.
        subordinate_references: Vec<String> = "SubordinateReferences",
        allowed_dns_suffixes: Vec<String> = "AllowedDNSSuffixes",
        /// The DNs of the group policies that are linked to it.
        linked_group_policies: Vec<String> = "AppliedGroupPolicies",
        child_domains: Vec<String> = "ChildDomains",
        computers_container: Option<String> = "ComputersContainer",
        domain_controllers_container: Option<String> = "DomainControllersContainer",
        /// Its functional level, `msDS-Behavior-Version`.
        level: i32 = "DomainMode",
        /// The SID, which [`sid_string`](ironldap_pdu::ad::sid_string) gives as text.
        sid: Option<Vec<u8>> = "DomainSID",
        foreign_security_principals_container: Option<String> = "ForeignSecurityPrincipalsContainer",
        forest: Option<String> = "Forest",
        infrastructure_master: Option<String> = "InfrastructureMaster",
        /// How old `lastLogonTimestamp` may be before it is written again.
        last_logon_replication_interval: Option<Duration> = "LastLogonReplicationInterval",
        managed_by: Option<String> = "ManagedBy",
        netbios_name: Option<String> = "NetBIOSName",
        pdc_emulator: Option<String> = "PDCEmulator",
        parent_domain: Option<String> = "ParentDomain",
        rid_master: Option<String> = "RIDMaster",
        system_container: Option<String> = "SystemsContainer",
        users_container: Option<String> = "UsersContainer",
    }
}

contract! {
    /// Asks for the forest of the domain controller.
    #[derive(Debug)]
    pub struct GetForest: "GetADForestRequest" {}
}

contract! {
    #[derive(Debug)]
    pub struct GetForestResponse: "GetADForestResponse" {
        forest: ForestInfo = "Forest" one,
    }
}

contract! {
    /// A forest. Domains and domain controllers are given by their names in DNS.
    #[derive(Debug)]
    pub struct ForestInfo: "ActiveDirectoryForest" {
        /// The DNs of the naming contexts that are no domain.
        application_partitions: Vec<String> = "ApplicationPartitions",
        cross_forest_references: Vec<String> = "CrossForestReferences",
        domain_naming_master: Option<String> = "DomainNamingMaster",
        domains: Vec<String> = "Domains",
        /// Its functional level.
        level: i32 = "ForestMode",
        global_catalogs: Vec<String> = "GlobalCatalogs",
        name: Option<String> = "Name",
        root_domain: Option<String> = "RootDomain",
        spn_suffixes: Vec<String> = "SPNSuffixes",
        schema_master: Option<String> = "SchemaMaster",
        sites: Vec<String> = "Sites",
        upn_suffixes: Vec<String> = "UPNSuffixes",
    }
}

contract! {
    /// Asks for domain controllers of the domain.
    #[derive(Debug)]
    pub struct GetDomainControllers: "GetADDomainControllerRequest" {
        /// The DNs of their `nTDSDSA` objects.
        settings: Vec<String> = "NtdsSettingsDN",
    }
}

contract! {
    #[derive(Debug)]
    pub struct GetDomainControllersResponse: "GetADDomainControllerResponse" {
        /// One for each object asked for, in the same order.
        controllers: Vec<DomainControllerInfo> = "DomainControllers",
    }
}

contract! {
    #[derive(Debug)]
    pub struct DomainControllerInfo: "ActiveDirectoryDomainController" {
        /// The DN of its domain.
        default_partition: Option<String> = "DefaultPartition",
        /// Its name in DNS.
        host_name: Option<String> = "HostName",
        /// The identity of its copy of the directory.
        invocation_id: String = "InvocationId",
        ldap_port: i32 = "LdapPort",
        /// The DN of its `nTDSDSA` object.
        settings: Option<String> = "NTDSSettingsObjectDN",
        name: Option<String> = "Name",
        roles: Vec<OperationMasterRole> = "OperationMasterRole",
        /// The DNs of the naming contexts that it has.
        partitions: Vec<String> = "Partitions",
        server_object: Option<String> = "ServerObjectDN",
        server_object_guid: String = "ServerObjectGuid",
        site: Option<String> = "Site",
        ssl_port: i32 = "SslPort",
        /// The DN of its account.
        computer: Option<String> = "ComputerDN",
        domain: Option<String> = "Domain",
        /// Whether its account is.
        is_enabled: bool = "Enabled",
        forest: Option<String> = "Forest",
        is_global_catalog: bool = "IsGlobalCatalog",
        is_read_only: bool = "IsReadOnly",
        os_hot_fix: Option<String> = "OSHotFix",
        os_name: Option<String> = "OSName",
        os_service_pack: Option<String> = "OSServicepack",
        os_version: Option<String> = "OSVersion",
    }
}

contract! {
    /// Asks which version of the custom actions the server has.
    #[derive(Debug)]
    pub struct GetVersion: "GetVersionRequest" {}
}

contract! {
    #[derive(Debug)]
    pub struct Version: "GetVersionResponse" {
        major: i32 = "VersionMajor",
        minor: i32 = "VersionMinor",
        text: Option<String> = "VersionString",
    }
}

contract! {
    /// Gives an account another password, without the old one.
    pub struct SetPassword: "SetPasswordRequest" {
        /// The DN of the account.
        account: String = "AccountDN",
        new_password: String = "NewPassword",
        /// The DN of the naming context that it is in.
        partition: String = "PartitionDN",
    }
}

impl fmt::Debug for SetPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("SetPassword");
        debug.field("account", &self.account).finish_non_exhaustive()
    }
}

contract! {
    #[derive(Debug)]
    pub struct SetPasswordResponse: "SetPasswordResponse" {}
}

contract! {
    /// Changes the password of an account, with the old one.
    pub struct ChangePassword: "ChangePasswordRequest" {
        /// The DN of the account.
        account: String = "AccountDN",
        new_password: String = "NewPassword",
        old_password: String = "OldPassword",
        /// The DN of the naming context that it is in.
        partition: String = "PartitionDN",
    }
}

impl fmt::Debug for ChangePassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("ChangePassword");
        debug.field("account", &self.account).finish_non_exhaustive()
    }
}

contract! {
    #[derive(Debug)]
    pub struct ChangePasswordResponse: "ChangePasswordResponse" {}
}

contract! {
    /// Moves a role to the domain controller that gets the request. It cannot be taken back lightly.
    #[derive(Debug)]
    pub struct MoveOperationMasterRole: "MoveADOperationMasterRoleRequest" {
        role: OperationMasterRole = "OperationMasterRole" or_default,
        /// Take the role when its holder does not give it. That one must never come back: there would be two.
        seize: bool = "Seize",
    }
}

contract! {
    #[derive(Debug)]
    pub struct MovedOperationMasterRole: "MoveADOperationMasterRoleResponse" {
        /// The holder did not give the role.
        was_seized: bool = "WasSeized",
    }
}

contract! {
    /// Enables an optional feature, or disables it. Most cannot be disabled again.
    #[derive(Debug)]
    pub struct ChangeOptionalFeature: "ChangeOptionalFeatureRequest" {
        /// The DN of what it is for: `CN=Partitions` of the configuration for a forest.
        scope: String = "DistinguishedName",
        enable: bool = "Enable",
        /// Its GUID, as text.
        feature: String = "FeatureId",
    }
}

contract! {
    #[derive(Debug)]
    pub struct ChangeOptionalFeatureResponse: "ChangeOptionalFeatureResponse" {}
}

actions! {
    SetPassword => SetPasswordResponse: AccountManagement "SetPassword";
    ChangePassword => ChangePasswordResponse: AccountManagement "ChangePassword";
    MoveOperationMasterRole => MovedOperationMasterRole: TopologyManagement "MoveADOperationMasterRole";
    ChangeOptionalFeature => ChangeOptionalFeatureResponse: TopologyManagement "ChangeOptionalFeature";
    GetGroupMembers => GroupMembers: AccountManagement "GetADGroupMember";
    GetDirectGroups => DirectGroups: AccountManagement "GetADPrincipalGroupMembership";
    GetAuthorizationGroups => AuthorizationGroups: AccountManagement "GetADPrincipalAuthorizationGroup";
    TranslateNames => TranslatedNames: AccountManagement "TranslateName";
    GetDomain => GetDomainResponse: TopologyManagement "GetADDomain";
    GetForest => GetForestResponse: TopologyManagement "GetADForest";
    GetDomainControllers => GetDomainControllersResponse: TopologyManagement "GetADDomainController";
    GetVersion => Version: TopologyManagement "GetVersion";
}
