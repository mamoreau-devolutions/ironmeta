//! The definition of a task ([MS-TSCH] 2.5).

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult};

use crate::actions::TaskAction;
use crate::settings::TaskSettings;
use crate::time::TaskDateTime;
use crate::triggers::TaskTrigger;
use crate::value::{Value, names, read_child, section, write_list};
use crate::xml::XmlElement;

const CTX: &str = "TaskDefinition";
const ORDER: &[&str] = &[
    "RegistrationInfo",
    "Triggers",
    "Principals",
    "Settings",
    "Data",
    "Actions",
];

/// The definition of a task ([MS-TSCH] 2.5), without the XML around it.
///
/// A field is `None` without its element. What the model does not know is kept in the `xml` of the definition, the
/// triggers, the principals and the actions, and comes back when the definition is written.
///
/// ```rust,ignore
/// let task = TaskDefinition {
///     principals: vec![TaskPrincipal { user_id: Some("S-1-5-18".into()), ..TaskPrincipal::default() }],
///     triggers: vec![TaskTrigger {
///         start_boundary: Some(TaskDateTime::new(2030, 1, 1, 3, 0, 0)),
///         ..TaskTrigger::new(TriggerKind::Time(TimeTrigger::default()))
///     }],
///     actions: vec![ExecAction { command: Some("cmd.exe".into()), ..ExecAction::default() }.into()],
///     ..TaskDefinition::default()
/// };
/// ```
///
/// The server checks the definition, which must have an action, and says what is wrong in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskDefinition {
    /// The lowest version of the schema that the task needs, from 1.1 to 1.4 in the specification and 1.6 in
    /// Windows. It is 1.2 by default, and some settings need a later one.
    pub version: Option<String>,
    pub registration_info: TaskRegistrationInfo,
    /// What starts the task.
    pub triggers: Vec<TaskTrigger>,
    /// The account of the task: one principal at most.
    pub principals: Vec<TaskPrincipal>,
    pub settings: TaskSettings,
    /// What the task does, from 1 to 32 actions.
    pub actions: Vec<TaskAction>,
    /// The [`TaskPrincipal::id`] of the principal of the actions.
    pub actions_context: Option<String>,
    /// The element that the definition was read from. The other fields are put into it when it is written.
    pub xml: Option<XmlElement>,
}

impl Default for TaskDefinition {
    /// A task of version 1.2, without triggers, principals or actions yet.
    fn default() -> Self {
        Self {
            version: Some("1.2".to_owned()),
            registration_info: TaskRegistrationInfo::default(),
            triggers: Vec::new(),
            principals: Vec::new(),
            settings: TaskSettings::default(),
            actions: Vec::new(),
            actions_context: None,
            xml: None,
        }
    }
}

impl TaskDefinition {
    /// Reads a definition. It refuses XML that is not well-formed, has a DTD, or is no task, and elements without a
    /// valid value: [`parse_lenient`](Self::parse_lenient) accepts the latter.
    pub fn parse(xml: &str) -> DecodeResult<Self> {
        let (definition, errors) = Self::parse_lenient(xml)?;
        errors.into_iter().next().map_or(Ok(definition), Err)
    }

    /// Reads a definition and the errors of the elements without a valid value. Their fields are `None`; the elements
    /// are written back as they are, unless the field is set.
    pub fn parse_lenient(xml: &str) -> DecodeResult<(Self, Vec<DecodeError>)> {
        let root: XmlElement = xml.parse()?;
        if !root.is("Task") {
            return Err(DecodeError::invalid_field(
                CTX,
                "Task",
                "the XML is not the definition of a task",
            ));
        }
        let mut errors = Vec::new();
        let items = |name| root.child(name).into_iter().flat_map(XmlElement::children);
        let definition = Self {
            version: root.attribute("version").map(str::to_owned),
            registration_info: read_child(&root, "RegistrationInfo", &mut errors).unwrap_or_default(),
            triggers: items("Triggers").map(|e| TaskTrigger::read(e, &mut errors)).collect(),
            principals: items("Principals")
                .map(|e| TaskPrincipal::read_item(e, &mut errors))
                .collect(),
            settings: read_child(&root, "Settings", &mut errors).unwrap_or_default(),
            actions: items("Actions").map(|e| TaskAction::read(e, &mut errors)).collect(),
            actions_context: root
                .child("Actions")
                .and_then(|e| e.attribute("Context"))
                .map(str::to_owned),
            xml: None,
        };
        Ok((
            Self {
                xml: Some(root),
                ..definition
            },
            errors,
        ))
    }

    /// The XML. It declares UTF-16, the encoding of the strings of the protocol: write it to a file in that encoding.
    ///
    /// It fails if a value is out of range or has characters that XML does not allow.
    pub fn to_xml(&self) -> EncodeResult<String> {
        let mut root = match &self.xml {
            Some(xml) if xml.is("Task") => xml.clone(),
            _ => XmlElement::new("Task"),
        };
        root.set_attribute("version", self.version.as_deref())?;
        write_section(&mut root, "RegistrationInfo", &self.registration_info)?;
        let triggers = self.triggers.iter().map(TaskTrigger::to_element);
        write_items(&mut root, "Triggers", triggers.collect::<EncodeResult<_>>()?);
        let principals = self.principals.iter().map(TaskPrincipal::to_element);
        write_items(&mut root, "Principals", principals.collect::<EncodeResult<_>>()?);
        write_section(&mut root, "Settings", &self.settings)?;
        let actions = self.actions.iter().map(TaskAction::to_element);
        write_items(&mut root, "Actions", actions.collect::<EncodeResult<_>>()?);
        if self.actions_context.is_some() || root.child("Actions").is_some() {
            root.child_or_insert("Actions", ORDER)
                .set_attribute("Context", self.actions_context.as_deref())?;
        }
        Ok(format!("<?xml version=\"1.0\" encoding=\"utf-16\"?>{root}"))
    }
}

/// Writes a part that appears once one of its fields is set.
fn write_section<T: Value + Default>(root: &mut XmlElement, name: &'static str, section: &T) -> EncodeResult<()> {
    if root.child(name).is_none() && *section == T::default() {
        return Ok(());
    }
    section.write(root.child_or_insert(name, ORDER), name)
}

fn write_items(root: &mut XmlElement, name: &'static str, items: Vec<XmlElement>) {
    if root.child(name).is_some() || !items.is_empty() {
        root.child_or_insert(name, ORDER).replace_elements(items);
    }
}

/// The element to put a trigger or an action in: the one it was read from, `xml`, unless its type `name` changed.
pub(crate) fn item_element(
    list: &'static str,
    xml: Option<&XmlElement>,
    name: Option<&'static str>,
) -> EncodeResult<XmlElement> {
    match (xml, name) {
        (Some(xml), None) => Ok(xml.clone()),
        (Some(xml), Some(name)) if xml.is(name) => Ok(xml.clone()),
        (_, Some(name)) => Ok(XmlElement::new(name)),
        (None, None) => Err(EncodeError::invalid_field(
            CTX,
            list,
            "one of another type needs its XML",
        )),
    }
}

section! {
    /// What describes the task ([MS-TSCH] 2.5.2).
    pub struct TaskRegistrationInfo {
        /// The path of the task.
        pub uri: Option<String> = "URI",
        /// In SDDL.
        pub security_descriptor: Option<String> = "SecurityDescriptor",
        /// A category that the author chooses.
        pub source: Option<String> = "Source",
        /// When the task was created or changed.
        pub date: Option<TaskDateTime> = "Date",
        pub author: Option<String> = "Author",
        /// The version of the task, which its author chooses.
        pub version: Option<String> = "Version",
        pub description: Option<String> = "Description",
        pub documentation: Option<String> = "Documentation",
    }
}

names! {
    /// The `LogonType` of a principal. That of a registration is a [`logon_type`](crate::logon_type).
    pub enum PrincipalLogonType {
        /// Without a stored password, and without access to the network.
        S4U = "S4U",
        /// With a stored password.
        Password = "Password",
        /// In the session of the user, when logged on.
        InteractiveToken = "InteractiveToken",
        InteractiveTokenOrPassword = "InteractiveTokenOrPassword",
    }
}

names! {
    /// `RunLevel`.
    pub enum RunLevel {
        LeastPrivilege = "LeastPrivilege",
        HighestAvailable = "HighestAvailable",
    }
}

names! {
    /// `ProcessTokenSidType`.
    pub enum ProcessTokenSidType {
        None = "None",
        Unrestricted = "Unrestricted",
    }
}

section! {
    /// The account of a task ([MS-TSCH] 2.5.6): either a user or a group.
    pub struct TaskPrincipal {
        /// `DOMAIN\user`, `user@domain`, `.\user`, `LOCAL SYSTEM`, `NETWORK SERVICE`, `LOCAL SERVICE`, or a SID.
        pub user_id: Option<String> = "UserId",
        pub logon_type: Option<PrincipalLogonType> = "LogonType",
        /// The group whose users the task runs for.
        pub group_id: Option<String> = "GroupId",
        pub display_name: Option<String> = "DisplayName",
        pub run_level: Option<RunLevel> = "RunLevel",
        /// From version 1.3, for Network Service and Local Service.
        pub process_token_sid_type: Option<ProcessTokenSidType> = "ProcessTokenSidType",
        /// From version 1.3: the privileges the task needs, such as `SeBackupPrivilege`.
        pub required_privileges: Option<Vec<String>> = "RequiredPrivileges",
    }
    with {
        /// What [`TaskDefinition::actions_context`] refers to.
        pub id: Option<String>,
        /// The element that the principal was read from. The other fields are put into it when it is written.
        pub xml: Option<XmlElement>,
    }
}

impl TaskPrincipal {
    fn read_item(element: &XmlElement, errors: &mut Vec<DecodeError>) -> Self {
        Self {
            id: element.attribute("id").map(str::to_owned),
            xml: Some(element.clone()),
            ..Self::read_fields(element, errors)
        }
    }

    fn to_element(&self) -> EncodeResult<XmlElement> {
        let mut element = self.xml.clone().unwrap_or_else(|| XmlElement::new("Principal"));
        element.set_attribute("id", self.id.as_deref())?;
        self.write_fields(&mut element, Self::ORDER)?;
        Ok(element)
    }
}

/// The privileges of a principal.
impl Value for Vec<String> {
    fn read(element: &XmlElement, _name: &'static str, _errors: &mut Vec<DecodeError>) -> Option<Self> {
        let privileges = element.children().filter(|c| c.is("Privilege"));
        Some(privileges.map(XmlElement::text).collect())
    }

    fn write(&self, element: &mut XmlElement, _name: &'static str) -> EncodeResult<()> {
        write_list(element, "Privilege", self.iter().map(String::as_str))
    }
}
