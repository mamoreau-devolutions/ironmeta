//! The actions of a task ([MS-TSCH] 2.5.7).

use ironmsrpc_core::{DecodeError, EncodeResult, Uuid};

use crate::definition::item_element;
use crate::value::section;
use crate::xml::XmlElement;

/// An action of a task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskAction {
    pub id: Option<String>,
    pub kind: ActionKind,
    /// The element that the action was read from. The other fields are put into it when it is written, so that what
    /// they do not cover comes back; it is not used if `kind` became another one.
    pub xml: Option<XmlElement>,
}

/// What an action does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionKind {
    Exec(ExecAction),
    ComHandler(ComHandlerAction),
    /// An action that current servers do not support any more (`SendEmail` and `ShowMessage`), or an unknown one.
    /// [`TaskAction::xml`] has it.
    Other,
}

section! {
    /// `Exec`: runs a command.
    pub struct ExecAction {
        /// The path of a program or of a document, without arguments. It is required.
        pub command: Option<String> = "Command",
        pub arguments: Option<String> = "Arguments",
        pub working_directory: Option<String> = "WorkingDirectory",
    }
}

section! {
    /// `ComHandler`: calls a COM object, out of process.
    pub struct ComHandlerAction {
        /// The class of the object. It is required.
        pub class_id: Option<Uuid> = "ClassId",
        /// The text that the object gets. It may be XML, of which this is only the text: [`TaskAction::xml`] has
        /// all of it.
        pub data: Option<String> = "Data",
    }
}

impl TaskAction {
    pub const fn new(kind: ActionKind) -> Self {
        Self {
            id: None,
            kind,
            xml: None,
        }
    }

    pub(crate) fn read(element: &XmlElement, errors: &mut Vec<DecodeError>) -> Self {
        let kind = if element.is("Exec") {
            ActionKind::Exec(ExecAction::read_fields(element, errors))
        } else if element.is("ComHandler") {
            ActionKind::ComHandler(ComHandlerAction::read_fields(element, errors))
        } else {
            ActionKind::Other
        };
        Self {
            id: element.attribute("id").map(str::to_owned),
            kind,
            xml: Some(element.clone()),
        }
    }

    pub(crate) fn to_element(&self) -> EncodeResult<XmlElement> {
        let name = match self.kind {
            ActionKind::Exec(_) => Some("Exec"),
            ActionKind::ComHandler(_) => Some("ComHandler"),
            ActionKind::Other => None,
        };
        let mut element = item_element("Actions", self.xml.as_ref(), name)?;
        element.set_attribute("id", self.id.as_deref())?;
        match &self.kind {
            ActionKind::Exec(exec) => exec.write_fields(&mut element, ExecAction::ORDER)?,
            ActionKind::ComHandler(handler) => handler.write_fields(&mut element, ComHandlerAction::ORDER)?,
            ActionKind::Other => {}
        }
        Ok(element)
    }
}

impl From<ExecAction> for TaskAction {
    fn from(exec: ExecAction) -> Self {
        Self::new(ActionKind::Exec(exec))
    }
}

impl From<ComHandlerAction> for TaskAction {
    fn from(handler: ComHandlerAction) -> Self {
        Self::new(ActionKind::ComHandler(handler))
    }
}
