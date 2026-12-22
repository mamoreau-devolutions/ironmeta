//! What every event holds in its `System` element ([MS-EVEN6] 2.2.13), and the values of its message.

use core::str::FromStr;

use crate::binxml::{XmlElement, XmlNode};

/// `EVENT_DESCRIPTOR` ([MS-DTYP] 2.3.1): which event of its publisher an event is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EventDescriptor {
    pub id: u16,
    pub version: u8,
    pub channel: u8,
    pub level: u8,
    pub opcode: u8,
    pub task: u16,
    pub keywords: u64,
}

impl EventDescriptor {
    pub fn to_bytes(self) -> [u8; 16] {
        let mut bytes = [0; 16];
        bytes[..2].copy_from_slice(&self.id.to_le_bytes());
        bytes[2] = self.version;
        bytes[3] = self.channel;
        bytes[4] = self.level;
        bytes[5] = self.opcode;
        bytes[6..8].copy_from_slice(&self.task.to_le_bytes());
        bytes[8..].copy_from_slice(&self.keywords.to_le_bytes());
        bytes
    }
}

/// The `System` element of an event. What the event leaves out is empty, zero or `None`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EventSystem {
    /// The name of the publisher.
    pub provider: String,
    pub provider_guid: Option<String>,
    /// The name that a classic event source has besides its provider.
    pub event_source: Option<String>,
    pub event_id: u16,
    /// The high half of the identifier of a classic event.
    pub qualifiers: Option<u16>,
    pub version: u8,
    pub level: u8,
    pub task: u16,
    pub opcode: u8,
    pub keywords: u64,
    /// UTC, such as `2006-06-14T21:40:16.3120000Z`.
    pub time_created: Option<String>,
    pub record_id: Option<u64>,
    pub activity_id: Option<String>,
    pub related_activity_id: Option<String>,
    pub process_id: Option<u32>,
    pub thread_id: Option<u32>,
    pub channel: String,
    pub computer: String,
    /// The SID of the user.
    pub user_id: Option<String>,
}

fn number<T: FromStr + Default>(system: &XmlElement, name: &str) -> T {
    let text = system.child(name).map(XmlElement::text);
    text.and_then(|t| t.trim().parse().ok()).unwrap_or_default()
}

impl EventSystem {
    /// The `System` element of the `Event` element `event`; `None` when it has none.
    pub fn new(event: &XmlElement) -> Option<Self> {
        let system = event.child("System")?;
        let attribute = |element: &str, name: &str| {
            let value = system.child(element)?.attribute(name)?;
            Some(value.to_owned())
        };
        let text = |name: &str| system.child(name).map(XmlElement::text).unwrap_or_default();
        let keywords = text("Keywords");
        let keywords = keywords.trim().trim_start_matches("0x");
        Some(Self {
            provider: attribute("Provider", "Name").unwrap_or_default(),
            provider_guid: attribute("Provider", "Guid"),
            event_source: attribute("Provider", "EventSourceName"),
            event_id: number(system, "EventID"),
            qualifiers: attribute("EventID", "Qualifiers").and_then(|q| q.parse().ok()),
            version: number(system, "Version"),
            level: number(system, "Level"),
            task: number(system, "Task"),
            opcode: number(system, "Opcode"),
            keywords: u64::from_str_radix(keywords, 16).unwrap_or(0),
            time_created: attribute("TimeCreated", "SystemTime"),
            record_id: text("EventRecordID").trim().parse().ok(),
            activity_id: attribute("Correlation", "ActivityID"),
            related_activity_id: attribute("Correlation", "RelatedActivityID"),
            process_id: attribute("Execution", "ProcessID").and_then(|p| p.parse().ok()),
            thread_id: attribute("Execution", "ThreadID").and_then(|t| t.parse().ok()),
            channel: text("Channel"),
            computer: text("Computer"),
            user_id: attribute("Security", "UserID"),
        })
    }

    /// The descriptor that the server finds the message of the event with. An event does not tell the number of its
    /// channel, which is 0 here.
    pub fn descriptor(&self) -> EventDescriptor {
        EventDescriptor {
            id: self.event_id,
            version: self.version,
            channel: 0,
            level: self.level,
            opcode: self.opcode,
            task: self.task,
            keywords: self.keywords,
        }
    }
}

/// The values of an event, in the order in which its message refers to them (`%1`, `%2`...): the `Data` elements of
/// `EventData`, or the innermost elements of `UserData`.
pub fn event_values(event: &XmlElement) -> Vec<String> {
    let mut values = Vec::new();
    if let Some(data) = event.child("EventData") {
        values.extend(data.elements().filter(|e| e.name == "Data").map(XmlElement::text));
    } else if let Some(data) = event.child("UserData") {
        for element in data.elements() {
            leaves(element, &mut values);
        }
    }
    values
}

fn leaves(element: &XmlElement, values: &mut Vec<String>) {
    if element.children.iter().any(|c| matches!(c, XmlNode::Element(_))) {
        for child in element.elements() {
            leaves(child, values);
        }
    } else {
        values.push(element.text());
    }
}
