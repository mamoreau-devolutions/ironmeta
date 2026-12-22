//! The triggers of a task ([MS-TSCH] 2.5.3).

use core::time::Duration;
use std::collections::BTreeSet;

use ironmsrpc_core::{DecodeError, EncodeResult};

use crate::definition::item_element;
use crate::time::TaskDateTime;
use crate::value::{FlagElement, Text, Value, invalid, names, read_child, section, write_child, write_list};
use crate::xml::{XmlElement, check_text};

/// The elements of all the triggers: each has some of them, in this order.
const ORDER: &[&str] = &[
    "Enabled",
    "StartBoundary",
    "EndBoundary",
    "Repetition",
    "ExecutionTimeLimit",
    "RandomDelay",
    "ScheduleByDay",
    "ScheduleByWeek",
    "ScheduleByMonth",
    "ScheduleByMonthDayOfWeek",
    "UserId",
    "Subscription",
    "Delay",
    "PeriodOfOccurrence",
    "NumberOfOccurrences",
    "MatchingElement",
    "ValueQueries",
    "StateChange",
];

/// A trigger of a task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskTrigger {
    pub id: Option<String>,
    /// True by default.
    pub enabled: Option<bool>,
    /// When the trigger starts to work. Time and calendar triggers need it.
    pub start_boundary: Option<TaskDateTime>,
    /// When the trigger stops to work.
    pub end_boundary: Option<TaskDateTime>,
    /// How the task starts again after the trigger started it.
    pub repetition: Option<Repetition>,
    /// How long the task may run when this trigger started it.
    pub execution_time_limit: Option<Duration>,
    pub kind: TriggerKind,
    /// The element that the trigger was read from. The other fields are put into it when it is written, so that what
    /// they do not cover comes back; it is not used if `kind` became another one.
    pub xml: Option<XmlElement>,
}

/// What starts the task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerKind {
    /// When the system starts.
    Boot(BootTrigger),
    /// When the task is registered or updated.
    Registration(RegistrationTrigger),
    /// When the computer becomes idle, as [`TaskSettings::idle_settings`](crate::TaskSettings::idle_settings) says.
    Idle,
    /// At the [`TaskTrigger::start_boundary`].
    Time(TimeTrigger),
    /// When an event is logged.
    Event(EventTrigger),
    /// When a user logs on.
    Logon(LogonTrigger),
    /// When the session of a user is connected, disconnected, locked or unlocked.
    SessionStateChange(SessionStateChangeTrigger),
    /// On some days, at the time of the [`TaskTrigger::start_boundary`].
    Calendar(CalendarTrigger),
    /// A trigger that the model does not know. [`TaskTrigger::xml`] has it.
    Other,
}

impl TriggerKind {
    /// The name of the element; `None` for [`TriggerKind::Other`].
    pub const fn element_name(&self) -> Option<&'static str> {
        Some(match self {
            Self::Boot(_) => "BootTrigger",
            Self::Registration(_) => "RegistrationTrigger",
            Self::Idle => "IdleTrigger",
            Self::Time(_) => "TimeTrigger",
            Self::Event(_) => "EventTrigger",
            Self::Logon(_) => "LogonTrigger",
            Self::SessionStateChange(_) => "SessionStateChangeTrigger",
            Self::Calendar(_) => "CalendarTrigger",
            Self::Other => return None,
        })
    }

    fn read(e: &XmlElement, errors: &mut Vec<DecodeError>) -> Self {
        if e.namespace() != crate::TASK_NAMESPACE {
            return Self::Other;
        }
        match e.name() {
            "BootTrigger" => Self::Boot(BootTrigger::read_fields(e, errors)),
            "RegistrationTrigger" => Self::Registration(RegistrationTrigger::read_fields(e, errors)),
            "IdleTrigger" => Self::Idle,
            "TimeTrigger" => Self::Time(TimeTrigger::read_fields(e, errors)),
            "EventTrigger" => Self::Event(EventTrigger::read_fields(e, errors)),
            "LogonTrigger" => Self::Logon(LogonTrigger::read_fields(e, errors)),
            "SessionStateChangeTrigger" => Self::SessionStateChange(SessionStateChangeTrigger::read_fields(e, errors)),
            "CalendarTrigger" => Self::Calendar(CalendarTrigger::read(e, errors)),
            _ => Self::Other,
        }
    }

    fn write(&self, e: &mut XmlElement) -> EncodeResult<()> {
        match self {
            Self::Boot(trigger) => trigger.write_fields(e, ORDER),
            Self::Registration(trigger) => trigger.write_fields(e, ORDER),
            Self::Time(trigger) => trigger.write_fields(e, ORDER),
            Self::Event(trigger) => trigger.write_fields(e, ORDER),
            Self::Logon(trigger) => trigger.write_fields(e, ORDER),
            Self::SessionStateChange(trigger) => trigger.write_fields(e, ORDER),
            Self::Calendar(trigger) => trigger.write(e),
            Self::Idle | Self::Other => Ok(()),
        }
    }
}

impl TaskTrigger {
    pub const fn new(kind: TriggerKind) -> Self {
        Self {
            id: None,
            enabled: None,
            start_boundary: None,
            end_boundary: None,
            repetition: None,
            execution_time_limit: None,
            kind,
            xml: None,
        }
    }

    pub(crate) fn read(element: &XmlElement, errors: &mut Vec<DecodeError>) -> Self {
        Self {
            id: element.attribute("id").map(str::to_owned),
            enabled: read_child(element, "Enabled", errors),
            start_boundary: read_child(element, "StartBoundary", errors),
            end_boundary: read_child(element, "EndBoundary", errors),
            repetition: read_child(element, "Repetition", errors),
            execution_time_limit: read_child(element, "ExecutionTimeLimit", errors),
            kind: TriggerKind::read(element, errors),
            xml: Some(element.clone()),
        }
    }

    pub(crate) fn to_element(&self) -> EncodeResult<XmlElement> {
        let mut element = item_element("Triggers", self.xml.as_ref(), self.kind.element_name())?;
        element.set_attribute("id", self.id.as_deref())?;
        write_child(&mut element, "Enabled", ORDER, &self.enabled)?;
        write_child(&mut element, "StartBoundary", ORDER, &self.start_boundary)?;
        write_child(&mut element, "EndBoundary", ORDER, &self.end_boundary)?;
        write_child(&mut element, "Repetition", ORDER, &self.repetition)?;
        write_child(&mut element, "ExecutionTimeLimit", ORDER, &self.execution_time_limit)?;
        self.kind.write(&mut element)?;
        Ok(element)
    }
}

section! {
    /// `Repetition`.
    pub struct Repetition {
        /// From 1 minute to 31 days. It is required.
        pub interval: Option<Duration> = "Interval",
        /// For how long the task starts again.
        pub duration: Option<Duration> = "Duration",
        /// Whether the instances that run then stop at the end of the duration. False by default.
        pub stop_at_duration_end: Option<bool> = "StopAtDurationEnd",
    }
}

section! {
    /// The fields of [`TriggerKind::Boot`].
    pub struct BootTrigger {
        pub delay: Option<Duration> = "Delay",
    }
}

section! {
    /// The fields of [`TriggerKind::Registration`].
    pub struct RegistrationTrigger {
        pub delay: Option<Duration> = "Delay",
    }
}

section! {
    /// The fields of [`TriggerKind::Time`].
    pub struct TimeTrigger {
        /// The longest random delay.
        pub random_delay: Option<Duration> = "RandomDelay",
    }
}

section! {
    /// The fields of [`TriggerKind::Event`].
    pub struct EventTrigger {
        /// The query for the events: the text of a `QueryList` document. It is required.
        pub subscription: Option<String> = "Subscription",
        pub delay: Option<Duration> = "Delay",
        /// The period in which `number_of_occurrences` events must occur.
        pub period_of_occurrence: Option<Duration> = "PeriodOfOccurrence",
        /// From 1, the default, to 32.
        pub number_of_occurrences: Option<u32> = "NumberOfOccurrences",
        pub matching_element: Option<String> = "MatchingElement",
        /// The values of the event for the actions, 32 at most.
        pub value_queries: Option<Vec<ValueQuery>> = "ValueQueries",
    }
}

section! {
    /// The fields of [`TriggerKind::Logon`].
    pub struct LogonTrigger {
        /// The user; any one if `None`.
        pub user_id: Option<String> = "UserId",
        pub delay: Option<Duration> = "Delay",
    }
}

section! {
    /// The fields of [`TriggerKind::SessionStateChange`].
    pub struct SessionStateChangeTrigger {
        /// The user; any one if `None`.
        pub user_id: Option<String> = "UserId",
        pub delay: Option<Duration> = "Delay",
        /// It is required.
        pub state_change: Option<SessionStateChange> = "StateChange",
    }
}

/// A value of an event, by the name that `$(name)` refers to in the actions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueQuery {
    pub name: String,
    /// The XPath of the value in the event.
    pub query: String,
}

impl Value for Vec<ValueQuery> {
    fn read(element: &XmlElement, _name: &'static str, _errors: &mut Vec<DecodeError>) -> Option<Self> {
        let queries = element.children().filter(|c| c.is("Value")).map(|c| ValueQuery {
            name: c.attribute("name").unwrap_or_default().to_owned(),
            query: c.text(),
        });
        Some(queries.collect())
    }

    fn write(&self, element: &mut XmlElement, _name: &'static str) -> EncodeResult<()> {
        element.remove_children("Value");
        for query in self {
            check_text("ValueQueries", &query.query)?;
            let mut value = element.new_child("Value");
            value.set_attribute("name", Some(&query.name))?;
            value.set_text(query.query.clone());
            element.push(value);
        }
        Ok(())
    }
}

names! {
    /// `StateChange`.
    pub enum SessionStateChange {
        ConsoleConnect = "ConsoleConnect",
        ConsoleDisconnect = "ConsoleDisconnect",
        RemoteConnect = "RemoteConnect",
        RemoteDisconnect = "RemoteDisconnect",
        SessionLock = "SessionLock",
        SessionUnlock = "SessionUnlock",
    }
}

names! {
    /// A day of the week.
    pub enum DayOfWeek {
        Monday = "Monday",
        Tuesday = "Tuesday",
        Wednesday = "Wednesday",
        Thursday = "Thursday",
        Friday = "Friday",
        Saturday = "Saturday",
        Sunday = "Sunday",
    }
}

impl FlagElement for DayOfWeek {
    const MEMBERS: &'static [Self] = Self::ALL;

    fn element_name(self) -> &'static str {
        self.as_str()
    }
}

names! {
    /// A month.
    pub enum Month {
        January = "January",
        February = "February",
        March = "March",
        April = "April",
        May = "May",
        June = "June",
        July = "July",
        August = "August",
        September = "September",
        October = "October",
        November = "November",
        December = "December",
    }
}

impl FlagElement for Month {
    const MEMBERS: &'static [Self] = Self::ALL;

    fn element_name(self) -> &'static str {
        self.as_str()
    }
}

names! {
    /// A week of a month.
    pub enum WeekOfMonth {
        First = "1",
        Second = "2",
        Third = "3",
        Fourth = "4",
        Last = "Last",
    }
}

impl Value for BTreeSet<WeekOfMonth> {
    fn read(element: &XmlElement, name: &'static str, errors: &mut Vec<DecodeError>) -> Option<Self> {
        let weeks = element.children().filter(|c| c.is("Week"));
        let weeks: Option<Self> = weeks.map(|w| WeekOfMonth::parse(w.text().trim())).collect();
        if weeks.is_none() {
            errors.push(invalid(name));
        }
        weeks
    }

    fn write(&self, element: &mut XmlElement, _name: &'static str) -> EncodeResult<()> {
        write_list(element, "Week", self.iter().map(|w| w.as_str()))
    }
}

/// A day of a month.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DayOfMonth {
    /// From 1 to 31.
    Day(u32),
    /// The last day, whatever its number.
    Last,
}

impl Value for Vec<DayOfMonth> {
    fn read(element: &XmlElement, name: &'static str, errors: &mut Vec<DecodeError>) -> Option<Self> {
        let days = element.children().filter(|c| c.is("Day"));
        let days: Option<Self> = days
            .map(|d| match d.text().trim() {
                "Last" => Some(DayOfMonth::Last),
                number => number.parse().ok().map(DayOfMonth::Day),
            })
            .collect();
        if days.is_none() {
            errors.push(invalid(name));
        }
        days
    }

    fn write(&self, element: &mut XmlElement, _name: &'static str) -> EncodeResult<()> {
        let days: Vec<String> = self
            .iter()
            .map(|d| match d {
                DayOfMonth::Day(number) => number.to_string(),
                DayOfMonth::Last => "Last".to_owned(),
            })
            .collect();
        write_list(element, "Day", days.iter().map(String::as_str))
    }
}

/// The fields of [`TriggerKind::Calendar`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CalendarTrigger {
    /// The longest random delay.
    pub random_delay: Option<Duration>,
    /// It is required.
    pub schedule: Option<CalendarSchedule>,
}

/// The days of a [`CalendarTrigger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CalendarSchedule {
    Daily(DailySchedule),
    Weekly(WeeklySchedule),
    /// On days of months by their numbers.
    Monthly(MonthlySchedule),
    /// On days of the week of some weeks of months, such as each second Tuesday.
    MonthlyDayOfWeek(MonthlyDayOfWeekSchedule),
}

impl CalendarSchedule {
    const NAMES: [&'static str; 4] = [
        "ScheduleByDay",
        "ScheduleByWeek",
        "ScheduleByMonth",
        "ScheduleByMonthDayOfWeek",
    ];

    const fn element_name(&self) -> &'static str {
        match self {
            Self::Daily(_) => "ScheduleByDay",
            Self::Weekly(_) => "ScheduleByWeek",
            Self::Monthly(_) => "ScheduleByMonth",
            Self::MonthlyDayOfWeek(_) => "ScheduleByMonthDayOfWeek",
        }
    }
}

impl CalendarTrigger {
    fn read(element: &XmlElement, errors: &mut Vec<DecodeError>) -> Self {
        Self {
            random_delay: read_child(element, "RandomDelay", errors),
            schedule: Self::read_schedule(element, errors),
        }
    }

    /// The schema allows one schedule: with several, there is an error and none.
    fn read_schedule(element: &XmlElement, errors: &mut Vec<DecodeError>) -> Option<CalendarSchedule> {
        let mut schedules = CalendarSchedule::NAMES.iter().filter_map(|name| element.child(name));
        let schedule = schedules.next()?;
        if schedules.next().is_some() {
            errors.push(invalid("CalendarTrigger"));
            return None;
        }
        Some(match schedule.name() {
            "ScheduleByDay" => CalendarSchedule::Daily(DailySchedule::read_fields(schedule, errors)),
            "ScheduleByWeek" => CalendarSchedule::Weekly(WeeklySchedule::read_fields(schedule, errors)),
            "ScheduleByMonth" => CalendarSchedule::Monthly(MonthlySchedule::read_fields(schedule, errors)),
            _ => CalendarSchedule::MonthlyDayOfWeek(MonthlyDayOfWeekSchedule::read_fields(schedule, errors)),
        })
    }

    fn write(&self, element: &mut XmlElement) -> EncodeResult<()> {
        write_child(element, "RandomDelay", ORDER, &self.random_delay)?;
        // Those that could not be read stay, as other values do.
        if Self::read_schedule(element, &mut Vec::new()) == self.schedule {
            return Ok(());
        }
        let name = self.schedule.as_ref().map(CalendarSchedule::element_name);
        for other in CalendarSchedule::NAMES {
            if Some(other) != name {
                element.remove_children(other);
            }
        }
        let Some(schedule) = &self.schedule else {
            return Ok(());
        };
        let child = element.child_or_insert(schedule.element_name(), ORDER);
        match schedule {
            CalendarSchedule::Daily(s) => s.write_fields(child, DailySchedule::ORDER),
            CalendarSchedule::Weekly(s) => s.write_fields(child, WeeklySchedule::ORDER),
            CalendarSchedule::Monthly(s) => s.write_fields(child, MonthlySchedule::ORDER),
            CalendarSchedule::MonthlyDayOfWeek(s) => s.write_fields(child, MonthlyDayOfWeekSchedule::ORDER),
        }
    }
}

section! {
    /// `ScheduleByDay`.
    pub struct DailySchedule {
        /// From 1, for each day, to 365.
        pub days_interval: Option<u32> = "DaysInterval",
    }
}

section! {
    /// `ScheduleByWeek`.
    pub struct WeeklySchedule {
        /// From 1, for each week, to 52.
        pub weeks_interval: Option<u32> = "WeeksInterval",
        /// It is required.
        pub days_of_week: Option<BTreeSet<DayOfWeek>> = "DaysOfWeek",
    }
}

section! {
    /// `ScheduleByMonth`.
    pub struct MonthlySchedule {
        /// It is required.
        pub days_of_month: Option<Vec<DayOfMonth>> = "DaysOfMonth",
        /// Each month if `None`.
        pub months: Option<BTreeSet<Month>> = "Months",
    }
}

section! {
    /// `ScheduleByMonthDayOfWeek`.
    pub struct MonthlyDayOfWeekSchedule {
        /// It is required.
        pub weeks: Option<BTreeSet<WeekOfMonth>> = "Weeks",
        /// It is required.
        pub days_of_week: Option<BTreeSet<DayOfWeek>> = "DaysOfWeek",
        /// Each month if `None`.
        pub months: Option<BTreeSet<Month>> = "Months",
    }
}
