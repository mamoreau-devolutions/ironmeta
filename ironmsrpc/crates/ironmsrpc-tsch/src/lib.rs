#![doc = include_str!("../README.md")]

mod actions;
#[cfg(feature = "tokio")]
mod client;
mod definition;
mod settings;
mod stubs;
mod time;
mod triggers;
mod value;
mod xml;

#[cfg(test)]
mod definition_tests;
#[cfg(test)]
mod tests;

pub use actions::{ActionKind, ComHandlerAction, ExecAction, TaskAction};

#[cfg(feature = "tokio")]
pub use client::{LastRun, TaskFailure, TaskOverview, TaskSchedulerClient};
pub use definition::{
    PrincipalLogonType, ProcessTokenSidType, RunLevel, TaskDefinition, TaskPrincipal, TaskRegistrationInfo,
};
pub use settings::{
    IdleSettings, InstancesPolicy, MaintenanceSettings, NetworkSettings, RestartSettings, TaskSettings,
};
pub use stubs::*;
pub use time::TaskDateTime;
pub use triggers::{
    BootTrigger, CalendarSchedule, CalendarTrigger, DailySchedule, DayOfMonth, DayOfWeek, EventTrigger, LogonTrigger,
    Month, MonthlyDayOfWeekSchedule, MonthlySchedule, RegistrationTrigger, Repetition, SessionStateChange,
    SessionStateChangeTrigger, TaskTrigger, TimeTrigger, TriggerKind, ValueQuery, WeekOfMonth, WeeklySchedule,
};
pub use xml::{TASK_NAMESPACE, XmlElement};
