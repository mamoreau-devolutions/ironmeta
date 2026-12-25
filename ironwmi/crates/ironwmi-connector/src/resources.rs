//! File server resources: quotas, file screens and storage reports.

use ironwmi_wmio::{CimDateTime, CimValue, Timestamp};

use crate::access::{RowClient, RowError};
use crate::row::Row;

/// What the server does when a threshold is reached or a file is refused: `MSFT_FSRMAction`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    pub action: NotificationAction,
    /// How many minutes pass at least before the same comes again. None for the default of the server.
    pub interval: Option<u32>,
}

/// The texts can have variables, such as `[Quota Path]`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotificationAction {
    /// Writes an event to the log.
    Event { level: EventLevel, text: String },
    /// Sends a mail. The addresses are separated by semicolons.
    Mail {
        to: String,
        copy: String,
        blind_copy: String,
        subject: String,
        body: String,
    },
    /// Runs a program on the server.
    Command {
        program: String,
        arguments: String,
        directory: String,
        account: CommandAccount,
        /// How many minutes it may run, if there is a limit.
        time_limit: Option<u32>,
        /// Whether its errors are written to the log.
        logs_errors: bool,
    },
    /// Makes storage reports, and sends them to addresses, if any.
    Report { kinds: Vec<ReportKind>, to: String },
    /// One of another type, which cannot be set.
    Other(u32),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EventLevel {
    Information,
    #[default]
    Warning,
    Error,
}

/// The account of a program that a notification runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CommandAccount {
    #[default]
    NetworkService,
    LocalService,
    /// It may do anything on the server.
    LocalSystem,
}

impl Notification {
    /// One with the interval of the server.
    pub const fn new(action: NotificationAction) -> Self {
        Self { action, interval: None }
    }

    fn properties(&self) -> Properties {
        let mut properties = match &self.action {
            NotificationAction::Event { level, text } => {
                let level = match level {
                    EventLevel::Information => 1,
                    EventLevel::Warning => 2,
                    EventLevel::Error => 3,
                };
                vec![
                    ("Type", CimValue::Uint32(1)),
                    ("EventType", CimValue::Uint32(level)),
                    ("Body", string(text)),
                ]
            }
            NotificationAction::Mail {
                to,
                copy,
                blind_copy,
                subject,
                body,
            } => vec![
                ("Type", CimValue::Uint32(2)),
                ("MailTo", string(to)),
                ("MailCC", string(copy)),
                ("MailBCC", string(blind_copy)),
                ("Subject", string(subject)),
                ("Body", string(body)),
            ],
            NotificationAction::Command {
                program,
                arguments,
                directory,
                account,
                time_limit,
                logs_errors,
            } => {
                let account = match account {
                    CommandAccount::NetworkService => 1,
                    CommandAccount::LocalService => 2,
                    CommandAccount::LocalSystem => 3,
                };
                let mut properties = vec![
                    ("Type", CimValue::Uint32(3)),
                    ("Command", string(program)),
                    ("CommandParameters", string(arguments)),
                    ("WorkingDirectory", string(directory)),
                    ("SecurityLevel", CimValue::Uint32(account)),
                    ("ShouldLogError", CimValue::Boolean(*logs_errors)),
                ];
                properties.extend(time_limit.map(|minutes| ("KillTimeOut", CimValue::Uint32(minutes))));
                properties
            }
            NotificationAction::Report { kinds, to } => vec![
                ("Type", CimValue::Uint32(4)),
                ("ReportTypes", codes(kinds.iter().map(|kind| kind.code()))),
                ("MailTo", string(to)),
            ],
            NotificationAction::Other(other) => vec![("Type", CimValue::Uint32(*other))],
        };
        properties.extend(
            self.interval
                .map(|minutes| ("RunLimitInterval", CimValue::Uint32(minutes))),
        );
        properties
    }

    fn read(row: &Row) -> Self {
        let text = |name: &str| row.text(name).to_owned();
        let action = match row.number("Type") {
            1 => NotificationAction::Event {
                level: match row.number("EventType") {
                    1 => EventLevel::Information,
                    3 => EventLevel::Error,
                    _ => EventLevel::Warning,
                },
                text: text("Body"),
            },
            2 => NotificationAction::Mail {
                to: text("MailTo"),
                copy: text("MailCC"),
                blind_copy: text("MailBCC"),
                subject: text("Subject"),
                body: text("Body"),
            },
            3 => NotificationAction::Command {
                program: text("Command"),
                arguments: text("CommandParameters"),
                directory: text("WorkingDirectory"),
                account: match row.number("SecurityLevel") {
                    3 => CommandAccount::LocalSystem,
                    2 => CommandAccount::LocalService,
                    _ => CommandAccount::NetworkService,
                },
                time_limit: Some(row.number("KillTimeOut")).filter(|minutes| *minutes > 0),
                logs_errors: row.flag("ShouldLogError"),
            },
            4 => NotificationAction::Report {
                kinds: reports(row, "ReportTypes"),
                to: text("MailTo"),
            },
            other => NotificationAction::Other(other),
        };
        // -1 for the default.
        let interval = row.get("RunLimitInterval").and_then(CimValue::as_u64);
        Self {
            action,
            interval: interval.and_then(|minutes| minutes.try_into().ok()),
        }
    }
}

/// A part of a quota at which something happens: `MSFT_FSRMQuotaThreshold`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaThreshold {
    /// Of the limit, 1 to 250.
    pub percentage: u32,
    pub notifications: Vec<Notification>,
}

impl QuotaThreshold {
    fn read_all(row: &Row) -> Vec<Self> {
        let thresholds = row.objects("Threshold").iter().map(|threshold| Self {
            percentage: threshold.number("Percentage"),
            notifications: notifications(threshold, "Action"),
        });
        thresholds.collect()
    }
}

/// How much a folder can hold: `MSFT_FSRMQuota`.
#[derive(Debug, Clone, PartialEq)]
pub struct Quota {
    /// The folder.
    pub path: String,
    pub description: String,
    /// In octets.
    pub limit: u64,
    /// Whether files over the limit are still written: the quota only watches.
    pub is_soft: bool,
    pub is_disabled: bool,
    /// The octets in the folder now.
    pub usage: u64,
    /// The most that there were.
    pub peak_usage: u64,
    /// The name of the template that it was made of, empty for none.
    pub template: String,
    /// Whether it is still like its template.
    pub matches_template: bool,
    pub thresholds: Vec<QuotaThreshold>,
    /// All the properties.
    pub row: Row,
}

impl Quota {
    fn read(row: Row) -> Self {
        Self {
            path: row.text("Path").to_owned(),
            description: row.text("Description").to_owned(),
            limit: row.number("Size"),
            is_soft: row.flag("SoftLimit"),
            is_disabled: row.flag("Disabled"),
            usage: row.number("Usage"),
            peak_usage: row.number("PeakUsage"),
            template: row.text("Template").to_owned(),
            matches_template: row.flag("MatchesTemplate"),
            thresholds: QuotaThreshold::read_all(&row),
            row,
        }
    }
}

/// What quotas are made of: `MSFT_FSRMQuotaTemplate`.
#[derive(Debug, Clone, PartialEq)]
pub struct QuotaTemplate {
    pub name: String,
    pub description: String,
    /// In octets.
    pub limit: u64,
    pub is_soft: bool,
    pub thresholds: Vec<QuotaThreshold>,
    /// All the properties.
    pub row: Row,
}

impl QuotaTemplate {
    fn read(row: Row) -> Self {
        Self {
            name: row.text("Name").to_owned(),
            description: row.text("Description").to_owned(),
            limit: row.number("Size"),
            is_soft: row.flag("SoftLimit"),
            thresholds: QuotaThreshold::read_all(&row),
            row,
        }
    }
}

/// A folder whose folders each get a quota of a template, also those that come later: `MSFT_FSRMAutoQuota`.
#[derive(Debug, Clone, PartialEq)]
pub struct AutoQuota {
    /// The folder.
    pub path: String,
    pub template: String,
    /// In octets.
    pub limit: u64,
    pub is_soft: bool,
    pub is_disabled: bool,
    pub thresholds: Vec<QuotaThreshold>,
    /// All the properties.
    pub row: Row,
}

impl AutoQuota {
    fn read(row: Row) -> Self {
        Self {
            path: row.text("Path").to_owned(),
            template: row.text("Template").to_owned(),
            limit: row.number("Size"),
            is_soft: row.flag("SoftLimit"),
            is_disabled: row.flag("Disabled"),
            thresholds: QuotaThreshold::read_all(&row),
            row,
        }
    }
}

/// Files by their names, such as all images: `MSFT_FSRMFileGroup`.
#[derive(Debug, Clone, PartialEq)]
pub struct FileGroup {
    pub name: String,
    pub description: String,
    /// Such as `*.jpg`.
    pub included: Vec<String>,
    /// Those of `included` that are no part of it.
    pub excluded: Vec<String>,
    /// All the properties.
    pub row: Row,
}

impl FileGroup {
    fn read(row: Row) -> Self {
        Self {
            name: row.text("Name").to_owned(),
            description: row.text("Description").to_owned(),
            included: row.texts("IncludePattern"),
            excluded: row.texts("ExcludePattern"),
            row,
        }
    }
}

/// The files that a folder does not take: `MSFT_FSRMFileScreen`.
#[derive(Debug, Clone, PartialEq)]
pub struct FileScreen {
    /// The folder. Its folders are screened too.
    pub path: String,
    pub description: String,
    /// The names of the file groups that it refuses.
    pub groups: Vec<String>,
    /// Whether it refuses files, instead of only telling about them.
    pub is_active: bool,
    pub notifications: Vec<Notification>,
    /// The name of the template that it was made of, empty for none.
    pub template: String,
    /// Whether it is still like its template.
    pub matches_template: bool,
    /// All the properties.
    pub row: Row,
}

impl FileScreen {
    fn read(row: Row) -> Self {
        Self {
            path: row.text("Path").to_owned(),
            description: row.text("Description").to_owned(),
            groups: row.texts("IncludeGroup"),
            is_active: row.flag("Active"),
            notifications: notifications(&row, "Notification"),
            template: row.text("Template").to_owned(),
            matches_template: row.flag("MatchesTemplate"),
            row,
        }
    }
}

/// What file screens are made of: `MSFT_FSRMFileScreenTemplate`.
#[derive(Debug, Clone, PartialEq)]
pub struct FileScreenTemplate {
    pub name: String,
    pub description: String,
    /// The names of the file groups that it refuses.
    pub groups: Vec<String>,
    /// Whether it refuses files, instead of only telling about them.
    pub is_active: bool,
    pub notifications: Vec<Notification>,
    /// All the properties.
    pub row: Row,
}

impl FileScreenTemplate {
    fn read(row: Row) -> Self {
        Self {
            name: row.text("Name").to_owned(),
            description: row.text("Description").to_owned(),
            groups: row.texts("IncludeGroup"),
            is_active: row.flag("Active"),
            notifications: notifications(&row, "Notification"),
            row,
        }
    }
}

/// A folder that takes files that the screen of a folder above refuses: `MSFT_FSRMFileScreenException`.
#[derive(Debug, Clone, PartialEq)]
pub struct FileScreenException {
    /// The folder.
    pub path: String,
    pub description: String,
    /// The names of the file groups that it takes.
    pub groups: Vec<String>,
    /// All the properties.
    pub row: Row,
}

impl FileScreenException {
    fn read(row: Row) -> Self {
        Self {
            path: row.text("Path").to_owned(),
            description: row.text("Description").to_owned(),
            groups: row.texts("IncludeGroup"),
            row,
        }
    }
}

/// What a storage report is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReportKind {
    LargeFiles,
    FilesByGroup,
    LeastRecentlyUsed,
    MostRecentlyUsed,
    QuotaUsage,
    FilesByOwner,
    DuplicateFiles,
    /// The files that screens refused.
    ScreenedFiles,
    FilesByProperty,
    FoldersByProperty,
}

impl ReportKind {
    fn of(code: u64) -> Option<Self> {
        Some(match code {
            1 => Self::LargeFiles,
            2 => Self::FilesByGroup,
            3 => Self::LeastRecentlyUsed,
            4 => Self::MostRecentlyUsed,
            5 => Self::QuotaUsage,
            6 => Self::FilesByOwner,
            8 => Self::DuplicateFiles,
            9 => Self::ScreenedFiles,
            10 => Self::FilesByProperty,
            13 => Self::FoldersByProperty,
            _ => return None,
        })
    }

    const fn code(self) -> u32 {
        match self {
            Self::LargeFiles => 1,
            Self::FilesByGroup => 2,
            Self::LeastRecentlyUsed => 3,
            Self::MostRecentlyUsed => 4,
            Self::QuotaUsage => 5,
            Self::FilesByOwner => 6,
            Self::DuplicateFiles => 8,
            Self::ScreenedFiles => 9,
            Self::FilesByProperty => 10,
            Self::FoldersByProperty => 13,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReportFormat {
    /// HTML with scripts.
    DynamicHtml,
    Html,
    Text,
    Csv,
    Xml,
}

impl ReportFormat {
    fn of(code: u64) -> Option<Self> {
        Some(match code {
            1 => Self::DynamicHtml,
            2 => Self::Html,
            3 => Self::Text,
            4 => Self::Csv,
            5 => Self::Xml,
            _ => return None,
        })
    }

    const fn code(self) -> u32 {
        match self {
            Self::DynamicHtml => 1,
            Self::Html => 2,
            Self::Text => 3,
            Self::Csv => 4,
            Self::Xml => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReportState {
    Idle,
    Queued,
    Running,
    Other(u32),
}

impl ReportState {
    fn read(row: &Row) -> Self {
        match row.number("Status") {
            1 => Self::Idle,
            2 => Self::Queued,
            3 => Self::Running,
            other => Self::Other(other),
        }
    }
}

/// When a report is made: `MSFT_FSRMScheduledTask`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportSchedule {
    /// When it starts.
    pub time: Option<Timestamp>,
    /// The days of the week, 0 for Sunday.
    pub days_of_week: Vec<u32>,
    /// The days of the month, -1 for the last. A schedule has these days or those of the week.
    pub days_of_month: Vec<i32>,
    /// How many hours it may take, if there is a limit.
    pub time_limit: Option<u32>,
}

impl ReportSchedule {
    fn read(row: &Row) -> Option<Self> {
        let schedule = row.object("Schedule")?;
        Some(Self {
            time: schedule.date("Time"),
            days_of_week: numbers(schedule, "Weekly"),
            days_of_month: numbers(schedule, "Monthly"),
            time_limit: Some(schedule.number("RunDuration")).filter(|hours| *hours > 0),
        })
    }
}

/// Storage reports that are made together: `MSFT_FSRMStorageReport`.
#[derive(Debug, Clone, PartialEq)]
pub struct StorageReport {
    pub name: String,
    /// The folders that it is about.
    pub folders: Vec<String>,
    pub kinds: Vec<ReportKind>,
    pub formats: Vec<ReportFormat>,
    /// Whether it was asked for by a person, instead of made by its schedule.
    pub is_interactive: bool,
    /// Whom it is sent to, separated by semicolons.
    pub mail_to: String,
    pub schedule: Option<ReportSchedule>,
    pub state: ReportState,
    pub last_run: Option<Timestamp>,
    /// The folder of the last one, on the server.
    pub last_folder: String,
    pub last_error: String,
    /// All the properties, also those of each kind, such as `LargeFileMinimum`.
    pub row: Row,
}

impl StorageReport {
    fn read(row: Row) -> Self {
        let schedule = ReportSchedule::read(&row);
        Self {
            name: row.text("Name").to_owned(),
            folders: row.texts("Namespace"),
            kinds: reports(&row, "ReportType"),
            formats: items(&row, "ReportFormat")
                .iter()
                .filter_map(|format| ReportFormat::of(format.as_u64()?))
                .collect(),
            is_interactive: row.flag("Interactive"),
            mail_to: row.text("MailTo").to_owned(),
            schedule,
            state: ReportState::read(&row),
            last_run: row.date("LastRun"),
            last_folder: row.text("LastReportPath").to_owned(),
            last_error: row.text("LastError").to_owned(),
            row,
        }
    }
}

/// The settings that the quotas, file screens and reports of a server share: `MSFT_FSRMSettings`.
#[derive(Debug, Clone, PartialEq)]
pub struct FileResourceSettings {
    /// The server that takes the mails.
    pub mail_server: String,
    /// The sender of the mails.
    pub mail_from: String,
    /// The addresses that `[Admin Email]` stands for, separated by semicolons.
    pub administrators: String,
    /// How many minutes pass at least before the same mail is sent again. The other intervals are alike, for events in the
    /// log, programs and reports.
    pub mail_interval: u32,
    pub event_interval: u32,
    pub command_interval: u32,
    pub report_interval: u32,
    /// The folders of the reports on the server: those of notifications, of schedules, and those asked for by a person.
    pub incident_folder: String,
    pub scheduled_folder: String,
    pub on_demand_folder: String,
    /// Whether the server keeps a record of the files that screens refuse, for the reports.
    pub records_screened_files: bool,
    /// All the properties, also the limits and the defaults of the reports, such as `ReportLimitMaxFile`.
    pub row: Row,
}

impl FileResourceSettings {
    fn read(row: Row) -> Self {
        let text = |name: &str| row.text(name).to_owned();
        Self {
            mail_server: text("SmtpServer"),
            mail_from: text("FromEmailAddress"),
            administrators: text("AdminEmailAddress"),
            mail_interval: row.number("EmailNotificationLimit"),
            event_interval: row.number("EventNotificationLimit"),
            command_interval: row.number("CommandNotificationLimit"),
            report_interval: row.number("ReportNotificationLimit"),
            incident_folder: text("ReportLocationIncident"),
            scheduled_folder: text("ReportLocationScheduled"),
            on_demand_folder: text("ReportLocationOnDemand"),
            records_screened_files: row.flag("ReportFileScreenAuditEnable"),
            row,
        }
    }
}

/// What to change in [`FileResourceSettings`], whose fields have the same names. The rest stays.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FileResourceSettingsChange {
    pub mail_server: Option<String>,
    pub mail_from: Option<String>,
    pub administrators: Option<String>,
    pub mail_interval: Option<u32>,
    pub event_interval: Option<u32>,
    pub command_interval: Option<u32>,
    pub report_interval: Option<u32>,
    pub incident_folder: Option<String>,
    pub scheduled_folder: Option<String>,
    pub on_demand_folder: Option<String>,
    pub records_screened_files: Option<bool>,
    /// Other properties of `MSFT_FSRMSettings`, such as `ReportLimitMaxFile`.
    pub others: Vec<(String, CimValue)>,
}

impl FileResourceSettingsChange {
    fn properties(&self) -> Vec<(&str, CimValue)> {
        let text = |text: &Option<String>| text.as_deref().map(string);
        let mut properties: Vec<(&str, CimValue)> = given([
            ("SmtpServer", text(&self.mail_server)),
            ("FromEmailAddress", text(&self.mail_from)),
            ("AdminEmailAddress", text(&self.administrators)),
            ("EmailNotificationLimit", self.mail_interval.map(CimValue::Uint32)),
            ("EventNotificationLimit", self.event_interval.map(CimValue::Uint32)),
            ("CommandNotificationLimit", self.command_interval.map(CimValue::Uint32)),
            ("ReportNotificationLimit", self.report_interval.map(CimValue::Uint32)),
            ("ReportLocationIncident", text(&self.incident_folder)),
            ("ReportLocationScheduled", text(&self.scheduled_folder)),
            ("ReportLocationOnDemand", text(&self.on_demand_folder)),
            (
                "ReportFileScreenAuditEnable",
                self.records_screened_files.map(CimValue::Boolean),
            ),
        ]);
        let others = self.others.iter();
        properties.extend(others.map(|(name, value)| (name.as_str(), value.clone())));
        properties
    }
}

/// What files can be classified by: `MSFT_FSRMClassificationPropertyDefinition`.
#[derive(Debug, Clone, PartialEq)]
pub struct ClassificationProperty {
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub kind: ClassificationPropertyKind,
    /// All the properties, also the possible values.
    pub row: Row,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClassificationPropertyKind {
    OrderedList,
    MultipleChoice,
    SingleChoice,
    Text,
    Texts,
    Number,
    YesNo,
    DateTime,
    Other(u32),
}

impl ClassificationProperty {
    fn read(row: Row) -> Self {
        Self {
            name: row.text("Name").to_owned(),
            display_name: row.text("DisplayName").to_owned(),
            description: row.text("Description").to_owned(),
            kind: match row.number("Type") {
                1 => ClassificationPropertyKind::OrderedList,
                2 => ClassificationPropertyKind::MultipleChoice,
                3 => ClassificationPropertyKind::SingleChoice,
                4 => ClassificationPropertyKind::Text,
                5 => ClassificationPropertyKind::Texts,
                6 => ClassificationPropertyKind::Number,
                7 => ClassificationPropertyKind::YesNo,
                8 => ClassificationPropertyKind::DateTime,
                other => ClassificationPropertyKind::Other(other),
            },
            row,
        }
    }
}

/// How files get a value of a [`ClassificationProperty`]: `MSFT_FSRMClassificationRule`.
#[derive(Debug, Clone, PartialEq)]
pub struct ClassificationRule {
    pub name: String,
    pub description: String,
    pub is_disabled: bool,
    /// The folders of the files.
    pub folders: Vec<String>,
    /// The name of the property, and the value that it gets.
    pub property: String,
    pub value: String,
    /// What finds the files, such as `Content Classifier`.
    pub mechanism: String,
    /// All the properties.
    pub row: Row,
}

impl ClassificationRule {
    fn read(row: Row) -> Self {
        Self {
            name: row.text("Name").to_owned(),
            description: row.text("Description").to_owned(),
            is_disabled: row.flag("Disabled"),
            folders: row.texts("Namespace"),
            property: row.text("Property").to_owned(),
            value: row.text("PropertyValue").to_owned(),
            mechanism: row.text("ClassificationMechanism").to_owned(),
            row,
        }
    }
}

/// What a [`FileManagementJob`] does with the files that it finds.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileManagementAction {
    /// Moves them to a folder.
    Expire {
        folder: String,
    },
    /// Runs a program for each.
    Command {
        program: String,
        arguments: String,
    },
    /// Encrypts them with rights management.
    Protect,
    Other(u32),
}

/// What is done with the files of folders that meet conditions, such as old ones: `MSFT_FSRMFileManagementJob`.
#[derive(Debug, Clone, PartialEq)]
pub struct FileManagementJob {
    pub name: String,
    pub description: String,
    pub is_disabled: bool,
    pub folders: Vec<String>,
    pub action: Option<FileManagementAction>,
    pub schedule: Option<ReportSchedule>,
    pub state: ReportState,
    pub last_run: Option<Timestamp>,
    /// The folder of its last report, on the server.
    pub last_folder: String,
    pub last_error: String,
    /// All the properties, also the conditions.
    pub row: Row,
}

impl FileManagementJob {
    fn read(row: Row) -> Self {
        let action = row.object("Action").map(|action| match action.number("Type") {
            1 => FileManagementAction::Expire {
                folder: action.text("ExpirationFolder").to_owned(),
            },
            2 => FileManagementAction::Command {
                program: action.text("Command").to_owned(),
                arguments: action.text("CommandParameters").to_owned(),
            },
            3 => FileManagementAction::Protect,
            other => FileManagementAction::Other(other),
        });
        Self {
            name: row.text("Name").to_owned(),
            description: row.text("Description").to_owned(),
            is_disabled: row.flag("Disabled"),
            folders: row.texts("Namespace"),
            action,
            schedule: ReportSchedule::read(&row),
            state: ReportState::read(&row),
            last_run: row.date("LastRun"),
            last_folder: row.text("LastReportPath").to_owned(),
            last_error: row.text("LastError").to_owned(),
            row,
        }
    }
}

/// What to set in a quota, new or not. The rest stays, or comes from the template.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuotaSettings {
    /// The name of a template to make the quota of. For one that is there, [`FileResources::reset_quota`] does it.
    pub template: Option<String>,
    pub description: Option<String>,
    /// In octets.
    pub limit: Option<u64>,
    pub is_soft: Option<bool>,
    pub is_disabled: Option<bool>,
    pub thresholds: Option<Vec<QuotaThreshold>>,
}

/// What to set in a template of quotas, new or not. The rest stays.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuotaTemplateSettings {
    pub description: Option<String>,
    /// In octets.
    pub limit: Option<u64>,
    pub is_soft: Option<bool>,
    pub thresholds: Option<Vec<QuotaThreshold>>,
}

/// What a change of a template does to what was made of it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Derived {
    /// It stays as it is.
    #[default]
    Keep,
    /// What still matches the template changes with it.
    UpdateMatching,
    /// All changes with it: what was set there otherwise is lost.
    UpdateAll,
}

impl Derived {
    fn properties(self) -> Properties {
        let property = match self {
            Self::Keep => return Vec::new(),
            Self::UpdateMatching => "UpdateDerivedMatching",
            Self::UpdateAll => "UpdateDerived",
        };
        vec![(property, CimValue::Boolean(true))]
    }
}

/// What to set in a file group, new or not. The rest stays.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileGroupSettings {
    pub description: Option<String>,
    /// Such as `*.jpg`.
    pub included: Option<Vec<String>>,
    pub excluded: Option<Vec<String>>,
}

impl FileGroupSettings {
    fn properties(&self) -> Properties {
        given([
            ("Description", self.description.as_deref().map(string)),
            ("IncludePattern", self.included.as_deref().map(strings)),
            ("ExcludePattern", self.excluded.as_deref().map(strings)),
        ])
    }
}

/// What to set in a file screen, new or not. The rest stays, or comes from the template.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileScreenSettings {
    /// The name of a template to make the screen of. For one that is there, [`FileResources::reset_file_screen`] does it.
    pub template: Option<String>,
    pub description: Option<String>,
    /// The names of the file groups that it refuses.
    pub groups: Option<Vec<String>>,
    /// Whether it refuses files, instead of only telling about them.
    pub is_active: Option<bool>,
    pub notifications: Option<Vec<Notification>>,
}

/// What to set in a template of file screens, new or not. The rest stays.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileScreenTemplateSettings {
    pub description: Option<String>,
    /// The names of the file groups that it refuses.
    pub groups: Option<Vec<String>>,
    /// Whether it refuses files, instead of only telling about them.
    pub is_active: Option<bool>,
    pub notifications: Option<Vec<Notification>>,
}

/// What to set in an exception of file screens, new or not. The rest stays.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileScreenExceptionSettings {
    pub description: Option<String>,
    /// The names of the file groups that it takes.
    pub groups: Option<Vec<String>>,
}

impl FileScreenExceptionSettings {
    fn properties(&self) -> Properties {
        given([
            ("Description", self.description.as_deref().map(string)),
            ("IncludeGroup", self.groups.as_deref().map(strings)),
        ])
    }
}

/// What to set in storage reports, new or not. The rest stays.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StorageReportSettings {
    pub folders: Option<Vec<String>>,
    pub kinds: Option<Vec<ReportKind>>,
    pub formats: Option<Vec<ReportFormat>>,
    /// Whether a person asks for it, instead of a schedule.
    pub is_interactive: Option<bool>,
    /// Whom it is sent to, separated by semicolons.
    pub mail_to: Option<String>,
    pub schedule: Option<ReportSchedule>,
    /// Properties of `MSFT_FSRMStorageReport` for one kind of report, such as `LargeFileMinimum`.
    pub others: Vec<(String, CimValue)>,
}

type Properties = Vec<(&'static str, CimValue)>;

/// The properties that have a value.
fn given<const N: usize>(properties: [(&'static str, Option<CimValue>); N]) -> Properties {
    let properties = properties.into_iter();
    properties.filter_map(|(name, value)| Some((name, value?))).collect()
}

fn string(text: &str) -> CimValue {
    CimValue::String(text.to_owned())
}

fn strings(texts: &[String]) -> CimValue {
    CimValue::Array(texts.iter().map(|text| string(text)).collect())
}

fn codes(codes: impl Iterator<Item = u32>) -> CimValue {
    CimValue::Array(codes.map(CimValue::Uint32).collect())
}

/// The quotas, file screens and storage reports of a file server, over any [`RowClient`].
#[derive(Debug)]
pub struct FileResources<C> {
    client: C,
}

impl<C: RowClient> FileResources<C> {
    /// Those of the server of `client`, which is on the namespace `root\Microsoft\Windows\FSRM`.
    pub fn new(client: C) -> Self {
        Self { client }
    }

    pub async fn quotas(&mut self) -> Result<Vec<Quota>, C::Error> {
        self.all(QUOTA, Quota::read).await
    }

    pub async fn quota_templates(&mut self) -> Result<Vec<QuotaTemplate>, C::Error> {
        self.all(QUOTA_TEMPLATE, QuotaTemplate::read).await
    }

    pub async fn auto_quotas(&mut self) -> Result<Vec<AutoQuota>, C::Error> {
        self.all(AUTO_QUOTA, AutoQuota::read).await
    }

    pub async fn file_groups(&mut self) -> Result<Vec<FileGroup>, C::Error> {
        self.all(FILE_GROUP, FileGroup::read).await
    }

    pub async fn file_screens(&mut self) -> Result<Vec<FileScreen>, C::Error> {
        self.all(FILE_SCREEN, FileScreen::read).await
    }

    pub async fn file_screen_templates(&mut self) -> Result<Vec<FileScreenTemplate>, C::Error> {
        self.all(FILE_SCREEN_TEMPLATE, FileScreenTemplate::read).await
    }

    pub async fn file_screen_exceptions(&mut self) -> Result<Vec<FileScreenException>, C::Error> {
        self.all(FILE_SCREEN_EXCEPTION, FileScreenException::read).await
    }

    pub async fn reports(&mut self) -> Result<Vec<StorageReport>, C::Error> {
        self.all(REPORT, StorageReport::read).await
    }

    pub async fn settings(&mut self) -> Result<FileResourceSettings, C::Error> {
        let settings = self.all(SETTINGS, FileResourceSettings::read).await?.into_iter().next();
        Ok(settings.ok_or_else(|| crate::access::protocol("the server gave no settings"))?)
    }

    pub async fn change_settings(
        &mut self,
        settings: &FileResourceSettings,
        change: &FileResourceSettingsChange,
    ) -> Result<(), C::Error> {
        self.change(&settings.row, &change.properties()).await
    }

    /// Sends a mail to `to` with the mail server and the sender of the settings, as a test of them.
    pub async fn send_test_mail(&mut self, to: &str) -> Result<(), C::Error> {
        let arguments = [("ToEmailAddress", string(to))];
        let output = self.client.call(SETTINGS, "SendTestEmail", &arguments).await?;
        Ok(output.check("SendTestEmail")?)
    }

    pub async fn classification_properties(&mut self) -> Result<Vec<ClassificationProperty>, C::Error> {
        self.all(CLASSIFICATION_PROPERTY, ClassificationProperty::read).await
    }

    pub async fn classification_rules(&mut self) -> Result<Vec<ClassificationRule>, C::Error> {
        self.all(CLASSIFICATION_RULE, ClassificationRule::read).await
    }

    pub async fn file_management_jobs(&mut self) -> Result<Vec<FileManagementJob>, C::Error> {
        self.all(FILE_MANAGEMENT_JOB, FileManagementJob::read).await
    }

    /// Limits a folder that has no quota yet.
    pub async fn create_quota(&mut self, path: &str, settings: &QuotaSettings) -> Result<Quota, C::Error> {
        let properties = self.quota_properties(settings).await?;
        self.create(QUOTA, ("Path", path), properties).await.map(Quota::read)
    }

    pub async fn change_quota(&mut self, quota: &Quota, settings: &QuotaSettings) -> Result<(), C::Error> {
        let properties = self.quota_properties(settings).await?;
        self.change(&quota.row, &properties).await
    }

    /// Gives a quota all the settings of a template.
    pub async fn reset_quota(&mut self, quota: &Quota, template: &str) -> Result<(), C::Error> {
        self.call(&quota.row, "Reset", &[("Template", string(template))]).await
    }

    /// Counts again how much is in the folder of a quota.
    pub async fn recount_quota(&mut self, quota: &Quota) -> Result<(), C::Error> {
        self.call(&quota.row, "Update", &[]).await
    }

    /// Deletes a quota: the folder has no limit any more.
    pub async fn delete_quota(&mut self, quota: &Quota) -> Result<(), C::Error> {
        self.delete(&quota.row).await
    }

    pub async fn create_quota_template(
        &mut self,
        name: &str,
        settings: &QuotaTemplateSettings,
    ) -> Result<QuotaTemplate, C::Error> {
        let properties = self.quota_template_properties(settings).await?;
        let created = self.create(QUOTA_TEMPLATE, ("Name", name), properties).await;
        created.map(QuotaTemplate::read)
    }

    pub async fn change_quota_template(
        &mut self,
        template: &QuotaTemplate,
        settings: &QuotaTemplateSettings,
        derived: Derived,
    ) -> Result<(), C::Error> {
        let mut properties = self.quota_template_properties(settings).await?;
        properties.extend(derived.properties());
        self.change(&template.row, &properties).await
    }

    /// Deletes a template. The quotas that were made of it stay.
    pub async fn delete_quota_template(&mut self, template: &QuotaTemplate) -> Result<(), C::Error> {
        self.delete(&template.row).await
    }

    /// Gives each folder in the folder at `path` a quota of a template, now and when it is made.
    pub async fn create_auto_quota(&mut self, path: &str, template: &str) -> Result<AutoQuota, C::Error> {
        let properties = vec![("Template", string(template))];
        let created = self.create(AUTO_QUOTA, ("Path", path), properties).await;
        created.map(AutoQuota::read)
    }

    /// Takes another template, or the same as it is now.
    pub async fn change_auto_quota(
        &mut self,
        quota: &AutoQuota,
        template: &str,
        derived: Derived,
    ) -> Result<(), C::Error> {
        let mut properties = vec![("Template", string(template))];
        properties.extend(derived.properties());
        self.change(&quota.row, &properties).await
    }

    /// Stops giving quotas to the folders that are made. Those that were given stay.
    pub async fn delete_auto_quota(&mut self, quota: &AutoQuota) -> Result<(), C::Error> {
        self.delete(&quota.row).await
    }

    pub async fn create_file_group(&mut self, name: &str, settings: &FileGroupSettings) -> Result<FileGroup, C::Error> {
        let created = self.create(FILE_GROUP, ("Name", name), settings.properties()).await;
        created.map(FileGroup::read)
    }

    pub async fn change_file_group(&mut self, group: &FileGroup, settings: &FileGroupSettings) -> Result<(), C::Error> {
        self.change(&group.row, &settings.properties()).await
    }

    pub async fn delete_file_group(&mut self, group: &FileGroup) -> Result<(), C::Error> {
        self.delete(&group.row).await
    }

    /// Screens the files of a folder that has no screen yet. Those that are there stay.
    pub async fn create_file_screen(
        &mut self,
        path: &str,
        settings: &FileScreenSettings,
    ) -> Result<FileScreen, C::Error> {
        let properties = self.file_screen_properties(settings).await?;
        let created = self.create(FILE_SCREEN, ("Path", path), properties).await;
        created.map(FileScreen::read)
    }

    pub async fn change_file_screen(
        &mut self,
        screen: &FileScreen,
        settings: &FileScreenSettings,
    ) -> Result<(), C::Error> {
        let properties = self.file_screen_properties(settings).await?;
        self.change(&screen.row, &properties).await
    }

    /// Gives a file screen all the settings of a template.
    pub async fn reset_file_screen(&mut self, screen: &FileScreen, template: &str) -> Result<(), C::Error> {
        self.call(&screen.row, "Reset", &[("Template", string(template))]).await
    }

    /// Deletes a file screen: the folder takes all files.
    pub async fn delete_file_screen(&mut self, screen: &FileScreen) -> Result<(), C::Error> {
        self.delete(&screen.row).await
    }

    pub async fn create_file_screen_template(
        &mut self,
        name: &str,
        settings: &FileScreenTemplateSettings,
    ) -> Result<FileScreenTemplate, C::Error> {
        let properties = self.file_screen_template_properties(settings).await?;
        let created = self.create(FILE_SCREEN_TEMPLATE, ("Name", name), properties).await;
        created.map(FileScreenTemplate::read)
    }

    pub async fn change_file_screen_template(
        &mut self,
        template: &FileScreenTemplate,
        settings: &FileScreenTemplateSettings,
        derived: Derived,
    ) -> Result<(), C::Error> {
        let mut properties = self.file_screen_template_properties(settings).await?;
        properties.extend(derived.properties());
        self.change(&template.row, &properties).await
    }

    /// Deletes a template. The file screens that were made of it stay.
    pub async fn delete_file_screen_template(&mut self, template: &FileScreenTemplate) -> Result<(), C::Error> {
        self.delete(&template.row).await
    }

    /// Lets a folder take files that the screen of a folder above refuses.
    pub async fn create_file_screen_exception(
        &mut self,
        path: &str,
        settings: &FileScreenExceptionSettings,
    ) -> Result<FileScreenException, C::Error> {
        let created = self
            .create(FILE_SCREEN_EXCEPTION, ("Path", path), settings.properties())
            .await;
        created.map(FileScreenException::read)
    }

    pub async fn change_file_screen_exception(
        &mut self,
        exception: &FileScreenException,
        settings: &FileScreenExceptionSettings,
    ) -> Result<(), C::Error> {
        self.change(&exception.row, &settings.properties()).await
    }

    pub async fn delete_file_screen_exception(&mut self, exception: &FileScreenException) -> Result<(), C::Error> {
        self.delete(&exception.row).await
    }

    pub async fn create_report(
        &mut self,
        name: &str,
        settings: &StorageReportSettings,
    ) -> Result<StorageReport, C::Error> {
        let mut properties = self.report_properties(settings).await?;
        properties.push(("Name", string(name)));
        let path = self.client.create(REPORT, &properties).await?;
        Ok(StorageReport::read(self.client.row(&path).await?))
    }

    pub async fn change_report(
        &mut self,
        report: &StorageReport,
        settings: &StorageReportSettings,
    ) -> Result<(), C::Error> {
        let properties = self.report_properties(settings).await?;
        self.change(&report.row, &properties).await
    }

    /// Makes the reports now. [`StorageReport::state`] says when it is done, in a new list.
    pub async fn run_report(&mut self, report: &StorageReport) -> Result<(), C::Error> {
        self.call(&report.row, "Start", &[("Queue", CimValue::Boolean(false))])
            .await
    }

    /// Stops what [`FileResources::run_report`] or the schedule started.
    pub async fn stop_report(&mut self, report: &StorageReport) -> Result<(), C::Error> {
        self.call(&report.row, "Stop", &[]).await
    }

    /// Deletes a report and its schedule. The files that it made stay.
    pub async fn delete_report(&mut self, report: &StorageReport) -> Result<(), C::Error> {
        self.delete(&report.row).await
    }

    async fn quota_properties(&mut self, settings: &QuotaSettings) -> Result<Properties, C::Error> {
        let thresholds = self.thresholds(settings.thresholds.as_deref()).await?;
        Ok(given([
            ("Template", settings.template.as_deref().map(string)),
            ("Description", settings.description.as_deref().map(string)),
            ("Size", settings.limit.map(CimValue::Uint64)),
            ("SoftLimit", settings.is_soft.map(CimValue::Boolean)),
            ("Disabled", settings.is_disabled.map(CimValue::Boolean)),
            ("Threshold", thresholds),
        ]))
    }

    async fn quota_template_properties(&mut self, settings: &QuotaTemplateSettings) -> Result<Properties, C::Error> {
        let thresholds = self.thresholds(settings.thresholds.as_deref()).await?;
        Ok(given([
            ("Description", settings.description.as_deref().map(string)),
            ("Size", settings.limit.map(CimValue::Uint64)),
            ("SoftLimit", settings.is_soft.map(CimValue::Boolean)),
            ("Threshold", thresholds),
        ]))
    }

    async fn file_screen_properties(&mut self, settings: &FileScreenSettings) -> Result<Properties, C::Error> {
        let notifications = self.actions(settings.notifications.as_deref()).await?;
        Ok(given([
            ("Template", settings.template.as_deref().map(string)),
            ("Description", settings.description.as_deref().map(string)),
            ("IncludeGroup", settings.groups.as_deref().map(strings)),
            ("Active", settings.is_active.map(CimValue::Boolean)),
            ("Notification", notifications),
        ]))
    }

    async fn file_screen_template_properties(
        &mut self,
        settings: &FileScreenTemplateSettings,
    ) -> Result<Properties, C::Error> {
        let notifications = self.actions(settings.notifications.as_deref()).await?;
        Ok(given([
            ("Description", settings.description.as_deref().map(string)),
            ("IncludeGroup", settings.groups.as_deref().map(strings)),
            ("Active", settings.is_active.map(CimValue::Boolean)),
            ("Notification", notifications),
        ]))
    }

    async fn report_properties<'a>(
        &mut self,
        settings: &'a StorageReportSettings,
    ) -> Result<Vec<(&'a str, CimValue)>, C::Error> {
        let schedule = match &settings.schedule {
            Some(schedule) => {
                let days = schedule.days_of_month.iter().map(|day| CimValue::Sint32(*day));
                let time = schedule.time.and_then(|time| CimDateTime::Timestamp(time).to_dmtf());
                let is_set = |days: &[u32]| !days.is_empty();
                let properties = given([
                    ("Time", time.map(CimValue::DateTime)),
                    ("RunDuration", schedule.time_limit.map(CimValue::Uint32)),
                    (
                        "Weekly",
                        is_set(&schedule.days_of_week).then(|| codes(schedule.days_of_week.iter().copied())),
                    ),
                    (
                        "Monthly",
                        (!schedule.days_of_month.is_empty()).then(|| CimValue::Array(days.collect())),
                    ),
                ]);
                Some(self.client.new_object("MSFT_FSRMScheduledTask", &properties).await?)
            }
            None => None,
        };
        let kinds = settings.kinds.as_ref();
        let formats = settings.formats.as_ref();
        let mut properties: Vec<(&str, CimValue)> = given([
            ("Namespace", settings.folders.as_deref().map(strings)),
            ("ReportType", kinds.map(|kinds| codes(kinds.iter().map(|k| k.code())))),
            (
                "ReportFormat",
                formats.map(|formats| codes(formats.iter().map(|f| f.code()))),
            ),
            ("Interactive", settings.is_interactive.map(CimValue::Boolean)),
            ("MailTo", settings.mail_to.as_deref().map(string)),
            ("Schedule", schedule),
        ]);
        let others = settings.others.iter();
        properties.extend(others.map(|(name, value)| (name.as_str(), value.clone())));
        Ok(properties)
    }

    async fn thresholds(&mut self, thresholds: Option<&[QuotaThreshold]>) -> Result<Option<CimValue>, C::Error> {
        let Some(thresholds) = thresholds else {
            return Ok(None);
        };
        let mut objects = Vec::new();
        for threshold in thresholds {
            let mut properties = vec![("Percentage", CimValue::Uint32(threshold.percentage))];
            if !threshold.notifications.is_empty() {
                let actions = self.actions(Some(&threshold.notifications)).await?;
                properties.extend(actions.map(|actions| ("Action", actions)));
            }
            objects.push(self.client.new_object("MSFT_FSRMQuotaThreshold", &properties).await?);
        }
        Ok(Some(CimValue::Array(objects)))
    }

    async fn actions(&mut self, notifications: Option<&[Notification]>) -> Result<Option<CimValue>, C::Error> {
        let Some(notifications) = notifications else {
            return Ok(None);
        };
        let mut objects = Vec::new();
        for notification in notifications {
            if let NotificationAction::Other(_) = notification.action {
                return crate::access::fail(crate::access::protocol("the type of a notification cannot be set"));
            }
            let properties = notification.properties();
            objects.push(self.client.new_object("MSFT_FSRMAction", &properties).await?);
        }
        Ok(Some(CimValue::Array(objects)))
    }

    async fn create(
        &mut self,
        class: &str,
        (key, name): (&'static str, &str),
        mut properties: Properties,
    ) -> Result<Row, C::Error> {
        properties.push((key, string(name)));
        let path = self.client.create(class, &properties).await?;
        self.client.row(&path).await
    }

    async fn change(&mut self, row: &Row, properties: &[(&str, CimValue)]) -> Result<(), C::Error> {
        if properties.is_empty() {
            return Ok(());
        }
        self.client.update(path_of(row)?, properties).await
    }

    async fn call(&mut self, row: &Row, method: &str, arguments: &[(&str, CimValue)]) -> Result<(), C::Error> {
        let output = self.client.call(path_of(row)?, method, arguments).await?;
        Ok(output.check(method)?)
    }

    async fn delete(&mut self, row: &Row) -> Result<(), C::Error> {
        self.client.delete(path_of(row)?).await
    }

    async fn all<T>(&mut self, class: &str, read: fn(Row) -> T) -> Result<Vec<T>, C::Error> {
        let rows = self.client.rows(&format!("SELECT * FROM {class}")).await?;
        Ok(rows.into_iter().map(read).collect())
    }
}

const QUOTA: &str = "MSFT_FSRMQuota";
const QUOTA_TEMPLATE: &str = "MSFT_FSRMQuotaTemplate";
const AUTO_QUOTA: &str = "MSFT_FSRMAutoQuota";
const FILE_GROUP: &str = "MSFT_FSRMFileGroup";
const FILE_SCREEN: &str = "MSFT_FSRMFileScreen";
const FILE_SCREEN_TEMPLATE: &str = "MSFT_FSRMFileScreenTemplate";
const FILE_SCREEN_EXCEPTION: &str = "MSFT_FSRMFileScreenException";
const REPORT: &str = "MSFT_FSRMStorageReport";
const SETTINGS: &str = "MSFT_FSRMSettings";
const CLASSIFICATION_PROPERTY: &str = "MSFT_FSRMClassificationPropertyDefinition";
const CLASSIFICATION_RULE: &str = "MSFT_FSRMClassificationRule";
const FILE_MANAGEMENT_JOB: &str = "MSFT_FSRMFileManagementJob";

fn path_of(row: &Row) -> Result<&str, RowError> {
    row.path()
        .ok_or_else(|| crate::access::protocol("the object has no path"))
}

fn notifications(row: &Row, name: &str) -> Vec<Notification> {
    row.objects(name).iter().map(Notification::read).collect()
}

fn items<'a>(row: &'a Row, name: &str) -> &'a [CimValue] {
    match row.get(name) {
        Some(CimValue::Array(items)) => items,
        _ => &[],
    }
}

fn reports(row: &Row, name: &str) -> Vec<ReportKind> {
    let kinds = items(row, name).iter();
    kinds.filter_map(|kind| ReportKind::of(kind.as_u64()?)).collect()
}

fn numbers<T: TryFrom<i64>>(row: &Row, name: &str) -> Vec<T> {
    let numbers = items(row, name).iter();
    numbers.filter_map(|n| T::try_from(n.as_i64()?).ok()).collect()
}
