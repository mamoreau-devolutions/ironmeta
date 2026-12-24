//! File server resources: quotas, file screens and storage reports.

use ironwmi_wmio::{CimValue, Timestamp};

use crate::access::RowClient;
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
        /// How many minutes it may run. None for no limit.
        time_limit: Option<u32>,
        /// Whether its errors are written to the log.
        logs_errors: bool,
    },
    /// Makes storage reports, and sends them to addresses, if any.
    Report { kinds: Vec<ReportKind>, to: String },
    /// One of another type.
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

    fn read(row: &Row) -> Self {
        let text = |name: &str| row.text(name).to_owned();
        let action = match row.number("Type") {
            1 => NotificationAction::Event {
                level: match row.number("EventType") {
                    3 => EventLevel::Error,
                    2 => EventLevel::Warning,
                    _ => EventLevel::Information,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReportState {
    Idle,
    Queued,
    Running,
    Other(u32),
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
    /// How many hours it may take. None for no limit.
    pub time_limit: Option<u32>,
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
        let schedule = row.object("Schedule").map(|schedule| ReportSchedule {
            time: schedule.date("Time"),
            days_of_week: numbers(schedule, "Weekly"),
            days_of_month: numbers(schedule, "Monthly"),
            time_limit: Some(schedule.number("RunDuration")).filter(|hours| *hours > 0),
        });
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
            state: match row.number("Status") {
                1 => ReportState::Idle,
                2 => ReportState::Queued,
                3 => ReportState::Running,
                other => ReportState::Other(other),
            },
            last_run: row.date("LastRun"),
            last_folder: row.text("LastReportPath").to_owned(),
            last_error: row.text("LastError").to_owned(),
            row,
        }
    }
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
