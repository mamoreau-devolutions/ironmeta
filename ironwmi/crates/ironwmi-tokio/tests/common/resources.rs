//! The resources of a file server, against ironwmi-server, over DCOM and WinRM.

use ironwmi_server::Repository;
use ironwmi_server::wsman::{Instance, Value};
use ironwmi_tokio::{EventLevel, NotificationAction, ReportFormat, ReportKind, ReportState};

use super::classes::*;
use super::transports::*;

const FSRM: &str = "root\\Microsoft\\Windows\\FSRM";
const TIME: &str = "20261224120000.000000+000";

const CLASSES: [(&str, &[&str]); 11] = [
    (
        "MSFT_FSRMAction",
        &[
            "Type:uint32",
            "MailTo:string",
            "MailCC:string",
            "MailBCC:string",
            "Subject:string",
            "Body:string",
            "EventType:uint32",
            "Command:string",
            "WorkingDirectory:string",
            "CommandParameters:string",
            "SecurityLevel:uint32",
            "KillTimeOut:sint32",
            "ShouldLogError:boolean",
            "ReportTypes:uint32[]",
            "RunLimitInterval:sint32",
        ],
    ),
    (
        "MSFT_FSRMQuotaThreshold",
        &["Percentage:uint32", "Action:string<MSFT_FSRMAction>[]"],
    ),
    (
        "MSFT_FSRMScheduledTask",
        &[
            "Time:datetime",
            "RunDuration:sint32",
            "Weekly:uint32[]",
            "Monthly:sint32[]",
        ],
    ),
    (
        "MSFT_FSRMQuota",
        &[
            "*Path:string",
            "Description:string",
            "Size:uint64",
            "SoftLimit:boolean",
            "Disabled:boolean",
            "Template:string",
            "MatchesTemplate:boolean",
            "Usage:uint64",
            "PeakUsage:uint64",
            "Threshold:string<MSFT_FSRMQuotaThreshold>[]",
        ],
    ),
    (
        "MSFT_FSRMQuotaTemplate",
        &[
            "*Name:string",
            "Description:string",
            "Size:uint64",
            "SoftLimit:boolean",
            "UpdateDerived:boolean",
            "UpdateDerivedMatching:boolean",
            "Threshold:string<MSFT_FSRMQuotaThreshold>[]",
        ],
    ),
    (
        "MSFT_FSRMAutoQuota",
        &[
            "*Path:string",
            "Size:uint64",
            "SoftLimit:boolean",
            "Disabled:boolean",
            "Template:string",
            "UpdateDerived:boolean",
            "UpdateDerivedMatching:boolean",
            "Threshold:string<MSFT_FSRMQuotaThreshold>[]",
        ],
    ),
    (
        "MSFT_FSRMFileGroup",
        &[
            "*Name:string",
            "Description:string",
            "IncludePattern:string[]",
            "ExcludePattern:string[]",
        ],
    ),
    (
        "MSFT_FSRMFileScreen",
        &[
            "*Path:string",
            "Description:string",
            "IncludeGroup:string[]",
            "Active:boolean",
            "Notification:string<MSFT_FSRMAction>[]",
            "Template:string",
            "MatchesTemplate:boolean",
        ],
    ),
    (
        "MSFT_FSRMFileScreenTemplate",
        &[
            "*Name:string",
            "Description:string",
            "IncludeGroup:string[]",
            "Active:boolean",
            "Notification:string<MSFT_FSRMAction>[]",
            "UpdateDerived:boolean",
            "UpdateDerivedMatching:boolean",
        ],
    ),
    (
        "MSFT_FSRMFileScreenException",
        &["*Path:string", "Description:string", "IncludeGroup:string[]"],
    ),
    (
        "MSFT_FSRMStorageReport",
        &[
            "*Name:string",
            "Namespace:string[]",
            "Interactive:boolean",
            "ReportType:uint32[]",
            "ReportFormat:uint32[]",
            "MailTo:string",
            "Schedule:string<MSFT_FSRMScheduledTask>",
            "Status:uint32",
            "LastRun:datetime",
            "LastReportPath:string",
            "LastError:string",
        ],
    ),
];

fn list(items: &[&str]) -> Value {
    Value::Array(items.iter().map(|item| text(item)).collect())
}

fn objects(items: Vec<Instance>) -> Value {
    Value::Array(items.into_iter().map(Value::Instance).collect())
}

fn mail() -> Instance {
    let properties = [
        ("Type", "2"),
        ("MailTo", "[Admin Email]"),
        ("Subject", "Full"),
        ("Body", "[Quota Path] is full"),
        ("RunLimitInterval", "-1"),
    ];
    object("MSFT_FSRMAction", &properties)
}

fn thresholds() -> Value {
    let event = [
        ("Type", "1"),
        ("EventType", "3"),
        ("Body", "Full"),
        ("RunLimitInterval", "60"),
    ];
    let actions = vec![object("MSFT_FSRMAction", &event), mail()];
    let threshold = |percentage: &str| object("MSFT_FSRMQuotaThreshold", &[("Percentage", percentage)]);
    objects(vec![threshold("85"), threshold("100").with("Action", objects(actions))])
}

fn server() -> Repository {
    let mut repository = repository();
    for (class, properties) in CLASSES {
        add_class(&mut repository, FSRM, class, properties, &[]);
    }
    let schedule =
        object("MSFT_FSRMScheduledTask", &[("Time", TIME), ("RunDuration", "2")]).with("Weekly", list(&["0", "3"]));
    for object in [
        object(
            "MSFT_FSRMQuota",
            &[
                ("Path", "D:\\Home\\eve"),
                ("Size", "10737418240"),
                ("SoftLimit", "false"),
                ("Template", "Home"),
                ("MatchesTemplate", "true"),
                ("Usage", "1024"),
                ("PeakUsage", "2048"),
            ],
        )
        .with("Threshold", thresholds()),
        object(
            "MSFT_FSRMQuotaTemplate",
            &[("Name", "Home"), ("Size", "10737418240"), ("SoftLimit", "true")],
        ),
        object(
            "MSFT_FSRMAutoQuota",
            &[("Path", "D:\\Home"), ("Template", "Home"), ("Disabled", "true")],
        ),
        object("MSFT_FSRMFileGroup", &[("Name", "Images")])
            .with("IncludePattern", list(&["*.jpg", "*.png"]))
            .with("ExcludePattern", list(&["logo*"])),
        object("MSFT_FSRMFileScreen", &[("Path", "D:\\Home"), ("Active", "true")])
            .with("IncludeGroup", list(&["Images"]))
            .with("Notification", objects(vec![mail()])),
        object(
            "MSFT_FSRMFileScreenTemplate",
            &[("Name", "No images"), ("Active", "false")],
        )
        .with("IncludeGroup", list(&["Images"])),
        object("MSFT_FSRMFileScreenException", &[("Path", "D:\\Home\\eve")]).with("IncludeGroup", list(&["Images"])),
        object(
            "MSFT_FSRMStorageReport",
            &[
                ("Name", "Weekly"),
                ("Status", "2"),
                ("LastRun", TIME),
                ("LastReportPath", "C:\\StorageReports\\Scheduled"),
            ],
        )
        .with("Namespace", list(&["D:\\Home"]))
        .with("ReportType", list(&["1", "8", "99"]))
        .with("ReportFormat", list(&["1", "4"]))
        .with("Schedule", Value::Instance(schedule)),
    ] {
        repository.add(FSRM, object);
    }
    repository
}

#[tokio::test(flavor = "multi_thread")]
async fn list_of_everything() {
    for transport in TRANSPORTS {
        let (_server, mut client) = Server::start(transport, server()).await;
        let mut resources = client.file_resources();
        let quota = resources.quotas().await.expect("quotas").remove(0);
        assert_eq!((quota.path.as_str(), quota.limit), ("D:\\Home\\eve", 10 << 30));
        assert_eq!((quota.usage, quota.peak_usage), (1024, 2048));
        assert!(quota.matches_template && !quota.is_soft && !quota.is_disabled);
        let [first, last] = quota.thresholds.as_slice() else {
            panic!("{:?}", quota.thresholds);
        };
        assert_eq!((first.percentage, first.notifications.len()), (85, 0));
        assert_eq!((last.percentage, last.notifications.len()), (100, 2));
        let event = &last.notifications[0];
        assert_eq!(event.interval, Some(60));
        let expected = NotificationAction::Event {
            level: EventLevel::Error,
            text: "Full".to_owned(),
        };
        assert_eq!(event.action, expected);
        let mail = &last.notifications[1];
        assert_eq!(mail.interval, None);
        assert!(matches!(&mail.action, NotificationAction::Mail { to, .. } if to == "[Admin Email]"));

        let template = resources.quota_templates().await.expect("templates").remove(0);
        assert_eq!((template.name.as_str(), template.is_soft), ("Home", true));
        let auto = resources.auto_quotas().await.expect("auto quotas").remove(0);
        assert_eq!((auto.path.as_str(), auto.is_disabled), ("D:\\Home", true));
        let group = resources.file_groups().await.expect("groups").remove(0);
        assert_eq!((group.included.len(), group.excluded), (2, vec!["logo*".to_owned()]));

        let screen = resources.file_screens().await.expect("screens").remove(0);
        assert!(screen.is_active && screen.template.is_empty());
        assert_eq!(
            (screen.groups, screen.notifications.len()),
            (vec!["Images".to_owned()], 1)
        );
        let template = resources.file_screen_templates().await.expect("templates").remove(0);
        assert_eq!((template.name.as_str(), template.is_active), ("No images", false));
        let exception = resources.file_screen_exceptions().await.expect("exceptions").remove(0);
        assert_eq!((exception.path.as_str(), exception.groups.len()), ("D:\\Home\\eve", 1));

        let report = resources.reports().await.expect("reports").remove(0);
        // Without one that it does not know.
        assert_eq!(report.kinds, [ReportKind::LargeFiles, ReportKind::DuplicateFiles]);
        assert_eq!(report.formats, [ReportFormat::DynamicHtml, ReportFormat::Csv]);
        assert_eq!((report.state, report.folders.len()), (ReportState::Queued, 1));
        let schedule = report.schedule.expect("schedule");
        assert_eq!((schedule.days_of_week, schedule.time_limit), (vec![0, 3], Some(2)));
        assert_eq!(schedule.time, report.last_run);
        assert!(schedule.time.is_some());
    }
}
