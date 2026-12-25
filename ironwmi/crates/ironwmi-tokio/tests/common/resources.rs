//! The resources of a file server, against ironwmi-server, over DCOM and WinRM.

use std::sync::Arc;

use ironwmi_server::Repository;
use ironwmi_server::wsman::{Instance, Value};
use ironwmi_tokio::wmio::CimValue;
use ironwmi_tokio::{
    ClassificationPropertyKind, CommandAccount, Derived, EventLevel, FileGroupSettings, FileManagementAction,
    FileResourceSettingsChange, FileScreenExceptionSettings, FileScreenSettings, FileScreenTemplateSettings,
    Notification, NotificationAction, QuotaSettings, QuotaTemplateSettings, QuotaThreshold, ReportFormat, ReportKind,
    ReportSchedule, ReportState, StorageReportSettings,
};

use super::classes::*;
use super::transports::*;

const FSRM: &str = "root\\Microsoft\\Windows\\FSRM";
const TIME: &str = "20261224120000.000000+000";

const CLASSES: [(&str, &[&str]); 16] = [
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
            "LargeFileMinimum:uint64",
            "MailTo:string",
            "Schedule:string<MSFT_FSRMScheduledTask>",
            "Status:uint32",
            "LastRun:datetime",
            "LastReportPath:string",
            "LastError:string",
        ],
    ),
    (
        "MSFT_FSRMSettings",
        &[
            "*Server:string",
            "SmtpServer:string",
            "FromEmailAddress:string",
            "AdminEmailAddress:string",
            "EmailNotificationLimit:sint32",
            "EventNotificationLimit:sint32",
            "CommandNotificationLimit:sint32",
            "ReportNotificationLimit:sint32",
            "ReportLimitMaxFile:sint32",
            "ReportLocationIncident:string",
            "ReportLocationScheduled:string",
            "ReportLocationOnDemand:string",
            "ReportFileScreenAuditEnable:boolean",
        ],
    ),
    (
        "MSFT_FSRMClassificationPropertyDefinition",
        &[
            "*Name:string",
            "DisplayName:string",
            "Description:string",
            "Type:uint32",
        ],
    ),
    (
        "MSFT_FSRMClassificationRule",
        &[
            "*Name:string",
            "Description:string",
            "Disabled:boolean",
            "Property:string",
            "PropertyValue:string",
            "Namespace:string[]",
            "ClassificationMechanism:string",
        ],
    ),
    (
        "MSFT_FSRMFMJAction",
        &[
            "Type:uint32",
            "ExpirationFolder:string",
            "Command:string",
            "CommandParameters:string",
        ],
    ),
    (
        "MSFT_FSRMFileManagementJob",
        &[
            "*Name:string",
            "Description:string",
            "Namespace:string[]",
            "Disabled:boolean",
            "Action:string<MSFT_FSRMFMJAction>",
            "Schedule:string<MSFT_FSRMScheduledTask>",
            "LastError:string",
            "Status:uint32",
            "LastRun:datetime",
            "LastReportPath:string",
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
    // Without a level.
    let plain = vec![object("MSFT_FSRMAction", &[("Type", "1")])];
    objects(vec![
        threshold("85").with("Action", objects(plain)),
        threshold("100").with("Action", objects(actions)),
    ])
}

fn server(calls: &Calls) -> Repository {
    let mut repository = repository();
    for (class, properties) in CLASSES {
        let methods: &[(&str, &[&str])] = match class {
            "MSFT_FSRMQuota" => &[("Reset", &["Template:string"]), ("Update", &[])],
            "MSFT_FSRMFileScreen" => &[("Reset", &["Template:string"])],
            "MSFT_FSRMStorageReport" => &[("Start", &["Queue:boolean", "RunDuration:sint32"]), ("Stop", &[])],
            "MSFT_FSRMSettings" => &[("SendTestEmail", &["ToEmailAddress:string"])],
            _ => &[],
        };
        let is_static = class == "MSFT_FSRMSettings";
        let declared: Vec<_> = methods
            .iter()
            .map(|(name, inputs)| method(name, is_static, inputs, &[]))
            .collect();
        add_class(&mut repository, FSRM, class, properties, &declared);
        for (method, _) in methods {
            let calls = Arc::clone(calls);
            repository.on_method(
                FSRM,
                class,
                method,
                Box::new(move |target, input| {
                    let name = target.map(|t| t.text("Path").or_else(|| t.text("Name")).expect("a key"));
                    record(&calls, name.unwrap_or(class), method, input);
                    Ok(vec![("ReturnValue".to_owned(), text("0"))])
                }),
            );
        }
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
        .with("Schedule", Value::Instance(schedule.clone())),
        object(
            "MSFT_FSRMSettings",
            &[
                ("Server", "SRV"),
                ("SmtpServer", "mail.contoso.com"),
                ("FromEmailAddress", "srv@contoso.com"),
                ("AdminEmailAddress", "eve@contoso.com;bob@contoso.com"),
                ("EmailNotificationLimit", "60"),
                ("EventNotificationLimit", "30"),
                ("CommandNotificationLimit", "20"),
                ("ReportNotificationLimit", "10"),
                ("ReportLimitMaxFile", "1000"),
                ("ReportLocationIncident", "C:\\StorageReports\\Incident"),
                ("ReportLocationScheduled", "C:\\StorageReports\\Scheduled"),
                ("ReportLocationOnDemand", "C:\\StorageReports\\Interactive"),
                ("ReportFileScreenAuditEnable", "false"),
            ],
        ),
        object(
            "MSFT_FSRMClassificationPropertyDefinition",
            &[("Name", "Secrecy"), ("DisplayName", "How secret"), ("Type", "1")],
        ),
        object(
            "MSFT_FSRMClassificationRule",
            &[
                ("Name", "Wages"),
                ("Disabled", "true"),
                ("Property", "Secrecy"),
                ("PropertyValue", "High"),
                ("ClassificationMechanism", "Content Classifier"),
            ],
        )
        .with("Namespace", list(&["D:\\Home"])),
        object("MSFT_FSRMFileManagementJob", &[("Name", "Old files"), ("Status", "1")])
            .with("Namespace", list(&["D:\\Home"]))
            .with(
                "Action",
                Value::Instance(object(
                    "MSFT_FSRMFMJAction",
                    &[("Type", "1"), ("ExpirationFolder", "E:\\Old")],
                )),
            )
            .with("Schedule", Value::Instance(schedule)),
    ] {
        repository.add(FSRM, object);
    }
    repository
}

#[tokio::test(flavor = "multi_thread")]
async fn list_of_everything() {
    for transport in TRANSPORTS {
        let (_server, mut client) = Server::start(transport, server(&Calls::default())).await;
        let mut resources = client.file_resources();
        let quota = resources.quotas().await.expect("quotas").remove(0);
        assert_eq!((quota.path.as_str(), quota.limit), ("D:\\Home\\eve", 10 << 30));
        assert_eq!((quota.usage, quota.peak_usage), (1024, 2048));
        assert!(quota.matches_template && !quota.is_soft && !quota.is_disabled);
        let [first, last] = quota.thresholds.as_slice() else {
            panic!("{:?}", quota.thresholds);
        };
        let expected = NotificationAction::Event {
            level: EventLevel::Warning,
            text: String::new(),
        };
        assert_eq!((first.percentage, &first.notifications[0].action), (85, &expected));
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

/// All kinds of notifications.
fn notifications() -> Vec<Notification> {
    let mut command = Notification::new(NotificationAction::Command {
        program: "C:\\Tools\\tell.exe".to_owned(),
        arguments: "[Quota Path]".to_owned(),
        directory: "C:\\Tools".to_owned(),
        account: CommandAccount::LocalService,
        time_limit: Some(5),
        logs_errors: true,
    });
    command.interval = Some(30);
    vec![
        Notification::new(NotificationAction::Event {
            level: EventLevel::Warning,
            text: "Full".to_owned(),
        }),
        Notification::new(NotificationAction::Mail {
            to: "[Admin Email]".to_owned(),
            copy: String::new(),
            blind_copy: String::new(),
            subject: "Full".to_owned(),
            body: "[Quota Path]".to_owned(),
        }),
        command,
        Notification::new(NotificationAction::Report {
            kinds: vec![ReportKind::DuplicateFiles, ReportKind::QuotaUsage],
            to: "eve@contoso.com".to_owned(),
        }),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn quota_changes() {
    for transport in TRANSPORTS {
        let calls = Calls::default();
        let (_server, mut client) = Server::start(transport, server(&calls)).await;
        let mut resources = client.file_resources();
        let thresholds = vec![
            QuotaThreshold {
                percentage: 80,
                notifications: Vec::new(),
            },
            QuotaThreshold {
                percentage: 100,
                notifications: notifications(),
            },
        ];
        let settings = QuotaSettings {
            description: Some("Bob".to_owned()),
            limit: Some(5 << 30),
            is_soft: Some(true),
            thresholds: Some(thresholds.clone()),
            ..QuotaSettings::default()
        };
        let path = "D:\\Home\\bob";
        let quota = resources.create_quota(path, &settings).await.expect("create");
        assert_eq!((quota.path.as_str(), quota.limit, quota.is_soft), (path, 5 << 30, true));
        assert_eq!(quota.thresholds, thresholds);
        assert!(resources.create_quota(path, &settings).await.is_err(), "a second one");
        let changes = QuotaSettings {
            limit: Some(6 << 30),
            is_disabled: Some(true),
            ..QuotaSettings::default()
        };
        resources.change_quota(&quota, &changes).await.expect("change");
        let nothing = QuotaSettings::default();
        resources.change_quota(&quota, &nothing).await.expect("nothing");
        let unknown = QuotaSettings {
            thresholds: Some(vec![QuotaThreshold {
                percentage: 90,
                notifications: vec![Notification::new(NotificationAction::Other(9))],
            }]),
            ..QuotaSettings::default()
        };
        resources
            .change_quota(&quota, &unknown)
            .await
            .expect_err("an unknown type");
        let quotas = resources.quotas().await.expect("quotas");
        let changed = quotas.iter().find(|quota| quota.path == path).expect("the quota");
        assert_eq!((changed.limit, changed.is_disabled), (6 << 30, true));
        assert_eq!(
            (changed.description.as_str(), &changed.thresholds),
            ("Bob", &thresholds)
        );
        resources.reset_quota(&quota, "Home").await.expect("reset");
        resources.recount_quota(&quota).await.expect("recount");
        resources.delete_quota(&quota).await.expect("delete");
        assert_eq!(resources.quotas().await.expect("quotas").len(), 1);

        let settings = QuotaTemplateSettings {
            limit: Some(1 << 20),
            thresholds: Some(thresholds.clone()),
            ..QuotaTemplateSettings::default()
        };
        let template = resources
            .create_quota_template("Small", &settings)
            .await
            .expect("create");
        assert_eq!((template.limit, &template.thresholds), (1 << 20, &thresholds));
        let changes = QuotaTemplateSettings {
            is_soft: Some(true),
            ..QuotaTemplateSettings::default()
        };
        let changed = resources.change_quota_template(&template, &changes, Derived::UpdateMatching);
        changed.await.expect("change");
        let templates = resources.quota_templates().await.expect("templates");
        let changed = templates.iter().find(|t| t.name == "Small").expect("the template");
        assert!(changed.is_soft && changed.row.get("UpdateDerivedMatching") == Some(&CimValue::Boolean(true)));
        resources.delete_quota_template(&template).await.expect("delete");
        assert_eq!(resources.quota_templates().await.expect("templates").len(), 1);

        let auto = resources.create_auto_quota("E:\\", "Home").await.expect("create");
        assert_eq!(auto.template, "Home");
        let changed = resources.change_auto_quota(&auto, "Small", Derived::UpdateAll);
        changed.await.expect("change");
        let autos = resources.auto_quotas().await.expect("auto quotas");
        assert!(autos.iter().any(|auto| auto.path == "E:\\" && auto.template == "Small"));
        resources.delete_auto_quota(&auto).await.expect("delete");
        assert_eq!(resources.auto_quotas().await.expect("auto quotas").len(), 1);
        let calls = calls.lock().expect("lock");
        assert_eq!(*calls, ["D:\\Home\\bob Reset Template=Home", "D:\\Home\\bob Update"]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn file_screen_changes() {
    let list = |items: &[&str]| Some(items.iter().map(|&item| item.to_owned()).collect::<Vec<_>>());
    for transport in TRANSPORTS {
        let calls = Calls::default();
        let (_server, mut client) = Server::start(transport, server(&calls)).await;
        let mut resources = client.file_resources();
        let settings = FileGroupSettings {
            included: list(&["*.mp3", "*.ogg"]),
            ..FileGroupSettings::default()
        };
        let group = resources.create_file_group("Sounds", &settings).await.expect("create");
        assert_eq!(group.included, ["*.mp3", "*.ogg"]);
        let changes = FileGroupSettings {
            excluded: list(&["alarm*"]),
            ..FileGroupSettings::default()
        };
        resources.change_file_group(&group, &changes).await.expect("change");
        let groups = resources.file_groups().await.expect("groups");
        let changed = groups.iter().find(|group| group.name == "Sounds").expect("the group");
        assert_eq!((changed.included.len(), changed.excluded.len()), (2, 1));
        let none = FileGroupSettings {
            excluded: Some(Vec::new()),
            ..FileGroupSettings::default()
        };
        resources
            .change_file_group(changed, &none)
            .await
            .expect("no exceptions");
        let groups = resources.file_groups().await.expect("groups");
        let changed = groups
            .iter()
            .find(|group| group.name == changed.name)
            .expect("the group");
        assert_eq!((changed.included.len(), changed.excluded.len()), (2, 0));

        let settings = FileScreenSettings {
            template: Some("No images".to_owned()),
            groups: list(&["Images", "Sounds"]),
            is_active: Some(true),
            notifications: Some(notifications()),
            ..FileScreenSettings::default()
        };
        let screen = resources.create_file_screen("E:\\", &settings).await.expect("create");
        assert_eq!((screen.template.as_str(), screen.groups.len()), ("No images", 2));
        assert_eq!(screen.notifications, notifications());
        let changes = FileScreenSettings {
            is_active: Some(false),
            ..FileScreenSettings::default()
        };
        resources.change_file_screen(&screen, &changes).await.expect("change");
        let screens = resources.file_screens().await.expect("screens");
        assert!(screens.iter().any(|screen| screen.path == "E:\\" && !screen.is_active));
        resources.reset_file_screen(&screen, "No images").await.expect("reset");
        resources.delete_file_screen(&screen).await.expect("delete");
        assert_eq!(resources.file_screens().await.expect("screens").len(), 1);

        let settings = FileScreenTemplateSettings {
            groups: list(&["Sounds"]),
            notifications: Some(notifications()),
            ..FileScreenTemplateSettings::default()
        };
        let template = resources.create_file_screen_template("Quiet", &settings).await;
        let template = template.expect("create");
        assert_eq!(template.notifications, notifications());
        let changes = FileScreenTemplateSettings {
            is_active: Some(true),
            ..FileScreenTemplateSettings::default()
        };
        let changed = resources.change_file_screen_template(&template, &changes, Derived::Keep);
        changed.await.expect("change");
        resources.delete_file_screen_template(&template).await.expect("delete");
        assert_eq!(resources.file_screen_templates().await.expect("templates").len(), 1);

        let settings = FileScreenExceptionSettings {
            groups: list(&["Sounds"]),
            ..FileScreenExceptionSettings::default()
        };
        let exception = resources.create_file_screen_exception("E:\\Music", &settings).await;
        let exception = exception.expect("create");
        assert_eq!(exception.groups, ["Sounds"]);
        let changes = FileScreenExceptionSettings {
            description: Some("Music".to_owned()),
            ..FileScreenExceptionSettings::default()
        };
        let changed = resources.change_file_screen_exception(&exception, &changes).await;
        changed.expect("change");
        resources
            .delete_file_screen_exception(&exception)
            .await
            .expect("delete");
        assert_eq!(resources.file_screen_exceptions().await.expect("exceptions").len(), 1);
        resources.delete_file_group(&group).await.expect("delete");
        assert_eq!(resources.file_groups().await.expect("groups").len(), 1);
        assert_eq!(*calls.lock().expect("lock"), ["E:\\ Reset Template=No images"]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn report_changes() {
    for transport in TRANSPORTS {
        let calls = Calls::default();
        let (_server, mut client) = Server::start(transport, server(&calls)).await;
        let mut resources = client.file_resources();
        let schedule = ReportSchedule {
            time: ironwmi_tokio::wmio::CimDateTime::parse(TIME).and_then(|time| time.timestamp()),
            days_of_week: Vec::new(),
            days_of_month: vec![1, -1],
            time_limit: Some(3),
        };
        let settings = StorageReportSettings {
            folders: Some(vec!["D:\\Home".to_owned(), "E:\\".to_owned()]),
            kinds: Some(vec![ReportKind::LargeFiles]),
            formats: Some(vec![ReportFormat::Html, ReportFormat::Xml]),
            schedule: Some(schedule.clone()),
            others: vec![("LargeFileMinimum".to_owned(), CimValue::Uint64(1 << 30))],
            ..StorageReportSettings::default()
        };
        let report = resources.create_report("Monthly", &settings).await.expect("create");
        assert_eq!(
            (report.folders.len(), report.kinds.len(), report.formats.len()),
            (2, 1, 2)
        );
        assert_eq!(report.schedule, Some(schedule));
        assert_eq!(report.row.get("LargeFileMinimum"), Some(&CimValue::Uint64(1 << 30)));
        let changes = StorageReportSettings {
            mail_to: Some("eve@contoso.com".to_owned()),
            ..StorageReportSettings::default()
        };
        resources.change_report(&report, &changes).await.expect("change");
        let reports = resources.reports().await.expect("reports");
        assert!(
            reports
                .iter()
                .any(|r| r.name == "Monthly" && r.mail_to == "eve@contoso.com")
        );
        resources.run_report(&report).await.expect("run");
        resources.stop_report(&report).await.expect("stop");
        resources.delete_report(&report).await.expect("delete");
        assert_eq!(resources.reports().await.expect("reports").len(), 1);
        assert_eq!(
            *calls.lock().expect("lock"),
            ["Monthly Start Queue=false", "Monthly Stop"]
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_of_the_server() {
    for transport in TRANSPORTS {
        let calls = Calls::default();
        let (_server, mut client) = Server::start(transport, server(&calls)).await;
        let mut resources = client.file_resources();
        let settings = resources.settings().await.expect("settings");
        assert_eq!(settings.mail_server, "mail.contoso.com");
        assert_eq!(settings.mail_from, "srv@contoso.com");
        assert_eq!(settings.administrators, "eve@contoso.com;bob@contoso.com");
        assert_eq!((settings.mail_interval, settings.event_interval), (60, 30));
        assert_eq!((settings.command_interval, settings.report_interval), (20, 10));
        assert_eq!(settings.incident_folder, "C:\\StorageReports\\Incident");
        assert_eq!(settings.scheduled_folder, "C:\\StorageReports\\Scheduled");
        assert_eq!(settings.on_demand_folder, "C:\\StorageReports\\Interactive");
        assert!(!settings.records_screened_files);

        let change = FileResourceSettingsChange {
            mail_server: Some("smtp.contoso.com".to_owned()),
            mail_interval: Some(5),
            on_demand_folder: Some("E:\\Reports".to_owned()),
            records_screened_files: Some(true),
            others: vec![("ReportLimitMaxFile".to_owned(), CimValue::Sint32(50))],
            ..FileResourceSettingsChange::default()
        };
        resources.change_settings(&settings, &change).await.expect("change");
        let none = FileResourceSettingsChange::default();
        resources.change_settings(&settings, &none).await.expect("no change");
        let changed = resources.settings().await.expect("settings");
        assert_eq!(
            (changed.mail_server.as_str(), changed.mail_interval),
            ("smtp.contoso.com", 5)
        );
        assert_eq!(
            (changed.on_demand_folder.as_str(), changed.records_screened_files),
            ("E:\\Reports", true)
        );
        assert_eq!(changed.row.get("ReportLimitMaxFile"), Some(&CimValue::Sint32(50)));
        assert_eq!((changed.mail_from, changed.event_interval), (settings.mail_from, 30));
        assert!(calls.lock().expect("lock").is_empty());

        resources.send_test_mail("eve@contoso.com").await.expect("mail");
        assert_eq!(
            *calls.lock().expect("lock"),
            ["MSFT_FSRMSettings SendTestEmail ToEmailAddress=eve@contoso.com"]
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn classification_and_management_jobs() {
    for transport in TRANSPORTS {
        let (_server, mut client) = Server::start(transport, server(&Calls::default())).await;
        let mut resources = client.file_resources();
        let property = resources
            .classification_properties()
            .await
            .expect("properties")
            .remove(0);
        assert_eq!(
            (property.name.as_str(), property.display_name.as_str()),
            ("Secrecy", "How secret")
        );
        assert_eq!(property.kind, ClassificationPropertyKind::OrderedList);
        let rule = resources.classification_rules().await.expect("rules").remove(0);
        assert_eq!((rule.property.as_str(), rule.value.as_str()), ("Secrecy", "High"));
        assert_eq!((rule.is_disabled, rule.folders.len()), (true, 1));
        assert_eq!(rule.mechanism, "Content Classifier");
        let job = resources.file_management_jobs().await.expect("jobs").remove(0);
        assert_eq!(
            (job.name.as_str(), job.state, job.folders.len()),
            ("Old files", ReportState::Idle, 1)
        );
        let folder = "E:\\Old".to_owned();
        assert_eq!(job.action, Some(FileManagementAction::Expire { folder }));
        assert_eq!(job.schedule.expect("schedule").days_of_week, [0, 3]);
    }
}
