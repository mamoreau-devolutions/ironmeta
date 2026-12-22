//! The typed definition of a task and its XML.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use core::time::Duration;

use ironmsrpc_core::Uuid;

use crate::*;

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// In the order of Windows, with elements that the model does not know.
const EXPORTED: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task" xmlns:x="urn:x" x:mark="1">
  <!-- A comment -->
  <RegistrationInfo>
    <Date>2026-01-02T03:04:05.5</Date>
    <Author>CONTOSO\alice</Author>
    <Future level="2">kept</Future>
    <URI>\A\Backup</URI>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger id="weekly">
      <Repetition>
        <Interval>PT15M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>2026-01-02T03:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByWeek>
        <DaysOfWeek>
          <Monday />
          <Friday />
        </DaysOfWeek>
        <WeeksInterval>2</WeeksInterval>
      </ScheduleByWeek>
    </CalendarTrigger>
    <WnfStateChangeTrigger>
      <Enabled>true</Enabled>
      <StateName>7508BCA3380C960C</StateName>
    </WnfStateChangeTrigger>
  </Triggers>
  <Settings>
    <MultipleInstancesPolicy>Queue</MultipleInstancesPolicy>
    <IdleSettings>
      <StopOnIdleEnd>true</StopOnIdleEnd>
    </IdleSettings>
    <Unknown><Enabled>0</Enabled></Unknown>
    <Hidden> 1 </Hidden>
    <ExecutionTimeLimit>P3D</ExecutionTimeLimit>
  </Settings>
  <?target data?>
  <Actions Context="LocalSystem">
    <Exec id="one">
      <Command>%windir%\a.exe</Command>
      <Arguments>/a "b &amp; c"</Arguments>
    </Exec>
    <ComHandler>
      <ClassId>{0F8FAD5B-D9CB-469F-A165-70867728950E}</ClassId>
      <Data><![CDATA[some <data>]]></Data>
    </ComHandler>
    <ShowMessage><Title>Hi</Title><Body>There</Body></ShowMessage>
  </Actions>
  <Principals>
    <Principal id="LocalSystem">
      <UserId>S-1-5-18</UserId>
      <RequiredPrivileges>
        <Privilege>SeBackupPrivilege</Privilege>
        <Privilege>SeRestorePrivilege</Privilege>
      </RequiredPrivileges>
    </Principal>
  </Principals>
  <x:Extension>data</x:Extension>
</Task>
"#;

fn some(text: &str) -> Option<String> {
    Some(text.to_owned())
}

/// A task that holds `content`.
fn task(content: &str) -> String {
    format!("<Task xmlns='{TASK_NAMESPACE}'>{content}</Task>")
}

fn parse(content: &str) -> TaskDefinition {
    TaskDefinition::parse(&task(content)).unwrap()
}

fn tree(xml: &str) -> XmlElement {
    xml.parse().unwrap()
}

fn round_trip(definition: &TaskDefinition) -> TaskDefinition {
    TaskDefinition::parse(&definition.to_xml().unwrap()).unwrap()
}

fn command(definition: &mut TaskDefinition) -> &mut Option<String> {
    match &mut definition.actions[0].kind {
        ActionKind::Exec(exec) => &mut exec.command,
        other => panic!("{other:?}"),
    }
}

fn exec(command: &str) -> TaskAction {
    ExecAction {
        command: some(command),
        ..ExecAction::default()
    }
    .into()
}

#[test]
fn reads_an_exported_task() {
    let task = TaskDefinition::parse(&format!("\u{FEFF}{EXPORTED}")).unwrap();
    assert_eq!(task.version.as_deref(), Some("1.3"));
    let info = &task.registration_info;
    assert_eq!(info.author.as_deref(), Some(r"CONTOSO\alice"));
    assert_eq!(info.uri.as_deref(), Some(r"\A\Backup"));
    let date = TaskDateTime {
        nanosecond: 500_000_000,
        ..TaskDateTime::new(2026, 1, 2, 3, 4, 5)
    };
    assert_eq!(info.date, Some(date));
    assert_eq!(info.description, None);

    assert_eq!(task.triggers.len(), 2);
    let weekly = &task.triggers[0];
    assert_eq!((weekly.id.as_deref(), weekly.enabled), (Some("weekly"), Some(true)));
    let repetition = Repetition {
        interval: Some(15 * MINUTE),
        duration: None,
        stop_at_duration_end: Some(false),
    };
    assert_eq!(weekly.repetition, Some(repetition));
    let calendar = CalendarTrigger {
        random_delay: None,
        schedule: Some(CalendarSchedule::Weekly(WeeklySchedule {
            weeks_interval: Some(2),
            days_of_week: Some([DayOfWeek::Monday, DayOfWeek::Friday].into()),
        })),
    };
    assert_eq!(weekly.kind, TriggerKind::Calendar(calendar));
    let other = &task.triggers[1];
    assert_eq!((&other.kind, other.enabled), (&TriggerKind::Other, Some(true)));
    let xml = other.xml.as_ref().unwrap();
    assert_eq!(xml.name(), "WnfStateChangeTrigger");
    assert_eq!(xml.child("StateName").unwrap().text(), "7508BCA3380C960C");

    let settings = &task.settings;
    assert_eq!(settings.multiple_instances_policy, Some(InstancesPolicy::Queue));
    assert_eq!((settings.hidden, settings.enabled), (Some(true), None));
    assert_eq!(settings.execution_time_limit, Some(3 * DAY));
    assert_eq!(settings.idle_settings.as_ref().unwrap().stop_on_idle_end, Some(true));
    assert_eq!(settings.maintenance_settings, None);

    assert_eq!(task.actions_context.as_deref(), Some("LocalSystem"));
    assert_eq!(task.actions.len(), 3);
    assert_eq!(task.actions[0].id.as_deref(), Some("one"));
    let first = ExecAction {
        command: some(r"%windir%\a.exe"),
        arguments: some("/a \"b & c\""),
        working_directory: None,
    };
    assert_eq!(task.actions[0].kind, ActionKind::Exec(first));
    let handler = ComHandlerAction {
        class_id: Some("0f8fad5b-d9cb-469f-a165-70867728950e".parse().unwrap()),
        data: some("some <data>"),
    };
    assert_eq!(task.actions[1].kind, ActionKind::ComHandler(handler));
    assert_eq!(task.actions[2].kind, ActionKind::Other);
    assert_eq!(task.actions[2].xml.as_ref().unwrap().name(), "ShowMessage");

    assert_eq!(task.principals.len(), 1);
    let principal = &task.principals[0];
    assert_eq!(principal.id.as_deref(), Some("LocalSystem"));
    assert_eq!(principal.user_id.as_deref(), Some("S-1-5-18"));
    assert_eq!(principal.logon_type, None);
    assert_eq!(
        principal.required_privileges.as_deref(),
        Some(["SeBackupPrivilege".to_owned(), "SeRestorePrivilege".to_owned()].as_slice())
    );
}

#[test]
fn keeps_what_it_does_not_know() {
    let mut task = TaskDefinition::parse(EXPORTED).unwrap();
    // All of it, with its comments, white space, CDATA sections and the text of its values.
    assert_eq!(tree(&task.to_xml().unwrap()), tree(EXPORTED));

    // Changes touch nothing else.
    task.registration_info.description = some("New");
    task.settings.enabled = Some(false);
    *command(&mut task) = some("b.exe");
    let mut after = round_trip(&task);
    assert_eq!(after.registration_info.description.as_deref(), Some("New"));
    assert_eq!(after.settings.enabled, Some(false));
    assert_eq!(command(&mut after).as_deref(), Some("b.exe"));

    after.registration_info.description = None;
    after.settings.enabled = None;
    *command(&mut after) = some(r"%windir%\a.exe");
    assert_eq!(tree(&after.to_xml().unwrap()), tree(EXPORTED));

    // What is inside of a changed part stays too.
    task.triggers.remove(0);
    task.settings.idle_settings = None;
    let after = round_trip(&task);
    assert_eq!(after.triggers, task.triggers);
    assert_eq!(after.settings.idle_settings, None);
    let xml = after.to_xml().unwrap();
    for kept in [
        "<!-- A comment -->",
        "<?target data?>",
        "<Future level=\"2\">kept</Future>",
        "<Unknown><Enabled>0</Enabled></Unknown>",
        "<ShowMessage><Title>Hi</Title><Body>There</Body></ShowMessage>",
        "<x:Extension>data</x:Extension>",
        "<Hidden> 1 </Hidden>",
        "x:mark=\"1\"",
    ] {
        assert!(xml.contains(kept), "{kept}");
    }
}

#[test]
fn keeps_unknown_elements_in_changed_parts() {
    let mut task = parse(
        "<Triggers><CalendarTrigger><ScheduleByWeek><New/><DaysOfWeek><Monday/><Someday/></DaysOfWeek>\
         </ScheduleByWeek></CalendarTrigger></Triggers>",
    );
    let TriggerKind::Calendar(calendar) = &mut task.triggers[0].kind else {
        panic!("another trigger");
    };
    let Some(CalendarSchedule::Weekly(weekly)) = &mut calendar.schedule else {
        panic!("another schedule");
    };
    weekly.weeks_interval = Some(3);
    weekly.days_of_week = Some([DayOfWeek::Sunday].into());
    let xml = task.to_xml().unwrap();
    assert!(
        xml.contains(
            "<ScheduleByWeek><New /><WeeksInterval>3</WeeksInterval>\
             <DaysOfWeek><Someday /><Sunday /></DaysOfWeek></ScheduleByWeek>"
        ),
        "{xml}"
    );
}

/// New elements are in the order of the schema.
#[test]
fn writes_in_order() {
    let task = TaskDefinition {
        actions_context: some("Author"),
        actions: vec![
            ExecAction {
                command: some("cmd.exe"),
                arguments: some("/c exit 3"),
                working_directory: some("C:\\"),
            }
            .into(),
        ],
        principals: vec![TaskPrincipal {
            id: some("Author"),
            user_id: some("S-1-5-18"),
            run_level: Some(RunLevel::HighestAvailable),
            ..TaskPrincipal::default()
        }],
        settings: TaskSettings {
            allow_start_on_demand: Some(true),
            priority: Some(7),
            ..TaskSettings::default()
        },
        triggers: vec![TaskTrigger {
            enabled: Some(true),
            start_boundary: Some(TaskDateTime::new(2099, 1, 2, 3, 4, 5)),
            ..TaskTrigger::new(TriggerKind::Time(TimeTrigger::default()))
        }],
        registration_info: TaskRegistrationInfo {
            description: some("x"),
            ..TaskRegistrationInfo::default()
        },
        ..TaskDefinition::default()
    };
    let expected = format!(
        "<?xml version=\"1.0\" encoding=\"utf-16\"?><Task xmlns=\"{TASK_NAMESPACE}\" version=\"1.2\">\
         <RegistrationInfo><Description>x</Description></RegistrationInfo>\
         <Triggers><TimeTrigger><Enabled>true</Enabled><StartBoundary>2099-01-02T03:04:05</StartBoundary>\
         </TimeTrigger></Triggers>\
         <Principals><Principal id=\"Author\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel>\
         </Principal></Principals>\
         <Settings><AllowStartOnDemand>true</AllowStartOnDemand><Priority>7</Priority></Settings>\
         <Actions Context=\"Author\"><Exec><Command>cmd.exe</Command><Arguments>/c exit 3</Arguments>\
         <WorkingDirectory>C:\\</WorkingDirectory></Exec></Actions></Task>"
    );
    assert_eq!(task.to_xml().unwrap(), expected);

    // Also between elements that are there, whatever their order.
    let mut task = parse("<Settings><Hidden>true</Hidden><Volatile>true</Volatile></Settings><Actions/>");
    task.settings.enabled = Some(true);
    task.settings.priority = Some(5);
    task.registration_info.author = some("a");
    let xml = task.to_xml().unwrap();
    assert!(
        xml.contains(
            "<RegistrationInfo><Author>a</Author></RegistrationInfo><Settings><Enabled>true</Enabled>\
             <Hidden>true</Hidden><Priority>5</Priority><Volatile>true</Volatile></Settings><Actions />"
        ),
        "{xml}"
    );
}

/// A task with every type of trigger.
fn all_triggers() -> TaskDefinition {
    let start = TaskDateTime::new(2099, 1, 1, 3, 0, 0);
    let delay = Some(MINUTE);
    let calendar = |random_delay, schedule| TaskTrigger {
        start_boundary: Some(start),
        ..TaskTrigger::new(TriggerKind::Calendar(CalendarTrigger {
            random_delay,
            schedule: Some(schedule),
        }))
    };
    let disabled = |kind| TaskTrigger {
        enabled: Some(false),
        ..TaskTrigger::new(kind)
    };
    let triggers = vec![
        TaskTrigger {
            id: some("time"),
            start_boundary: Some(start.utc()),
            end_boundary: Some(TaskDateTime {
                offset: Some(-90),
                ..TaskDateTime::new(2100, 1, 1, 3, 0, 0)
            }),
            execution_time_limit: Some(HOUR),
            repetition: Some(Repetition {
                interval: Some(5 * MINUTE),
                duration: Some(2 * HOUR),
                stop_at_duration_end: Some(true),
            }),
            ..TaskTrigger::new(TriggerKind::Time(TimeTrigger { random_delay: delay }))
        },
        calendar(delay, CalendarSchedule::Daily(DailySchedule { days_interval: Some(2) })),
        calendar(
            None,
            CalendarSchedule::Weekly(WeeklySchedule {
                weeks_interval: Some(1),
                days_of_week: Some(DayOfWeek::ALL.iter().copied().collect()),
            }),
        ),
        calendar(
            None,
            CalendarSchedule::Monthly(MonthlySchedule {
                days_of_month: Some(vec![DayOfMonth::Day(1), DayOfMonth::Day(31), DayOfMonth::Last]),
                months: Some([Month::January, Month::December].into()),
            }),
        ),
        calendar(
            None,
            CalendarSchedule::MonthlyDayOfWeek(MonthlyDayOfWeekSchedule {
                weeks: Some([WeekOfMonth::Second, WeekOfMonth::Last].into()),
                days_of_week: Some([DayOfWeek::Tuesday].into()),
                months: Some(Month::ALL.iter().copied().collect()),
            }),
        ),
        disabled(TriggerKind::Boot(BootTrigger { delay })),
        disabled(TriggerKind::Registration(RegistrationTrigger { delay })),
        disabled(TriggerKind::Idle),
        disabled(TriggerKind::Logon(LogonTrigger {
            user_id: some(r"CONTOSO\bob"),
            delay,
        })),
        disabled(TriggerKind::SessionStateChange(SessionStateChangeTrigger {
            user_id: None,
            delay,
            state_change: Some(SessionStateChange::SessionLock),
        })),
        disabled(TriggerKind::Event(EventTrigger {
            subscription: some(
                "<QueryList><Query Id=\"0\" Path=\"System\"><Select Path=\"System\">*[System[EventID=1]]</Select>\
                 </Query></QueryList>",
            ),
            delay,
            period_of_occurrence: Some(HOUR),
            number_of_occurrences: Some(3),
            matching_element: some("Event"),
            value_queries: Some(vec![ValueQuery {
                name: "id".to_owned(),
                query: "Event/System/EventID".to_owned(),
            }]),
        })),
    ];
    TaskDefinition {
        triggers,
        actions: vec![exec("cmd.exe")],
        ..TaskDefinition::default()
    }
}

#[test]
fn every_field_comes_back() {
    let mut definition = all_triggers();
    definition.version = some("1.4");
    definition.settings = TaskSettings {
        allow_start_on_demand: Some(true),
        restart_on_failure: Some(RestartSettings {
            interval: Some(MINUTE),
            count: Some(3),
        }),
        multiple_instances_policy: Some(InstancesPolicy::StopExisting),
        disallow_start_if_on_batteries: Some(false),
        stop_if_going_on_batteries: Some(false),
        allow_hard_terminate: Some(false),
        start_when_available: Some(true),
        network_profile_name: some("net"),
        run_only_if_network_available: Some(false),
        wake_to_run: Some(true),
        enabled: Some(true),
        hidden: Some(true),
        delete_expired_task_after: Some(Duration::ZERO),
        idle_settings: Some(IdleSettings {
            duration: Some(10 * MINUTE),
            wait_timeout: Some(HOUR),
            stop_on_idle_end: Some(true),
            restart_on_idle: Some(false),
        }),
        network_settings: Some(NetworkSettings {
            name: some("net"),
            id: Some(Uuid::NIL),
        }),
        execution_time_limit: Some(Duration::from_millis(1_500)),
        priority: Some(7),
        run_only_if_idle: Some(false),
        use_unified_scheduling_engine: Some(true),
        disallow_start_on_remote_app_session: Some(true),
        maintenance_settings: Some(MaintenanceSettings {
            period: Some(DAY),
            deadline: Some(2 * DAY),
            exclusive: Some(false),
        }),
        volatile: Some(false),
    };
    definition.registration_info = TaskRegistrationInfo {
        uri: some(r"\a"),
        security_descriptor: some("D:"),
        source: some("s"),
        date: Some(TaskDateTime::new(2026, 2, 28, 23, 59, 59)),
        author: some("a"),
        version: some("9"),
        description: some("d"),
        documentation: some("doc"),
    };
    definition.principals = vec![TaskPrincipal {
        group_id: some("S-1-5-32-544"),
        display_name: some("d"),
        logon_type: Some(PrincipalLogonType::S4U),
        process_token_sid_type: Some(ProcessTokenSidType::Unrestricted),
        required_privileges: Some(vec!["SeBackupPrivilege".to_owned()]),
        ..TaskPrincipal::default()
    }];
    definition.actions.push(
        ComHandlerAction {
            class_id: Some(Uuid::NIL),
            data: some("data"),
        }
        .into(),
    );

    let mut read = round_trip(&definition);
    // Without the XML that it was read from, it is the same.
    read.xml = None;
    read.triggers.iter_mut().for_each(|t| t.xml = None);
    read.principals.iter_mut().for_each(|p| p.xml = None);
    read.actions.iter_mut().for_each(|a| a.xml = None);
    assert_eq!(read, definition);
}

#[test]
fn parts_appear_when_set() {
    let mut task = TaskDefinition::default();
    assert_eq!(tree(&task.to_xml().unwrap()).children().count(), 0);

    task.settings.idle_settings = Some(IdleSettings {
        duration: Some(10 * MINUTE),
        ..IdleSettings::default()
    });
    let mut task = round_trip(&task);
    let xml = task.to_xml().unwrap();
    assert!(xml.contains("<Settings><IdleSettings><Duration>PT10M</Duration></IdleSettings></Settings>"));
    task.settings.idle_settings = None;
    assert!(task.to_xml().unwrap().contains("<Settings />"));
}

#[test]
fn schedules_and_kinds_change() {
    let mut task = parse(
        "<Triggers><CalendarTrigger id='a'><Enabled>true</Enabled><ScheduleByDay><DaysInterval>1</DaysInterval>\
         </ScheduleByDay><Future/></CalendarTrigger></Triggers>",
    );
    task.triggers[0].kind = TriggerKind::Calendar(CalendarTrigger {
        random_delay: None,
        schedule: Some(CalendarSchedule::Monthly(MonthlySchedule {
            days_of_month: Some(vec![DayOfMonth::Last]),
            months: None,
        })),
    });
    let xml = task.to_xml().unwrap();
    assert!(!xml.contains("ScheduleByDay"), "{xml}");
    assert!(xml.contains("<ScheduleByMonth><DaysOfMonth><Day>Last</Day></DaysOfMonth></ScheduleByMonth>"));
    assert!(xml.contains("<Future />"));

    // Another type of trigger is another element, with the common fields.
    task.triggers[0].kind = TriggerKind::Idle;
    let xml = task.to_xml().unwrap();
    assert!(
        xml.contains("<Triggers><IdleTrigger id=\"a\"><Enabled>true</Enabled></IdleTrigger></Triggers>"),
        "{xml}"
    );

    // One that the model does not know is its XML.
    task.actions.push(TaskAction::new(ActionKind::Other));
    assert!(task.to_xml().is_err());
    let message = format!("<m:ShowMessage xmlns:m='{TASK_NAMESPACE}'><m:Body>b</m:Body></m:ShowMessage>");
    task.actions[0].xml = Some(tree(&message));
    let read = round_trip(&task);
    assert_eq!(read.actions[0].kind, ActionKind::Other);
    assert_eq!(read.actions[0].xml.as_ref().unwrap().child("Body").unwrap().text(), "b");
}

#[test]
fn namespaces() {
    let mut task = TaskDefinition::parse(&format!(
        "<t:Task xmlns:t='{TASK_NAMESPACE}' xmlns:x='urn:x'><t:Settings><Enabled>false</Enabled></t:Settings>\
         <t:Triggers><x:TimeTrigger x:a='1' xml:lang='en'/></t:Triggers></t:Task>"
    ))
    .unwrap();
    // Elements of other namespaces are not those of the model.
    assert_eq!(task.settings.enabled, None);
    assert_eq!(task.triggers[0].kind, TriggerKind::Other);
    task.settings.hidden = Some(true);
    task.actions.push(exec("a"));
    let xml = task.to_xml().unwrap();
    assert!(
        xml.contains("<Enabled>false</Enabled><t:Hidden>true</t:Hidden>"),
        "{xml}"
    );
    let mut read = TaskDefinition::parse(&xml).unwrap();
    assert_eq!(command(&mut read).as_deref(), Some("a"));

    // A trigger takes its prefixes to another task.
    let other = TaskDefinition {
        triggers: task.triggers,
        ..TaskDefinition::default()
    };
    let read = round_trip(&other);
    assert_eq!(read.triggers[0].xml.as_ref().unwrap().namespace(), "urn:x");
}

#[test]
fn refuses_what_is_no_task() {
    let namespace = format!("xmlns='{TASK_NAMESPACE}'");
    for xml in [
        String::new(),
        "<Task>".to_owned(),
        "<Task/>".to_owned(),
        "text".to_owned(),
        format!("<Other {namespace}/>"),
        format!("<Task {namespace}/><Task {namespace}/>"),
        format!("<Task {namespace}/>text"),
        format!("&lt;<Task {namespace}/>"),
        format!("<!DOCTYPE Task><Task {namespace}/>"),
        format!(
            "<!DOCTYPE Task [<!ENTITY secret SYSTEM 'file:///c:/secret'>]>{}",
            task("&secret;")
        ),
        task("&secret;"),
        task("<a></secret>"),
        task("<a>"),
        task("<secret:a/>"),
        task("<a secret:b='1'/>"),
        task("<a secret='1' secret='2'/>"),
        task("<a xmlns:p='u' xmlns:q='u' p:secret='1' q:secret='2'/>"),
        task("<a secret/>"),
        task("<a b='<secret'/>"),
        task("<a b='&secret;'/>"),
        task("<1secret/>"),
        task("<a:b:c/>"),
        task("<a xmlns:p=''/>"),
        task("<a xmlns:xmlns='u'/>"),
        task("&#0;"),
        task("&#1;"),
        task("&#xD800;"),
        task("&#xFFFFFFFFFF;"),
        task("\u{1}"),
        task("<a b='&#1;'/>"),
        task("<!-- a -- b -->"),
        task("<!-- secret"),
        task("<![CDATA[ secret"),
        task("a ]]> b"),
        task("<?xml version='1.0'?>"),
        task("& secret"),
    ] {
        let error = TaskDefinition::parse(&xml).expect_err(&xml);
        assert!(!error.to_string().contains("secret"), "{error}");
        assert!(TaskDefinition::parse_lenient(&xml).is_err());
    }
    let error = TaskDefinition::parse(&task("\n\n<a></b>")).unwrap_err();
    assert!(error.to_string().contains("line 3"), "{error}");
}

#[test]
fn refuses_too_much() {
    let nested = |depth| task(&format!("{}{}", "<a>".repeat(depth), "</a>".repeat(depth)));
    assert!(TaskDefinition::parse(&nested(100)).unwrap().to_xml().is_ok());
    assert!(TaskDefinition::parse(&nested(128)).is_ok());
    assert!(TaskDefinition::parse(&nested(129)).is_err());
    assert!(TaskDefinition::parse(&nested(500_000)).is_err());
    assert!(TaskDefinition::parse(&task(&"<a/>".repeat(300_000))).is_err());
    assert!(TaskDefinition::parse(&task(&"a".repeat(5 << 20))).is_err());
    let attributes = (0..1_000).map(|i| format!(" a{i}='1'")).collect::<String>();
    assert!(TaskDefinition::parse(&task(&format!("<a{attributes}/>"))).is_err());
}

/// No prefix of a task, and no task with a byte replaced, makes the parser panic. What it accepts can be written.
#[test]
fn damaged_tasks() {
    for end in 0..EXPORTED.trim_end().len() {
        assert!(TaskDefinition::parse_lenient(EXPORTED.get(..end).unwrap()).is_err());
    }
    for i in 0..EXPORTED.len() {
        for replacement in *b"<>&\"/:x \0" {
            let mut bytes = EXPORTED.as_bytes().to_vec();
            bytes[i] = replacement;
            let xml = String::from_utf8(bytes).unwrap();
            if let Ok((definition, _)) = TaskDefinition::parse_lenient(&xml) {
                let written = definition.to_xml().unwrap();
                assert_eq!(tree(&written), tree(&xml), "{xml}");
            }
        }
    }
}

const INVALID: &str = "<RegistrationInfo><Date>secret</Date></RegistrationInfo>\
    <Triggers><CalendarTrigger><StartBoundary>2026-13-01T00:00:00</StartBoundary>\
    <ScheduleByMonth><DaysOfMonth><Day>secret</Day></DaysOfMonth></ScheduleByMonth></CalendarTrigger>\
    <CalendarTrigger><ScheduleByMonthDayOfWeek><Weeks><Week>5</Week></Weeks></ScheduleByMonthDayOfWeek>\
    </CalendarTrigger><CalendarTrigger><ScheduleByDay/><ScheduleByWeek/></CalendarTrigger></Triggers>\
    <Settings><MultipleInstancesPolicy>1</MultipleInstancesPolicy><Enabled>secret</Enabled>\
    <NetworkSettings><Name>n</Name><Id>secret</Id></NetworkSettings>\
    <ExecutionTimeLimit>P99999999999D</ExecutionTimeLimit><Priority>99999999999</Priority></Settings>";

/// A task with values that are not valid can be read, changed and written.
#[test]
fn invalid_values() {
    let xml = task(INVALID);
    assert!(TaskDefinition::parse(&xml).is_err());
    let (mut task, errors) = TaskDefinition::parse_lenient(&xml).unwrap();
    let errors: Vec<String> = errors.iter().map(ToString::to_string).collect();
    assert_eq!(errors.len(), 10, "{errors:?}");
    assert!(errors.iter().all(|e| !e.contains("secret")), "{errors:?}");
    for name in [
        "Date",
        "StartBoundary",
        "DaysOfMonth",
        "Weeks",
        "CalendarTrigger",
        "MultipleInstancesPolicy",
        "Enabled",
        "Id",
        "ExecutionTimeLimit",
        "Priority",
    ] {
        assert!(errors.iter().any(|e| e.contains(&format!("`{name}`"))), "{name}");
    }
    assert_eq!(tree(&task.to_xml().unwrap()), tree(&xml));

    task.settings.enabled = Some(true);
    task.settings.network_settings.as_mut().unwrap().name = some("m");
    let written = task.to_xml().unwrap();
    assert!(written.contains("<Enabled>true</Enabled>"));
    assert!(written.contains("<NetworkSettings><Name>m</Name><Id>secret</Id></NetworkSettings>"));
}

#[test]
fn refuses_to_write_invalid_values() {
    let refused = |change: fn(&mut TaskDefinition)| {
        let mut task = TaskDefinition::default();
        change(&mut task);
        assert!(task.to_xml().is_err());
    };
    refused(|t| t.registration_info.author = some("a\0b"));
    refused(|t| t.version = some("\u{FFFF}"));
    refused(|t| t.registration_info.date = Some(TaskDateTime::new(2026, 2, 29, 0, 0, 0)));
    refused(|t| t.settings.execution_time_limit = Some(Duration::MAX));
    refused(|t| {
        t.principals.push(TaskPrincipal {
            required_privileges: Some(vec!["\u{1}".to_owned()]),
            ..TaskPrincipal::default()
        });
    });
}

#[test]
fn text_comes_back() {
    let text = "a\r\nb\tc <&> \"'\u{1F600} ]]>";
    let task = TaskDefinition {
        actions_context: some(text),
        registration_info: TaskRegistrationInfo {
            description: some(text),
            source: some(""),
            ..TaskRegistrationInfo::default()
        },
        ..TaskDefinition::default()
    };
    let read = round_trip(&task);
    assert_eq!(read.registration_info, task.registration_info);
    assert_eq!(read.actions_context.as_deref(), Some(text));
    // A literal CR LF is a line feed.
    let read = parse("<RegistrationInfo><Author>a\r\nb&#13;</Author></RegistrationInfo>");
    assert_eq!(read.registration_info.author.as_deref(), Some("a\nb\r"));
}

#[test]
fn durations() {
    let limit = |text: &str| {
        let xml = task(&format!(
            "<Settings><ExecutionTimeLimit>{text}</ExecutionTimeLimit></Settings>"
        ));
        TaskDefinition::parse(&xml).ok()?.settings.execution_time_limit
    };
    for (text, seconds) in [
        ("PT0S", 0),
        ("PT0M", 0),
        ("P1D", 86_400),
        ("P1Y2M3DT4H5M6S", (365 + 60 + 3) * 86_400 + 4 * 3600 + 5 * 60 + 6),
        ("P12M", 365 * 86_400),
        ("P13M", 395 * 86_400),
        ("PT90M", 5400),
        (" PT72H\n", 72 * 3600),
        ("P10675199D", 10_675_199 * 86_400),
    ] {
        assert_eq!(limit(text), Some(Duration::from_secs(seconds)), "{text}");
    }
    assert_eq!(limit("PT1.25S"), Some(Duration::from_millis(1_250)));
    assert_eq!(limit("PT0.0000000019S"), Some(Duration::from_nanos(1)));
    for text in [
        "",
        "P",
        "PT",
        "P1",
        "1D",
        "P1DT",
        "P1S",
        "PT1D",
        "PT1M1H",
        "P1D1D",
        "-P1D",
        "P-1D",
        "P+1D",
        "PT.5S",
        "PT1.S",
        "PT1.5M",
        "P1.5D",
        "p1d",
        "P1D ago",
        "P2147483648D",
        "P2147483647Y",
        "P10675200D",
    ] {
        assert_eq!(limit(text), None, "{text}");
    }

    let written = |duration| {
        let mut task = TaskDefinition::default();
        task.settings.execution_time_limit = Some(duration);
        let xml = tree(&task.to_xml().unwrap());
        xml.child("Settings").unwrap().text()
    };
    assert_eq!(written(Duration::ZERO), "PT0S");
    assert_eq!(written(90 * MINUTE), "PT1H30M");
    assert_eq!(written(400 * DAY), "P400D");
    assert_eq!(written(DAY + Duration::from_millis(20)), "P1DT0.02S");
}

#[test]
fn dates() {
    let base = TaskDateTime::new(2024, 2, 29, 23, 59, 59);
    let with_offset = |offset| TaskDateTime {
        offset: Some(offset),
        ..base
    };
    for (text, date) in [
        ("2024-02-29T23:59:59", base),
        ("2024-02-29T23:59:59Z", base.utc()),
        ("2024-02-29T23:59:59+14:00", with_offset(840)),
        ("2024-02-29T23:59:59-01:30", with_offset(-90)),
        (
            "2024-02-29T23:59:59.1234567",
            TaskDateTime {
                nanosecond: 123_456_700,
                ..base
            },
        ),
    ] {
        assert_eq!(text.parse::<TaskDateTime>().unwrap(), date);
        assert_eq!(date.to_string(), text);
    }
    for (text, date) in [
        ("2024-02-28T24:00:00", TaskDateTime::new(2024, 2, 29, 0, 0, 0)),
        ("2023-12-31T24:00:00.0", TaskDateTime::new(2024, 1, 1, 0, 0, 0)),
        (
            "2024-01-01T00:00:00-00:00",
            TaskDateTime::new(2024, 1, 1, 0, 0, 0).utc(),
        ),
    ] {
        assert_eq!(text.parse::<TaskDateTime>().unwrap(), date);
    }
    for text in [
        "",
        "2024-02-29",
        "2023-02-29T00:00:00",
        "1900-02-29T00:00:00",
        "2024-00-01T00:00:00",
        "2024-04-31T00:00:00",
        "0000-01-01T00:00:00",
        "2024-01-01T24:00:01",
        "9999-12-31T24:00:00",
        "2024-01-01T25:00:00",
        "2024-01-01T00:60:00",
        "2024-01-01T00:00:60",
        "2024-01-01T00:00",
        "2024-01-01T00:00:00.",
        "2024-01-01T00:00:00z",
        "2024-01-01T00:00:00+14:01",
        "2024-01-01T00:00:00+99:99",
        "2024-01-01T00:00:00+1:00",
        "2024-01-01T00:00:00Zx",
        "2024-01-01 00:00:00",
        "+024-01-01T00:00:00",
        "2024-01-01T00:00:0\u{e9}",
    ] {
        assert!(text.parse::<TaskDateTime>().is_err(), "{text}");
    }
}
