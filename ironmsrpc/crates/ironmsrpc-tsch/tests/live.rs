//! Live tests against a Windows server over the `atsvc` named pipe. They do nothing unless
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set. One
//! registers a task `\ironmsrpc-test-<pid>` that runs `cmd /c exit 3` as Local System, runs it once and
//! deletes it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironmsrpc_tokio::connector::{BindConfig, Credentials};
use ironmsrpc_tokio::{Error, RpcClient, smb, sspi_binder};
use ironmsrpc_tsch::{
    BootTrigger, ExecAction, PIPE, RunLevel, SystemTime, TASK_ENUM_HIDDEN, TASK_SCHEDULER, TaskCredentials,
    TaskDateTime, TaskDefinition, TaskPrincipal, TaskSchedulerClient, TaskTrigger, TimeTrigger, TriggerKind, hresult,
    logon_type, register_flags, task_state, version,
};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

#[tokio::test(flavor = "multi_thread")]
async fn list_and_read_tasks() {
    let (Some(server), Some(user), Some(password)) = (
        env("IRONMSRPC_TEST_SERVER"),
        env("IRONMSRPC_TEST_USER"),
        env("IRONMSRPC_TEST_PASSWORD"),
    ) else {
        return;
    };
    let client = smb::Client::connect((server.as_str(), 445), &server, smb::ClientConfig::default())
        .await
        .expect("SMB connect");
    let session = client
        .authenticate(&smb::Credentials::new(user.clone(), password.clone()))
        .await
        .expect("SMB session");
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let binder = sspi_binder(
        BindConfig::new(vec![TASK_SCHEDULER]),
        &Credentials::new(user, password),
        &format!("host/{server}"),
    )
    .unwrap();
    let tasks = TaskSchedulerClient::new(RpcClient::connect_pipe(&ipc, PIPE, binder).await.expect("bind"));

    let v = tasks.highest_version().await.expect("SchRpcHighestVersion");
    assert!(v >= version::V1_2, "{v:#x}");
    let root = tasks.folders("\\").await.expect("SchRpcEnumFolders");
    assert!(root.iter().any(|f| f == "Microsoft"), "{root:?}");

    // The first folder under \Microsoft\Windows that has tasks.
    let windows = tasks.folders(r"\Microsoft\Windows").await.expect("Windows folders");
    assert!(windows.len() > 10, "{windows:?}");
    let mut found = None;
    for folder in &windows {
        let path = format!(r"\Microsoft\Windows\{folder}");
        let names = tasks.tasks(&path, TASK_ENUM_HIDDEN).await.expect("SchRpcEnumTasks");
        if let Some(name) = names.into_iter().next() {
            found = Some(format!(r"{path}\{name}"));
            break;
        }
    }
    let task = found.expect("a task under \\Microsoft\\Windows");
    let xml = tasks.task_xml(&task).await.expect("SchRpcRetrieveTask");
    assert!(xml.contains("<Task") && xml.contains("</Task>"), "{xml}");
    let _last_run = tasks.last_run(&task).await.expect("SchRpcGetLastRunInfo");

    // Every task of the server through the model and back.
    let mut folders = vec![String::from(r"\")];
    let mut read = 0;
    while let Some(folder) = folders.pop() {
        let prefix = folder.trim_end_matches('\\');
        let names = tasks.folders(&folder).await.expect("SchRpcEnumFolders");
        folders.extend(names.iter().map(|name| format!(r"{prefix}\{name}")));
        for name in tasks.tasks(&folder, TASK_ENUM_HIDDEN).await.expect("SchRpcEnumTasks") {
            let path = format!(r"{prefix}\{name}");
            let xml = tasks.task_xml(&path).await.expect("SchRpcRetrieveTask");
            let definition = TaskDefinition::parse(&xml).unwrap_or_else(|e| panic!("{path}: {e}\n{xml}"));
            assert!(!definition.actions.is_empty(), "{path}: {xml}");
            // Windows has a trigger that [MS-TSCH] does not describe.
            for trigger in &definition.triggers {
                let name = trigger.xml.as_ref().unwrap().name();
                assert!(
                    trigger.kind != TriggerKind::Other || name == "WnfStateChangeTrigger",
                    "{path}: {name}"
                );
            }
            let written = definition.to_xml().unwrap();
            assert_eq!(TaskDefinition::parse(&written).unwrap(), definition, "{path}");
            read += 1;
        }
    }
    assert!(read > 50, "{read} tasks");

    // The server accepts what the model writes; nothing is registered.
    let path = format!(r"\ironmsrpc-test-{}-definition", std::process::id());
    let definition = TaskDefinition {
        principals: vec![TaskPrincipal {
            user_id: Some("S-1-5-18".into()),
            run_level: Some(RunLevel::HighestAvailable),
            ..TaskPrincipal::default()
        }],
        triggers: vec![
            TaskTrigger {
                start_boundary: Some(TaskDateTime::new(2100, 1, 1, 3, 0, 0)),
                ..TaskTrigger::new(TriggerKind::Time(TimeTrigger::default()))
            },
            TaskTrigger::new(TriggerKind::Boot(BootTrigger::default())),
        ],
        actions: vec![
            ExecAction {
                command: Some("cmd.exe".into()),
                arguments: Some("/c exit 3".into()),
                ..ExecAction::default()
            }
            .into(),
        ],
        ..TaskDefinition::default()
    };
    tasks
        .register_task_definition(
            Some(&path),
            &definition,
            register_flags::VALIDATE_ONLY,
            logon_type::SERVICE_ACCOUNT,
        )
        .await
        .expect("SchRpcRegisterTask, a definition");
    assert!(tasks.task_xml(&path).await.is_err(), "a validated task was registered");

    let missing = tasks.task_xml(r"\no-such-task-ironmsrpc").await;
    assert!(
        matches!(
            missing,
            Err(Error::Status {
                status: hresult::FILE_NOT_FOUND,
                ..
            })
        ),
        "{missing:?}"
    );

    // A folder created, listed, created again and deleted.
    let folder_name = format!("ironmsrpc-test-{}-folder", std::process::id());
    let folder = format!(r"\{folder_name}");
    let created = tasks.create_folder(&folder).await;
    let twice = tasks.create_folder(&folder).await;
    let listed = tasks.folders(r"\").await;
    if created.is_ok() {
        tasks.delete(&folder).await.expect("SchRpcDelete folder");
    }
    created.expect("SchRpcCreateFolder");
    assert!(
        matches!(
            twice,
            Err(Error::Status {
                status: hresult::ALREADY_EXISTS,
                ..
            })
        ),
        "{twice:?}"
    );
    let listed = listed.expect("SchRpcEnumFolders");
    assert!(
        listed.iter().any(|f| f.eq_ignore_ascii_case(&folder_name)),
        "{listed:?}"
    );
    assert!(
        !tasks
            .folders(r"\")
            .await
            .unwrap()
            .iter()
            .any(|f| f.eq_ignore_ascii_case(&folder_name))
    );

    // A task that is due every day at 3:00, from a day far away. All times are in the server's own.
    let path = format!(r"\ironmsrpc-test-{}-daily", std::process::id());
    let time = |year, day, hour, minute| SystemTime {
        year,
        month: 1,
        day,
        hour,
        minute,
        ..SystemTime::default()
    };
    let daily = tasks
        .register_task(
            Some(&path),
            &DAILY_XML,
            register_flags::CREATE,
            logon_type::SERVICE_ACCOUNT,
        )
        .await
        .expect("SchRpcRegisterTask, a daily task");
    let next = tasks.next_run(&daily, time(2026, 1, 0, 0)).await;
    let before = tasks.next_run(&daily, time(2100, 1, 2, 30)).await;
    let after = tasks.next_run(&daily, time(2100, 1, 3, 30)).await;
    let runs = tasks.scheduled_runs(&daily, None, Some(time(2100, 4, 4, 0)), 100).await;
    let ended = tasks.scheduled_runs(&daily, None, Some(time(2099, 1, 0, 0)), 100).await;
    tasks.delete(&daily).await.expect("SchRpcDelete, a daily task");
    let day = |run: &SystemTime| (run.year, run.month, run.day, run.hour, run.minute);
    assert_eq!(next.unwrap().as_ref().map(day), Some((2100, 1, 1, 3, 0)));
    assert_eq!(before.unwrap().as_ref().map(day), Some((2100, 1, 1, 3, 0)));
    assert_eq!(after.unwrap().as_ref().map(day), Some((2100, 1, 2, 3, 0)));
    assert_eq!(runs.unwrap().iter().map(|r| r.day).collect::<Vec<_>>(), [1, 2, 3, 4]);
    assert!(ended.unwrap().is_empty());

    // All the tasks at once.
    let (all, failures) = tasks
        .all_tasks(r"\", TASK_ENUM_HIDDEN, time(2026, 1, 0, 0))
        .await
        .expect("all the tasks");
    assert!(all.len() + failures.len() >= read, "{} {}", all.len(), failures.len());
    assert!(failures.len() * 10 < all.len(), "{failures:?}");
    assert!(all.iter().any(|t| t.next_run.is_some()) && all.iter().any(|t| t.last_run.is_some()));

    // Register a task that runs `cmd /c exit 3` as Local System, disable and enable it, run it, read its exit
    // code, delete it.
    let path = format!(r"\ironmsrpc-test-{}", std::process::id());
    // Validated only: nothing is registered, and the path is the one asked for whether the server returns it or not.
    let validated = tasks
        .register_task(
            Some(&path),
            TASK_XML,
            register_flags::VALIDATE_ONLY,
            logon_type::SERVICE_ACCOUNT,
        )
        .await
        .expect("SchRpcRegisterTask, validation");
    assert!(validated.eq_ignore_ascii_case(&path), "{validated}");
    assert!(tasks.task_xml(&path).await.is_err(), "a validated task was registered");
    // With an account: Windows takes the credentials, and refuses those of one that does not exist.
    let (user, password) = (
        std::env::var("IRONMSRPC_TEST_USER").unwrap(),
        std::env::var("IRONMSRPC_TEST_PASSWORD").unwrap(),
    );
    let with_account = async |user: &str, password: &str| {
        let xml = TASK_XML.replace("S-1-5-18", user);
        let credentials = TaskCredentials { user, password };
        tasks
            .register_task_with_credentials(
                Some(&path),
                &xml,
                register_flags::VALIDATE_ONLY,
                logon_type::PASSWORD,
                credentials,
            )
            .await
    };
    with_account(&user, &password).await.expect("a task with credentials");
    let unknown = with_account(r".\ironmsrpc-nobody", "x").await;
    assert!(unknown.is_err(), "{unknown:?}");
    assert!(tasks.task_xml(&path).await.is_err(), "a validated task was registered");
    let registered = tasks
        .register_task(
            Some(&path),
            TASK_XML,
            register_flags::CREATE,
            logon_type::SERVICE_ACCOUNT,
        )
        .await
        .expect("SchRpcRegisterTask");
    let ready = tasks.task_info(&registered).await;
    let disabled = tasks.enable(&registered, false).await;
    let when_disabled = tasks.task_info(&registered).await;
    let enabled = tasks.enable(&registered, true).await;
    let ran = tasks.run(&registered, &[], 0).await;
    let mut last_run = Ok(None);
    for _ in 0..50 {
        last_run = tasks.last_run(&registered).await;
        if matches!(last_run, Ok(Some(ref r)) if r.return_code == 3) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    tasks.delete(&registered).await.expect("SchRpcDelete");
    assert!(registered.eq_ignore_ascii_case(&path), "{registered}");
    assert_eq!(ready.expect("SchRpcGetTaskInfo"), (true, task_state::READY));
    disabled.expect("SchRpcEnableTask false");
    assert_eq!(
        when_disabled.expect("SchRpcGetTaskInfo disabled"),
        (false, task_state::DISABLED)
    );
    enabled.expect("SchRpcEnableTask true");
    ran.expect("SchRpcRun");
    assert_eq!(last_run.expect("SchRpcGetLastRunInfo").map(|r| r.return_code), Some(3));
    let gone = tasks.task_xml(&path).await;
    assert!(
        matches!(
            gone,
            Err(Error::Status {
                status: hresult::FILE_NOT_FOUND,
                ..
            })
        ),
        "{gone:?}"
    );

    tasks.into_rpc().close().await.unwrap();
}

/// [`TASK_XML`] every day at 3:00.
static DAILY_XML: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    TASK_XML.replace(
        "<Principals>",
        "<Triggers><CalendarTrigger><StartBoundary>2100-01-01T03:00:00</StartBoundary><ScheduleByDay>\
         <DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger></Triggers><Principals>",
    )
});

/// No triggers: the task runs only when asked.
const TASK_XML: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Created by an ironmsrpc test; safe to delete.</Description></RegistrationInfo>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT1M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author"><Exec><Command>cmd.exe</Command><Arguments>/c exit 3</Arguments></Exec></Actions>
</Task>"#;
