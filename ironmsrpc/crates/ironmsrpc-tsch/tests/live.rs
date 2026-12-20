//! Live, read-only tests against a Windows server over the `atsvc` named pipe. They do nothing unless
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironmsrpc_tokio::connector::{BindConfig, Credentials};
use ironmsrpc_tokio::{Error, RpcClient, smb, sspi_binder};
use ironmsrpc_tsch::{PIPE, TASK_ENUM_HIDDEN, TASK_SCHEDULER, TaskSchedulerClient, hresult, version};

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
    tasks.into_rpc().close().await.unwrap();
}
