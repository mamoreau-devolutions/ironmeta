//! Live tests against a Windows server over the `winreg` named pipe; they write only to a volatile key,
//! `HKLM\SOFTWARE\ironmsrpc-test-<pid>`, which they delete. They do nothing unless
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironmsrpc_rrp::{
    PIPE, RegValue, RegistryClient, WINREG, access, disposition, error, key_options, security_information,
};
use ironmsrpc_tokio::connector::{BindConfig, Binder};
use ironmsrpc_tokio::{Error, RpcClient, smb};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

#[tokio::test(flavor = "multi_thread")]
async fn read_and_write_the_registry() {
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
        .authenticate(&smb::Credentials::new(user, password))
        .await
        .expect("SMB session");
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    // RemoteRegistry starts when its pipe is first opened: until it runs, opening fails with
    // STATUS_PIPE_NOT_AVAILABLE.
    let mut attempts = 0;
    let rpc = loop {
        let binder = Binder::new(BindConfig::new(vec![WINREG])).unwrap();
        match RpcClient::connect_pipe(&ipc, PIPE, binder).await {
            Ok(rpc) => break rpc,
            Err(_) if attempts < 10 => {
                attempts += 1;
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            Err(e) => panic!("bind winreg: {e}"),
        }
    };
    let reg = RegistryClient::new(rpc);

    let hklm = reg
        .open_local_machine(access::MAXIMUM_ALLOWED)
        .await
        .expect("OpenLocalMachine");
    let key = reg
        .open_key(&hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", access::KEY_READ)
        .await
        .expect("BaseRegOpenKey");
    let RegValue::String(product) = reg.query_value(&key, "ProductName").await.expect("ProductName") else {
        panic!("ProductName is not a string");
    };
    assert!(product.starts_with("Windows"), "{product}");
    let build = reg
        .query_value(&key, "CurrentBuildNumber")
        .await
        .expect("CurrentBuildNumber");
    assert!(
        matches!(&build, RegValue::String(b) if b.parse::<u32>().is_ok()),
        "{build:?}"
    );
    let missing = reg.query_value(&key, "NoSuchValue-ironmsrpc").await;
    assert!(matches!(missing, Err(Error::Status { status: 2, .. })), "{missing:?}");

    let info = reg.query_info(&key).await.expect("BaseRegQueryInfoKey");
    let values = reg.values(&key).await.expect("BaseRegEnumValue");
    assert_eq!(values.len(), info.values as usize);
    assert!(
        values
            .iter()
            .any(|(name, v)| name == "ProductName" && *v == RegValue::String(product.clone()))
    );
    // Some values (DigitalProductId) are larger than the first buffer.
    assert!(
        values
            .iter()
            .any(|(_, v)| matches!(v, RegValue::Binary(b) if b.len() > 128))
    );
    reg.close_key(&key).await.expect("close");

    let software = reg
        .open_key(&hklm, "SOFTWARE", access::KEY_READ)
        .await
        .expect("SOFTWARE");
    let info = reg.query_info(&software).await.expect("BaseRegQueryInfoKey");
    let keys = reg.sub_keys(&software).await.expect("BaseRegEnumKey");
    assert_eq!(keys.len(), info.sub_keys as usize);
    assert!(keys.iter().any(|k| k.name == "Microsoft"), "{keys:?}");
    reg.close_key(&software).await.expect("close");

    // The version, and the security descriptor of SOFTWARE: self-relative, with an owner, a group and a DACL.
    assert!(reg.version(&hklm).await.expect("BaseRegGetVersion") >= 5);
    let software = reg
        .open_key(&hklm, "SOFTWARE", access::KEY_READ)
        .await
        .expect("SOFTWARE for its security");
    let descriptor = reg
        .key_security(
            &software,
            security_information::OWNER | security_information::GROUP | security_information::DACL,
        )
        .await;
    reg.close_key(&software).await.expect("close");
    let descriptor = descriptor.expect("BaseRegGetKeySecurity");
    assert!(descriptor.len() > 20, "{descriptor:02x?}");
    assert_eq!(descriptor[0], 1, "revision");
    let control = u16::from_le_bytes([descriptor[2], descriptor[3]]);
    // SE_SELF_RELATIVE and SE_DACL_PRESENT.
    assert_eq!(control & 0x8004, 0x8004, "{control:#06x}");
    let owner = u32::from_le_bytes([descriptor[4], descriptor[5], descriptor[6], descriptor[7]]);
    assert!(owner != 0 && (owner as usize) < descriptor.len());

    // Write: a volatile key with one value of each type, read back, then deleted.
    let software = reg
        .open_key(&hklm, "SOFTWARE", access::KEY_CREATE_SUB_KEY)
        .await
        .expect("SOFTWARE for writing");
    let name = format!("ironmsrpc-test-{}", std::process::id());
    let (key, created) = reg
        .create_key(
            &software,
            &name,
            key_options::VOLATILE,
            access::KEY_READ | access::KEY_SET_VALUE,
        )
        .await
        .expect("BaseRegCreateKey");
    let written = [
        ("", RegValue::String(String::from("default"))),
        ("Text", RegValue::String(String::from("héllo"))),
        ("Path", RegValue::ExpandString(String::from(r"%SystemRoot%\Temp"))),
        (
            "List",
            RegValue::MultiString(vec![String::from("a"), String::from("bc")]),
        ),
        ("Number", RegValue::Dword(0xDEAD_BEEF)),
        ("Big", RegValue::Qword(1 << 40)),
        ("Bytes", RegValue::Binary(vec![0, 1, 2, 255])),
    ];
    let mut results = Vec::new();
    for (value, data) in &written {
        results.push(reg.set_value(&key, value, data).await);
    }
    let flushed = reg.flush_key(&key).await;
    let read = reg.values(&key).await;
    let deleted_value = reg.delete_value(&key, "Text").await;
    let after = reg.query_value(&key, "Text").await;
    reg.close_key(&key).await.expect("close the test key");
    let deleted_key = reg.delete_key(&software, &name).await;
    let gone = reg.open_key(&software, &name, access::KEY_READ).await;
    reg.close_key(&software).await.expect("close");
    deleted_key.expect("BaseRegDeleteKey");

    assert_eq!(created, disposition::CREATED_NEW_KEY);
    flushed.expect("BaseRegFlushKey");
    for result in results {
        result.expect("BaseRegSetValue");
    }
    let mut read = read.expect("BaseRegEnumValue");
    read.sort_by(|a, b| a.0.cmp(&b.0));
    let mut expected: Vec<(String, RegValue)> = written.iter().map(|(n, v)| (String::from(*n), v.clone())).collect();
    expected.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(read, expected);
    deleted_value.expect("BaseRegDeleteValue");
    assert!(
        matches!(
            after,
            Err(Error::Status {
                status: error::FILE_NOT_FOUND,
                ..
            })
        ),
        "{after:?}"
    );
    assert!(
        matches!(
            gone,
            Err(Error::Status {
                status: error::FILE_NOT_FOUND,
                ..
            })
        ),
        "{gone:?}"
    );

    reg.close_key(&hklm).await.expect("close");
    reg.into_rpc().close().await.unwrap();
}
