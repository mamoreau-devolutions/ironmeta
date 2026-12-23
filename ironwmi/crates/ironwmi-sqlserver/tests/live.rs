//! Against a real server: see the README. Writes only values that the server has, and never stops a service.
#![allow(clippy::print_stderr, reason = "says what is skipped")]

use ironwmi_sqlserver::{Credentials, DcomClient, ManagedComputer, WinRmConnector};

fn variable(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

#[tokio::test]
async fn reads_and_writes_what_is_there() {
    let (Some(host), Some(user), Some(password)) = (
        variable("IRONWMI_SQLSERVER_TEST_HOST"),
        variable("IRONWMI_TEST_USER"),
        variable("IRONWMI_TEST_PASSWORD"),
    ) else {
        eprintln!("skipped: IRONWMI_SQLSERVER_TEST_HOST, IRONWMI_TEST_USER or IRONWMI_TEST_PASSWORD is not set");
        return;
    };
    let credentials = Credentials::new(&user, password);
    let connector = WinRmConnector::http(&host, credentials.clone());
    let winrm = check(ManagedComputer::connect_winrm(connector).await.expect("WinRM")).await;
    if variable("IRONWMI_SQLSERVER_TEST_DCOM").is_some() {
        let dcom = DcomClient::new(&host, credentials);
        let dcom = check(ManagedComputer::connect_dcom(dcom).await.expect("DCOM")).await;
        assert!(winrm == dcom, "both transports give the same");
    }
}

/// Everything that the server has, as text.
async fn read(computer: &mut ManagedComputer) -> String {
    let mut all = Vec::new();
    for service in computer.services().await.expect("services") {
        let properties = computer
            .advanced_properties(&service)
            .await
            .expect("advanced properties");
        assert!(properties.get("CLUSTERED").is_some());
        all.push(format!("{service:?} {properties:?}"));
    }
    for instance in computer.instances().await.expect("instances") {
        let certificate = computer.certificate(&instance.name).await.expect("certificate");
        let hadr = computer.hadr(&instance.name).await.expect("HADR");
        let filestream = computer.filestream(&instance.name).await.expect("FILESTREAM");
        all.push(format!("{instance:?} {certificate:?} {hadr:?} {filestream:?}"));
    }
    all.push(format!(
        "{:?}",
        computer.client_protocols().await.expect("client protocols")
    ));
    all.push(format!("{:?}", computer.aliases().await.expect("aliases")));
    all.join("\n")
}

async fn check(mut computer: ManagedComputer) -> String {
    let before = read(&mut computer).await;
    assert!(before.contains("STARTUPPARAMETERS"), "a database engine");
    if variable("IRONWMI_SQLSERVER_TEST_WRITE").is_some() {
        write(&mut computer).await;
        let after = read(&mut computer).await;
        assert!(before == after, "a write changed something");
    }
    computer.close().await.expect("close");
    before
}

async fn write(computer: &mut ManagedComputer) {
    let mut written = 0;
    for service in computer.services().await.expect("services") {
        computer
            .set_start_mode(&service, service.start_mode)
            .await
            .expect("start mode");
        let properties = computer
            .advanced_properties(&service)
            .await
            .expect("advanced properties");
        for name in ["STARTUPPARAMETERS", "SQMREPORTING", "DUMPDIR"] {
            if let Some(property) = properties.get(name)
                && let Some(value) = property.value.clone()
            {
                computer.set_advanced_property(property, value).await.expect(name);
                written += 1;
            }
        }
    }
    for instance in computer.instances().await.expect("instances") {
        for protocol in &instance.protocols {
            computer
                .set_protocol_enabled(&instance.name, &protocol.name, protocol.is_enabled)
                .await
                .expect("protocol");
            let of_addresses = protocol.ip_addresses.iter().flat_map(|address| &address.properties);
            for property in protocol.properties.iter().chain(of_addresses) {
                // `Active` says whether the computer has the address: it is the computer's.
                if let Some(value) = property.value.clone().filter(|_| property.name != "Active") {
                    assert_eq!(value.kind(), property.kind);
                    computer
                        .set_protocol_property(property, value)
                        .await
                        .unwrap_or_else(|error| panic!("{property:?}: {error}"));
                    written += 1;
                }
            }
            for address in &protocol.ip_addresses {
                if let Some(is_enabled) = address.is_enabled {
                    computer
                        .set_ip_address_enabled(&instance.name, &address.name, is_enabled)
                        .await
                        .expect("address");
                }
            }
        }
        let filestream = computer.filestream(&instance.name).await.expect("FILESTREAM");
        computer
            .set_filestream(&instance.name, filestream.level, &filestream.share_name)
            .await
            .expect("FILESTREAM");
    }
    assert!(written > 0);
}
