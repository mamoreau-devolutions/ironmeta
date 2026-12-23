//! The test server as a program, for the tests of the C# implementation (`dotnet/ironwmi`).
//!
//! It serves a small `root\cimv2` on free ports of the loopback interface, prints `WinRM <address>`, `HTTPS
//! <address>` when it has a certificate, `DCOM <address>` (the endpoint mapper), then `ready`, and ends with its
//! standard input.

use std::io::Write as _;

use ironwmi_server::wsman::{Instance, Value};
use ironwmi_server::{CredSspService, Repository, ServerConfig, WinRmServer, WmiDcomServer};

const USAGE: &str = "options:
  --password PASSWORD    that of the account `alice`
  --cert FILE --key FILE the certificate and its key (DER, PKCS#8), for HTTPS and CredSSP";

const NAMESPACE: &str = "root\\cimv2";

const OPERATING_SYSTEM_CLASS: &str = r#"<CLASS NAME="Win32_OperatingSystem" SUPERCLASS="CIM_OperatingSystem">
<PROPERTY NAME="Caption" TYPE="string"></PROPERTY>
<PROPERTY NAME="LastBootUpTime" TYPE="datetime"></PROPERTY>
<PROPERTY NAME="NumberOfUsers" TYPE="uint32"></PROPERTY>
<PROPERTY.ARRAY NAME="MUILanguages" TYPE="string"></PROPERTY.ARRAY>
</CLASS>"#;

const PROCESS_CLASS: &str = r#"<CLASS NAME="Win32_Process" SUPERCLASS="CIM_Process">
<PROPERTY NAME="Handle" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
<PROPERTY NAME="Name" TYPE="string"></PROPERTY>
<PROPERTY NAME="ProcessId" TYPE="uint32"></PROPERTY>
<PROPERTY NAME="CreationDate" TYPE="datetime"></PROPERTY>
<METHOD NAME="GetOwner" TYPE="uint32">
<PARAMETER NAME="User" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
</METHOD>
<METHOD NAME="Create" TYPE="uint32">
<QUALIFIER NAME="Static" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>
<PARAMETER NAME="CommandLine" TYPE="string"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
<PARAMETER NAME="ProcessId" TYPE="uint32"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
</METHOD>
</CLASS>"#;

const ENVIRONMENT_CLASS: &str = r#"<CLASS NAME="Win32_Environment">
<PROPERTY NAME="Name" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
<PROPERTY NAME="UserName" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
<PROPERTY NAME="VariableValue" TYPE="string"></PROPERTY>
</CLASS>"#;

type Error = Box<dyn core::error::Error>;

fn text(value: impl Into<String>) -> Value {
    Value::Text(value.into())
}

fn repository() -> Result<Repository, Error> {
    let mut repository = Repository::new();
    let boot = Value::DateTime("2026-12-20T08:45:29.557429-05:00".into());
    repository.add(
        NAMESPACE,
        Instance::new("Win32_OperatingSystem", "")
            .with("Caption", text("ironwmi test OS"))
            .with("NumberOfUsers", text("3"))
            .with("MUILanguages", Value::Array(vec![text("en-US")]))
            .with("LastBootUpTime", boot.clone()),
    );
    for i in 0..250 {
        let id = 1000 + i;
        repository.add(
            NAMESPACE,
            Instance::new("Win32_Process", "")
                .with("Handle", text(id.to_string()))
                .with("Name", text(format!("p{i}.exe")))
                .with("ProcessId", text(id.to_string()))
                .with("CreationDate", boot.clone()),
        );
    }
    for class in [OPERATING_SYSTEM_CLASS, PROCESS_CLASS, ENVIRONMENT_CLASS] {
        repository.add_class(NAMESPACE, class)?;
    }
    repository.on_method(
        NAMESPACE,
        "Win32_Process",
        "GetOwner",
        Box::new(|target, _| {
            let name = target.and_then(|target| target.text("Name")).unwrap_or("?");
            Ok(vec![
                ("ReturnValue".into(), text("0")),
                ("User".into(), text(format!("owner-of-{name}"))),
            ])
        }),
    );
    repository.on_method(
        NAMESPACE,
        "Win32_Process",
        "Create",
        Box::new(|_, input| {
            let started = input.text("CommandLine") == Some("notepad.exe");
            Ok(vec![
                ("ReturnValue".into(), text(if started { "0" } else { "21" })),
                ("ProcessId".into(), text(if started { "4242" } else { "0" })),
            ])
        }),
    );
    Ok(repository)
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let (mut password, mut certificate, mut key) = (None, None, None);
    let mut args = std::env::args().skip(1);
    while let Some(option) = args.next() {
        let value = args.next().ok_or(USAGE)?;
        match option.as_str() {
            "--password" => password = Some(value),
            "--cert" => certificate = Some(std::fs::read(value)?),
            "--key" => key = Some(std::fs::read(value)?),
            _ => return Err(format!("unknown option `{option}`\n{USAGE}").into()),
        }
    }

    let config = ServerConfig::with_user("alice", password.ok_or(USAGE)?);
    let mut winrm_config = config.clone();
    if let (Some(certificate), Some(key)) = (&certificate, &key) {
        let service = CredSspService::new(vec![certificate.clone()], key.clone())?;
        winrm_config = winrm_config.with_credssp(service);
    }
    let winrm = WinRmServer::start(winrm_config, repository()?).await?;
    let mut output = format!("WinRM {}\n", winrm.address());
    let mut https = None;
    if let (Some(certificate), Some(key)) = (certificate, key) {
        let mut config = config.clone().requiring_channel_binding();
        config.allow_basic = true;
        config.allow_digest = true;
        let server = WinRmServer::start_tls(config, repository()?, vec![certificate], key).await?;
        output.push_str(&format!("HTTPS {}\n", server.address()));
        https = Some(server);
    }
    let dcom = WmiDcomServer::start(config, repository()?).await?;
    output.push_str(&format!("DCOM {}\nready\n", dcom.address()));
    {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(output.as_bytes())?;
        stdout.flush()?;
    }

    tokio::task::spawn_blocking(|| std::io::copy(&mut std::io::stdin(), &mut std::io::sink())).await??;
    drop(https);
    Ok(())
}
