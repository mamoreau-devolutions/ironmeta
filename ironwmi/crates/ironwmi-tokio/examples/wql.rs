//! Runs a WQL query and prints the instances.
//!
//! ```sh
//! IRONWMI_SERVER=host IRONWMI_USER='DOMAIN\user' IRONWMI_PASSWORD=... \
//!     cargo run -p ironwmi-tokio --example wql -- "SELECT * FROM Win32_OperatingSystem" [namespace]
//! ```

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::process::ExitCode;

use ironwmi_tokio::wmio::CimValue;
use ironwmi_tokio::{Credentials, WmiClient};

fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

fn show(value: Option<&CimValue>) -> String {
    match value {
        None | Some(CimValue::Null) => "NULL".to_owned(),
        Some(CimValue::Array(items)) => {
            let items: Vec<_> = items.iter().map(|item| show(Some(item))).collect();
            format!("{{{}}}", items.join(", "))
        }
        Some(CimValue::Object(object)) => match object.as_instance() {
            Some(instance) => format!("<instance of {}>", instance.class_name()),
            None => "<class>".to_owned(),
        },
        Some(value) => match value.as_str() {
            Some(s) => s.to_owned(),
            None => format!("{value:?}"),
        },
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let query = args.next().ok_or("usage: wql <query> [namespace]")?;
    let namespace = args.next().unwrap_or_else(|| "root\\cimv2".to_owned());
    let credentials = Credentials::new(env("IRONWMI_USER")?, env("IRONWMI_PASSWORD")?);
    let client = WmiClient::connect(&env("IRONWMI_SERVER")?, credentials, &namespace).await?;
    for instance in client.query_instances(&query).await? {
        println!(
            "{}",
            instance
                .relative_path()
                .as_deref()
                .unwrap_or_else(|| instance.class_name())
        );
        for (name, value) in instance.properties() {
            println!("  {name} = {}", show(value));
        }
    }
    client.close().await?;
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
