//! Methods of Windows' own classes: restart and shutdown, and the registry.

use ironmsrpc_tokio::dcom::new_cid;
use ironwmi_connector::ExecMethod;
use ironwmi_pdu::{ContextValue, WbemContext};
use ironwmi_wmio::{CimValue, InstanceType};

use crate::client::WmiClient;
use crate::error::{Error, Result};

/// What [`WmiClient::shut_down`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shutdown {
    /// Ends the session of the user at the console.
    LogOff,
    /// Shuts down, without cutting the power.
    ShutDown,
    Restart,
    /// Shuts down, and cuts the power if the computer can.
    PowerOff,
}

/// A root of the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Hive {
    ClassesRoot = 0x8000_0000,
    /// The profile of the account of the connection.
    CurrentUser = 0x8000_0001,
    LocalMachine = 0x8000_0002,
    Users = 0x8000_0003,
    CurrentConfig = 0x8000_0005,
}

/// The data of a registry value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistryValue {
    Text(String),
    /// `REG_EXPAND_SZ`, with its variables replaced by the server.
    ExpandedText(String),
    Binary(Vec<u8>),
    Dword(u32),
    MultiText(Vec<String>),
    Qword(u64),
    /// A type that `StdRegProv` does not read.
    Other(i32),
}

/// Reads the registry of the server through `StdRegProv`: see [`WmiClient::registry`]. The keys have `\` between
/// their names. What does not exist or is refused is [`Error::Method`], with the code of Windows: 2 and 5.
#[derive(Debug)]
pub struct Registry<'a> {
    client: &'a WmiClient,
    context: WbemContext,
}

impl WmiClient {
    /// `Win32_OperatingSystem.Win32Shutdown`, in the namespace `root\cimv2`: restarts the server, for instance. `is_forced`
    /// ends the programs that do not agree, whose users lose their work. It returns when the shutdown has begun.
    pub async fn shut_down(&self, action: Shutdown, is_forced: bool) -> Result<()> {
        let action = match action {
            Shutdown::LogOff => 0,
            Shutdown::ShutDown => 1,
            Shutdown::Restart => 2,
            Shutdown::PowerOff => 8,
        };
        let flags = action | if is_forced { 4 } else { 0 };
        let system = self.query_instances("SELECT * FROM Win32_OperatingSystem").await?;
        let path = system
            .first()
            .and_then(InstanceType::relative_path)
            .ok_or_else(|| protocol("the server has no Win32_OperatingSystem"))?;
        let arguments = [("Flags", CimValue::Sint32(flags)), ("Reserved", CimValue::Sint32(0))];
        let output = self.call_method(&path, "Win32Shutdown", arguments).await?;
        check("Win32Shutdown", output)?;
        Ok(())
    }

    /// The registry of the server, in its 64-bit view, which is not the one that a 32-bit provider gives. The client is on
    /// the namespace `root\cimv2` or `root\default`.
    pub fn registry(&self) -> Registry<'_> {
        self.registry_view(64)
    }

    /// The registry in the view of 32-bit or 64-bit programs. A 32-bit server has no 64-bit view: the calls fail.
    pub fn registry_view(&self, bits: i32) -> Registry<'_> {
        let context = WbemContext::new(new_cid())
            .with("__ProviderArchitecture", ContextValue::I4(bits))
            .with("__RequiredArchitecture", ContextValue::Bool(true));
        Registry { client: self, context }
    }
}

impl Registry<'_> {
    /// The names of the keys under `key`; `""` is the root itself.
    pub async fn keys(&self, hive: Hive, key: &str) -> Result<Vec<String>> {
        Ok(texts(self.call("EnumKey", hive, key, None).await?.get("sNames")))
    }

    /// The names of the values of `key`, with their types: `REG_SZ` is 1. The default value has the name `""`.
    pub async fn value_names(&self, hive: Hive, key: &str) -> Result<Vec<(String, i32)>> {
        let output = self.call("EnumValues", hive, key, None).await?;
        let types = items(output.get("Types")).iter().filter_map(CimValue::as_i64);
        let types = types.filter_map(|t| i32::try_from(t).ok());
        Ok(texts(output.get("sNames")).into_iter().zip(types).collect())
    }

    /// All the values of `key`: a call for each. One that is deleted meanwhile is left out.
    pub async fn values(&self, hive: Hive, key: &str) -> Result<Vec<(String, RegistryValue)>> {
        let mut values = Vec::new();
        for (name, kind) in self.value_names(hive, key).await? {
            match self.value(hive, key, &name, kind).await {
                Ok(value) => values.push((name, value)),
                Err(Error::Method { code: 1 | 2, .. }) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(values)
    }

    /// The value `name` of `key`, whose type is `kind`, as [`Registry::value_names`] gives it.
    pub async fn value(&self, hive: Hive, key: &str, name: &str, kind: i32) -> Result<RegistryValue> {
        let method = match kind {
            1 => "GetStringValue",
            2 => "GetExpandedStringValue",
            3 => "GetBinaryValue",
            4 => "GetDWORDValue",
            7 => "GetMultiStringValue",
            11 => "GetQWORDValue",
            other => return Ok(RegistryValue::Other(other)),
        };
        let output = self.call(method, hive, key, Some(name)).await?;
        let text = || {
            let value = output.get("sValue").and_then(CimValue::as_str);
            value.unwrap_or_default().to_owned()
        };
        let number = || {
            let value = output.get("uValue").and_then(CimValue::as_u64);
            value.ok_or_else(|| protocol("a registry value without data"))
        };
        Ok(match kind {
            1 => RegistryValue::Text(text()),
            2 => RegistryValue::ExpandedText(text()),
            3 => {
                let octets = items(output.get("uValue")).iter().filter_map(CimValue::as_u64);
                RegistryValue::Binary(octets.filter_map(|n| u8::try_from(n).ok()).collect())
            }
            4 => RegistryValue::Dword(u32::try_from(number()?).map_err(|_| protocol("a DWORD of more than 32 bits"))?),
            7 => RegistryValue::MultiText(texts(output.get("sValue"))),
            _ => RegistryValue::Qword(number()?),
        })
    }

    async fn call(&self, method: &str, hive: Hive, key: &str, value: Option<&str>) -> Result<InstanceType> {
        let mut arguments = vec![
            ("hDefKey", CimValue::Uint32(hive as u32)),
            ("sSubKeyName", CimValue::String(key.to_owned())),
        ];
        arguments.extend(value.map(|v| ("sValueName", CimValue::String(v.to_owned()))));
        let input = self.client.method_input("StdRegProv", method, arguments).await?;
        let mut request = ExecMethod::new("StdRegProv", method, input);
        request.context = Some(self.context.clone());
        check(method, self.client.execute(&request).await?)
    }
}

/// The output of a method, unless its `ReturnValue` is an error.
pub(crate) fn check(method: &str, output: Option<InstanceType>) -> Result<InstanceType> {
    let output = output.ok_or_else(|| protocol("a method without output"))?;
    match return_value(&output) {
        Some(0) => Ok(output),
        // Some methods return an HRESULT as a signed number.
        Some(code) => Err(Error::Method {
            method: method.to_owned(),
            code: code as u32,
        }),
        None => Err(protocol("a method without ReturnValue")),
    }
}

pub(crate) fn return_value(output: &InstanceType) -> Option<i64> {
    output.get("ReturnValue").and_then(CimValue::as_i64)
}

fn items(value: Option<&CimValue>) -> &[CimValue] {
    match value {
        Some(CimValue::Array(items)) => items,
        _ => &[],
    }
}

fn texts(value: Option<&CimValue>) -> Vec<String> {
    items(value)
        .iter()
        .map(|item| item.as_str().unwrap_or_default().to_owned())
        .collect()
}

const NO_METHOD: &str = " has no method ";

pub(crate) fn no_method(class: &str, method: &str) -> Error {
    protocol(&format!("{class}{NO_METHOD}{method}"))
}

/// Whether the class does not have the method that was called: the error is that of [`no_method`].
pub(crate) fn is_no_method(error: &Error) -> bool {
    matches!(error, Error::Wmi(ironwmi_connector::Error::Protocol(message)) if message.contains(NO_METHOD))
}

pub(crate) fn protocol(message: &str) -> Error {
    Error::Wmi(ironwmi_connector::Error::Protocol(message.to_owned()))
}
