//! Key protectors, and octet strings in general.
//!
//! A key protector is what lets a host start virtual machines with a TPM or with encrypted state.
//!
//! Octet strings are those for which WinRM and DCOM have different forms: base64 text there, and an array of octets that
//! starts with its length, which counts itself, here. `ironwmi` only reads the second, hence the calls of this module.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ironwmi::wmio::{CimBaseType, CimType, CimValue, ClassPart, InstanceType, ObjectBlock, PathParts, Property};
use ironwmi::wsman::{Instance, Value};
use ironwmi::{Row, WmiTransport};

use super::HyperVClient;
use crate::error::{HvError, Result};

const GUARDIAN_NS: &str = "root\\microsoft\\windows\\hgs";
/// Guardian of the hosts that make their keys themselves.
const LOCAL_GUARDIAN: &str = "UntrustedGuardian";

impl HyperVClient {
    /// Give a virtual machine a key of the host, unless it has one already.
    pub(super) async fn ensure_key_protector(&mut self, service: &str, security: &Row) -> Result<()> {
        let xml = self.wmi.row_cim_xml(security, &[]).await?;
        let settings = ("SecuritySettingData", CimValue::String(xml));
        let current = self
            .call_for_octets(
                service,
                "GetKeyProtector",
                std::slice::from_ref(&settings),
                &["KeyProtector"],
            )
            .await?;
        // A key taken for none would be replaced.
        let current = current.ok_or_else(|| {
            failure(
                "GetKeyProtector",
                "The host does not tell whether the virtual machine has a key.",
            )
        })?;
        if !current.is_empty() {
            return Ok(());
        }
        if !self.makes_local_keys().await? {
            return Err(HvError::InvalidInput(
                "This host takes its keys from a Host Guardian Service: only that service can protect the virtual machine."
                    .to_owned(),
            ));
        }
        let guardian = self.local_guardian().await?;
        let key = self
            .call_for_octets(
                &format!("{GUARDIAN_NS}:MSFT_HgsKeyProtector"),
                "NewByGuardians",
                &[
                    ("Owner", embedded_object(&guardian)?),
                    ("AllowUntrustedRoot", CimValue::Boolean(true)),
                ],
                &["cmdletOutput", "RawData"],
            )
            .await?
            .filter(|key| !key.is_empty())
            .ok_or_else(|| failure("NewByGuardians", "The guardian service of the host gave no key."))?;
        self.set_key_protector(service, settings, &key).await
    }

    async fn set_key_protector(&mut self, service: &str, settings: (&str, CimValue), key: &[u8]) -> Result<()> {
        const METHOD: &str = "SetKeyProtector";

        if self.wmi.transport() == WmiTransport::Dcom {
            let octets = with_length(key).into_iter().map(CimValue::Uint8).collect();
            let arguments = [("KeyProtector", CimValue::Array(octets)), settings];
            return self.run_job(service, METHOD, &arguments).await.map(drop);
        }
        let mut arguments = winrm_arguments(service, &[settings])?;
        arguments.push(("KeyProtector", Value::Text(STANDARD.encode(key))));
        let output = self.call_over_winrm(service, METHOD, &arguments).await?;
        match output.get("ReturnValue") {
            Some(Value::Text(code)) if code == "0" => Ok(()),
            code => Err(failure(METHOD, &format!("The host refused the key ({code:?})."))),
        }
    }

    /// Call a method, and take the octet string at `result`, a property or one of an embedded object, without its length.
    pub(super) async fn call_for_octets(
        &mut self,
        path: &str,
        method: &str,
        arguments: &[(&str, CimValue)],
        result: &[&str],
    ) -> Result<Option<Vec<u8>>> {
        let Some((property, objects)) = result.split_last() else {
            return Ok(None);
        };
        if self.wmi.transport() == WmiTransport::Dcom {
            let output = self.run_job(path, method, arguments).await?;
            let mut row = Some(&output);
            for name in objects {
                row = row.and_then(|row| row.object(name));
            }
            return Ok(row.and_then(|row| row.get(property)).and_then(octets));
        }
        let arguments = winrm_arguments(path, arguments)?;
        let output = self.call_over_winrm(path, method, &arguments).await?;
        let mut object = Some(&output);
        for name in objects {
            object = object.and_then(|object| match object.get(name) {
                Some(Value::Instance(inner)) => Some(inner),
                _ => None,
            });
        }
        Ok(object.and_then(|object| object.get(property)).and_then(winrm_octets))
    }

    /// Call a method on a connection of its own, for the values as WinRM gives them.
    async fn call_over_winrm(&mut self, path: &str, method: &str, arguments: &[(&str, Value)]) -> Result<Instance> {
        let parts = parse(path)?;
        let selectors: Vec<(&str, &str)> = parts
            .keys
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let connector = self.config.winrm_connector()?;
        let mut client = connector.connect(&namespace(&parts)).await?;
        let output = client.invoke(&parts.class, &selectors, method, arguments).await?;
        client.close().await?;
        Ok(output)
    }

    /// Whether the host makes its keys itself, rather than asking a Host Guardian Service.
    pub(super) async fn makes_local_keys(&mut self) -> Result<bool> {
        const LOCAL_MODE: u16 = 1;

        let output = self
            .wmi
            .invoke(&format!("{GUARDIAN_NS}:MSFT_HgsClientConfiguration"), "Get", &[])
            .await?;
        Ok(output
            .object("cmdletOutput")
            .is_some_and(|configuration| configuration.number::<u16>("Mode") == LOCAL_MODE))
    }

    async fn local_guardian(&mut self) -> Result<Row> {
        // The provider of this namespace does not filter.
        let guardians = self.wmi.query_in(GUARDIAN_NS, "SELECT * FROM MSFT_HgsGuardian").await?;
        if let Some(guardian) = guardians.into_iter().find(|row| row.text("Name") == LOCAL_GUARDIAN) {
            return Ok(guardian);
        }
        let output = self
            .wmi
            .invoke(
                &format!("{GUARDIAN_NS}:MSFT_HgsGuardian"),
                "NewByGenerateCertificates",
                &[
                    ("Name", CimValue::String(LOCAL_GUARDIAN.to_owned())),
                    ("GenerateCertificates", CimValue::Boolean(true)),
                ],
            )
            .await?;
        output
            .object("cmdletOutput")
            .cloned()
            .ok_or_else(|| HvError::OperationFailed {
                operation: "NewByGenerateCertificates".to_owned(),
                code: 0,
                message: "The guardian service of the host made no guardian.".to_owned(),
            })
    }
}

fn failure(operation: &str, message: &str) -> HvError {
    HvError::OperationFailed {
        operation: operation.to_owned(),
        code: 0,
        message: message.to_owned(),
    }
}

fn parse(path: &str) -> Result<PathParts> {
    PathParts::parse(path).ok_or_else(|| HvError::InvalidInput(format!("Not a WMI path: {path}")))
}

fn namespace(parts: &PathParts) -> String {
    parts.namespace.clone().unwrap_or_else(|| super::HYPERV_NS.to_owned())
}

fn winrm_arguments<'a>(path: &str, arguments: &[(&'a str, CimValue)]) -> Result<Vec<(&'a str, Value)>> {
    let namespace = namespace(&parse(path)?);
    arguments
        .iter()
        .map(|(name, value)| {
            Value::from_cim_in(value, &namespace)
                .map(|value| (*name, value))
                .ok_or_else(|| HvError::InvalidInput(format!("{name} cannot be sent over WinRM.")))
        })
        .collect()
}

fn with_length(octets: &[u8]) -> Vec<u8> {
    let length = u32::try_from(octets.len() + 4).unwrap_or(u32::MAX);
    [&length.to_be_bytes(), octets].concat()
}

/// The octets of a CIM octet string, without its length.
fn octets(value: &CimValue) -> Option<Vec<u8>> {
    let CimValue::Array(items) = value else {
        return None;
    };
    let octets: Option<Vec<u8>> = items
        .iter()
        .map(|item| item.as_u64().and_then(|octet| u8::try_from(octet).ok()))
        .collect();
    octets.map(|octets| octets.get(4..).unwrap_or_default().to_vec())
}

/// As [`octets`], for WinRM: an array of numbers when the class does not say that it is an octet string.
fn winrm_octets(value: &Value) -> Option<Vec<u8>> {
    match value {
        Value::Text(text) => {
            let text: String = text.split_whitespace().collect();
            STANDARD.decode(text).ok()
        }
        Value::Array(items) => {
            let octets: Option<Vec<u8>> = items
                .iter()
                .map(|item| match item {
                    Value::Text(text) => text.trim().parse().ok(),
                    _ => None,
                })
                .collect();
            octets.map(|octets| octets.get(4..).unwrap_or_default().to_vec())
        }
        _ => None,
    }
}

/// An object that a method returned, as an argument for another one.
fn embedded_object(row: &Row) -> Result<CimValue> {
    let mut class = ClassPart {
        name: Some(row.class_name().to_owned()),
        ..Default::default()
    };
    let values: Vec<(&str, &CimValue)> = row
        .properties()
        .filter_map(|(name, _)| Some((name, row.get(name)?)))
        .collect();
    for (order, (name, value)) in (0..).zip(&values) {
        let cim_type = match value {
            CimValue::Array(items) => {
                let base = items.iter().find_map(CimValue::base_type);
                CimType::array_of(base.unwrap_or(CimBaseType::Uint8))
            }
            value => CimType::scalar(value.base_type().unwrap_or(CimBaseType::String)),
        };
        class.properties.push(Property::new(*name, cim_type, order, 0));
    }
    class.sort_properties();
    let mut instance = InstanceType::of_class(class);
    for (name, value) in values {
        instance
            .set(name, value.clone())
            .map_err(|err| HvError::InvalidInput(err.to_string()))?;
    }
    Ok(CimValue::Object(Box::new(ObjectBlock::instance(instance))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn octet_strings_have_their_length_only_over_dcom() {
        let key = b"<Protector/>";
        let sent = with_length(key);
        assert_eq!(sent[..5], [0, 0, 0, 16, b'<']);
        let sent = CimValue::Array(sent.into_iter().map(CimValue::Uint8).collect());
        assert_eq!(octets(&sent).as_deref(), Some(key.as_slice()));
        let text = Value::Text(STANDARD.encode(key));
        assert_eq!(winrm_octets(&text).as_deref(), Some(key.as_slice()));
    }

    #[test]
    fn no_key_is_not_an_unknown_one() {
        let none = [0, 0, 0, 4].map(CimValue::Uint8).to_vec();
        assert_eq!(octets(&CimValue::Array(none)), Some(Vec::new()));
        assert_eq!(winrm_octets(&Value::Text(String::new())), Some(Vec::new()));
        assert_eq!(winrm_octets(&Value::Null), None);
        assert_eq!(winrm_octets(&Value::Text("not base64!".to_owned())), None);
    }
}
