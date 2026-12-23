//! Calls on objects named by a path, with the same values over DCOM and WinRM.

use ironwmi_connector::{Poll, PutInstance};
use ironwmi_pdu::{WBEM_INFINITE, WbemStatus, flags};
use ironwmi_wmio::{CimType, CimValue, InstanceType, PathParts, PropertyError};

use crate::client::WmiClient;
use crate::error::{Error, Result};
use crate::row::{Row, relative_path};

/// The class that WMI gives the parameters of a method.
#[cfg(feature = "winrm")]
const PARAMETERS: &str = "__PARAMETERS";

fn invalid_path(operation: &'static str) -> Error {
    let status = WbemStatus::WBEM_E_INVALID_OBJECT_PATH;
    Error::Wmi(ironwmi_connector::Error::Wbem { operation, status })
}

/// Fails for the path of a class.
fn check_instance(path: &str) -> Result<()> {
    let is_instance = PathParts::parse(path).is_some_and(|p| !p.keys.is_empty() || path.trim_end().ends_with("=@"));
    is_instance.then_some(()).ok_or_else(|| invalid_path("DeleteInstance"))
}

/// `value` as the type that the class declares; [`CimValue::Null`] for no value.
fn declared(name: &str, value: CimValue, ty: CimType) -> Result<CimValue> {
    if value == CimValue::Null {
        return Ok(value);
    }
    value.conform(ty).map_err(|value| {
        Error::Property(PropertyError::Type {
            property: name.to_owned(),
            expected: ty,
            value,
        })
    })
}

fn set_all(instance: &mut InstanceType, values: &[(&str, CimValue)]) -> Result<()> {
    for (name, value) in values {
        match value {
            CimValue::Null => instance.set_null(name)?,
            value => instance.set(name, value.clone())?,
        }
    }
    Ok(())
}

impl WmiClient {
    /// The object at `path`, as [`crate::WinRmClient`] gives it too.
    pub async fn get_row(&self, path: &str) -> Result<Row> {
        let instance = self.get_instance(PathParts::relative(path)).await?;
        Ok(Row::from_dcom(&instance, self.namespace()))
    }

    /// Calls `method` on the object or the class at `path` and returns its output parameters, `ReturnValue` included.
    ///
    /// The arguments get the types that the method declares: any integer does for an integer that holds it, and a string for a
    /// date-time (in the DMTF form) or a reference. [`CimValue::Null`] is an argument without value.
    pub async fn invoke_row(&self, path: &str, method: &str, arguments: &[(&str, CimValue)]) -> Result<Row> {
        let path = PathParts::relative(path);
        let input = match self.method_input(path, method, []).await? {
            Some(mut input) => {
                set_all(&mut input, arguments)?;
                Some(input)
            }
            // Fails when there are arguments.
            None => self.method_input(path, method, arguments.iter().cloned()).await?,
        };
        let output = self.exec_method(path, method, input).await?;
        Ok(output.map_or_else(
            || Row::new(String::new(), Vec::new()),
            |output| Row::from_dcom(&output, self.namespace()),
        ))
    }

    /// Creates an instance of `class` with `properties`, typed as those of [`WmiClient::invoke_row`], and returns its path.
    pub async fn create_row(&self, class: &str, properties: &[(&str, CimValue)]) -> Result<String> {
        let mut instance = self.get_class(PathParts::relative(class)).await?.spawn_instance();
        set_all(&mut instance, properties)?;
        let mut request = PutInstance::new(instance);
        request.flags = flags::CREATE_ONLY;
        let call = self.put_instance_semisync(&request).await?;
        let path = loop {
            match call.string(WBEM_INFINITE).await {
                Ok(Poll::Pending) => {}
                Ok(Poll::Ready(path)) => break Ok(path),
                Err(error) => break Err(error),
            }
        };
        // The object is there: that its call cannot be released changes nothing.
        let _ = call.release().await;
        Ok(relative_path(&path?, self.namespace()))
    }

    /// Gives `properties` new values in the object at `path`, typed as those of [`WmiClient::invoke_row`].
    pub async fn update_row(&self, path: &str, properties: &[(&str, CimValue)]) -> Result<()> {
        let mut instance = self.get_instance(PathParts::relative(path)).await?;
        set_all(&mut instance, properties)?;
        let mut request = PutInstance::new(instance);
        request.flags = flags::UPDATE_ONLY;
        self.put_instance(&request).await
    }

    /// Deletes the object at `path`: not a class, which [`WmiClient::delete_class`] does.
    pub async fn delete_row(&self, path: &str) -> Result<()> {
        check_instance(path)?;
        self.delete_instance(PathParts::relative(path)).await
    }
}

#[cfg(feature = "winrm")]
mod winrm {
    use ironwmi_wsman::Value;
    use ironwmi_wsman::schema::{ClassSchema, PropertySchema};

    use super::{
        CimValue, Error, PARAMETERS, PathParts, PropertyError, Result, Row, check_instance, declared, invalid_path,
        relative_path,
    };
    use crate::WinRmClient;
    use crate::row::path_of;

    /// The class and the keys of a path.
    struct Target {
        class: String,
        keys: Vec<(String, String)>,
    }

    impl Target {
        fn selectors(&self) -> Vec<(&str, &str)> {
            self.keys.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect()
        }
    }

    impl WinRmClient {
        async fn target(&mut self, path: &str) -> Result<Target> {
            let parts = PathParts::parse(path).ok_or_else(|| invalid_path("the request"))?;
            let (class, mut keys) = (parts.class, parts.keys);
            if let [(name, _)] = keys.as_mut_slice()
                && name.is_empty()
            {
                let schema = self.class_schema(&class).await?;
                *name = schema
                    .keys()
                    .next()
                    .ok_or_else(|| invalid_path("the request"))?
                    .to_owned();
            }
            Ok(Target { class, keys })
        }

        /// `values` with the types of `declarations`, as WS-Management has them.
        fn values<'v>(
            &self,
            owner: &str,
            declarations: &[PropertySchema],
            values: &[(&'v str, CimValue)],
        ) -> Result<Vec<(&'v str, Value)>> {
            values
                .iter()
                .map(|(name, value)| {
                    let declaration = declarations.iter().find(|d| d.name.eq_ignore_ascii_case(name));
                    let declaration = declaration.ok_or_else(|| PropertyError::Unknown {
                        class: owner.to_owned(),
                        property: (*name).to_owned(),
                    })?;
                    let ty = declaration.ty;
                    let value = match value {
                        // Declared as a string.
                        CimValue::Object(_) if declaration.embedded => value.clone(),
                        value => declared(name, value.clone(), ty)?,
                    };
                    let sent = Value::from_cim_in(&value, self.namespace()).ok_or_else(|| PropertyError::Type {
                        property: (*name).to_owned(),
                        expected: ty,
                        value,
                    })?;
                    Ok((*name, sent))
                })
                .collect()
        }

        /// The object at `path`, as [`WmiClient`] gives it too.
        pub async fn get_row(&mut self, path: &str) -> Result<Row> {
            let target = self.target(path).await?;
            let instance = self.get(&target.class, &target.selectors()).await?;
            let class = instance.class_name.as_deref().unwrap_or(&target.class);
            self.row(Some(class), &instance, None).await
        }

        /// Calls `method` on the object or the class at `path` and returns its output parameters, `ReturnValue` included: see
        /// [`WmiClient::invoke_row`].
        pub async fn invoke_row(&mut self, path: &str, method: &str, arguments: &[(&str, CimValue)]) -> Result<Row> {
            let target = self.target(path).await?;
            let schema = self.class_schema(&target.class).await?;
            let signature = schema.method(method).ok_or_else(|| {
                Error::Wmi(ironwmi_connector::Error::Protocol(format!(
                    "{} has no method {method}",
                    schema.name
                )))
            })?;
            let (inputs, mut outputs): (Vec<_>, Vec<_>) = (
                signature.parameters.iter().filter(|p| p.input).cloned().collect(),
                signature.parameters.iter().filter(|p| p.output).cloned().collect(),
            );
            let inputs = self.values(&signature.name, &inputs, arguments)?;
            let output = self
                .invoke(&target.class, &target.selectors(), &signature.name, &inputs)
                .await?;
            if let Some(ty) = signature.return_type {
                outputs.push(PropertySchema {
                    name: "ReturnValue".to_owned(),
                    ty,
                    class: None,
                    embedded: false,
                    key: false,
                    input: false,
                    output: true,
                });
            }
            let parameters = ClassSchema {
                name: PARAMETERS.to_owned(),
                superclass: None,
                properties: outputs,
                methods: Vec::new(),
            };
            self.row_of(&parameters, &output, None).await
        }

        /// Creates an instance of `class` with `properties` and returns its path: see [`WmiClient::create_row`].
        pub async fn create_row(&mut self, class: &str, properties: &[(&str, CimValue)]) -> Result<String> {
            let target = self.target(class).await?;
            let schema = self.class_schema(&target.class).await?;
            let properties = self.values(&schema.name, &schema.properties, properties)?;
            let reference = self.create(&schema.name, &properties).await?;
            Ok(relative_path(&path_of(&reference), self.namespace()))
        }

        /// Gives `properties` new values in the object at `path`: see [`WmiClient::update_row`].
        pub async fn update_row(&mut self, path: &str, properties: &[(&str, CimValue)]) -> Result<()> {
            let target = self.target(path).await?;
            let schema = self.class_schema(&target.class).await?;
            let properties = self.values(&schema.name, &schema.properties, properties)?;
            self.put(&target.class, &target.selectors(), &properties).await?;
            Ok(())
        }

        /// Deletes the object at `path`.
        pub async fn delete_row(&mut self, path: &str) -> Result<()> {
            check_instance(path)?;
            let target = self.target(path).await?;
            self.delete(&target.class, &target.selectors()).await
        }
    }
}
