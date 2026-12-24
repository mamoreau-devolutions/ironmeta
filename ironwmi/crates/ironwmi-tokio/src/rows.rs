//! Calls on objects named by a path, with the same values over DCOM and WinRM.

use ironwmi_connector::PutInstance;
use ironwmi_pdu::{WbemStatus, flags};
use ironwmi_wmio::{
    CimBaseType, CimType, CimValue, ClassPart, InstanceType, PathParts, PropertyError, instance_cim_xml,
};

use crate::client::WmiClient;
use crate::error::{Error, Result};
use crate::row::{Row, RowValue, instance_path, object_path};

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

/// `path` without its namespace, which must be that of the client, `namespace`.
fn within<'p>(path: &'p str, namespace: &str) -> Result<&'p str> {
    let own = PathParts::parse(path).and_then(|parts| parts.namespace);
    match own {
        Some(own) if !own.eq_ignore_ascii_case(&namespace.replace('/', "\\")) => {
            let message = format!("the object is in {own}, and the client in {namespace}");
            Err(Error::Wmi(ironwmi_connector::Error::Protocol(message)))
        }
        _ => Ok(PathParts::relative(path)),
    }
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

/// A reference as WinRM gives it to WMI: with the namespace, on the local server. WMI finds the associations that it keeps
/// itself by the text of their references.
fn full_reference(path: &str, namespace: &str) -> String {
    let own = PathParts::parse(path).and_then(|parts| parts.namespace);
    if path.starts_with(['\\', '/']) || !path.contains('=') {
        return path.to_owned();
    }
    let namespace = own.unwrap_or_else(|| namespace.replace('/', "\\"));
    format!(r"\\.\{namespace}:{}", PathParts::relative(path))
}

fn is_reference(class: &ClassPart, property: &str) -> bool {
    class
        .property(property)
        .is_some_and(|p| p.cim_type.base == CimBaseType::Reference)
}

fn set_all(instance: &mut InstanceType, values: &[(&str, CimValue)], namespace: &str) -> Result<()> {
    let full = |value: &CimValue| match value {
        CimValue::String(path) | CimValue::Reference(path) => CimValue::Reference(full_reference(path, namespace)),
        value => value.clone(),
    };
    for (name, value) in values {
        match value {
            CimValue::Null => instance.set_null(name)?,
            CimValue::Array(items) if is_reference(&instance.class, name) => {
                instance.set(name, CimValue::Array(items.iter().map(full).collect()))?;
            }
            value if is_reference(&instance.class, name) => instance.set(name, full(value))?,
            value => instance.set(name, value.clone())?,
        }
    }
    Ok(())
}

/// The text of an instance of a class of `namespace`, whose properties have the types that `type_of` gives.
fn cim_xml(
    class: &str,
    type_of: impl Fn(&str) -> Option<CimType>,
    properties: &[(&str, CimValue)],
    namespace: &str,
) -> Result<String> {
    let full = |value| match value {
        CimValue::Reference(path) => CimValue::Reference(full_reference(&path, namespace)),
        value => value,
    };
    let mut typed = Vec::with_capacity(properties.len());
    for (name, value) in properties {
        let ty = type_of(name).ok_or_else(|| PropertyError::Unknown {
            class: class.to_owned(),
            property: (*name).to_owned(),
        })?;
        let value = match declared(name, value.clone(), ty)? {
            CimValue::Null => None,
            CimValue::Array(items) => Some(CimValue::Array(items.into_iter().map(full).collect())),
            value => Some(full(value)),
        };
        typed.push((*name, ty, value));
    }
    let typed = typed.iter().map(|(name, ty, value)| (*name, *ty, value.as_ref()));
    instance_cim_xml(class, typed).map_err(|error| crate::admin::protocol(&error.to_string()))
}

/// The properties of `row` with those of `changes` in their place.
fn changed<'a>(row: &'a Row, changes: &[(&'a str, CimValue)]) -> Result<Vec<(&'a str, CimValue)>> {
    let mut properties = Vec::new();
    for (name, value) in row.properties() {
        if changes.iter().any(|(changed, _)| changed.eq_ignore_ascii_case(name)) {
            continue;
        }
        let value = match value {
            None => CimValue::Null,
            Some(RowValue::Value(value)) => value.clone(),
            Some(_) => return Err(crate::admin::protocol(&format!("{name} is an embedded object"))),
        };
        properties.push((name, value));
    }
    properties.extend_from_slice(changes);
    Ok(properties)
}

impl WmiClient {
    /// The text of a new instance of `class`, an `INSTANCE` element of the DMTF's CIM DTD 2.0, which some methods take: the
    /// settings of a virtual machine, for instance. The `properties` get their types from the class, as those of
    /// [`WmiClient::invoke_row`]; WMI gives the others the values that the class has for them.
    pub async fn cim_xml(&self, class: &str, properties: &[(&str, CimValue)]) -> Result<String> {
        let class = within(class, self.namespace())?;
        let part = self.cached_class(class).await?.current.class;
        let type_of = |name: &str| part.property(name).map(|p| p.cim_type);
        cim_xml(
            part.name.as_deref().unwrap_or(class),
            type_of,
            properties,
            self.namespace(),
        )
    }

    /// The text of an object, as [`WmiClient::cim_xml`], with `changes` to its properties. The object itself does not change.
    ///
    /// # Errors
    ///
    /// Also for a row that has an embedded object.
    pub async fn row_cim_xml(&self, row: &Row, changes: &[(&str, CimValue)]) -> Result<String> {
        self.cim_xml(row.class_name(), &changed(row, changes)?).await
    }

    /// `path` as WMI finds the object by it. The references among its keys are as those that WinRM makes or, for an object
    /// that has them so, without a namespace.
    async fn found_by(&self, path: &str) -> Result<String> {
        let path = within(path, self.namespace())?;
        let parts = PathParts::parse(path).filter(|parts| parts.keys.iter().any(|(_, value)| value.contains('=')));
        let Some(parts) = parts else {
            return Ok(path.to_owned());
        };
        let class = self.cached_class(&parts.class).await?.current.class;
        if !parts.keys.iter().any(|(name, _)| is_reference(&class, name)) {
            return Ok(path.to_owned());
        }
        let keys: Vec<_> = parts
            .keys
            .into_iter()
            .map(|(name, value)| {
                let is_reference = is_reference(&class, &name);
                let value = if is_reference {
                    full_reference(&value, self.namespace())
                } else {
                    value
                };
                (name, value)
            })
            .collect();
        let full = instance_path(&parts.class, &keys);
        match self.get_instance(&full).await {
            Err(error) if error.status() == Some(WbemStatus::WBEM_E_NOT_FOUND) => Ok(path.to_owned()),
            _ => Ok(full),
        }
    }

    /// The object at `path`, as [`crate::WinRmClient`] gives it too. A path may name the namespace of the client, as
    /// [`Row::path`] does, but no other.
    pub async fn get_row(&self, path: &str) -> Result<Row> {
        let path = &self.found_by(path).await?;
        let instance = self.get_instance(path).await?;
        Ok(Row::located(&instance, self.home(), Some(path)))
    }

    /// Calls `method` on the object or the class at `path` and returns its output parameters, `ReturnValue` included.
    ///
    /// The arguments get the types that the method declares: any integer does for an integer that holds it, and a string for a
    /// date-time (in the DMTF form) or a reference. [`CimValue::Null`] is an argument without value.
    pub async fn invoke_row(&self, path: &str, method: &str, arguments: &[(&str, CimValue)]) -> Result<Row> {
        let path = &self.found_by(path).await?;
        let input = match self.method_input(path, method, []).await? {
            Some(mut input) => {
                set_all(&mut input, arguments, self.namespace())?;
                Some(input)
            }
            // Fails when there are arguments.
            None => self.method_input(path, method, arguments.iter().cloned()).await?,
        };
        let output = self.exec_method(path, method, input).await?;
        Ok(output.map_or_else(
            || Row::new(self.home(), String::new(), Vec::new()),
            |output| Row::from_dcom(&output, self.home()),
        ))
    }

    /// Creates an instance of `class` with `properties`, typed as those of [`WmiClient::invoke_row`], and returns its path,
    /// in the form of [`Row::path`]. After an [`Error::Timeout`], the server may still create it.
    pub async fn create_row(&self, class: &str, properties: &[(&str, CimValue)]) -> Result<String> {
        let mut instance = self.get_class(within(class, self.namespace())?).await?.spawn_instance();
        set_all(&mut instance, properties, self.namespace())?;
        let types = instance.class.clone();
        let mut request = PutInstance::new(instance);
        request.flags = flags::CREATE_ONLY;
        let call = self.put_instance_semisync(&request).await?;
        let path = call.finished_string().await;
        // The object is there: that its call cannot be released changes nothing.
        let _ = call.release().await;
        let path = path?;
        let type_of = |key: &str| types.property(key).map(|p| p.cim_type);
        Ok(object_path(&path, self.namespace(), type_of).unwrap_or(path))
    }

    /// Gives `properties` new values in the object at `path`, typed as those of [`WmiClient::invoke_row`].
    pub async fn update_row(&self, path: &str, properties: &[(&str, CimValue)]) -> Result<()> {
        let mut instance = self.get_instance(&self.found_by(path).await?).await?;
        set_all(&mut instance, properties, self.namespace())?;
        let mut request = PutInstance::new(instance);
        request.flags = flags::UPDATE_ONLY;
        self.put_instance(&request).await
    }

    /// Deletes the object at `path`: not a class, which [`WmiClient::delete_class`] does.
    pub async fn delete_row(&self, path: &str) -> Result<()> {
        check_instance(path)?;
        self.delete_instance(&self.found_by(path).await?).await
    }
}

#[cfg(feature = "winrm")]
mod winrm {
    use ironwmi_wsman::request::{self, Request};
    use ironwmi_wsman::schema::{ClassSchema, PropertySchema};
    use ironwmi_wsman::{Reference, Value, response};

    use super::{
        CimBaseType, CimValue, Error, PARAMETERS, PathParts, PropertyError, Result, Row, changed, check_instance,
        declared, invalid_path, within,
    };
    use crate::WinRmClient;
    use crate::row::{path_of, write_path};

    /// The class and the keys of a path.
    struct Target {
        class: String,
        keys: Vec<(String, String)>,
        /// The keys whose value is a reference.
        references: Vec<(String, Reference)>,
    }

    impl Target {
        /// The path of the object, whose class is `class`.
        fn path(self, class: &str, namespace: &str) -> String {
            let references = self.references.iter();
            let references = references.map(|(name, reference)| (name.clone(), path_of(reference)));
            let mut keys = self.keys;
            keys.extend(references);
            let parts = PathParts {
                namespace: None,
                class: class.to_owned(),
                keys,
            };
            let is_reference = |key: &str| self.references.iter().any(|(name, _)| name == key);
            write_path(parts, namespace, |key| {
                is_reference(key).then(|| CimBaseType::Reference.into())
            })
        }

        fn selectors(&self) -> Vec<(&str, &str)> {
            self.keys.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect()
        }
    }

    impl WinRmClient {
        async fn target(&mut self, path: &str) -> Result<Target> {
            let path = within(path, self.namespace())?;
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
            let mut references = Vec::new();
            // The path of an instance has a `=`.
            if keys.iter().any(|(_, value)| value.contains('=')) {
                let schema = self.class_schema(&class).await?;
                let mut others = Vec::with_capacity(keys.len());
                for (name, value) in keys {
                    let is_reference = schema
                        .property(&name)
                        .is_some_and(|p| p.ty.base == CimBaseType::Reference);
                    match Reference::from_path(&value, self.namespace()).filter(|_| is_reference) {
                        Some(reference) => references.push((name, reference)),
                        None => others.push((name, value)),
                    }
                }
                keys = others;
            }
            Ok(Target {
                class,
                keys,
                references,
            })
        }

        async fn send_to(&mut self, target: &Target, mut request: Request) -> Result<String> {
            request.references.clone_from(&target.references);
            self.send(&request).await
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

        /// The text of a new instance of `class`: see [`WmiClient::cim_xml`].
        pub async fn cim_xml(&mut self, class: &str, properties: &[(&str, CimValue)]) -> Result<String> {
            let schema = self.class_schema(within(class, self.namespace())?).await?;
            let type_of = |name: &str| schema.property(name).map(|p| p.ty);
            super::cim_xml(&schema.name, type_of, properties, self.namespace())
        }

        /// The text of an object with `changes` to its properties: see [`WmiClient::row_cim_xml`].
        pub async fn row_cim_xml(&mut self, row: &Row, changes: &[(&str, CimValue)]) -> Result<String> {
            self.cim_xml(row.class_name(), &changed(row, changes)?).await
        }

        /// The object at `path`, as [`WmiClient`] gives it too.
        pub async fn get_row(&mut self, path: &str) -> Result<Row> {
            let target = self.target(path).await?;
            let request = request::get(&self.resource_uri(&target.class), &target.selectors());
            let instance = response::instance(&self.send_to(&target, request).await?).map_err(Error::WsMan)?;
            let class = instance.class_name.as_deref().unwrap_or(&target.class);
            let row = self.row(Some(class), &instance, None).await?;
            let path = target.path(row.class_name(), self.namespace());
            Ok(row.with_path(Some(path)))
        }

        /// Calls `method` on the object or the class at `path` and returns its output parameters, `ReturnValue` included: see
        /// [`WmiClient::invoke_row`].
        pub async fn invoke_row(&mut self, path: &str, method: &str, arguments: &[(&str, CimValue)]) -> Result<Row> {
            let target = self.target(path).await?;
            let schema = self.class_schema(&target.class).await?;
            let signature = schema
                .method(method)
                .ok_or_else(|| crate::admin::no_method(&schema.name, method))?;
            let (inputs, mut outputs): (Vec<_>, Vec<_>) = (
                signature.parameters.iter().filter(|p| p.input).cloned().collect(),
                signature.parameters.iter().filter(|p| p.output).cloned().collect(),
            );
            let inputs = self.values(&signature.name, &inputs, arguments)?;
            let uri = self.resource_uri(&target.class);
            let request = request::invoke(&uri, &target.selectors(), &signature.name, &inputs);
            let output = response::method_output(&self.send_to(&target, request).await?).map_err(Error::WsMan)?;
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
            Ok(self.path_of(&reference).unwrap_or_else(|| path_of(&reference)))
        }

        /// Gives `properties` new values in the object at `path`: see [`WmiClient::update_row`].
        pub async fn update_row(&mut self, path: &str, properties: &[(&str, CimValue)]) -> Result<()> {
            let target = self.target(path).await?;
            let schema = self.class_schema(&target.class).await?;
            let properties = self.values(&schema.name, &schema.properties, properties)?;
            let request = self.put_request(&target.class, &target.selectors(), &properties);
            response::instance(&self.send_to(&target, request).await?).map_err(Error::WsMan)?;
            Ok(())
        }

        /// Deletes the object at `path`.
        pub async fn delete_row(&mut self, path: &str) -> Result<()> {
            check_instance(path)?;
            let target = self.target(path).await?;
            let request = request::delete(&self.resource_uri(&target.class), &target.selectors());
            response::body(&self.send_to(&target, request).await?).map_err(Error::WsMan)?;
            Ok(())
        }
    }
}
