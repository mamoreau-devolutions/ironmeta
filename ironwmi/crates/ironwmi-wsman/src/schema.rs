//! Class definitions in CIM-XML (DSP0201), as WinRM returns them for [`crate::request::get_class`], and the
//! typing of [`Instance`] values with them.

use std::collections::HashMap;

use ironwmi_wmio::{CimBaseType, CimType, CimValue};

use crate::cim::{Instance, Value};
use crate::error::{Error, Result};
use crate::xml::Element;

/// A property or a method parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertySchema {
    pub name: String,
    pub ty: CimType,
    /// The class of a reference (`REFERENCECLASS`), or of an embedded instance (`EmbeddedInstance` qualifier).
    pub class: Option<String>,
    /// An embedded object or instance (`EmbeddedObject` / `EmbeddedInstance` qualifier on a string).
    pub embedded: bool,
    /// The `key` qualifier.
    pub key: bool,
    /// The `In` and `Out` qualifiers of a method parameter.
    pub input: bool,
    pub output: bool,
}

/// A method: its return type and parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodSchema {
    pub name: String,
    /// `None` for `void`.
    pub return_type: Option<CimType>,
    pub parameters: Vec<PropertySchema>,
    /// The `static` qualifier.
    pub is_static: bool,
}

/// A class definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSchema {
    pub name: String,
    pub superclass: Option<String>,
    pub properties: Vec<PropertySchema>,
    pub methods: Vec<MethodSchema>,
}

fn base_type(name: &str) -> Option<CimBaseType> {
    Some(match name {
        "boolean" => CimBaseType::Boolean,
        "string" => CimBaseType::String,
        "char16" => CimBaseType::Char16,
        "uint8" => CimBaseType::Uint8,
        "sint8" => CimBaseType::Sint8,
        "uint16" => CimBaseType::Uint16,
        "sint16" => CimBaseType::Sint16,
        "uint32" => CimBaseType::Uint32,
        "sint32" => CimBaseType::Sint32,
        "uint64" => CimBaseType::Uint64,
        "sint64" => CimBaseType::Sint64,
        "real32" => CimBaseType::Real32,
        "real64" => CimBaseType::Real64,
        "datetime" => CimBaseType::DateTime,
        "reference" => CimBaseType::Reference,
        "object" => CimBaseType::Object,
        _ => return None,
    })
}

/// The CIM-XML name of a type (`uint32`, `datetime`, `reference`), with `[]` for an array.
pub fn cim_type_name(ty: CimType) -> String {
    let base = match ty.base {
        CimBaseType::Boolean => "boolean",
        CimBaseType::String => "string",
        CimBaseType::Char16 => "char16",
        CimBaseType::Uint8 => "uint8",
        CimBaseType::Sint8 => "sint8",
        CimBaseType::Uint16 => "uint16",
        CimBaseType::Sint16 => "sint16",
        CimBaseType::Uint32 => "uint32",
        CimBaseType::Sint32 => "sint32",
        CimBaseType::Uint64 => "uint64",
        CimBaseType::Sint64 => "sint64",
        CimBaseType::Real32 => "real32",
        CimBaseType::Real64 => "real64",
        CimBaseType::DateTime => "datetime",
        CimBaseType::Reference => "reference",
        CimBaseType::Object => "object",
    };
    if ty.array { format!("{base}[]") } else { base.to_owned() }
}

/// The value of the qualifier `name`: `Some("")` for a qualifier without value.
fn qualifier<'a>(element: &'a Element, name: &str) -> Option<&'a str> {
    element
        .children_named("QUALIFIER")
        .find(|q| q.attribute("NAME").is_some_and(|n| n.eq_ignore_ascii_case(name)))
        .map(|q| q.child("VALUE").map_or("", |v| v.text.trim()))
}

fn flag(element: &Element, name: &str) -> bool {
    qualifier(element, name).is_some_and(|v| !v.eq_ignore_ascii_case("false"))
}

fn property(element: &Element) -> Result<Option<PropertySchema>> {
    let (array, reference) = match element.name.as_str() {
        "PROPERTY" | "PARAMETER" => (false, false),
        "PROPERTY.ARRAY" | "PARAMETER.ARRAY" => (true, false),
        "PROPERTY.REFERENCE" | "PARAMETER.REFERENCE" => (false, true),
        "PARAMETER.REFARRAY" => (true, true),
        _ => return Ok(None),
    };
    let name = element
        .attribute("NAME")
        .ok_or_else(|| Error::Protocol(format!("{} without NAME", element.name)))?;
    let base = if reference {
        CimBaseType::Reference
    } else {
        let ty = element
            .attribute("TYPE")
            .or_else(|| element.attribute("PARAMTYPE"))
            .unwrap_or("string");
        base_type(ty).ok_or_else(|| Error::Protocol(format!("unknown CIM type {ty}")))?
    };
    let embedded_instance = qualifier(element, "EmbeddedInstance").map(str::to_owned);
    let embedded = embedded_instance.is_some() || flag(element, "EmbeddedObject");
    Ok(Some(PropertySchema {
        name: name.to_owned(),
        ty: CimType { base, array },
        class: element
            .attribute("REFERENCECLASS")
            .map(str::to_owned)
            .or(embedded_instance),
        embedded,
        key: flag(element, "key"),
        input: flag(element, "In"),
        output: flag(element, "Out"),
    }))
}

impl ClassSchema {
    /// The definition of a class read over DCOM (an [MS-WMIO] class object), in the form WinRM gives it: the
    /// keys and the classes of references and embedded objects from their qualifiers (an embedded object typed
    /// as a string, as WinRM declares it), the parameters of each method from its signatures (`ReturnValue`
    /// giving the return type), the properties sorted by name.
    ///
    /// [MS-WMIO]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmio/
    pub fn from_class(class: &ironwmi_wmio::ClassType) -> Self {
        use ironwmi_wmio::{Property, find_qualifier};

        let has = |qualifiers: &[ironwmi_wmio::Qualifier], name| {
            find_qualifier(qualifiers, name).is_some_and(|q| q.value != CimValue::Boolean(false))
        };
        let schema = |property: &Property, input: bool, output: bool| {
            // CIMTYPE is `ref:Class` for a typed reference, `object:Class` for an embedded instance.
            let cim_type = find_qualifier(&property.qualifiers, "CIMTYPE").and_then(|q| match &q.value {
                CimValue::String(text) => Some(text.clone()),
                _ => None,
            });
            let class = cim_type
                .as_deref()
                .and_then(|t| t.split_once(':'))
                .map(|(_, class)| class.to_owned());
            let embedded = cim_type.as_deref().is_some_and(|t| t.starts_with("object:"));
            // WinRM declares an embedded instance as a string with an EmbeddedInstance qualifier.
            let ty = if embedded {
                CimType {
                    base: CimBaseType::String,
                    array: property.cim_type.array,
                }
            } else {
                property.cim_type
            };
            PropertySchema {
                name: property.name.clone(),
                ty,
                embedded,
                class,
                key: has(&property.qualifiers, "key"),
                input,
                output,
            }
        };
        /// The parameters of a method signature, in declaration order.
        fn signature(block: Option<&ironwmi_wmio::ObjectBlock>) -> Vec<&Property> {
            let mut properties: Vec<&Property> = block
                .and_then(ironwmi_wmio::ObjectBlock::as_class)
                .map(|c| c.current.class.properties.iter().collect())
                .unwrap_or_default();
            properties.sort_by_key(|p| p.declaration_order);
            properties
        }
        let current = &class.current;
        let methods = current
            .methods
            .iter()
            .map(|method| {
                let mut parameters: Vec<PropertySchema> = signature(method.input.as_ref())
                    .into_iter()
                    .map(|p| schema(p, true, false))
                    .collect();
                let mut return_type = None;
                for property in signature(method.output.as_ref()) {
                    if property.name.eq_ignore_ascii_case("ReturnValue") {
                        return_type = Some(property.cim_type);
                    } else if let Some(both) = parameters
                        .iter_mut()
                        .find(|p| p.name.eq_ignore_ascii_case(&property.name))
                    {
                        both.output = true;
                    } else {
                        parameters.push(schema(property, false, true));
                    }
                }
                MethodSchema {
                    name: method.name.clone(),
                    return_type,
                    parameters,
                    is_static: has(&method.qualifiers, "static"),
                }
            })
            .collect();
        let mut properties: Vec<&Property> = current.class.properties.iter().collect();
        properties.sort_by_key(|p| p.name.to_ascii_lowercase());
        Self {
            name: class.name().unwrap_or_default().to_owned(),
            superclass: current.class.derivation.first().cloned(),
            properties: properties.into_iter().map(|p| schema(p, false, false)).collect(),
            methods,
        }
    }

    /// The class of a `CLASS` element.
    pub fn from_element(class: &Element) -> Result<Self> {
        let mut properties = Vec::new();
        let mut methods = Vec::new();
        for child in &class.children {
            if child.name == "METHOD" {
                let mut parameters = Vec::new();
                for parameter in &child.children {
                    if let Some(parameter) = property(parameter)? {
                        parameters.push(parameter);
                    }
                }
                methods.push(MethodSchema {
                    name: child.attribute("NAME").unwrap_or_default().to_owned(),
                    return_type: child.attribute("TYPE").and_then(base_type).map(CimType::from),
                    parameters,
                    is_static: flag(child, "static"),
                });
            } else if let Some(property) = property(child)? {
                properties.push(property);
            }
        }
        Ok(Self {
            name: class
                .attribute("NAME")
                .ok_or_else(|| Error::Protocol("CLASS without NAME".into()))?
                .to_owned(),
            superclass: class.attribute("SUPERCLASS").map(str::to_owned),
            properties,
            methods,
        })
    }

    /// The property `name` (ASCII case-insensitive).
    pub fn property(&self, name: &str) -> Option<&PropertySchema> {
        self.properties.iter().find(|p| p.name.eq_ignore_ascii_case(name))
    }

    /// The method `name` (ASCII case-insensitive).
    pub fn method(&self, name: &str) -> Option<&MethodSchema> {
        self.methods.iter().find(|m| m.name.eq_ignore_ascii_case(name))
    }

    /// The names of the key properties.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.properties.iter().filter(|p| p.key).map(|p| p.name.as_str())
    }

    /// The properties of `instance` typed with this class, in class order; properties the instance does not
    /// carry are left out (a WQL query that selects properties), NULLs and untypable values are `None`.
    pub fn type_instance(&self, instance: &Instance) -> Vec<(String, Option<CimValue>)> {
        type_values(&self.properties, instance)
    }
}

impl MethodSchema {
    /// The output parameters of a call (`Method_OUTPUT`) typed with this method, `ReturnValue` first.
    pub fn type_output(&self, output: &Instance) -> Vec<(String, Option<CimValue>)> {
        let mut values = Vec::new();
        if let (Some(ty), Some(value)) = (self.return_type, output.get("ReturnValue")) {
            values.push(("ReturnValue".to_owned(), value.to_cim(ty)));
        }
        let outputs: Vec<PropertySchema> = self.parameters.iter().filter(|p| p.output).cloned().collect();
        values.extend(type_values(&outputs, output));
        values
    }
}

fn type_values(schema: &[PropertySchema], instance: &Instance) -> Vec<(String, Option<CimValue>)> {
    // As `Instance::get` finds them: the first, whatever the case.
    let mut values = HashMap::new();
    for (name, value) in &instance.properties {
        values.entry(name.to_ascii_lowercase()).or_insert(value);
    }
    schema
        .iter()
        .filter_map(|p| {
            let value = *values.get(&p.name.to_ascii_lowercase())?;
            let typed = match (value, p.embedded) {
                (Value::Instance(_), _) | (_, true) => None,
                (value, false) => value.to_cim(p.ty),
            };
            Some((p.name.clone(), typed))
        })
        .collect()
}

/// An instance whose values are typed with its class.
#[derive(Debug, Clone, PartialEq)]
pub struct TypedInstance {
    pub class_name: String,
    /// The properties in class order; `None` for a NULL or an embedded object.
    pub properties: Vec<(String, Option<CimValue>)>,
}

impl TypedInstance {
    /// `instance` typed with `class`.
    pub fn new(class: &ClassSchema, instance: &Instance) -> Self {
        Self {
            class_name: class.name.clone(),
            properties: class.type_instance(instance),
        }
    }

    /// The value of the property `name` (ASCII case-insensitive).
    pub fn get(&self, name: &str) -> Option<&CimValue> {
        self.properties
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| v.as_ref())
    }
}

/// The class named after `FROM` in a WQL query.
pub fn wql_class(query: &str) -> Option<&str> {
    let mut words = query.split_whitespace();
    words.by_ref().find(|w| w.eq_ignore_ascii_case("from"))?;
    words.next()
}

/// The properties that a WQL query selects; `None` for all of them (`SELECT *`, `ASSOCIATORS OF`).
pub fn wql_properties(query: &str) -> Option<Vec<String>> {
    let mut words = query.split_whitespace();
    words.next().filter(|w| w.eq_ignore_ascii_case("select"))?;
    let list: Vec<_> = words.take_while(|w| !w.eq_ignore_ascii_case("from")).collect();
    let list = list.join(" ");
    let names: Vec<_> = list.split(',').map(str::trim).filter(|n| !n.is_empty()).collect();
    (!names.contains(&"*")).then(|| names.into_iter().map(str::to_owned).collect())
}

/// The class definition in the response of [`crate::request::get_class`].
pub fn decode_class(document: &str) -> Result<ClassSchema> {
    fn find(element: &Element) -> Option<&Element> {
        if element.name == "CLASS" {
            return Some(element);
        }
        element.children.iter().find_map(find)
    }
    let body = crate::response::body(document)?;
    ClassSchema::from_element(find(&body).ok_or_else(|| Error::Protocol("no CLASS in the response".into()))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::parse;

    const CLASS: &str = r#"<s:Envelope xmlns:s="s"><s:Body><CLASS NAME="Win32_Thing" SUPERCLASS="CIM_Thing">
        <QUALIFIER NAME="dynamic" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>
        <PROPERTY NAME="Name" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
        <PROPERTY NAME="Count" TYPE="uint32"></PROPERTY>
        <PROPERTY NAME="When" TYPE="datetime"></PROPERTY>
        <PROPERTY.ARRAY NAME="Codes" TYPE="uint16"></PROPERTY.ARRAY>
        <PROPERTY.REFERENCE NAME="Owner" REFERENCECLASS="Win32_Account"></PROPERTY.REFERENCE>
        <METHOD NAME="Create" TYPE="uint32"><QUALIFIER NAME="Static" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>
          <PARAMETER NAME="CommandLine" TYPE="string"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
          <PARAMETER NAME="ProcessId" TYPE="uint32"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
        </METHOD></CLASS></s:Body></s:Envelope>"#;

    #[test]
    fn selected_properties() {
        let names = |query| wql_properties(query).map(|n| n.join("|"));
        assert_eq!(names("SELECT * FROM A").as_deref(), None);
        assert_eq!(
            names("select Name ,State,\n Id from A").as_deref(),
            Some("Name|State|Id")
        );
        assert_eq!(names("ASSOCIATORS OF {A.K='1'}").as_deref(), None);
        assert_eq!(names("").as_deref(), None);
    }

    #[test]
    fn parses_class_and_types_instances() {
        let class = decode_class(CLASS).unwrap();
        assert_eq!(class.superclass.as_deref(), Some("CIM_Thing"));
        assert_eq!(class.keys().collect::<Vec<_>>(), ["Name"]);
        assert_eq!(
            class.property("codes").unwrap().ty,
            CimType {
                base: CimBaseType::Uint16,
                array: true
            }
        );
        assert_eq!(class.property("Owner").unwrap().class.as_deref(), Some("Win32_Account"));
        let create = class.method("Create").unwrap();
        assert!(create.is_static);
        assert!(create.parameters[0].input && !create.parameters[0].output);

        let element = parse(
            "<p:Win32_Thing><p:Name>a</p:Name><p:Count>7</p:Count><p:Codes>3</p:Codes>\
             <p:When><cim:Datetime>2026-12-20T08:45:29Z</cim:Datetime></p:When></p:Win32_Thing>",
        )
        .unwrap();
        let typed = class.type_instance(&Instance::from_element(&element));
        assert_eq!(
            typed,
            [
                ("Name".to_owned(), Some(CimValue::String("a".into()))),
                ("Count".to_owned(), Some(CimValue::Uint32(7))),
                (
                    "When".to_owned(),
                    Some(CimValue::DateTime("20261220084529.000000+000".into()))
                ),
                ("Codes".to_owned(), Some(CimValue::Array(vec![CimValue::Uint16(3)]))),
            ]
        );

        let output =
            parse("<p:Create_OUTPUT><p:ProcessId>42</p:ProcessId><p:ReturnValue>0</p:ReturnValue></p:Create_OUTPUT>")
                .unwrap();
        assert_eq!(
            create.type_output(&Instance::from_element(&output)),
            [
                ("ReturnValue".to_owned(), Some(CimValue::Uint32(0))),
                ("ProcessId".to_owned(), Some(CimValue::Uint32(42))),
            ]
        );
    }
}
