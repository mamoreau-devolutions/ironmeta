//! Instances as CIM-XML text. Windows (`CimDeserializer`) reads the plain values and arrays of `every_type` as they are here;
//! it does not read the elements of objects and references, which are as in the text that Windows writes.

use ironwmi_wmio::{CimBaseType, CimType, CimValue, ClassPart, InstanceType, NdFlags, ObjectBlock, Property};

fn instance(properties: Vec<(&str, CimType, Option<CimValue>)>) -> InstanceType {
    let class = ClassPart {
        name: Some("Iw_All".into()),
        properties: (0..)
            .zip(&properties)
            .map(|(order, (name, cim_type, _))| Property {
                name: (*name).into(),
                cim_type: *cim_type,
                inherited: false,
                declaration_order: order,
                class_of_origin: 0,
                qualifiers: Vec::new(),
                nd: NdFlags::NULL,
                default: None,
            })
            .collect(),
        ..ClassPart::default()
    };
    let mut instance = InstanceType::of_class(class);
    for (name, _, value) in properties {
        match value {
            Some(value) => instance.set(name, value).expect("value"),
            None => instance.set_null(name).expect("null"),
        }
    }
    instance
}

const fn scalar(base: CimBaseType) -> CimType {
    CimType::scalar(base)
}

const fn array(base: CimBaseType) -> CimType {
    CimType::array_of(base)
}

fn text(value: &str) -> CimValue {
    CimValue::String(value.into())
}

fn path(value: &str) -> CimValue {
    CimValue::Reference(value.into())
}

#[test]
fn every_type() {
    let inner = instance(vec![("Id", scalar(CimBaseType::String), Some(text("inner")))]);
    let object = CimValue::Object(Box::new(ObjectBlock::instance(inner)));
    let all = instance(vec![
        (
            "ABoolean",
            array(CimBaseType::Boolean),
            Some(CimValue::Array(vec![CimValue::Boolean(true), CimValue::Boolean(false)])),
        ),
        (
            "AObject",
            array(CimBaseType::Object),
            Some(CimValue::Array(vec![object.clone(), object.clone()])),
        ),
        (
            "AReal64",
            array(CimBaseType::Real64),
            Some(CimValue::Array(vec![
                CimValue::Real64(0.1),
                CimValue::Real64(1e300),
                CimValue::Real64(-2.5e-7),
                CimValue::Real64(0.0),
            ])),
        ),
        (
            "AReference",
            array(CimBaseType::Reference),
            Some(CimValue::Array(vec![
                path("\\\\srv\\root\\cimv2:Win32_Process.Handle=\"4\""),
                path("Win32_X=@"),
            ])),
        ),
        (
            "AString",
            array(CimBaseType::String),
            Some(CimValue::Array(vec![text(""), text("a b"), text("<")])),
        ),
        (
            "AUint8",
            array(CimBaseType::Uint8),
            Some(CimValue::Array(vec![CimValue::Uint8(1), CimValue::Uint8(255)])),
        ),
        ("PBoolean", scalar(CimBaseType::Boolean), Some(CimValue::Boolean(true))),
        ("PChar16", scalar(CimBaseType::Char16), Some(CimValue::Char16(65))),
        (
            "PDateTime",
            scalar(CimBaseType::DateTime),
            Some(CimValue::DateTime("20261220084529.557429-300".into())),
        ),
        ("PNull", scalar(CimBaseType::String), None),
        ("PObject", scalar(CimBaseType::Object), Some(object)),
        ("PReal32", scalar(CimBaseType::Real32), Some(CimValue::Real32(1.5))),
        (
            "PReference",
            scalar(CimBaseType::Reference),
            Some(path("Win32_Service.Name=\"a\\\"b\\\\c\",Number=-5,Flag=TRUE")),
        ),
        ("PSint64", scalar(CimBaseType::Sint64), Some(CimValue::Sint64(i64::MIN))),
        ("PSint8", scalar(CimBaseType::Sint8), Some(CimValue::Sint8(-5))),
        (
            "PString",
            scalar(CimBaseType::String),
            Some(text("line1\r\nline2\t & <x> \"q\" ']]> é ")),
        ),
        ("PUint32", scalar(CimBaseType::Uint32), Some(CimValue::Uint32(u32::MAX))),
        ("PUint64", scalar(CimBaseType::Uint64), Some(CimValue::Uint64(u64::MAX))),
    ]);
    let expected = include_str!("vectors/cim_xml.xml").replace("\r\n", "\n");
    let actual = all.to_cim_xml().expect("text").replace("<PROPERTY", "\n<PROPERTY");
    assert_eq!(actual, expected.trim_end());
}

#[test]
fn references() {
    let write = |value: &str| instance(vec![("R", scalar(CimBaseType::Reference), Some(path(value)))]).to_cim_xml();
    for (value, expected) in [
        ("Win32_X", r#"<CLASSNAME NAME="Win32_X"></CLASSNAME>"#),
        (
            "Win32_X='a:b'",
            r#"<INSTANCENAME CLASSNAME="Win32_X"><KEYVALUE VALUETYPE="string">a:b</KEYVALUE></INSTANCENAME>"#,
        ),
        (
            "root/cimv2:Win32_X.A=1",
            r#"<LOCALINSTANCEPATH><LOCALNAMESPACEPATH><NAMESPACE NAME="root"></NAMESPACE><NAMESPACE NAME="cimv2"></NAMESPACE></LOCALNAMESPACEPATH><INSTANCENAME CLASSNAME="Win32_X"><KEYBINDING NAME="A"><KEYVALUE VALUETYPE="numeric">1</KEYVALUE></KEYBINDING></INSTANCENAME></LOCALINSTANCEPATH>"#,
        ),
        (
            "\\\\.\\root:Win32_X",
            r#"<CLASSPATH><NAMESPACEPATH><HOST>.</HOST><LOCALNAMESPACEPATH><NAMESPACE NAME="root"></NAMESPACE></LOCALNAMESPACEPATH></NAMESPACEPATH><CLASSNAME NAME="Win32_X"></CLASSNAME></CLASSPATH>"#,
        ),
    ] {
        assert_eq!(
            write(value).expect(value),
            format!(
                r#"<INSTANCE CLASSNAME="Iw_All"><PROPERTY.REFERENCE NAME="R"><VALUE.REFERENCE>{expected}</VALUE.REFERENCE></PROPERTY.REFERENCE></INSTANCE>"#
            )
        );
    }
    for value in [
        "",
        "\\\\",
        "\\\\srv",
        "\\\\srv\\root",
        "A.",
        "A.B",
        "A.B=",
        "A.B=x",
        "A.B=\"x",
        "A.B=\"x\\",
        "A.B=\"x\"y",
        "A.B=1,",
        "A=",
        "A=@x",
        ":",
        "a b",
        "A.B=\"é",
        "é\"",
        "\\\\é\"",
    ] {
        assert!(write(value).is_err(), "{value}");
    }
}

#[test]
fn what_xml_cannot_hold() {
    for (base, value) in [
        (CimBaseType::String, text("a\u{1}b")),
        (CimBaseType::Char16, CimValue::Char16(0xD800)),
        (CimBaseType::Char16, CimValue::Char16(0)),
        (CimBaseType::Real32, CimValue::Real32(f32::INFINITY)),
        (CimBaseType::Real64, CimValue::Real64(f64::NAN)),
    ] {
        assert!(instance(vec![("V", scalar(base), Some(value))]).to_cim_xml().is_err());
    }
}
