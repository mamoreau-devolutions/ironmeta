//! Known vectors: the examples of [MS-WMIO] 3 (classes `Base` and `MyClass`), 3.1 (an instance of `MyClass`)
//! and 3.2 (class `MyClass2` with a method), taken from the specification as published.
//!
//! The examples were edited by hand in the specification: the `ObjectEncodingLength` of `Base` exceeds the
//! octets given, objects end with garbage, the heap of `MyClass` ends with 6 unreferenced octets and
//! `MethodCountPadding` holds random values. The tests account for each.

use ironwmi_wmio::*;

const BASE: &[u8] = include_bytes!("vectors/base.bin");
const MY_CLASS: &[u8] = include_bytes!("vectors/myclass.bin");
const INSTANCE: &[u8] = include_bytes!("vectors/instance.bin");
const MY_CLASS2: &[u8] = include_bytes!("vectors/methods.bin");

/// Offset of the first class part in the examples: signature, length, flags and the decoration
/// ("DPRAVAT-DEV", "ROOT").
const FIRST_PART: usize = 8 + 1 + 13 + 6;

fn object_block(bytes: &[u8]) -> ObjectBlock {
    ObjectBlock::decode(&mut ReadCursor::new(&bytes[8..])).expect("example decodes")
}

fn class_type(object: &ObjectBlock) -> &ClassType {
    match &object.encoding {
        Encoding::Class(class) => class,
        Encoding::Instance(_) => panic!("not a class"),
    }
}

fn cimtype(name: &str, propagated: bool) -> Qualifier {
    let mut qualifier = Qualifier::cimtype(name);
    qualifier.flavor.set(QualifierFlavor::ORIGIN_PROPAGATED, propagated);
    qualifier
}

fn key(propagated: bool) -> Qualifier {
    let mut flavor = QualifierFlavor::PROPAGATE_TO_INSTANCE
        | QualifierFlavor::PROPAGATE_TO_DERIVED_CLASS
        | QualifierFlavor::NOT_OVERRIDABLE;
    flavor.set(QualifierFlavor::ORIGIN_PROPAGATED, propagated);
    Qualifier::flag("key", flavor)
}

fn decoration() -> Option<Decoration> {
    Some(Decoration {
        server: "DPRAVAT-DEV".into(),
        namespace: "ROOT".into(),
    })
}

fn base_part() -> ClassPart {
    ClassPart {
        name: Some("Base".into()),
        derivation: vec![],
        qualifiers: vec![],
        properties: vec![Property {
            qualifiers: vec![cimtype("sint32", false), key(false)],
            ..Property::new("Id", CimBaseType::Sint32.into(), 0, 0)
        }],
        encoded: None,
    }
}

fn my_class_part() -> ClassPart {
    let string = CimType::from(CimBaseType::String);
    ClassPart {
        name: Some("MyClass".into()),
        derivation: vec!["Base".into()],
        qualifiers: vec![Qualifier::new(
            "Description",
            QualifierFlavor::empty(),
            string,
            CimValue::String("MyClass Example".into()),
        )],
        properties: vec![
            Property {
                qualifiers: vec![cimtype("uint32", false)],
                ..Property::new("Array", CimType::array_of(CimBaseType::Uint32), 3, 1)
            },
            Property {
                qualifiers: vec![
                    cimtype("string", false),
                    Qualifier::flag("read", QualifierFlavor::empty()),
                    Qualifier::flag("write", QualifierFlavor::empty()),
                ],
                ..Property::new("Data1", string, 1, 1)
            },
            Property {
                qualifiers: vec![cimtype("string", false)],
                nd: NdFlags::empty(),
                default: Some(CimValue::String("defaultValue".into())),
                ..Property::new("Data2", string, 2, 1)
            },
            Property {
                inherited: true,
                qualifiers: vec![cimtype("sint32", true), key(true)],
                nd: NdFlags::NULL | NdFlags::DEFAULT,
                ..Property::new("Id", CimBaseType::Sint32.into(), 0, 0)
            },
        ],
        encoded: None,
    }
}

#[test]
fn base_class() {
    // The ObjectEncodingLength (0xD0) exceeds the octets of the example.
    assert!(
        EncodingUnit::decode(&mut ReadCursor::new(BASE))
            .unwrap_err()
            .is_incomplete()
    );

    let object = object_block(BASE);
    assert_eq!(object.flags, ObjectFlags::CLASS | ObjectFlags::DECORATED);
    assert_eq!(object.decoration, decoration());
    let class = class_type(&object);
    assert_eq!(class.parent, ClassAndMethods::default());
    assert_eq!(class.current.class, base_part());
    assert!(class.current.methods.is_empty());

    // Byte-exact re-encoding, but for the unused bits of the NdTable (0x05 for one property), the random
    // MethodCountPadding of the current class (0x0034) and the garbage after the object.
    let mut expected = BASE[8..8 + 1 + 19 + 29 + 12 + 0x66 + 12].to_vec();
    let nd_table = 1 + 19 + 29 + 12 + 33;
    assert_eq!(expected[nd_table], 0x05);
    expected[nd_table] = 0x01;
    let padding = 1 + 19 + 29 + 12 + 0x66 + 6;
    assert_eq!(expected[padding], 0x34);
    expected[padding] = 0;
    let mut canonical = object.clone();
    canonical.clear_encodings();
    assert_eq!(encode_vec(&canonical).unwrap(), expected);

    // Unchanged, the class parts are written back as decoded (so with the original NdTable octet).
    let verbatim = encode_vec(&object).unwrap();
    assert_eq!(verbatim[..padding], BASE[8..8 + padding]);
}

#[test]
fn derived_class() {
    let unit = EncodingUnit::decode(&mut ReadCursor::new(MY_CLASS)).unwrap();
    let class = class_type(&unit.object);
    assert_eq!(class.parent.class, base_part());
    assert_eq!(class.current.class, my_class_part());
    assert!(class.current.methods.is_empty());

    // The ClassPart of MyClass re-encodes byte for byte, once the 6 unreferenced octets at the end of its
    // heap are removed (EncodingLength 0x176 -> 0x170, HeapLength 0x111 -> 0x10B).
    let start = FIRST_PART + 0x66 + 12;
    let heap_length_at = 13 + 14 + 17 + 36 + 17;
    let mut expected = MY_CLASS[start..start + 0x176 - 6].to_vec();
    assert_eq!(expected[heap_length_at..heap_length_at + 4], [0x11, 0x01, 0x00, 0x80]);
    expected[..4].copy_from_slice(&0x170u32.to_le_bytes());
    expected[heap_length_at..heap_length_at + 4].copy_from_slice(&0x8000_010Bu32.to_le_bytes());
    let mut canonical = ObjectBlock::class(class.clone());
    canonical.clear_encodings();
    let encoded = encode_vec(&canonical).unwrap();
    let current = 1 + 0x66 + 12;
    assert_eq!(encoded[current..current + expected.len()], expected[..]);

    // Unchanged, the ClassPart is written back with its unreferenced octets; once changed, it is
    // re-encoded.
    let verbatim = encode_vec(&ObjectBlock::class(class.clone())).unwrap();
    assert_eq!(verbatim[current..current + 0x176], MY_CLASS[start..start + 0x176]);
    let mut changed = class.clone();
    changed.current.class.qualifiers.clear();
    let reencoded = encode_vec(&ObjectBlock::class(changed)).unwrap();
    assert_ne!(reencoded[current..current + 4], MY_CLASS[start..start + 4]);

    // The model round-trips.
    let reencoded = encode_vec(&unit).unwrap();
    assert_eq!(EncodingUnit::decode(&mut ReadCursor::new(&reencoded)).unwrap(), unit);
}

#[test]
fn instance() {
    let unit = EncodingUnit::decode(&mut ReadCursor::new(INSTANCE)).unwrap();
    assert_eq!(unit.object.flags, ObjectFlags::INSTANCE | ObjectFlags::DECORATED);
    assert_eq!(unit.object.decoration, decoration());
    let Encoding::Instance(instance) = &unit.object.encoding else {
        panic!("not an instance");
    };
    assert_eq!(instance.class, my_class_part());
    assert_eq!(
        instance.instance,
        InstancePart {
            flags: 0,
            class_name: "MyClass".into(),
            values: vec![
                InstanceProperty::value(CimValue::Array(vec![
                    CimValue::Uint32(1),
                    CimValue::Uint32(2),
                    CimValue::Uint32(3)
                ])),
                InstanceProperty::value(CimValue::String("StringField".into())),
                InstanceProperty::default_value(),
                InstanceProperty::value(CimValue::Sint32(123)),
            ],
            qualifiers: vec![],
            property_qualifiers: None,
        }
    );
    assert_eq!(instance.get("id"), Some(&CimValue::Sint32(123)));
    assert_eq!(instance.get("Data2"), Some(&CimValue::String("defaultValue".into())));
    assert_eq!(instance.get("Missing"), None);

    // The instance part re-encodes byte for byte.
    let encoded = encode_vec(&unit).unwrap();
    let instance_part = 0x49;
    assert_eq!(
        encoded[encoded.len() - instance_part..],
        INSTANCE[INSTANCE.len() - instance_part..]
    );
    assert_eq!(EncodingUnit::decode(&mut ReadCursor::new(&encoded)).unwrap(), unit);
}

/// As Windows spawns an instance: a property without a default value is NULL and default.
#[test]
fn new_instance() {
    let unit = EncodingUnit::decode(&mut ReadCursor::new(MY_CLASS)).unwrap();
    let mut instance = class_type(&unit.object).spawn_instance();
    let of = |name: &str, instance: &InstanceType| {
        let position = instance.class.properties.iter().position(|p| p.name == name);
        instance.instance.values[position.unwrap()].nd
    };
    assert_eq!(of("Id", &instance), NdFlags::NULL | NdFlags::DEFAULT);
    assert_eq!(of("Data2", &instance), NdFlags::DEFAULT);
    assert_eq!(instance.get("Id"), None);
    assert_eq!(instance.get("Data2"), Some(&CimValue::String("defaultValue".into())));
    instance.set("Id", CimValue::Sint32(5)).unwrap();
    assert_eq!(of("Id", &instance), NdFlags::empty());
    let bytes = encode_vec(&ObjectBlock::instance(instance.clone())).unwrap();
    let decoded = ObjectBlock::decode(&mut ReadCursor::new(&bytes)).unwrap();
    assert_eq!(decoded.as_instance(), Some(&instance));
}

#[test]
fn class_with_method() {
    let object = object_block(MY_CLASS2);
    let class = class_type(&object);
    assert_eq!(class.parent.class, my_class_part());
    assert_eq!(class.current.class.name.as_deref(), Some("MyClass2"));
    assert_eq!(class.current.class.derivation, ["MyClass", "Base"]);
    assert_eq!(class.current.class.properties.len(), 4);
    assert!(class.current.class.properties.iter().all(|p| p.inherited));

    let [restart] = class.current.methods.as_slice() else {
        panic!("one method expected");
    };
    assert_eq!(restart.name, "Restart");
    assert_eq!(restart.origin, 2);
    assert_eq!(
        restart.qualifiers,
        [
            Qualifier::flag("execute", QualifierFlavor::empty()),
            Qualifier::new(
                "performance",
                QualifierFlavor::empty(),
                CimType::array_of(CimBaseType::String),
                CimValue::Array(vec![
                    CimValue::String("fast".into()),
                    CimValue::String("sideffects".into())
                ]),
            ),
        ]
    );

    let input = class_type(restart.input.as_ref().unwrap());
    assert_eq!(input.current.class.name.as_deref(), Some("__PARAMETERS"));
    assert!(find_qualifier(&input.current.class.qualifiers, "abstract").is_some());
    let service_name = input.current.class.property("ServiceName").unwrap();
    assert_eq!(service_name.cim_type, CimBaseType::String.into());
    assert!(find_qualifier(&service_name.qualifiers, "in").is_some());
    assert_eq!(
        find_qualifier(&service_name.qualifiers, "ID").unwrap().value,
        CimValue::Sint32(0)
    );

    let output = class_type(restart.output.as_ref().unwrap());
    let names: Vec<_> = output
        .current
        .class
        .properties
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(names, ["ReturnValue", "Status"]);
    assert_eq!(
        output.current.class.property("ReturnValue").unwrap().cim_type,
        CimBaseType::Uint32.into()
    );

    let encoded = encode_vec(&object).unwrap();
    assert_eq!(ObjectBlock::decode(&mut ReadCursor::new(&encoded)).unwrap(), object);
}
