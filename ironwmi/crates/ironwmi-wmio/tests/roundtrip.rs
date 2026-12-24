//! Round trips of objects built in code, and malformed inputs.

use ironwmi_wmio::*;

fn string() -> CimType {
    CimBaseType::String.into()
}

/// `class Widget : Thing` with properties of every kind and one method.
fn widget_class() -> ClassPart {
    let mut class = ClassPart {
        name: Some("Widget".into()),
        derivation: vec!["Thing".into()],
        qualifiers: vec![
            Qualifier::flag("dynamic", QualifierFlavor::PROPAGATE_TO_INSTANCE),
            Qualifier::new(
                "provider",
                QualifierFlavor::empty(),
                string(),
                CimValue::String("cimwin32".into()),
            ),
        ],
        properties: vec![],
        encoded: None,
    };
    let mut order = 0u16;
    let mut add = |name: &str, cim_type: CimType, default: Option<CimValue>| {
        let mut property = Property::new(name, cim_type, order, 1);
        property
            .qualifiers
            .push(Qualifier::cimtype(format!("{:#x}", cim_type.to_u32())));
        if let Some(default) = default {
            property.nd = NdFlags::empty();
            property.default = Some(default);
        }
        order += 1;
        class.properties.push(property);
    };
    add("Name", string(), None);
    add("Flag", CimBaseType::Boolean.into(), Some(CimValue::Boolean(false)));
    add("Small", CimBaseType::Sint8.into(), Some(CimValue::Sint8(-1)));
    add("Byte", CimBaseType::Uint8.into(), None);
    add("Short", CimBaseType::Sint16.into(), None);
    add("Word", CimBaseType::Uint16.into(), None);
    add("Long", CimBaseType::Uint64.into(), Some(CimValue::Uint64(1 << 40)));
    add("Signed", CimBaseType::Sint64.into(), None);
    add("Ratio", CimBaseType::Real32.into(), None);
    add("Precise", CimBaseType::Real64.into(), Some(CimValue::Real64(0.125)));
    add(
        "Letter",
        CimBaseType::Char16.into(),
        Some(CimValue::Char16(u16::from(b'W'))),
    );
    add("Created", CimBaseType::DateTime.into(), None);
    add("Owner", CimBaseType::Reference.into(), None);
    add("Ünïcode€", string(), Some(CimValue::String("välue €".into())));
    add("Tags", CimType::array_of(CimBaseType::String), None);
    add("Counts", CimType::array_of(CimBaseType::Sint32), None);
    add("Embedded", CimBaseType::Object.into(), None);
    add("Children", CimType::array_of(CimBaseType::Object), None);
    class.sort_properties();
    class
}

fn parameters(properties: Vec<Property>) -> ObjectBlock {
    ObjectBlock::class(ClassType {
        parent: ClassAndMethods::default(),
        current: ClassAndMethods {
            class: ClassPart {
                name: Some("__PARAMETERS".into()),
                derivation: vec![],
                qualifiers: vec![Qualifier::flag("abstract", QualifierFlavor::empty())],
                properties,
                encoded: None,
            },
            methods: vec![],
        },
    })
}

fn widget_class_object() -> ObjectBlock {
    let mut input = Property::new("Force", CimBaseType::Boolean.into(), 0, 0);
    input.qualifiers.push(Qualifier::flag("in", QualifierFlavor::empty()));
    let output = Property::new("ReturnValue", CimBaseType::Uint32.into(), 0, 0);
    let parent = ClassPart {
        name: Some("Thing".into()),
        ..ClassPart::default()
    };
    ObjectBlock {
        flags: ObjectFlags::CLASS | ObjectFlags::DECORATED,
        decoration: Some(Decoration {
            server: "SERVER".into(),
            namespace: "ROOT\\cimv2".into(),
        }),
        encoding: Encoding::Class(ClassType {
            parent: ClassAndMethods {
                class: parent,
                methods: vec![],
            },
            current: ClassAndMethods {
                class: widget_class(),
                methods: vec![
                    Method {
                        name: "Reset".into(),
                        flags: MethodFlags::empty(),
                        origin: 1,
                        qualifiers: vec![Qualifier::flag(
                            "Implemented",
                            QualifierFlavor::PROPAGATE_TO_DERIVED_CLASS,
                        )],
                        input: Some(parameters(vec![input])),
                        output: Some(parameters(vec![output])),
                    },
                    Method {
                        name: "Ping".into(),
                        flags: MethodFlags::PROPAGATED,
                        origin: 0,
                        qualifiers: vec![],
                        input: None,
                        output: None,
                    },
                ],
            },
        }),
    }
}

fn roundtrip_unit(object: ObjectBlock) -> Vec<u8> {
    let unit = EncodingUnit { object };
    let bytes = encode_vec(&unit).expect("encode");
    assert_eq!(decode_exact::<EncodingUnit>(&bytes).expect("decode"), unit);
    bytes
}

#[test]
fn class_roundtrip() {
    let bytes = roundtrip_unit(widget_class_object());
    assert_eq!(bytes[..4], SIGNATURE.to_le_bytes());
    assert_eq!(
        u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize,
        bytes.len() - 8
    );
}

fn widget_instance() -> InstanceType {
    let class = widget_class();
    let embedded = ObjectBlock::instance(InstanceType {
        class: ClassPart {
            name: Some("Part".into()),
            properties: vec![Property::new("Size", CimBaseType::Uint32.into(), 0, 0)],
            ..ClassPart::default()
        },
        instance: InstancePart {
            class_name: "Part".into(),
            values: vec![InstanceProperty::value(CimValue::Uint32(7))],
            ..InstancePart::default()
        },
    });
    let value_of = |name: &str| -> InstanceProperty {
        match name {
            "Name" => InstanceProperty::value(CimValue::String("w1".into())),
            "Flag" => InstanceProperty::value(CimValue::Boolean(true)),
            "Small" => InstanceProperty::default_value(),
            "Byte" => InstanceProperty::value(CimValue::Uint8(0xAB)),
            "Short" => InstanceProperty::value(CimValue::Sint16(-2)),
            "Word" => InstanceProperty::null(),
            "Long" => InstanceProperty::value(CimValue::Uint64(u64::MAX)),
            "Signed" => InstanceProperty::value(CimValue::Sint64(-3)),
            "Ratio" => InstanceProperty::value(CimValue::Real32(0.5)),
            "Precise" => InstanceProperty::default_value(),
            "Letter" => InstanceProperty::value(CimValue::Char16(0x263A)),
            "Created" => InstanceProperty::value(CimValue::DateTime("20261220101500.000000+060".into())),
            "Owner" => InstanceProperty::value(CimValue::Reference("Thing.Name=\"owner\"".into())),
            "Ünïcode€" => InstanceProperty::value(CimValue::String("ѧ".into())),
            "Tags" => InstanceProperty::value(CimValue::Array(vec![
                CimValue::String("key".into()),
                CimValue::String("".into()),
                CimValue::String("tag".into()),
            ])),
            "Counts" => InstanceProperty::value(CimValue::Array(vec![CimValue::Sint32(-1), CimValue::Sint32(9)])),
            "Embedded" => InstanceProperty::value(CimValue::Object(Box::new(embedded.clone()))),
            "Children" => InstanceProperty::value(CimValue::Array(vec![
                CimValue::Object(Box::new(embedded.clone())),
                CimValue::Object(Box::new(widget_class_object())),
            ])),
            other => panic!("unexpected property {other}"),
        }
    };
    let values = class.properties.iter().map(|p| value_of(&p.name)).collect();
    InstanceType {
        class,
        instance: InstancePart {
            flags: 0,
            class_name: "Widget".into(),
            values,
            qualifiers: vec![Qualifier::flag("Volatile", QualifierFlavor::empty())],
            property_qualifiers: None,
        },
    }
}

#[test]
fn instance_roundtrip() {
    let instance = widget_instance();
    assert_eq!(instance.get("small"), Some(&CimValue::Sint8(-1)));
    assert_eq!(instance.get("Word"), None);
    roundtrip_unit(ObjectBlock::instance(instance));
}

#[test]
fn instance_property_qualifiers_roundtrip() {
    let mut instance = widget_instance();
    let mut sets = vec![vec![]; instance.class.properties.len()];
    sets[1] = vec![Qualifier::flag("test", QualifierFlavor::empty())];
    instance.instance.property_qualifiers = Some(sets);
    roundtrip_unit(ObjectBlock::instance(instance));
}

#[test]
fn instance_without_class() {
    let instance = widget_instance();
    let no_class = InstanceNoClass {
        flags: ObjectFlags::INSTANCE | ObjectFlags::DECORATED,
        decoration: Some(Decoration::default()),
        instance: instance.instance.clone(),
    };
    let mut buf = WriteBuf::new();
    no_class.encode(&instance.class, &mut buf).unwrap();
    let mut cursor = ReadCursor::new(buf.as_slice());
    assert_eq!(InstanceNoClass::decode(&mut cursor, &instance.class).unwrap(), no_class);
    assert!(cursor.is_empty());

    // It is the tail of the full encoding.
    let full = encode_vec(&ObjectBlock {
        flags: ObjectFlags::INSTANCE,
        decoration: Some(Decoration::default()),
        encoding: Encoding::Instance(instance),
    })
    .unwrap();
    let instance_part = buf.len() - 1 - 4;
    assert_eq!(full[full.len() - instance_part..], buf.as_slice()[1 + 4..]);
}

#[test]
fn invalid_instances_are_rejected() {
    let mut instance = widget_instance();
    instance.instance.values.pop();
    assert!(encode_vec(&ObjectBlock::instance(instance)).is_err());

    let mut instance = widget_instance();
    let byte = instance.class.position("Byte").unwrap();
    instance.instance.values[byte] = InstanceProperty::default();
    assert!(encode_vec(&ObjectBlock::instance(instance)).is_err());

    let mut instance = widget_instance();
    instance.instance.property_qualifiers = Some(vec![vec![]]);
    assert!(encode_vec(&ObjectBlock::instance(instance)).is_err());
}

#[test]
fn nesting_is_limited() {
    let leaf = || InstanceType {
        class: ClassPart {
            name: Some("Node".into()),
            properties: vec![Property::new("Child", CimBaseType::Object.into(), 0, 0)],
            ..ClassPart::default()
        },
        instance: InstancePart {
            class_name: "Node".into(),
            values: vec![InstanceProperty::null()],
            ..InstancePart::default()
        },
    };
    let mut object = ObjectBlock::instance(leaf());
    for depth in 1..=MAX_DEPTH + 1 {
        let mut parent = leaf();
        parent.instance.values[0] = InstanceProperty::value(CimValue::Object(Box::new(object)));
        object = ObjectBlock::instance(parent);
        let bytes = encode_vec(&object).unwrap();
        let decoded = decode_exact::<ObjectBlock>(&bytes);
        if depth <= MAX_DEPTH {
            assert_eq!(decoded.unwrap(), object);
        } else {
            assert!(decoded.is_err());
        }
    }
}

#[test]
fn malformed_objects_are_rejected() {
    let bytes = encode_vec(&EncodingUnit {
        object: widget_class_object(),
    })
    .unwrap();

    let mut bad_signature = bytes.clone();
    bad_signature[0] = 0;
    assert!(decode_exact::<EncodingUnit>(&bad_signature).is_err());

    for flags in [0x00, 0x03, 0x04] {
        let mut bad_flags = bytes.clone();
        bad_flags[8] = flags;
        assert!(decode_exact::<EncodingUnit>(&bad_flags).is_err());
    }

    // Every truncation fails without panicking.
    for len in 0..bytes.len() {
        assert!(decode_exact::<EncodingUnit>(&bytes[..len]).is_err());
    }

    // Corrupting any octet never panics.
    for i in 8..bytes.len() {
        let mut corrupted = bytes.clone();
        corrupted[i] ^= 0xA5;
        let _ = decode_exact::<EncodingUnit>(&corrupted);
    }
}

#[test]
fn spawn_and_set_method_parameters() {
    let object = widget_class_object();
    let class = object.as_class().expect("class");
    assert_eq!(class.name(), Some("Widget"));
    let method = class.method("reset").expect("method");
    let mut input = method.input_parameters().expect("input parameters");
    assert_eq!(input.class_name(), "__PARAMETERS");
    assert_eq!(input.get("Force"), None);
    input.set("Force", CimValue::Boolean(true)).expect("set");
    assert_eq!(input.get("force"), Some(&CimValue::Boolean(true)));
    assert!(matches!(
        input.set("Force", CimValue::String("yes".into())),
        Err(PropertyError::Type { .. })
    ));
    // It may be a password.
    for value in [
        CimValue::String("s3cret".into()),
        CimValue::Array(vec![CimValue::String("s3cret".into())]),
    ] {
        let error = input.set("Force", value).expect_err("another type");
        assert!(!error.to_string().contains("s3cret"), "{error}");
        assert!(!format!("{error:?}").contains("s3cret"), "{error:?}");
        assert!(error.to_string().contains("String"), "{error}");
    }
    assert!(matches!(
        input.set("Missing", CimValue::Boolean(true)),
        Err(PropertyError::Unknown { .. })
    ));
    assert!(class.method("Ping").expect("Ping").input_parameters().is_none());
    roundtrip_unit(ObjectBlock::instance(input));
}

#[test]
fn conform_values() {
    let uint32 = CimType::from(CimBaseType::Uint32);
    assert_eq!(CimValue::Sint32(5).conform(uint32), Ok(CimValue::Uint32(5)));
    assert_eq!(CimValue::Sint32(-1).conform(uint32), Err(CimValue::Sint32(-1)));
    assert_eq!(
        CimValue::String("x".into()).conform(CimBaseType::Reference.into()),
        Ok(CimValue::Reference("x".into()))
    );
    let array = CimType::array_of(CimBaseType::Uint8);
    assert_eq!(
        CimValue::Array(vec![CimValue::Sint32(1), CimValue::Sint32(2)]).conform(array),
        Ok(CimValue::Array(vec![CimValue::Uint8(1), CimValue::Uint8(2)]))
    );
    assert_eq!(CimValue::Uint16(7).as_u64(), Some(7));
}

#[test]
fn instance_properties_iterate_in_order() {
    let instance = widget_instance();
    let names: Vec<_> = instance.properties().map(|(name, _)| name).collect();
    let expected: Vec<_> = instance.class.properties.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, expected);
    for (name, value) in instance.properties() {
        assert_eq!(value, instance.get(name));
    }
}

/// Embedded objects decoded for one object are bounded in all ([`MAX_DECODED_BYTES`]): heap references can share
/// one embedded object at every level of nesting, which decoded without a bound grows exponentially.
#[test]
fn embedded_objects_are_bounded_in_all() {
    let big = ObjectBlock::instance(InstanceType {
        class: ClassPart {
            name: Some("Blob".into()),
            properties: vec![Property::new("Data", string(), 0, 0)],
            ..ClassPart::default()
        },
        instance: InstancePart {
            class_name: "Blob".into(),
            values: vec![InstanceProperty::value(CimValue::String("x".repeat(1 << 20)))],
            ..InstancePart::default()
        },
    });
    let holder = |count: usize| {
        ObjectBlock::instance(InstanceType {
            class: ClassPart {
                name: Some("Holder".into()),
                properties: vec![Property::new("Parts", CimType::array_of(CimBaseType::Object), 0, 0)],
                ..ClassPart::default()
            },
            instance: InstancePart {
                class_name: "Holder".into(),
                values: vec![InstanceProperty::value(CimValue::Array(vec![
                    CimValue::Object(
                        Box::new(big.clone())
                    );
                    count
                ]))],
                ..InstancePart::default()
            },
        })
    };
    // Each part counts twice: the embedded object and its string.
    let within = MAX_DECODED_BYTES / (2 << 20) - 1;
    roundtrip_unit(holder(within));
    let bytes = encode_vec(&EncodingUnit {
        object: holder(within + 2),
    })
    .expect("encode");
    assert!(decode_exact::<EncodingUnit>(&bytes).is_err());
    // The bound is per object: the next one decodes again.
    roundtrip_unit(holder(1));
}

/// Heap references can share one string: an array of 100 references to one 1 MiB string used to decode to
/// 100 MiB from 1 MiB of input. Strings count against [`MAX_DECODED_BYTES`] each time they are referenced.
#[test]
fn shared_strings_are_bounded_in_all() {
    const COUNT: usize = 100;
    let instance = ObjectBlock::instance(InstanceType {
        class: ClassPart {
            name: Some("Shared".into()),
            properties: vec![
                Property::new("Big", string(), 0, 0),
                Property::new("Many", CimType::array_of(CimBaseType::String), 1, 0),
            ],
            ..ClassPart::default()
        },
        instance: InstancePart {
            class_name: "Shared".into(),
            values: vec![
                InstanceProperty::value(CimValue::String("y".repeat(1 << 20))),
                InstanceProperty::value(CimValue::Array(vec![CimValue::String("x".into()); COUNT])),
            ],
            ..InstancePart::default()
        },
    });
    let mut bytes = encode_vec(&EncodingUnit { object: instance }).expect("encode");
    // The array: its count, then references 3 octets apart (each "x" is encoded 00 'x' 00).
    let u32_at = |b: &[u8], i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let array = (0..bytes.len() - 4 * (COUNT + 1))
        .find(|&i| {
            u32_at(&bytes, i) == COUNT as u32
                && (1..COUNT).all(|k| u32_at(&bytes, i + 4 * (k + 1)) == u32_at(&bytes, i + 4) + 3 * k as u32)
        })
        .expect("the array of references");
    let first_x = bytes
        .windows(3)
        .position(|w| w == [0, b'x', 0])
        .expect("the first string of the array");
    let heap_base = first_x - u32_at(&bytes, array + 4) as usize;
    let big = bytes
        .windows(4)
        .position(|w| w == [0, b'y', b'y', b'y'])
        .expect("the big string");
    let big_ref = u32::try_from(big - heap_base).unwrap();
    for k in 0..COUNT {
        let at = array + 4 * (k + 1);
        bytes[at..at + 4].copy_from_slice(&big_ref.to_le_bytes());
    }
    assert!(decode_exact::<EncodingUnit>(&bytes).is_err());
}

/// The budget is per object for every decoder: instances decoded without their class (as a smart enumeration
/// does) used to draw on a budget that only `ObjectBlock` refilled, so that a thread decoding enough of them
/// refused valid ones.
#[test]
fn the_budget_is_refilled_for_each_instance_without_class() {
    let part = ObjectBlock::instance(InstanceType {
        class: ClassPart {
            name: Some("Blob".into()),
            properties: vec![Property::new("Data", string(), 0, 0)],
            ..ClassPart::default()
        },
        instance: InstancePart {
            class_name: "Blob".into(),
            values: vec![InstanceProperty::value(CimValue::String("x".repeat(1 << 20)))],
            ..InstancePart::default()
        },
    });
    let class = ClassPart {
        name: Some("Holder".into()),
        properties: vec![Property::new("Parts", CimType::array_of(CimBaseType::Object), 0, 0)],
        ..ClassPart::default()
    };
    // About a quarter of the budget each.
    let no_class = InstanceNoClass {
        flags: ObjectFlags::INSTANCE,
        decoration: None,
        instance: InstancePart {
            class_name: "Holder".into(),
            values: vec![InstanceProperty::value(CimValue::Array(vec![
                CimValue::Object(
                    Box::new(part)
                );
                MAX_DECODED_BYTES
                    / (8 << 20)
            ]))],
            ..InstancePart::default()
        },
    };
    let mut buf = WriteBuf::new();
    no_class.encode(&class, &mut buf).unwrap();
    for _ in 0..6 {
        InstanceNoClass::decode(&mut ReadCursor::new(buf.as_slice()), &class).expect("decode");
    }
    // And bounded: one over the budget is refused.
    let mut over = no_class.clone();
    let Some(CimValue::Array(parts)) = over.instance.values[0].value.as_mut() else {
        panic!("the array")
    };
    let part = parts[0].clone();
    parts.resize(MAX_DECODED_BYTES / (2 << 20) + 2, part);
    let mut buf = WriteBuf::new();
    over.encode(&class, &mut buf).unwrap();
    assert!(InstanceNoClass::decode(&mut ReadCursor::new(buf.as_slice()), &class).is_err());
}
