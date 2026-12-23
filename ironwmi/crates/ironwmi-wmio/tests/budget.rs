//! Small objects that would decode to much more than they hold, or take much time.

#![expect(clippy::unwrap_used, reason = "test code")]

use std::time::{Duration, Instant};

use ironwmi_wmio::{
    CimBaseType, CimType, CimValue, ClassPart, ClassType, Decode as _, InstancePart, InstanceProperty, InstanceType,
    Method, MethodFlags, ObjectBlock, Property, Qualifier, QualifierFlavor, ReadCursor, encode_vec,
};

/// An object with `count` properties of type `cim_type`, whose values all refer to that of the first.
fn shared_values(count: usize, cim_type: CimType, first: CimValue, others: &CimValue) -> Vec<u8> {
    let instance = InstanceType {
        class: ClassPart {
            name: Some("A".into()),
            properties: (0..count)
                .map(|i| Property::new(format!("P{i:04}"), cim_type, u16::try_from(i).unwrap(), 0))
                .collect(),
            ..ClassPart::default()
        },
        instance: InstancePart {
            class_name: "A".into(),
            values: core::iter::once(first)
                .chain(core::iter::repeat_n(others.clone(), count - 1))
                .map(InstanceProperty::value)
                .collect(),
            ..InstancePart::default()
        },
    };
    let mut bytes = encode_vec(&ObjectBlock::instance(instance)).unwrap();
    // The flags and the class; the length, flags and name of the instance; its NdTable.
    let at = 1 + read_length(&bytes, 1) + 9 + count.div_ceil(4);
    for i in 1..count {
        bytes.copy_within(at..at + 4, at + 4 * i);
    }
    bytes
}

fn read_length(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

#[test]
fn shared_arrays_are_bounded() {
    let array = CimValue::Array(vec![CimValue::Uint8(1); 100_000]);
    let ty = CimType::array_of(CimBaseType::Uint8);
    // Ten references are 4 MB of the budget; 200 are 80 MB.
    let within = shared_values(10, ty, array.clone(), &CimValue::Array(vec![]));
    let object = ObjectBlock::decode(&mut ReadCursor::new(&within)).unwrap();
    assert_eq!(object.as_instance().unwrap().get("P0009"), Some(&array));
    let over = shared_values(200, ty, array, &CimValue::Array(vec![]));
    assert!(over.len() < 200_000);
    assert!(ObjectBlock::decode(&mut ReadCursor::new(&over)).is_err());
}

/// Many methods with one set of qualifiers.
#[test]
fn shared_qualifiers_are_bounded() {
    let count = 2000;
    let mut class = ClassType::default();
    class.current.class.name = Some("A".into());
    class.current.methods = (0..count)
        .map(|i| Method {
            name: "key".into(),
            flags: MethodFlags::empty(),
            origin: 0,
            qualifiers: if i == 0 {
                vec![Qualifier::flag("key", QualifierFlavor::empty()); 10_000]
            } else {
                vec![]
            },
            input: None,
            output: None,
        })
        .collect();
    let mut bytes = encode_vec(&ObjectBlock::class(class)).unwrap();
    // The parent part and its methods, then the class part: the descriptions of the methods come next.
    let mut at = 1;
    for _ in 0..3 {
        at += read_length(&bytes, at);
    }
    at += 8;
    for i in 1..count {
        bytes.copy_within(at + 12..at + 16, at + i * 24 + 12);
    }
    assert!(bytes.len() < 250_000);
    assert!(ObjectBlock::decode(&mut ReadCursor::new(&bytes)).is_err());
}

#[test]
fn large_arrays_are_accepted() {
    let array = CimValue::Array(vec![CimValue::Uint8(1); 4_000_000]);
    let bytes = shared_values(
        1,
        CimType::array_of(CimBaseType::Uint8),
        array.clone(),
        &CimValue::Array(vec![]),
    );
    let object = ObjectBlock::decode(&mut ReadCursor::new(&bytes)).unwrap();
    assert_eq!(object.as_instance().unwrap().get("P0000"), Some(&array));
}

/// The time to read the properties does not grow with the square of their count.
#[test]
fn instances_with_many_properties() {
    let count = 60_000u16;
    let instance = InstanceType::of_class(ClassPart {
        name: Some("A".into()),
        properties: (0..count)
            .map(|i| Property::new(format!("P{i:06}"), CimBaseType::Uint8.into(), i, 0))
            .collect(),
        ..ClassPart::default()
    });
    let start = Instant::now();
    assert_eq!(instance.properties().count(), usize::from(count));
    assert!(start.elapsed() < Duration::from_secs(3), "{:?}", start.elapsed());
}
