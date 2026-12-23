//! Pages of objects that are each within the bound of an object, but not together.

#![expect(clippy::unwrap_used, reason = "test code")]

use ironmsrpc_dcom::{MInterfacePointer, ObjRef, ObjRefKind, OrpcThat};
use ironmsrpc_ndr::{ConformantVaryingArray, NdrEncoder, NdrSyntax};
use ironwmi_pdu::{EnumNextResponse, ObjectArrayDecoder, ObjectArrayEncoder};
use ironwmi_wmio::{
    CimBaseType, CimValue, ClassPart, Decode as _, EncodingUnit, InstancePart, InstanceProperty, InstanceType, NdFlags,
    ObjectBlock, Property, ReadCursor, SIGNATURE, encode_vec,
};

fn read_length(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

fn instance(class: &str, value: &str) -> InstanceType {
    InstanceType {
        class: ClassPart {
            name: Some(class.into()),
            properties: vec![Property::new("Name", CimBaseType::String.into(), 0, 0)],
            ..ClassPart::default()
        },
        instance: InstancePart {
            class_name: class.into(),
            values: vec![InstanceProperty::value(CimValue::String(value.into()))],
            ..InstancePart::default()
        },
    }
}

/// An object of some 40 KB with 1000 references to a string of 20,000 characters: 20 MB of text.
fn large() -> Vec<u8> {
    let count = 1000u16;
    let mut object = InstanceType::of_class(ClassPart {
        name: Some("A".into()),
        properties: (0..count)
            .map(|i| Property::new(format!("P{i:04}"), CimBaseType::String.into(), i, 0))
            .collect(),
        ..ClassPart::default()
    });
    for (i, value) in object.instance.values.iter_mut().enumerate() {
        *value = InstanceProperty::value(CimValue::String("x".repeat(if i == 0 { 20_000 } else { 0 })));
    }
    let mut bytes = encode_vec(&ObjectBlock::instance(object)).unwrap();
    let at = 1 + read_length(&bytes, 1) + 9 + usize::from(count).div_ceil(4);
    for i in 1..usize::from(count) {
        bytes.copy_within(at..at + 4, at + 4 * i);
    }
    bytes
}

/// A response of `IEnumWbemClassObject::Next` with `block` `count` times, encoded as it is.
fn page(block: &[u8], count: u32) -> Vec<u8> {
    let mut object_data = SIGNATURE.to_le_bytes().to_vec();
    object_data.extend_from_slice(&u32::try_from(block.len()).unwrap().to_le_bytes());
    object_data.extend_from_slice(block);
    let pointer = MInterfacePointer::from_objref(&ObjRef {
        iid: ironwmi_pdu::IID_IWBEM_CLASS_OBJECT,
        kind: ObjRefKind::Custom {
            clsid: ironwmi_pdu::CLSID_WBEM_CLASS_OBJECT_UNMARSHALER,
            object_data,
        },
    });
    let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
    e.write_value(&OrpcThat {
        flags: 0,
        extensions: None,
    })
    .unwrap();
    e.write_value(&ConformantVaryingArray {
        max_count: count as usize,
        offset: 0,
        items: vec![Some(pointer); count as usize],
    })
    .unwrap();
    e.write_u32(count);
    e.write_u32(0);
    e.as_slice().to_vec()
}

/// An ObjectArray with `block`, an instance with its class, `count` times.
fn array(block: &[u8], count: u32) -> Vec<u8> {
    let len = |n: usize| u32::try_from(n).unwrap().to_le_bytes();
    let mut out = ObjectArrayEncoder::new().encode(&[]).unwrap()[..42].to_vec();
    out.extend_from_slice(&count.to_le_bytes());
    for _ in 0..count {
        out.extend_from_slice(&len(9));
        out.extend_from_slice(&len(24 + block.len()));
        out.push(2);
        out.extend_from_slice(&len(24));
        out.extend_from_slice(&len(block.len()));
        out.extend_from_slice(&[7; 16]);
        out.extend_from_slice(block);
    }
    out
}

#[test]
fn the_objects_of_a_page_share_a_bound() {
    let block = large();
    assert!(block.len() < 100_000);
    let object = EncodingUnit::new(ObjectBlock::decode(&mut ReadCursor::new(&block)).unwrap());
    let response = EnumNextResponse::decode(&page(&block, 1)).unwrap();
    assert_eq!(response.objects, core::slice::from_ref(&object));
    assert!(EnumNextResponse::decode(&page(&block, 30)).is_err());

    let mut decoder = ObjectArrayDecoder::new();
    assert_eq!(decoder.decode(&array(&block, 1)).unwrap(), [object]);
    assert!(decoder.decode(&array(&block, 30)).is_err());
    // The bound is that of one array.
    assert!(decoder.decode(&array(&block, 1)).is_ok());
}

/// A page of ordinary objects may hold more than the bound of one of them.
#[test]
fn large_pages_are_accepted() {
    let object = encode_vec(&ObjectBlock::instance(instance("Big", &"x".repeat(1 << 20)))).unwrap();
    assert_eq!(ObjectArrayDecoder::new().decode(&array(&object, 80)).unwrap().len(), 80);
}

/// A class that is small only until it is decoded, and instances sent without it.
#[test]
fn copies_of_a_class_count_as_decoded() {
    let count = 400u16;
    let embedded = instance("Big", &"x".repeat(40_000));
    let object = InstanceType::of_class(ClassPart {
        name: Some("A".into()),
        properties: (0..count)
            .map(|i| {
                let value = if i == 0 {
                    embedded.clone()
                } else {
                    instance("Small", "")
                };
                Property {
                    nd: NdFlags::empty(),
                    default: Some(CimValue::Object(Box::new(ObjectBlock::instance(value)))),
                    ..Property::new(format!("P{i:04}"), CimBaseType::Object.into(), i, 0)
                }
            })
            .collect(),
        ..ClassPart::default()
    });
    let mut bytes = encode_vec(&ObjectBlock::instance(object)).unwrap();
    // The flags; the lengths, name, derivation, qualifiers and lookup table of the class; its NdTable.
    let at = 1 + 13 + 4 + 4 + 4 + 8 * usize::from(count) + usize::from(count).div_ceil(4);
    for i in 1..usize::from(count) {
        bytes.copy_within(at..at + 4, at + 4 * i);
    }
    let first = ObjectBlock::decode(&mut ReadCursor::new(&bytes)).unwrap();
    let Some(CimValue::Object(last)) = first.as_instance().unwrap().get("P0399") else {
        panic!("no object")
    };
    assert_eq!(last.as_instance(), Some(&embedded));
    let first = EncodingUnit::new(first);
    let encode = |copies: usize| ObjectArrayEncoder::new().encode(&vec![first.clone(); copies]).unwrap();
    assert_eq!(ObjectArrayDecoder::new().decode(&encode(2)).unwrap().len(), 2);
    let over = encode(11);
    assert!(over.len() < 200_000);
    assert!(ObjectArrayDecoder::new().decode(&over).is_err());
}
