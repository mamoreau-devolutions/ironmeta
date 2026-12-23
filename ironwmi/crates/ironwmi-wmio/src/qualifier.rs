//! Qualifiers and qualifier sets ([MS-WMIO] 2.2.59 to 2.2.64).

use bitflags::bitflags;
use ironwmi_core::{DecodeError, DecodeResult, EncodeResult, ReadCursor, WriteBuf};

use crate::cim::{CimType, CimValue, decode_value, encode_value};
use crate::heap::{HeapBuilder, HeapReader};

bitflags! {
    /// `QualifierFlavor` ([MS-WMIO] 2.2.62). Unknown bits are kept.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct QualifierFlavor: u8 {
        /// `WBEM_FLAVOR_FLAG_PROPAGATE_TO_INSTANCE`.
        const PROPAGATE_TO_INSTANCE = 0x01;
        /// `WBEM_FLAVOR_FLAG_PROPAGATE_TO_DERIVED_CLASS` (ToSubclass).
        const PROPAGATE_TO_DERIVED_CLASS = 0x02;
        /// `WBEM_FLAVOR_NOT_OVERRIDABLE`.
        const NOT_OVERRIDABLE = 0x10;
        /// `WBEM_FLAVOR_ORIGIN_PROPAGATED`: inherited, not set locally.
        const ORIGIN_PROPAGATED = 0x20;
        /// `WBEM_FLAVOR_ORIGIN_SYSTEM`.
        const ORIGIN_SYSTEM = 0x40;
        /// `WBEM_FLAVOR_AMENDED` (Translatable).
        const AMENDED = 0x80;
        const _ = !0;
    }
}

/// A qualifier ([MS-WMIO] 2.2.60).
#[derive(Debug, Clone, PartialEq)]
pub struct Qualifier {
    pub name: String,
    pub flavor: QualifierFlavor,
    pub cim_type: CimType,
    pub value: CimValue,
}

impl Qualifier {
    pub fn new(name: impl Into<String>, flavor: QualifierFlavor, cim_type: CimType, value: CimValue) -> Self {
        Self {
            name: name.into(),
            flavor,
            cim_type,
            value,
        }
    }

    /// The `CIMTYPE` qualifier that WMI attaches to every property and parameter, with flavor
    /// `PROPAGATE_TO_INSTANCE | PROPAGATE_TO_DERIVED_CLASS`.
    pub fn cimtype(type_name: impl Into<String>) -> Self {
        Self::new(
            "CIMTYPE",
            QualifierFlavor::PROPAGATE_TO_INSTANCE | QualifierFlavor::PROPAGATE_TO_DERIVED_CLASS,
            crate::CimBaseType::String.into(),
            CimValue::String(type_name.into()),
        )
    }

    /// A boolean qualifier set to TRUE, such as `key` or `abstract`.
    pub fn flag(name: impl Into<String>, flavor: QualifierFlavor) -> Self {
        Self::new(
            name,
            flavor,
            crate::CimBaseType::Boolean.into(),
            CimValue::Boolean(true),
        )
    }
}

/// Finds a qualifier by name, case-insensitively as WMI does.
pub fn find_qualifier<'a>(qualifiers: &'a [Qualifier], name: &str) -> Option<&'a Qualifier> {
    qualifiers.iter().find(|q| q.name.eq_ignore_ascii_case(name))
}

const CTX: &str = "QualifierSet";

/// Size, in octets, of the QualifierSet of `qualifiers`, its EncodingLength included.
pub(crate) fn qualifier_set_len(qualifiers: &[Qualifier]) -> usize {
    4 + qualifiers.iter().map(|q| 9 + q.cim_type.inline_size()).sum::<usize>()
}

/// Reads a QualifierSet, resolving names and values in `heap`.
pub(crate) fn decode_qualifier_set(
    src: &mut ReadCursor<'_>,
    heap: &HeapReader<'_>,
    depth: usize,
) -> DecodeResult<Vec<Qualifier>> {
    let length = src.read_u32()? as usize;
    let body_len = length
        .checked_sub(4)
        .ok_or_else(|| DecodeError::invalid_field(CTX, "EncodingLength", format!("{length} is below 4")))?;
    let mut body = src.split(body_len)?;
    // References can share one set: count each.
    crate::budget::spend(CTX, length)?;
    let mut qualifiers = Vec::new();
    while !body.is_empty() {
        let name = heap.required_string(CTX, "QualifierName", body.read_u32()?)?;
        let flavor = QualifierFlavor::from_bits_retain(body.read_u8()?);
        let cim_type = CimType::from_u32(CTX, body.read_u32()?)?;
        let value = decode_value(cim_type, &mut body, heap, depth)?
            .ok_or_else(|| DecodeError::unsupported(CTX, format!("NULL value of qualifier {name}")))?;
        qualifiers.push(Qualifier {
            name,
            flavor,
            cim_type,
            value,
        });
    }
    Ok(qualifiers)
}

/// Writes a QualifierSet to `dst`; names and values that live in a heap are pushed to `heap`, in order
/// (name, then value, for each qualifier).
pub(crate) fn encode_qualifier_set(
    qualifiers: &[Qualifier],
    heap: &mut HeapBuilder,
    dst: &mut WriteBuf,
) -> EncodeResult<()> {
    dst.write_u32(ironwmi_core::u32_field(
        CTX,
        "EncodingLength",
        qualifier_set_len(qualifiers),
    )?);
    for qualifier in qualifiers {
        dst.write_u32(heap.push_string(&qualifier.name)?);
        dst.write_u8(qualifier.flavor.bits());
        dst.write_u32(qualifier.cim_type.to_u32());
        encode_value(qualifier.cim_type, &qualifier.value, heap, dst)?;
    }
    Ok(())
}

/// Pushes a QualifierSet as a heap item (as for method qualifiers) and returns its `HeapRef`; the items
/// it references follow it.
pub(crate) fn push_qualifier_set(qualifiers: &[Qualifier], heap: &mut HeapBuilder) -> EncodeResult<u32> {
    let size = qualifier_set_len(qualifiers);
    let heap_ref = heap.reserve(size)?;
    let mut block = WriteBuf::with_capacity(size);
    encode_qualifier_set(qualifiers, heap, &mut block)?;
    heap.patch(heap_ref, block.as_slice());
    Ok(heap_ref)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_property_qualifiers() {
        // [MS-WMIO] 3: the qualifiers of `Base.Id`, at heap offset 0x18, and the string "sint32" at 0x34.
        let mut heap_bytes = vec![0u8; 0x18];
        heap_bytes.extend_from_slice(&[
            0x1C, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x80, 0x03, 0x08, 0x00, 0x00, 0x00, 0x34, 0x00, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x80, 0x13, 0x0B, 0x00, 0x00, 0x00, 0xFF, 0xFF,
        ]);
        heap_bytes.extend_from_slice(&[0x00, b's', b'i', b'n', b't', b'3', b'2', 0x00]);
        let heap = HeapReader::new(&heap_bytes);
        let mut cursor = ReadCursor::new(&heap_bytes[0x18..]);
        let qualifiers = decode_qualifier_set(&mut cursor, &heap, 0).unwrap();
        assert_eq!(
            qualifiers,
            [
                Qualifier::cimtype("sint32"),
                Qualifier::flag(
                    "key",
                    QualifierFlavor::PROPAGATE_TO_INSTANCE
                        | QualifierFlavor::PROPAGATE_TO_DERIVED_CLASS
                        | QualifierFlavor::NOT_OVERRIDABLE
                ),
            ]
        );
        assert_eq!(cursor.len(), 8);

        // Pushed after 0x18 octets of other items, the set encodes to the same octets.
        let mut builder = HeapBuilder::new();
        builder.reserve(0x18).unwrap();
        assert_eq!(push_qualifier_set(&qualifiers, &mut builder).unwrap(), 0x18);
        assert_eq!(builder.into_inner(), heap_bytes);
    }

    #[test]
    fn find_is_case_insensitive() {
        let qualifiers = [Qualifier::flag("Key", QualifierFlavor::empty())];
        assert!(find_qualifier(&qualifiers, "key").is_some());
        assert!(find_qualifier(&qualifiers, "abstract").is_none());
    }

    #[test]
    fn short_encoding_length_is_rejected() {
        let heap = HeapReader::new(&[]);
        assert!(decode_qualifier_set(&mut ReadCursor::new(&[3, 0, 0, 0]), &heap, 0).is_err());
    }
}
