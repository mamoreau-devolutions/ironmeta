//! Class parts and method parts ([MS-WMIO] 2.2.14 to 2.2.52).

use core::fmt;
use std::sync::Arc;

use bitflags::bitflags;
use ironwmi_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, WriteBuf, u32_field};

use crate::cim::{CimType, CimValue, decode_value, encode_absent, encode_value};
use crate::heap::{HeapBuilder, HeapReader, NULL_REF, read_heap, write_heap};
use crate::object::ObjectBlock;
use crate::qualifier::{Qualifier, decode_qualifier_set, encode_qualifier_set, push_qualifier_set, qualifier_set_len};
use crate::string::{encoded_len, read_encoded_string, write_encoded_string};

bitflags! {
    /// The two bits of a `NullAndDefaultFlag` of an NdTable ([MS-WMIO] 2.2.27).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct NdFlags: u8 {
        /// The value is NULL; the ValueTable entry is ignored.
        const NULL = 0x01;
        /// In a class, the default value is inherited from a superclass. In an instance, the property
        /// holds the default value of its class; the ValueTable entry is ignored.
        const DEFAULT = 0x02;
    }
}

/// Number of octets of the NdTable of `count` properties ([MS-WMIO] 2.2.26).
pub const fn nd_table_len(count: usize) -> usize {
    if count == 0 { 0 } else { (count - 1) / 4 + 1 }
}

pub(crate) fn read_nd(table: &[u8], index: usize) -> NdFlags {
    NdFlags::from_bits_truncate(table[index / 4] >> (2 * (index % 4)))
}

pub(crate) fn write_nd(table: &mut [u8], index: usize, flags: NdFlags) {
    table[index / 4] |= flags.bits() << (2 * (index % 4));
}

/// A property of a class part ([MS-WMIO] 2.2.23 PropertyLookup and 2.2.30 PropertyInfo).
#[derive(Debug, Clone, PartialEq)]
pub struct Property {
    pub name: String,
    pub cim_type: CimType,
    /// The property was declared in a superclass (`Inherited`, 0x4000 in `PropertyType`).
    pub inherited: bool,
    /// Position of the property in the declaration of its class; it indexes the NdTable and orders the
    /// ValueTable.
    pub declaration_order: u16,
    /// Index in the derivation list of the class that declares the property; the length of the derivation
    /// list for a property of the class itself.
    pub class_of_origin: u32,
    pub qualifiers: Vec<Qualifier>,
    pub nd: NdFlags,
    /// The default value; `None` when the class defines none (`NoValue`) or [`NdFlags::NULL`] is set.
    pub default: Option<CimValue>,
}

impl Property {
    /// A property without a default value (NdTable flags `NULL`) and without qualifiers.
    pub fn new(name: impl Into<String>, cim_type: CimType, declaration_order: u16, class_of_origin: u32) -> Self {
        Self {
            name: name.into(),
            cim_type,
            inherited: false,
            declaration_order,
            class_of_origin,
            qualifiers: Vec::new(),
            nd: NdFlags::NULL,
            default: None,
        }
    }
}

/// Offsets of the property values in a ValueTable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValueLayout {
    /// Offset of the value of each property, in PropertyLookupTable order.
    pub(crate) offsets: Vec<u32>,
    pub(crate) value_table_len: usize,
}

impl ValueLayout {
    /// The layout of an encoder: values packed in declaration order.
    pub(crate) fn canonical(context: &'static str, properties: &[Property]) -> EncodeResult<Self> {
        let mut order: Vec<usize> = (0..properties.len()).collect();
        order.sort_by_key(|i| (properties[*i].declaration_order, *i));
        let mut offsets = vec![0; properties.len()];
        let mut offset = 0usize;
        for i in order {
            offsets[i] = u32_field(context, "ValueTableOffset", offset)?;
            offset += properties[i].cim_type.inline_size();
        }
        Ok(Self {
            offsets,
            value_table_len: offset,
        })
    }
}

/// Checks that every property has its own NdTable entry and its own slot of the value table: a class whose
/// properties share either is ambiguous (a value written for one would change another), so it is refused.
fn check_slots(
    context: &'static str,
    properties: &[Property],
    offsets: &[u32],
    value_table_len: usize,
) -> DecodeResult<()> {
    let mut orders: Vec<u16> = properties.iter().map(|p| p.declaration_order).collect();
    orders.sort_unstable();
    if orders.windows(2).any(|w| w[0] == w[1]) {
        return Err(DecodeError::invalid_field(
            context,
            "DeclarationOrder",
            "two properties share one",
        ));
    }
    let mut slots: Vec<(usize, usize)> = properties
        .iter()
        .zip(offsets)
        .map(|(p, &offset)| {
            let start = offset as usize;
            (start, start.saturating_add(p.cim_type.inline_size()))
        })
        .collect();
    slots.sort_unstable();
    if slots.iter().any(|&(_, end)| end > value_table_len) {
        return Err(DecodeError::invalid_field(
            context,
            "ValueTableOffset",
            "a value is outside the value table",
        ));
    }
    if slots.windows(2).any(|w| w[1].0 < w[0].1) {
        return Err(DecodeError::invalid_field(
            context,
            "ValueTableOffset",
            "two values overlap",
        ));
    }
    Ok(())
}

/// Returns `properties[i].declaration_order`, checked against the NdTable size.
pub(crate) fn nd_index(context: &'static str, property: &Property, count: usize) -> EncodeResult<usize> {
    let index = usize::from(property.declaration_order);
    if index >= count {
        return Err(EncodeError::invalid_field(
            context,
            "DeclarationOrder",
            format!("{index} for {} is not below the property count {count}", property.name),
        ));
    }
    Ok(index)
}

/// The value at `offset` of a ValueTable, checked against its bounds.
pub(crate) fn value_at<'a>(
    context: &'static str,
    table: &'a [u8],
    offset: u32,
    ty: CimType,
) -> DecodeResult<ReadCursor<'a>> {
    let start = offset as usize;
    table
        .get(start..start.saturating_add(ty.inline_size()))
        .filter(|slice| slice.len() == ty.inline_size())
        .map(ReadCursor::new)
        .ok_or_else(|| {
            DecodeError::invalid_field(
                context,
                "ValueTableOffset",
                format!("value at {start} outside of a {}-byte ValueTable", table.len()),
            )
        })
}

/// The data declarations of a class ([MS-WMIO] 2.2.15 ClassPart).
///
/// Equality ignores [`ClassPart::encoded`].
#[derive(Debug, Clone, Default)]
pub struct ClassPart {
    /// Name of the class; `None` in the empty parent part of a class without superclass.
    pub name: Option<String>,
    /// Superclasses, immediate superclass first.
    pub derivation: Vec<String>,
    pub qualifiers: Vec<Qualifier>,
    /// The properties, own and inherited, in PropertyLookupTable order, which must be sorted by name
    /// (see [`ClassPart::sort_properties`]).
    pub properties: Vec<Property>,
    /// The octets this class part was decoded from. While the class is unchanged, the encoder writes them
    /// back verbatim: Windows rejects an instance whose class part differs from its own encoding of the
    /// class (`WBEM_E_INVALID_CLASS` from `PutInstance`), and its heaps have slack that a re-encoding drops.
    pub encoded: Option<EncodedClassPart>,
}

impl PartialEq for ClassPart {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.derivation == other.derivation
            && self.qualifiers == other.qualifiers
            && self.properties == other.properties
    }
}

/// The original encoding of a decoded [`ClassPart`].
#[derive(Clone)]
pub struct EncodedClassPart {
    bytes: Arc<[u8]>,
    layout: ValueLayout,
    /// The class as decoded, to detect changes.
    decoded: Arc<ClassPart>,
    decoded_len: usize,
}

impl EncodedClassPart {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// About what a copy of the class costs, in octets: its encoding, and the strings, arrays, qualifiers and
    /// embedded objects that it decoded to (as [`MAX_DECODED_BYTES`](crate::MAX_DECODED_BYTES) counts them).
    pub fn decoded_len(&self) -> usize {
        self.decoded_len
    }
}

impl fmt::Debug for EncodedClassPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EncodedClassPart({} octets)", self.bytes.len())
    }
}

impl ClassPart {
    const CTX: &'static str = "ClassPart";

    /// The original encoding, if the class has not been changed since it was decoded.
    fn unchanged_encoding(&self) -> Option<&EncodedClassPart> {
        self.encoded.as_ref().filter(|encoded| *encoded.decoded == *self)
    }

    /// The ValueTable layout of the encoding of this class: the original one while unchanged.
    pub(crate) fn layout(&self, context: &'static str) -> EncodeResult<ValueLayout> {
        match self.unchanged_encoding() {
            Some(encoded) => Ok(encoded.layout.clone()),
            None => ValueLayout::canonical(context, &self.properties),
        }
    }

    /// Finds a property by name, case-insensitively as WMI does.
    pub fn property(&self, name: &str) -> Option<&Property> {
        self.position(name).map(|i| &self.properties[i])
    }

    /// Index in [`ClassPart::properties`] of the property `name`, compared case-insensitively.
    pub fn position(&self, name: &str) -> Option<usize> {
        self.properties.iter().position(|p| p.name.eq_ignore_ascii_case(name))
    }

    /// Sorts the properties by name, case-insensitively, as the PropertyLookupTable requires.
    ///
    /// Instance values are kept in property order, so sort a class before creating instances of it.
    pub fn sort_properties(&mut self) {
        self.properties.sort_by_cached_key(|p| p.name.to_lowercase());
    }

    pub(crate) fn decode_with_layout(src: &mut ReadCursor<'_>, depth: usize) -> DecodeResult<(Self, ValueLayout)> {
        let ctx = Self::CTX;
        let start = src.remaining();
        let spent = crate::budget::spent();
        let length = src.read_u32()? as usize;
        let body_len = length
            .checked_sub(4)
            .ok_or_else(|| DecodeError::invalid_field(ctx, "EncodingLength", format!("{length} is below 4")))?;
        let mut body = src.split(body_len)?;
        let bytes = &start[..length];

        let _reserved = body.read_u8()?;
        let name_ref = body.read_u32()?;
        let nd_value_len = body.read_u32()? as usize;

        let derivation_len = body.read_u32()? as usize;
        let mut derivation_list = body.split(derivation_len.checked_sub(4).ok_or_else(|| {
            DecodeError::invalid_field(ctx, "DerivationList", format!("length {derivation_len} is below 4"))
        })?)?;
        let mut derivation = Vec::new();
        while !derivation_list.is_empty() {
            derivation.push(read_encoded_string(&mut derivation_list)?);
            let _length = derivation_list.read_u32()?;
        }

        let qualifier_len = body.peek_u32()? as usize;
        let mut qualifier_set = body.split(qualifier_len)?;

        let count = body.read_u32()? as usize;
        let lookup = body.read_slice(
            count
                .checked_mul(8)
                .ok_or_else(|| DecodeError::invalid_field(ctx, "PropertyCount", format!("{count} properties")))?,
        )?;
        let nd_value_table = body.read_slice(nd_value_len)?;
        let nd_len = nd_table_len(count);
        if nd_len > nd_value_len {
            return Err(DecodeError::invalid_field(
                ctx,
                "NdTableValueTableLength",
                format!("{nd_value_len} octets cannot hold the NdTable of {count} properties"),
            ));
        }
        let (nd_table, value_table) = nd_value_table.split_at(nd_len);
        let heap = HeapReader::new(read_heap(ctx, &mut body)?);

        let name = heap.string(ctx, name_ref)?;
        let qualifiers = decode_qualifier_set(&mut qualifier_set, &heap, depth)?;
        let mut properties = Vec::with_capacity(count);
        let mut offsets = Vec::with_capacity(count);
        let mut lookup = ReadCursor::new(lookup);
        for _ in 0..count {
            let name = heap.required_string(ctx, "PropertyNameRef", lookup.read_u32()?)?;
            let mut info = heap.cursor_at(ctx, lookup.read_u32()?)?;
            let property_type = info.read_u32()?;
            let cim_type = CimType::from_u32(ctx, property_type)?;
            let declaration_order = info.read_u16()?;
            let offset = info.read_u32()?;
            let class_of_origin = info.read_u32()?;
            let property_qualifiers = decode_qualifier_set(&mut info, &heap, depth)?;
            let index = usize::from(declaration_order);
            if index >= count {
                return Err(DecodeError::invalid_field(
                    ctx,
                    "DeclarationOrder",
                    format!("{index} for {name} is not below the property count {count}"),
                ));
            }
            let nd = read_nd(nd_table, index);
            let default = if nd.contains(NdFlags::NULL) {
                None
            } else {
                decode_value(
                    cim_type,
                    &mut value_at(ctx, value_table, offset, cim_type)?,
                    &heap,
                    depth,
                )?
            };
            offsets.push(offset);
            properties.push(Property {
                name,
                cim_type,
                inherited: property_type & CimType::INHERITED_FLAG != 0,
                declaration_order,
                class_of_origin,
                qualifiers: property_qualifiers,
                nd,
                default,
            });
        }

        check_slots(ctx, &properties, &offsets, value_table.len())?;
        let mut class = Self {
            name,
            derivation,
            qualifiers,
            properties,
            encoded: None,
        };
        let layout = ValueLayout {
            offsets,
            value_table_len: value_table.len(),
        };
        class.encoded = Some(EncodedClassPart {
            bytes: bytes.into(),
            layout: layout.clone(),
            decoded: Arc::new(class.clone()),
            decoded_len: length.saturating_add(crate::budget::spent().wrapping_sub(spent)),
        });
        Ok((class, layout))
    }

    pub(crate) fn decode(src: &mut ReadCursor<'_>, depth: usize) -> DecodeResult<Self> {
        Self::decode_with_layout(src, depth).map(|(class, _)| class)
    }

    pub(crate) fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        if let Some(encoded) = self.unchanged_encoding() {
            dst.write_slice(&encoded.bytes);
            return Ok(());
        }
        let ctx = Self::CTX;
        let count = self.properties.len();
        let layout = ValueLayout::canonical(ctx, &self.properties)?;
        let mut heap = HeapBuilder::new();
        let name_ref = heap.push_opt_string(self.name.as_deref())?;

        let mut derivation = WriteBuf::new();
        derivation.write_u32(0);
        for class in &self.derivation {
            write_encoded_string(&mut derivation, class);
            derivation.write_u32(u32_field(ctx, "ClassNameEncoding", encoded_len(class))?);
        }
        let derivation_len = u32_field(ctx, "DerivationList", derivation.len())?;
        derivation.patch_u32(0, derivation_len);

        let mut qualifiers = WriteBuf::new();
        encode_qualifier_set(&self.qualifiers, &mut heap, &mut qualifiers)?;

        let mut lookup = WriteBuf::with_capacity(4 + 8 * count);
        lookup.write_u32(u32_field(ctx, "PropertyCount", count)?);
        let mut nd_table = vec![0u8; nd_table_len(count)];
        for (property, offset) in self.properties.iter().zip(&layout.offsets) {
            lookup.write_u32(heap.push_string(&property.name)?);
            lookup.write_u32(push_property_info(property, *offset, &mut heap)?);
            write_nd(&mut nd_table, nd_index(ctx, property, count)?, property.nd);
        }

        let mut value_table = vec![0u8; layout.value_table_len];
        for (property, offset) in self.properties.iter().zip(&layout.offsets) {
            let mut value = WriteBuf::new();
            match &property.default {
                Some(default) => encode_value(property.cim_type, default, &mut heap, &mut value)?,
                None => encode_absent(property.cim_type, 0xFF, &mut value),
            }
            let start = *offset as usize;
            value_table[start..start + value.len()].copy_from_slice(value.as_slice());
        }

        let heap = heap.into_inner();
        let length = 13 + derivation.len() + qualifiers.len() + lookup.len() + nd_table.len() + value_table.len() + 4;
        dst.write_u32(u32_field(ctx, "EncodingLength", length + heap.len())?);
        dst.write_u8(0);
        dst.write_u32(name_ref);
        dst.write_u32(u32_field(
            ctx,
            "NdTableValueTableLength",
            nd_table.len() + value_table.len(),
        )?);
        dst.write_slice(derivation.as_slice());
        dst.write_slice(qualifiers.as_slice());
        dst.write_slice(lookup.as_slice());
        dst.write_slice(&nd_table);
        dst.write_slice(&value_table);
        write_heap(dst, &heap);
        Ok(())
    }
}

/// Pushes the PropertyInfo of `property` and the items its qualifiers reference.
fn push_property_info(property: &Property, offset: u32, heap: &mut HeapBuilder) -> EncodeResult<u32> {
    let size = 14 + qualifier_set_len(&property.qualifiers);
    let heap_ref = heap.reserve(size)?;
    let mut info = WriteBuf::with_capacity(size);
    let inherited = if property.inherited { CimType::INHERITED_FLAG } else { 0 };
    info.write_u32(property.cim_type.to_u32() | inherited);
    info.write_u16(property.declaration_order);
    info.write_u32(offset);
    info.write_u32(property.class_of_origin);
    encode_qualifier_set(&property.qualifiers, heap, &mut info)?;
    heap.patch(heap_ref, info.as_slice());
    Ok(heap_ref)
}

bitflags! {
    /// `MethodFlags` ([MS-WMIO] 2.2.43). Unknown bits are kept.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct MethodFlags: u8 {
        /// `WBEM_FLAVOR_ORIGIN_PROPAGATED`: the method is inherited from the parent class.
        const PROPAGATED = 0x20;
        const _ = !0;
    }
}

/// A method ([MS-WMIO] 2.2.41 MethodDescription).
///
/// The signatures are `__PARAMETERS` classes whose properties are the parameters ([MS-WMIO] 2.3.3).
#[derive(Debug, Clone, PartialEq)]
pub struct Method {
    pub name: String,
    pub flags: MethodFlags,
    /// Index in the derivation list of the class that declares the method.
    pub origin: u32,
    pub qualifiers: Vec<Qualifier>,
    /// The input parameters; `None` for a NULL signature.
    pub input: Option<ObjectBlock>,
    /// The output parameters and the `ReturnValue`; `None` for a NULL signature.
    pub output: Option<ObjectBlock>,
}

const METHODS_CTX: &str = "MethodsPart";
const METHOD_DESCRIPTION_LEN: usize = 24;

fn decode_signature(heap: &HeapReader<'_>, heap_ref: u32, depth: usize) -> DecodeResult<Option<ObjectBlock>> {
    if heap_ref == NULL_REF {
        return Ok(None);
    }
    let mut cursor = heap.cursor_at(METHODS_CTX, heap_ref)?;
    if cursor.peek_u32()? == 0 {
        return Ok(None);
    }
    ObjectBlock::decode_embedded(&mut cursor, depth).map(Some)
}

fn push_signature(heap: &mut HeapBuilder, signature: Option<&ObjectBlock>) -> EncodeResult<u32> {
    let Some(signature) = signature else {
        return Ok(NULL_REF);
    };
    let bytes = ironwmi_core::encode_vec(signature)?;
    let mut block = WriteBuf::with_capacity(4 + bytes.len());
    block.write_u32(u32_field(METHODS_CTX, "MethodSignatureBlock", bytes.len())?);
    block.write_slice(&bytes);
    heap.push(block.as_slice())
}

pub(crate) fn decode_methods_part(src: &mut ReadCursor<'_>, depth: usize) -> DecodeResult<Vec<Method>> {
    let length = src.read_u32()? as usize;
    let body_len = length
        .checked_sub(4)
        .ok_or_else(|| DecodeError::invalid_field(METHODS_CTX, "EncodingLength", format!("{length} is below 4")))?;
    let mut body = src.split(body_len)?;
    let count = usize::from(body.read_u16()?);
    let _padding = body.read_u16()?;
    let mut descriptions = body.split(count * METHOD_DESCRIPTION_LEN)?;
    let heap = HeapReader::new(read_heap(METHODS_CTX, &mut body)?);

    let mut methods = Vec::with_capacity(count);
    for _ in 0..count {
        let name = heap.required_string(METHODS_CTX, "MethodName", descriptions.read_u32()?)?;
        let flags = MethodFlags::from_bits_retain(descriptions.read_u8()?);
        descriptions.advance(3)?;
        let origin = descriptions.read_u32()?;
        let qualifiers_ref = descriptions.read_u32()?;
        let input_ref = descriptions.read_u32()?;
        let output_ref = descriptions.read_u32()?;
        let qualifiers = if qualifiers_ref == NULL_REF {
            Vec::new()
        } else {
            decode_qualifier_set(&mut heap.cursor_at(METHODS_CTX, qualifiers_ref)?, &heap, depth)?
        };
        methods.push(Method {
            name,
            flags,
            origin,
            qualifiers,
            input: decode_signature(&heap, input_ref, depth)?,
            output: decode_signature(&heap, output_ref, depth)?,
        });
    }
    Ok(methods)
}

pub(crate) fn encode_methods_part(methods: &[Method], dst: &mut WriteBuf) -> EncodeResult<()> {
    let count = u16::try_from(methods.len())
        .map_err(|_| EncodeError::invalid_field(METHODS_CTX, "MethodCount", format!("{} methods", methods.len())))?;
    let mut heap = HeapBuilder::new();
    let mut descriptions = WriteBuf::with_capacity(methods.len() * METHOD_DESCRIPTION_LEN);
    for method in methods {
        let name_ref = heap.push_string(&method.name)?;
        let input_ref = push_signature(&mut heap, method.input.as_ref())?;
        let output_ref = push_signature(&mut heap, method.output.as_ref())?;
        let qualifiers_ref = push_qualifier_set(&method.qualifiers, &mut heap)?;
        descriptions.write_u32(name_ref);
        descriptions.write_u8(method.flags.bits());
        descriptions.write_zeroes(3);
        descriptions.write_u32(method.origin);
        descriptions.write_u32(qualifiers_ref);
        descriptions.write_u32(input_ref);
        descriptions.write_u32(output_ref);
    }
    let heap = heap.into_inner();
    dst.write_u32(u32_field(
        METHODS_CTX,
        "EncodingLength",
        8 + descriptions.len() + 4 + heap.len(),
    )?);
    dst.write_u16(count);
    dst.write_u16(0);
    dst.write_slice(descriptions.as_slice());
    write_heap(dst, &heap);
    Ok(())
}

/// A class part with its methods ([MS-WMIO] 2.2.14 ClassAndMethodsPart), as found in a class encoding.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ClassAndMethods {
    pub class: ClassPart,
    pub methods: Vec<Method>,
}

impl ClassAndMethods {
    pub(crate) fn decode(src: &mut ReadCursor<'_>, depth: usize) -> DecodeResult<Self> {
        let class = ClassPart::decode(src, depth)?;
        let methods = decode_methods_part(src, depth)?;
        Ok(Self { class, methods })
    }

    pub(crate) fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        self.class.encode(dst)?;
        encode_methods_part(&self.methods, dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CimBaseType;

    #[test]
    fn nd_table_size_and_bits() {
        assert_eq!(nd_table_len(0), 0);
        assert_eq!(nd_table_len(1), 1);
        assert_eq!(nd_table_len(4), 1);
        assert_eq!(nd_table_len(5), 2);
        // [MS-WMIO] 3: the NdTable 0x47 of MyClass.
        let table = [0x47];
        assert_eq!(read_nd(&table, 0), NdFlags::NULL | NdFlags::DEFAULT);
        assert_eq!(read_nd(&table, 1), NdFlags::NULL);
        assert_eq!(read_nd(&table, 2), NdFlags::empty());
        assert_eq!(read_nd(&table, 3), NdFlags::NULL);
        let mut rebuilt = [0];
        for (i, flags) in [NdFlags::all(), NdFlags::NULL, NdFlags::empty(), NdFlags::NULL]
            .into_iter()
            .enumerate()
        {
            write_nd(&mut rebuilt, i, flags);
        }
        assert_eq!(rebuilt, table);
    }

    #[test]
    fn canonical_layout_follows_declaration_order() {
        let properties = [
            Property::new("Array", CimType::array_of(CimBaseType::Uint32), 3, 1),
            Property::new("Flag", CimBaseType::Boolean.into(), 1, 1),
            Property::new("Big", CimBaseType::Uint64.into(), 2, 1),
            Property::new("Id", CimBaseType::Sint32.into(), 0, 0),
        ];
        let layout = ValueLayout::canonical("t", &properties).unwrap();
        assert_eq!(layout.offsets, [14, 4, 6, 0]);
        assert_eq!(layout.value_table_len, 18);
    }

    #[test]
    fn methods_part_roundtrip() {
        let methods = vec![Method {
            name: "Restart".into(),
            flags: MethodFlags::empty(),
            origin: 2,
            qualifiers: vec![Qualifier::flag("execute", crate::QualifierFlavor::empty())],
            input: None,
            output: None,
        }];
        let mut buf = WriteBuf::new();
        encode_methods_part(&methods, &mut buf).unwrap();
        let decoded = decode_methods_part(&mut ReadCursor::new(buf.as_slice()), 0).unwrap();
        assert_eq!(decoded, methods);

        let mut empty = WriteBuf::new();
        encode_methods_part(&[], &mut empty).unwrap();
        assert_eq!(empty.as_slice(), [0x0C, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80]);
    }

    #[test]
    fn declaration_order_out_of_range_is_rejected() {
        let class = ClassPart {
            name: Some("C".into()),
            properties: vec![Property::new("P", CimBaseType::Uint8.into(), 1, 0)],
            ..ClassPart::default()
        };
        assert!(class.encode(&mut WriteBuf::new()).is_err());
    }
}
