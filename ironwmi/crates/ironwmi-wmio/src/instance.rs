//! Instance parts ([MS-WMIO] 2.2.53 to 2.2.58, 2.2.65).

use ironwmi_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, WriteBuf, u32_field};

use crate::cim::{CimValue, decode_value, encode_absent, encode_value};
use crate::class::{ClassPart, NdFlags, Property, ValueLayout, nd_index, nd_table_len, read_nd, value_at, write_nd};
use crate::heap::{HeapBuilder, HeapReader, read_heap, write_heap};
use crate::qualifier::{Qualifier, decode_qualifier_set, encode_qualifier_set};

/// The value of one property in an instance.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct InstanceProperty {
    /// [`NdFlags::NULL`]: the value is NULL. [`NdFlags::DEFAULT`]: the property holds the default value of
    /// its class.
    pub nd: NdFlags,
    /// The value, read only when `nd` is empty; `None` also for a NULL heap reference.
    pub value: Option<CimValue>,
}

impl InstanceProperty {
    /// A property set to `value`.
    pub fn value(value: CimValue) -> Self {
        Self {
            nd: NdFlags::empty(),
            value: Some(value),
        }
    }

    /// A NULL property.
    pub fn null() -> Self {
        Self {
            nd: NdFlags::NULL,
            value: None,
        }
    }

    /// A property that holds the default value of its class.
    pub fn default_value() -> Self {
        Self {
            nd: NdFlags::DEFAULT,
            value: None,
        }
    }

    /// The state of `property` in a new instance: the default value of the class, which is NULL (both
    /// flags, as Windows writes it) when the class gives none. Some providers read the slot of a property
    /// that has only [`NdFlags::DEFAULT`].
    pub fn default_of(property: &Property) -> Self {
        let mut slot = Self::default_value();
        if property.default.is_none() {
            slot.nd |= NdFlags::NULL;
        }
        slot
    }
}

/// `InstPropQualSetFlag` without property qualifier sets.
pub const INST_PROP_QUAL_SET_NONE: u8 = 1;
/// `InstPropQualSetFlag` followed by one qualifier set per property.
pub const INST_PROP_QUAL_SET_PRESENT: u8 = 2;

/// The instance-specific part of an instance encoding: everything of `InstanceType` after `CurrentClass`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct InstancePart {
    /// `InstanceFlags`: reserved, zero.
    pub flags: u8,
    /// `InstanceClassName`.
    pub class_name: String,
    /// The property values, in the PropertyLookupTable order of the class.
    pub values: Vec<InstanceProperty>,
    /// Instance qualifiers.
    pub qualifiers: Vec<Qualifier>,
    /// Instance-level property qualifiers, one set per property in PropertyLookupTable order
    /// (`InstPropQualSetFlag` 2); `None` when there are none (flag 1).
    pub property_qualifiers: Option<Vec<Vec<Qualifier>>>,
}

impl InstancePart {
    const CTX: &'static str = "InstanceType";

    pub(crate) fn decode(
        src: &mut ReadCursor<'_>,
        class: &ClassPart,
        layout: &ValueLayout,
        depth: usize,
    ) -> DecodeResult<Self> {
        let ctx = Self::CTX;
        let count = class.properties.len();
        let length = src.read_u32()? as usize;
        let body_len = length
            .checked_sub(4)
            .ok_or_else(|| DecodeError::invalid_field(ctx, "EncodingLength", format!("{length} is below 4")))?;
        let mut body = src.split(body_len)?;
        let flags = body.read_u8()?;
        let name_ref = body.read_u32()?;
        let nd_table = body.read_slice(nd_table_len(count))?;
        let value_table = body.read_slice(layout.value_table_len)?;
        let mut qualifier_set = split_qualifier_set(&mut body)?;
        let property_sets = match body.read_u8()? {
            INST_PROP_QUAL_SET_NONE => None,
            INST_PROP_QUAL_SET_PRESENT => Some(
                (0..count)
                    .map(|_| split_qualifier_set(&mut body))
                    .collect::<DecodeResult<Vec<_>>>()?,
            ),
            flag => {
                return Err(DecodeError::invalid_field(
                    ctx,
                    "InstPropQualSetFlag",
                    format!("unknown flag {flag}"),
                ));
            }
        };
        let heap = HeapReader::new(read_heap(ctx, &mut body)?);

        let class_name = heap.required_string(ctx, "InstanceClassName", name_ref)?;
        let mut values = Vec::with_capacity(count);
        for (property, offset) in class.properties.iter().zip(&layout.offsets) {
            let index = usize::from(property.declaration_order);
            if index >= count {
                return Err(DecodeError::invalid_field(ctx, "DeclarationOrder", format!("{index}")));
            }
            let nd = read_nd(nd_table, index);
            let value = if nd.is_empty() {
                let mut slot = value_at(ctx, value_table, *offset, property.cim_type)?;
                decode_value(property.cim_type, &mut slot, &heap, depth)?
            } else {
                None
            };
            values.push(InstanceProperty { nd, value });
        }
        let qualifiers = decode_qualifier_set(&mut qualifier_set, &heap, depth)?;
        let property_qualifiers = property_sets
            .map(|sets| {
                sets.into_iter()
                    .map(|mut set| decode_qualifier_set(&mut set, &heap, depth))
                    .collect::<DecodeResult<Vec<_>>>()
            })
            .transpose()?;
        Ok(Self {
            flags,
            class_name,
            values,
            qualifiers,
            property_qualifiers,
        })
    }

    pub(crate) fn encode(&self, class: &ClassPart, dst: &mut WriteBuf) -> EncodeResult<()> {
        let ctx = Self::CTX;
        let count = class.properties.len();
        if self.values.len() != count {
            return Err(EncodeError::invalid_field(
                ctx,
                "values",
                format!("{} values for {count} properties", self.values.len()),
            ));
        }
        let layout = class.layout(ctx)?;
        let mut heap = HeapBuilder::new();
        let name_ref = heap.push_string(&self.class_name)?;

        let mut nd_table = vec![0u8; nd_table_len(count)];
        let mut value_table = vec![0u8; layout.value_table_len];
        for ((property, offset), slot) in class.properties.iter().zip(&layout.offsets).zip(&self.values) {
            write_nd(&mut nd_table, nd_index(ctx, property, count)?, slot.nd);
            let mut value = WriteBuf::new();
            match (&slot.value, slot.nd.is_empty()) {
                (Some(v), true) => encode_value(property.cim_type, v, &mut heap, &mut value)?,
                (_, false) => encode_absent(property.cim_type, 0, &mut value),
                (None, true) if property.cim_type.is_heap_ref() => encode_absent(property.cim_type, 0xFF, &mut value),
                (None, true) => {
                    return Err(EncodeError::invalid_field(
                        ctx,
                        "values",
                        format!(
                            "{} has no value and neither the NULL nor the DEFAULT flag",
                            property.name
                        ),
                    ));
                }
            }
            let start = *offset as usize;
            value_table[start..start + value.len()].copy_from_slice(value.as_slice());
        }

        let mut qualifiers = WriteBuf::new();
        encode_qualifier_set(&self.qualifiers, &mut heap, &mut qualifiers)?;
        match &self.property_qualifiers {
            None => qualifiers.write_u8(INST_PROP_QUAL_SET_NONE),
            Some(sets) => {
                if sets.len() != count {
                    return Err(EncodeError::invalid_field(
                        ctx,
                        "property_qualifiers",
                        format!("{} qualifier sets for {count} properties", sets.len()),
                    ));
                }
                qualifiers.write_u8(INST_PROP_QUAL_SET_PRESENT);
                for set in sets {
                    encode_qualifier_set(set, &mut heap, &mut qualifiers)?;
                }
            }
        }

        let heap = heap.into_inner();
        let length = 4 + 1 + 4 + nd_table.len() + value_table.len() + qualifiers.len() + 4 + heap.len();
        dst.write_u32(u32_field(ctx, "EncodingLength", length)?);
        dst.write_u8(self.flags);
        dst.write_u32(name_ref);
        dst.write_slice(&nd_table);
        dst.write_slice(&value_table);
        dst.write_slice(qualifiers.as_slice());
        write_heap(dst, &heap);
        Ok(())
    }
}

impl InstancePart {
    const REFRESHED: &'static str = "RefreshedSingleInstance";

    /// Decodes a `RefreshedSingleInstance` of `class` ([MS-WMI] 2.2.19): the size of the instance heap,
    /// the NdTable, the ValueTable, the instance qualifier set, then (as Windows sends it, beyond the list
    /// of [MS-WMI]) the `InstPropQualSetFlag` with its property qualifier sets and the instance heap with
    /// its `HeapLength`. There is no class name: it is that of `class`.
    pub fn decode_refreshed(bytes: &[u8], class: &ClassPart) -> DecodeResult<Self> {
        let _scope = crate::budget::scope();
        let ctx = Self::REFRESHED;
        let count = class.properties.len();
        let layout = class
            .layout(ctx)
            .map_err(|e| DecodeError::invalid_field(ctx, "class", e.to_string()))?;
        let mut src = ReadCursor::new(bytes);
        let heap_len = (src.read_u32()? & !crate::heap::HIGH_BIT) as usize;
        let nd_table = src.read_slice(nd_table_len(count))?;
        let value_table = src.read_slice(layout.value_table_len)?;
        let mut qualifier_set = split_qualifier_set(&mut src)?;
        let property_sets = match src.read_u8()? {
            INST_PROP_QUAL_SET_NONE => None,
            INST_PROP_QUAL_SET_PRESENT => Some(
                (0..count)
                    .map(|_| split_qualifier_set(&mut src))
                    .collect::<DecodeResult<Vec<_>>>()?,
            ),
            flag => {
                return Err(DecodeError::invalid_field(
                    ctx,
                    "InstPropQualSetFlag",
                    format!("unknown flag {flag}"),
                ));
            }
        };
        let heap_bytes = read_heap(ctx, &mut src)?;
        if heap_bytes.len() != heap_len {
            return Err(DecodeError::invalid_field(
                ctx,
                "InstanceHeap",
                format!("{heap_len} octets announced, {} in the heap", heap_bytes.len()),
            ));
        }
        let heap = HeapReader::new(heap_bytes);
        let mut values = Vec::with_capacity(count);
        for (property, offset) in class.properties.iter().zip(&layout.offsets) {
            let nd = read_nd(nd_table, nd_index_decode(ctx, property, count)?);
            let value = if nd.is_empty() {
                let mut slot = value_at(ctx, value_table, *offset, property.cim_type)?;
                decode_value(property.cim_type, &mut slot, &heap, 0)?
            } else {
                None
            };
            values.push(InstanceProperty { nd, value });
        }
        let qualifiers = decode_qualifier_set(&mut qualifier_set, &heap, 0)?;
        let property_qualifiers = property_sets
            .map(|sets| {
                sets.into_iter()
                    .map(|mut set| decode_qualifier_set(&mut set, &heap, 0))
                    .collect::<DecodeResult<Vec<_>>>()
            })
            .transpose()?;
        Ok(Self {
            flags: 0,
            class_name: class.name.clone().unwrap_or_default(),
            values,
            qualifiers,
            property_qualifiers,
        })
    }

    /// Encodes the instance of `class` as a `RefreshedSingleInstance`, the mirror of
    /// [`InstancePart::decode_refreshed`].
    pub fn encode_refreshed(&self, class: &ClassPart) -> EncodeResult<Vec<u8>> {
        let ctx = Self::REFRESHED;
        let count = class.properties.len();
        if self.values.len() != count {
            return Err(EncodeError::invalid_field(
                ctx,
                "values",
                format!("{} values for {count} properties", self.values.len()),
            ));
        }
        let layout = class.layout(ctx)?;
        let mut heap = HeapBuilder::new();
        let mut nd_table = vec![0u8; nd_table_len(count)];
        let mut value_table = vec![0u8; layout.value_table_len];
        for ((property, offset), slot) in class.properties.iter().zip(&layout.offsets).zip(&self.values) {
            write_nd(&mut nd_table, nd_index(ctx, property, count)?, slot.nd);
            let mut value = WriteBuf::new();
            match (&slot.value, slot.nd.is_empty()) {
                (Some(v), true) => encode_value(property.cim_type, v, &mut heap, &mut value)?,
                (_, false) => encode_absent(property.cim_type, 0, &mut value),
                (None, true) => encode_absent(property.cim_type, 0xFF, &mut value),
            }
            let start = *offset as usize;
            value_table[start..start + value.len()].copy_from_slice(value.as_slice());
        }
        let mut qualifiers = WriteBuf::new();
        encode_qualifier_set(&self.qualifiers, &mut heap, &mut qualifiers)?;
        match &self.property_qualifiers {
            None => qualifiers.write_u8(INST_PROP_QUAL_SET_NONE),
            Some(sets) => {
                if sets.len() != count {
                    return Err(EncodeError::invalid_field(
                        ctx,
                        "property_qualifiers",
                        format!("{} qualifier sets for {count} properties", sets.len()),
                    ));
                }
                qualifiers.write_u8(INST_PROP_QUAL_SET_PRESENT);
                for set in sets {
                    encode_qualifier_set(set, &mut heap, &mut qualifiers)?;
                }
            }
        }
        let heap = heap.into_inner();
        let mut dst = WriteBuf::new();
        dst.write_u32(u32_field(ctx, "InstanceHeap", heap.len())?);
        dst.write_slice(&nd_table);
        dst.write_slice(&value_table);
        dst.write_slice(qualifiers.as_slice());
        write_heap(&mut dst, &heap);
        Ok(dst.into_inner())
    }
}

/// The NdTable index of `property` in a class of `count` properties.
fn nd_index_decode(ctx: &'static str, property: &Property, count: usize) -> DecodeResult<usize> {
    let index = usize::from(property.declaration_order);
    if index >= count {
        return Err(DecodeError::invalid_field(ctx, "DeclarationOrder", format!("{index}")));
    }
    Ok(index)
}

/// Splits off a QualifierSet, its EncodingLength included, for decoding once the heap is known.
fn split_qualifier_set<'a>(src: &mut ReadCursor<'a>) -> DecodeResult<ReadCursor<'a>> {
    let length = src.peek_u32()? as usize;
    src.split(length)
}
