//! The network-optimized enumerator: `IWbemFetchSmartEnum::GetSmartEnum`, `IWbemWCOSmartEnum::Next` and the
//! ObjectArray encoding of its results ([MS-WMI] 2.2.14, 3.1.4.6, 3.1.4.7).

use std::collections::HashMap;

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, Uuid};
use ironmsrpc_dcom::{OrpcResponse, OrpcThis, orpc_request};
use ironwmi_wmio::{
    ClassPart, Decode as _, Encoding, EncodingUnit, InstanceNoClass, InstanceType, ObjectBlock, PageBudget, ReadCursor,
    WriteBuf, encode_vec,
};

use crate::status::WbemStatus;

/// The stub of `IWbemFetchSmartEnum::GetSmartEnum`; the response is an
/// [`InterfaceResponse`](crate::InterfaceResponse) carrying an `IWbemWCOSmartEnum`.
pub fn get_smart_enum_request(orpc_this: &OrpcThis) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |_| Ok(()))
}

/// The stub of `IWbemWCOSmartEnum::Next`: up to `count` objects for the client `proxy_guid`, waiting at most
/// `timeout` milliseconds.
pub fn smart_next_request(orpc_this: &OrpcThis, proxy_guid: Uuid, timeout: i32, count: u32) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |e| {
        // `REFGUID`: a top-level reference pointer, so the GUID itself.
        e.write_value(&proxy_guid)?;
        e.write_i32(timeout);
        e.write_u32(count);
        Ok(())
    })
}

/// The response of `IWbemWCOSmartEnum::Next`: an ObjectArray to decode with an [`ObjectArrayDecoder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmartNextResponse {
    pub returned: u32,
    /// The ObjectArray; `None` (or empty) when no object is returned.
    pub buffer: Option<Vec<u8>>,
    pub status: WbemStatus,
}

impl SmartNextResponse {
    pub fn decode(stub: &[u8]) -> DecodeResult<Self> {
        let mut response = OrpcResponse::decode(stub)?;
        let d = &mut response.decoder;
        let returned = d.read_u32()?;
        let size = d.read_u32()?;
        let buffer: Option<Vec<u8>> = d.read_value()?;
        let status = WbemStatus(d.read_u32()?);
        if let Some(buffer) = &buffer
            && buffer.len() != size as usize
        {
            return Err(DecodeError::invalid_field(
                "IWbemWCOSmartEnum::Next",
                "pdwBuffSize",
                format!("{size} announced, {} transmitted", buffer.len()),
            ));
        }
        Ok(Self {
            returned,
            buffer,
            status,
        })
    }
}

const CTX: &str = "ObjectArray";
const SIGNATURE: &[u8; 8] = b"WBEMDATA";
const OBJECT_CLASS: u8 = 1;
const OBJECT_INSTANCE: u8 = 2;
const OBJECT_INSTANCE_NOCLASS: u8 = 3;

fn wmio(e: ironwmi_wmio::DecodeError) -> DecodeError {
    DecodeError::invalid_field(CTX, "object", e.to_string())
}

/// Decodes ObjectArrays, keeping the classes of the instances already received: an instance without class
/// (`WBEMOBJECT_INSTANCE_NOCLASS`) refers to the class of an earlier instance, possibly of an earlier call,
/// by its class ID. Use one decoder per enumeration.
#[derive(Debug, Clone, Default)]
pub struct ObjectArrayDecoder {
    classes: HashMap<[u8; 16], ClassPart>,
}

impl ObjectArrayDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Decodes one ObjectArray into complete objects: instances without class are given their class part.
    pub fn decode(&mut self, buffer: &[u8]) -> DecodeResult<Vec<EncodingUnit>> {
        let mut src = ReadCursor::new(buffer);
        let byte_ordering = src.read_u32().map_err(wmio)?;
        if byte_ordering != 0 {
            return Err(DecodeError::unsupported(CTX, format!("byte ordering {byte_ordering}")));
        }
        if src.read_array::<8>().map_err(wmio)? != *SIGNATURE {
            return Err(DecodeError::invalid_field(CTX, "abSignature", "not WBEMDATA"));
        }
        let header1 = src.read_u32().map_err(wmio)? as usize;
        let _data1 = src.read_u32().map_err(wmio)?;
        // dwFlags, bVersion, bPacketType, then whatever a longer header holds.
        src.advance(
            header1
                .checked_sub(20)
                .ok_or_else(|| DecodeError::invalid_field(CTX, "dwSizeOfHeader1", format!("{header1} is too small")))?,
        )
        .map_err(wmio)?;
        let header2 = src.read_u32().map_err(wmio)? as usize;
        let _data2 = src.read_u32().map_err(wmio)?;
        src.advance(header2.saturating_sub(8)).map_err(wmio)?;
        let header3 = src.read_u32().map_err(wmio)? as usize;
        let _data3 = src.read_u32().map_err(wmio)?;
        let count = src.read_u32().map_err(wmio)? as usize;
        src.advance(header3.saturating_sub(12)).map_err(wmio)?;

        let mut objects = Vec::with_capacity(count.min(1024));
        let mut class_copies = 0usize;
        let _budget = PageBudget::new(buffer.len());
        for _ in 0..count {
            let header = src.read_u32().map_err(wmio)? as usize;
            let size = src.read_u32().map_err(wmio)? as usize;
            let kind = src.read_u8().map_err(wmio)?;
            src.advance(header.saturating_sub(9)).map_err(wmio)?;
            let mut object = src.split(size).map_err(wmio)?;
            objects.push(self.decode_object(kind, &mut object, &mut class_copies)?);
        }
        Ok(objects)
    }

    /// `class_copies` counts what the classes decode to that are given to instances sent without theirs.
    fn decode_object(
        &mut self,
        kind: u8,
        src: &mut ReadCursor<'_>,
        class_copies: &mut usize,
    ) -> DecodeResult<EncodingUnit> {
        let header = src.read_u32().map_err(wmio)? as usize;
        let size = src.read_u32().map_err(wmio)? as usize;
        let class_id = if kind == OBJECT_CLASS {
            None
        } else {
            Some(src.read_array::<16>().map_err(wmio)?)
        };
        let consumed = if class_id.is_some() { 24 } else { 8 };
        src.advance(header.saturating_sub(consumed)).map_err(wmio)?;
        let mut data = src.split(size).map_err(wmio)?;
        match (kind, class_id) {
            (OBJECT_CLASS, _) => Ok(EncodingUnit::new(ObjectBlock::decode(&mut data).map_err(wmio)?)),
            (OBJECT_INSTANCE, Some(id)) => {
                let object = ObjectBlock::decode(&mut data).map_err(wmio)?;
                if let Encoding::Instance(instance) = &object.encoding {
                    self.classes.insert(id, instance.class.clone());
                }
                Ok(EncodingUnit::new(object))
            }
            (OBJECT_INSTANCE_NOCLASS, Some(id)) => {
                let class = self.classes.get(&id).ok_or_else(|| {
                    DecodeError::invalid_field(CTX, "classID", "an instance without class of an unknown class")
                })?;
                // Each instance gets a copy of its class: one large class and many small instances would
                // otherwise decode to an unbounded amount. Ordinary classes decode to at most four times their
                // length; more counts as a longer one.
                let copy = class
                    .encoded
                    .as_ref()
                    .map_or(0, |encoded| encoded.as_bytes().len().max(encoded.decoded_len() / 4));
                *class_copies = class_copies.saturating_add(copy);
                if *class_copies > ironwmi_wmio::MAX_DECODED_BYTES {
                    return Err(DecodeError::unsupported(
                        CTX,
                        "instances whose classes add up to more than MAX_DECODED_BYTES",
                    ));
                }
                let InstanceNoClass {
                    flags,
                    decoration,
                    instance,
                } = InstanceNoClass::decode(&mut data, class).map_err(wmio)?;
                Ok(EncodingUnit::new(ObjectBlock {
                    flags,
                    decoration,
                    encoding: Encoding::Instance(InstanceType {
                        class: class.clone(),
                        instance,
                    }),
                }))
            }
            _ => Err(DecodeError::invalid_field(
                CTX,
                "bObjectType",
                format!("unknown type {kind}"),
            )),
        }
    }
}

/// Encodes ObjectArrays, the server side of [`ObjectArrayDecoder`]: the first instance of each class travels
/// whole (`WBEMOBJECT_INSTANCE`, with the class ID it gives the class), later instances of that class without
/// it (`WBEMOBJECT_INSTANCE_NOCLASS`). Use one encoder per enumeration and client.
#[derive(Debug, Clone, Default)]
pub struct ObjectArrayEncoder {
    classes: Vec<(ClassPart, [u8; 16])>,
}

fn encode_error(e: impl core::fmt::Display) -> EncodeError {
    EncodeError::invalid_field(CTX, "object", e.to_string())
}

fn len32(n: usize) -> EncodeResult<[u8; 4]> {
    u32::try_from(n)
        .map(u32::to_le_bytes)
        .map_err(|_| EncodeError::invalid_field(CTX, "size", "over 4 GiB"))
}

impl ObjectArrayEncoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// One ObjectArray holding `objects`, in order.
    pub fn encode(&mut self, objects: &[EncodingUnit]) -> EncodeResult<Vec<u8>> {
        let mut body = Vec::new();
        for object in objects {
            let (kind, class_id, data) = self.encode_object(&object.object)?;
            // WBEM_DATAPACKET_OBJECT: dwSizeOfHeader, dwSizeOfData, bObjectType.
            let mut packet = Vec::with_capacity(data.len() + 24);
            packet.extend_from_slice(&(if class_id.is_some() { 24u32 } else { 8 }).to_le_bytes());
            packet.extend_from_slice(&len32(data.len())?);
            if let Some(id) = class_id {
                packet.extend_from_slice(&id);
            }
            packet.extend_from_slice(&data);
            body.extend_from_slice(&9u32.to_le_bytes());
            body.extend_from_slice(&len32(packet.len())?);
            body.push(kind);
            body.extend_from_slice(&packet);
        }
        let mut out = Vec::with_capacity(body.len() + 46);
        // WBEM_DATAPACKET_HEADER: byte ordering, signature, header and data sizes, flags, version 1, packet
        // type 1 (ObjectArray).
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(SIGNATURE);
        out.extend_from_slice(&26u32.to_le_bytes());
        out.extend_from_slice(&len32(body.len() + 20)?);
        out.extend_from_slice(&[0, 0, 0, 0, 1, 1]);
        // WBEMDATA_SMARTENUM_NEXT: header and data sizes.
        out.extend_from_slice(&8u32.to_le_bytes());
        out.extend_from_slice(&len32(body.len() + 12)?);
        // WBEM_DATAPACKET_OBJECT_ARRAY: header and data sizes, object count.
        out.extend_from_slice(&12u32.to_le_bytes());
        out.extend_from_slice(&len32(body.len())?);
        out.extend_from_slice(&len32(objects.len())?);
        out.extend_from_slice(&body);
        Ok(out)
    }

    fn encode_object(&mut self, object: &ObjectBlock) -> EncodeResult<(u8, Option<[u8; 16]>, Vec<u8>)> {
        let Encoding::Instance(instance) = &object.encoding else {
            return Ok((OBJECT_CLASS, None, encode_vec(object).map_err(encode_error)?));
        };
        if let Some((_, id)) = self.classes.iter().find(|(class, _)| *class == instance.class) {
            let mut data = WriteBuf::new();
            InstanceNoClass {
                flags: object.flags,
                decoration: object.decoration.clone(),
                instance: instance.instance.clone(),
            }
            .encode(&instance.class, &mut data)
            .map_err(encode_error)?;
            return Ok((OBJECT_INSTANCE_NOCLASS, Some(*id), data.as_slice().to_vec()));
        }
        let mut id = [0; 16];
        id[..8].copy_from_slice(&(self.classes.len() as u64 + 1).to_le_bytes());
        id[8..].copy_from_slice(b"IRONWMI\0");
        self.classes.push((instance.class.clone(), id));
        Ok((OBJECT_INSTANCE, Some(id), encode_vec(object).map_err(encode_error)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironwmi_wmio::{CimBaseType, CimValue, InstancePart, InstanceProperty, Property, encode_vec};

    fn instance(value: &str) -> InstanceType {
        InstanceType {
            class: ClassPart {
                name: Some("Thing".into()),
                properties: vec![Property::new("Name", CimBaseType::String.into(), 0, 0)],
                ..ClassPart::default()
            },
            instance: InstancePart {
                class_name: "Thing".into(),
                values: vec![InstanceProperty::value(CimValue::String(value.into()))],
                ..InstancePart::default()
            },
        }
    }

    fn packet(kind: u8, class_id: Option<[u8; 16]>, data: &[u8]) -> Vec<u8> {
        let mut object = Vec::new();
        object.extend_from_slice(&(if class_id.is_some() { 0x18u32 } else { 8 }).to_le_bytes());
        object.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
        if let Some(id) = class_id {
            object.extend_from_slice(&id);
        }
        object.extend_from_slice(data);
        let mut out = 9u32.to_le_bytes().to_vec();
        out.extend_from_slice(&u32::try_from(object.len()).unwrap().to_le_bytes());
        out.push(kind);
        out.extend_from_slice(&object);
        out
    }

    fn array(objects: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = objects.concat();
        let len = |n: usize| u32::try_from(n).unwrap().to_le_bytes();
        let mut out = vec![0, 0, 0, 0];
        out.extend_from_slice(SIGNATURE);
        out.extend_from_slice(&0x1Au32.to_le_bytes());
        out.extend_from_slice(&len(body.len() + 20));
        out.extend_from_slice(&[0, 0, 0, 0, 1, 1]);
        out.extend_from_slice(&8u32.to_le_bytes());
        out.extend_from_slice(&len(body.len() + 12));
        out.extend_from_slice(&12u32.to_le_bytes());
        out.extend_from_slice(&len(body.len()));
        out.extend_from_slice(&len(objects.len()));
        out.extend_from_slice(&body);
        out
    }

    // Every instance sent without its class gets a copy of it: one 1 MiB class and 70 small instances used to
    // decode to 70 MiB. The copies of one ObjectArray are bounded by MAX_DECODED_BYTES.
    #[test]
    fn class_copies_are_bounded() {
        let mut big = instance("a");
        big.class.derivation = vec!["x".repeat(1 << 20)];
        let objects = |count: usize| {
            (0..count)
                .map(|_| EncodingUnit::new(ObjectBlock::instance(big.clone())))
                .collect::<Vec<_>>()
        };
        let within = ObjectArrayEncoder::new().encode(&objects(32)).unwrap();
        assert_eq!(ObjectArrayDecoder::new().decode(&within).unwrap().len(), 32);
        let over = ObjectArrayEncoder::new().encode(&objects(70)).unwrap();
        assert!(over.len() < 2 << 20, "the class travels once");
        assert!(ObjectArrayDecoder::new().decode(&over).is_err());
    }

    #[test]
    fn encoder_round_trip() {
        let mut encoder = ObjectArrayEncoder::new();
        let mut decoder = ObjectArrayDecoder::new();
        let objects = [EncodingUnit::from(instance("one")), EncodingUnit::from(instance("two"))];
        let first = encoder.encode(&objects).unwrap();
        assert_eq!(decoder.decode(&first).unwrap(), objects);
        // The class travels once: the next array holds only instance parts.
        let third = [EncodingUnit::from(instance("three"))];
        let second = encoder.encode(&third).unwrap();
        assert!(second.len() < first.len() / 2, "{} then {}", first.len(), second.len());
        assert_eq!(decoder.decode(&second).unwrap(), third);
        assert!(ObjectArrayDecoder::new().decode(&second).is_err());
        assert_eq!(decoder.decode(&encoder.encode(&[]).unwrap()).unwrap(), []);
    }

    #[test]
    fn instances_without_class_across_arrays() {
        let id = [7; 16];
        let first = instance("one");
        let second = instance("two");
        let full = encode_vec(&ObjectBlock::instance(first.clone())).unwrap();
        let mut no_class = WriteBuf::new();
        InstanceNoClass {
            flags: ironwmi_wmio::ObjectFlags::INSTANCE,
            decoration: None,
            instance: second.instance.clone(),
        }
        .encode(&second.class, &mut no_class)
        .unwrap();

        let mut decoder = ObjectArrayDecoder::new();
        let objects = decoder
            .decode(&array(&[packet(OBJECT_INSTANCE, Some(id), &full)]))
            .unwrap();
        assert_eq!(objects, [EncodingUnit::from(first)]);
        let objects = decoder
            .decode(&array(&[packet(
                OBJECT_INSTANCE_NOCLASS,
                Some(id),
                no_class.as_slice(),
            )]))
            .unwrap();
        assert_eq!(objects, [EncodingUnit::from(second)]);

        let mut fresh = ObjectArrayDecoder::new();
        assert!(
            fresh
                .decode(&array(&[packet(
                    OBJECT_INSTANCE_NOCLASS,
                    Some(id),
                    no_class.as_slice()
                )]))
                .is_err()
        );
    }
}
