//! Encoding units and object blocks ([MS-WMIO] 2.2.1 to 2.2.13, 2.2.53).

use bitflags::bitflags;
use ironwmi_core::{
    Decode, DecodeError, DecodeResult, Encode, EncodeError, EncodeResult, ReadCursor, WriteBuf, u32_field,
};

use crate::cim::CimValue;
use crate::class::NdFlags;
use crate::class::{ClassAndMethods, ClassPart, ValueLayout};
use crate::instance::InstancePart;
use crate::string::{read_encoded_string, write_encoded_string};

/// `Signature` of an EncodingUnit ([MS-WMIO] 2.2.77).
pub const SIGNATURE: u32 = 0x1234_5678;

/// Maximum nesting of embedded objects (object values and method signatures) accepted by the decoder.
pub const MAX_DEPTH: usize = 16;

bitflags! {
    /// `ObjectFlags` ([MS-WMIO] 2.2.6). Unknown bits are kept.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct ObjectFlags: u8 {
        /// The object is a class (`ClassType`).
        const CLASS = 0x01;
        /// The object is an instance (`InstanceType`).
        const INSTANCE = 0x02;
        /// A Decoration follows.
        const DECORATED = 0x04;
        /// The class is the prototype of the result object of a query.
        const PROTOTYPE = 0x10;
        /// Key properties of the class are missing from the prototype.
        const KEYS_MISSING = 0x40;
        const _ = !0;
    }
}

/// The origin of an object ([MS-WMIO] 2.2.7 Decoration).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Decoration {
    /// `DecServerName`.
    pub server: String,
    /// `DecNamespaceName`, such as `ROOT\cimv2`.
    pub namespace: String,
}

impl Decoration {
    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Ok(Self {
            server: read_encoded_string(src)?,
            namespace: read_encoded_string(src)?,
        })
    }

    fn encode(&self, dst: &mut WriteBuf) {
        write_encoded_string(dst, &self.server);
        write_encoded_string(dst, &self.namespace);
    }
}

/// A class encoding: the parent class, then the class itself ([MS-WMIO] 2.2.11 ClassType).
///
/// The parent part of a class without superclass is empty ([`ClassAndMethods::default`]).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ClassType {
    pub parent: ClassAndMethods,
    pub current: ClassAndMethods,
}

/// An instance encoding: its class part, then its values ([MS-WMIO] 2.2.53 InstanceType).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct InstanceType {
    /// `CurrentClass`, without methods.
    pub class: ClassPart,
    pub instance: InstancePart,
}

impl InstanceType {
    /// The effective value of the property `name`: the class default for a property flagged
    /// [`NdFlags::DEFAULT`], `None` for a NULL or unknown property.
    pub fn get(&self, name: &str) -> Option<&CimValue> {
        let index = self.class.position(name)?;
        let slot = self.instance.values.get(index)?;
        if slot.nd.contains(NdFlags::NULL) {
            None
        } else if slot.nd.contains(NdFlags::DEFAULT) {
            self.class.properties[index].default.as_ref()
        } else {
            slot.value.as_ref()
        }
    }
}

/// The class or instance of an object block ([MS-WMIO] 2.2.10 Encoding).
#[derive(Debug, Clone, PartialEq)]
pub enum Encoding {
    Class(ClassType),
    Instance(InstanceType),
}

/// An encoded class or instance ([MS-WMIO] 2.2.5 ObjectBlock), also the content of
/// `EncodingUnitObjectBlock` ([MS-WMIO] 2.2.2).
#[derive(Debug, Clone, PartialEq)]
pub struct ObjectBlock {
    /// The `ObjectFlags`. The encoder sets [`ObjectFlags::CLASS`], [`ObjectFlags::INSTANCE`] and
    /// [`ObjectFlags::DECORATED`] from `encoding` and `decoration`, and keeps the other bits.
    pub flags: ObjectFlags,
    pub decoration: Option<Decoration>,
    pub encoding: Encoding,
}

impl ObjectBlock {
    const CTX: &'static str = "ObjectBlock";

    /// An undecorated class.
    pub fn class(class: ClassType) -> Self {
        Self {
            flags: ObjectFlags::CLASS,
            decoration: None,
            encoding: Encoding::Class(class),
        }
    }

    /// An undecorated instance.
    pub fn instance(instance: InstanceType) -> Self {
        Self {
            flags: ObjectFlags::INSTANCE,
            decoration: None,
            encoding: Encoding::Instance(instance),
        }
    }

    pub(crate) fn decode_depth(src: &mut ReadCursor<'_>, depth: usize) -> DecodeResult<Self> {
        if depth > MAX_DEPTH {
            return Err(DecodeError::unsupported(
                Self::CTX,
                format!("objects nested deeper than {MAX_DEPTH} levels"),
            ));
        }
        let flags = ObjectFlags::from_bits_retain(src.read_u8()?);
        let decoration = if flags.contains(ObjectFlags::DECORATED) {
            Some(Decoration::decode(src)?)
        } else {
            None
        };
        let encoding = match (
            flags.contains(ObjectFlags::CLASS),
            flags.contains(ObjectFlags::INSTANCE),
        ) {
            (true, false) => Encoding::Class(ClassType {
                parent: ClassAndMethods::decode(src, depth)?,
                current: ClassAndMethods::decode(src, depth)?,
            }),
            (false, true) => {
                let (class, layout) = ClassPart::decode_with_layout(src, depth)?;
                let instance = InstancePart::decode(src, &class, &layout, depth)?;
                Encoding::Instance(InstanceType { class, instance })
            }
            _ => {
                return Err(DecodeError::invalid_field(
                    Self::CTX,
                    "ObjectFlags",
                    format!("{:#04x} is neither a class nor an instance", flags.bits()),
                ));
            }
        };
        Ok(Self {
            flags,
            decoration,
            encoding,
        })
    }

    /// Decodes an `ObjectEncodingLength` followed by an ObjectBlock, as embedded in a heap. Octets after
    /// the object, within its length, are ignored.
    pub(crate) fn decode_embedded(src: &mut ReadCursor<'_>, depth: usize) -> DecodeResult<Self> {
        let length = src.read_u32()? as usize;
        Self::decode_depth(&mut src.split(length)?, depth + 1)
    }
}

impl<'de> Decode<'de> for ObjectBlock {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        Self::decode_depth(src, 0)
    }
}

impl Encode for ObjectBlock {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let kind = match self.encoding {
            Encoding::Class(_) => ObjectFlags::CLASS,
            Encoding::Instance(_) => ObjectFlags::INSTANCE,
        };
        let mut flags = self
            .flags
            .difference(ObjectFlags::CLASS | ObjectFlags::INSTANCE | ObjectFlags::DECORATED)
            | kind;
        flags.set(ObjectFlags::DECORATED, self.decoration.is_some());
        dst.write_u8(flags.bits());
        if let Some(decoration) = &self.decoration {
            decoration.encode(dst);
        }
        match &self.encoding {
            Encoding::Class(class) => {
                class.parent.encode(dst)?;
                class.current.encode(dst)
            }
            Encoding::Instance(instance) => {
                instance.class.encode(dst)?;
                instance.instance.encode(&instance.class, dst)
            }
        }
    }

    fn name(&self) -> &'static str {
        Self::CTX
    }
}

/// A signed and length-prefixed object ([MS-WMIO] 2.2.1 EncodingUnit).
#[derive(Debug, Clone, PartialEq)]
pub struct EncodingUnit {
    pub object: ObjectBlock,
}

impl EncodingUnit {
    const CTX: &'static str = "EncodingUnit";
}

impl<'de> Decode<'de> for EncodingUnit {
    /// Octets after the object block, within `ObjectEncodingLength`, are ignored.
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        let signature = src.read_u32()?;
        if signature != SIGNATURE {
            return Err(DecodeError::invalid_field(
                Self::CTX,
                "Signature",
                format!("{signature:#010x} instead of {SIGNATURE:#010x}"),
            ));
        }
        let length = src.read_u32()? as usize;
        let object = ObjectBlock::decode(&mut src.split(length)?)?;
        Ok(Self { object })
    }
}

impl Encode for EncodingUnit {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u32(SIGNATURE);
        let start = dst.len();
        dst.write_u32(0);
        self.object.encode(dst)?;
        let length = u32_field(Self::CTX, "ObjectEncodingLength", dst.len() - start - 4)?;
        dst.patch_u32(start, length);
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::CTX
    }
}

/// An instance sent without its class ([MS-WMIO] 2.2.3 EncodingUnitInstanceNoClass), as in
/// `WBEMOBJECT_INSTANCE_NOCLASS` of [MS-WMI] 2.2.14.4: decoding and encoding take the class of an
/// instance sent earlier.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct InstanceNoClass {
    /// The `ObjectFlags`; the encoder sets [`ObjectFlags::INSTANCE`] and [`ObjectFlags::DECORATED`].
    pub flags: ObjectFlags,
    pub decoration: Option<Decoration>,
    pub instance: InstancePart,
}

impl InstanceNoClass {
    const CTX: &'static str = "EncodingUnitInstanceNoClass";

    /// Decodes an instance of `class`; the ValueTable layout is that of [`ClassPart`]'s encoder (values
    /// packed in declaration order).
    pub fn decode(src: &mut ReadCursor<'_>, class: &ClassPart) -> DecodeResult<Self> {
        let flags = ObjectFlags::from_bits_retain(src.read_u8()?);
        if flags.contains(ObjectFlags::CLASS) {
            return Err(DecodeError::invalid_field(
                Self::CTX,
                "ObjectFlags",
                "the class flag is set",
            ));
        }
        let decoration = if flags.contains(ObjectFlags::DECORATED) {
            Some(Decoration::decode(src)?)
        } else {
            None
        };
        let layout = ValueLayout::canonical(Self::CTX, &class.properties)
            .map_err(|e| DecodeError::invalid_field(Self::CTX, "class", e.to_string()))?;
        let instance = InstancePart::decode(src, class, &layout, 0)?;
        Ok(Self {
            flags,
            decoration,
            instance,
        })
    }

    /// Encodes the instance of `class`.
    pub fn encode(&self, class: &ClassPart, dst: &mut WriteBuf) -> EncodeResult<()> {
        if self.flags.contains(ObjectFlags::CLASS) {
            return Err(EncodeError::invalid_field(Self::CTX, "flags", "the class flag is set"));
        }
        let mut flags = self.flags | ObjectFlags::INSTANCE;
        flags.set(ObjectFlags::DECORATED, self.decoration.is_some());
        dst.write_u8(flags.bits());
        if let Some(decoration) = &self.decoration {
            decoration.encode(dst);
        }
        self.instance.encode(class, dst)
    }
}
