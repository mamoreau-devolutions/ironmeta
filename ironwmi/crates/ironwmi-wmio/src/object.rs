//! Encoding units and object blocks ([MS-WMIO] 2.2.1 to 2.2.13, 2.2.53).

use bitflags::bitflags;
use ironwmi_core::{
    Decode, DecodeError, DecodeResult, Encode, EncodeError, EncodeResult, ReadCursor, WriteBuf, u32_field,
};

use crate::cim::{CimType, CimValue};
use crate::class::NdFlags;
use crate::class::{ClassAndMethods, ClassPart, Method};
use crate::instance::{InstancePart, InstanceProperty};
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

impl ClassType {
    /// The name of the class.
    pub fn name(&self) -> Option<&str> {
        self.current.class.name.as_deref()
    }

    /// Finds a method of the class by name, case-insensitively.
    pub fn method(&self, name: &str) -> Option<&Method> {
        self.current.methods.iter().find(|m| m.name.eq_ignore_ascii_case(name))
    }

    /// A new instance of the class, every property holding the default value of the class (what
    /// `IWbemClassObject::SpawnInstance` does).
    pub fn spawn_instance(&self) -> InstanceType {
        InstanceType::of_class(self.current.class.clone())
    }
}

impl Method {
    /// A new instance of the input parameters of the method, to fill and pass to `ExecMethod`; `None`
    /// when the method takes no input parameters.
    pub fn input_parameters(&self) -> Option<InstanceType> {
        match &self.input.as_ref()?.encoding {
            Encoding::Class(signature) => Some(signature.spawn_instance()),
            Encoding::Instance(_) => None,
        }
    }
}

/// A property that cannot be set: unknown, or a value of another type. Neither its text nor its `Debug` form has the value,
/// which may be a password.
#[derive(Clone, PartialEq)]
pub enum PropertyError {
    Unknown {
        class: String,
        property: String,
    },
    Type {
        property: String,
        expected: CimType,
        value: CimValue,
    },
}

impl core::fmt::Display for PropertyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unknown { class, property } => write!(f, "{class} has no property {property}"),
            Self::Type {
                property,
                expected,
                value,
            } => write!(
                f,
                "property {property} is of type {expected:?}, not {}",
                type_name(value)
            ),
        }
    }
}

impl core::fmt::Debug for PropertyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unknown { class, property } => f
                .debug_struct("Unknown")
                .field("class", class)
                .field("property", property)
                .finish(),
            Self::Type {
                property,
                expected,
                value,
            } => f
                .debug_struct("Type")
                .field("property", property)
                .field("expected", expected)
                .field("value", &format_args!("{}", type_name(value)))
                .finish(),
        }
    }
}

/// What `value` is, without the value itself.
fn type_name(value: &CimValue) -> String {
    match value {
        CimValue::Array(items) => match items.iter().find_map(CimValue::base_type) {
            Some(base) => format!("an array of {base:?}"),
            None => "an array".to_owned(),
        },
        value => value
            .base_type()
            .map_or_else(|| "Null".to_owned(), |base| format!("{base:?}")),
    }
}

impl std::error::Error for PropertyError {}

/// An instance encoding: its class part, then its values ([MS-WMIO] 2.2.53 InstanceType).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct InstanceType {
    /// `CurrentClass`, without methods.
    pub class: ClassPart,
    pub instance: InstancePart,
}

impl InstanceType {
    /// A new instance of `class`, every property holding the default value of the class.
    pub fn of_class(class: ClassPart) -> Self {
        let instance = InstancePart {
            class_name: class.name.clone().unwrap_or_default(),
            values: class.properties.iter().map(InstanceProperty::default_of).collect(),
            ..InstancePart::default()
        };
        Self { class, instance }
    }

    /// The properties of the instance, in property order, with their effective values (as
    /// [`InstanceType::get`]).
    pub fn properties(&self) -> impl Iterator<Item = (&str, Option<&CimValue>)> {
        self.class
            .properties
            .iter()
            .enumerate()
            .map(|(index, property)| (property.name.as_str(), self.value_at(index)))
    }

    /// The name of the class of the instance.
    pub fn class_name(&self) -> &str {
        &self.instance.class_name
    }

    /// Sets the property `name` to `value`. A `String` is accepted for a date-time or reference property,
    /// and integers are converted to the integer type of the property when they fit.
    pub fn set(&mut self, name: &str, value: CimValue) -> Result<(), PropertyError> {
        let index = self.class.position(name).ok_or_else(|| PropertyError::Unknown {
            class: self.instance.class_name.clone(),
            property: name.to_owned(),
        })?;
        let property = &self.class.properties[index];
        let value = value.conform(property.cim_type).map_err(|value| PropertyError::Type {
            property: property.name.clone(),
            expected: property.cim_type,
            value,
        })?;
        self.instance.values[index] = InstanceProperty::value(value);
        Ok(())
    }

    /// Sets the property `name` to NULL.
    pub fn set_null(&mut self, name: &str) -> Result<(), PropertyError> {
        let index = self.class.position(name).ok_or_else(|| PropertyError::Unknown {
            class: self.instance.class_name.clone(),
            property: name.to_owned(),
        })?;
        self.instance.values[index] = InstanceProperty::null();
        Ok(())
    }

    /// The effective value of the property `name`: the class default for a property flagged
    /// [`NdFlags::DEFAULT`], `None` for a NULL or unknown property.
    pub fn get(&self, name: &str) -> Option<&CimValue> {
        self.value_at(self.class.position(name)?)
    }

    fn value_at(&self, index: usize) -> Option<&CimValue> {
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

    pub fn as_class(&self) -> Option<&ClassType> {
        match &self.encoding {
            Encoding::Class(class) => Some(class),
            Encoding::Instance(_) => None,
        }
    }

    pub fn as_instance(&self) -> Option<&InstanceType> {
        match &self.encoding {
            Encoding::Instance(instance) => Some(instance),
            Encoding::Class(_) => None,
        }
    }

    /// Drops the original encodings of the class parts of this object and of its method signatures, so
    /// that the encoder re-encodes them (see [`ClassPart::encoded`]).
    pub fn clear_encodings(&mut self) {
        fn clear_methods(part: &mut ClassAndMethods) {
            part.class.encoded = None;
            for method in &mut part.methods {
                for signature in [&mut method.input, &mut method.output].into_iter().flatten() {
                    signature.clear_encodings();
                }
            }
        }
        match &mut self.encoding {
            Encoding::Class(class) => {
                clear_methods(&mut class.parent);
                clear_methods(&mut class.current);
            }
            Encoding::Instance(instance) => instance.class.encoded = None,
        }
    }

    pub fn into_instance(self) -> Option<InstanceType> {
        match self.encoding {
            Encoding::Instance(instance) => Some(instance),
            Encoding::Class(_) => None,
        }
    }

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
        // Heap references can share one embedded object, at every level of nesting.
        crate::budget::spend(Self::CTX, length)?;
        Self::decode_depth(&mut src.split(length)?, depth + 1)
    }
}

impl<'de> Decode<'de> for ObjectBlock {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        let _scope = crate::budget::scope();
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

    pub fn new(object: ObjectBlock) -> Self {
        Self { object }
    }
}

impl From<ObjectBlock> for EncodingUnit {
    fn from(object: ObjectBlock) -> Self {
        Self::new(object)
    }
}

impl From<InstanceType> for EncodingUnit {
    fn from(instance: InstanceType) -> Self {
        Self::new(ObjectBlock::instance(instance))
    }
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

    /// Decodes an instance of `class`; the ValueTable layout is that of the original encoding of `class`
    /// when it was decoded and is unchanged, otherwise that of [`ClassPart`]'s encoder (values packed in
    /// declaration order).
    pub fn decode(src: &mut ReadCursor<'_>, class: &ClassPart) -> DecodeResult<Self> {
        let _scope = crate::budget::scope();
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
        let layout = class
            .layout(Self::CTX)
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
