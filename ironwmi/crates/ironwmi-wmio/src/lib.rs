#![doc = include_str!("../README.md")]

mod association;
mod budget;
mod cim;
mod cim_xml;
pub use cim_xml::instance_cim_xml;
mod class;
mod datetime;
mod heap;
mod instance;
mod object;
mod path;
mod qualifier;
pub mod string;

pub use association::AssociationQuery;
pub use budget::{MAX_DECODED_BYTES, PageBudget};
pub use cim::{CimBaseType, CimType, CimValue};
pub use class::{ClassAndMethods, ClassPart, EncodedClassPart, Method, MethodFlags, NdFlags, Property, nd_table_len};
pub use datetime::{CimDateTime, Timestamp};
pub use heap::{HIGH_BIT, NULL_REF};
pub use instance::{INST_PROP_QUAL_SET_NONE, INST_PROP_QUAL_SET_PRESENT, InstancePart, InstanceProperty};
pub use ironwmi_core::{
    Decode, DecodeError, DecodeErrorKind, DecodeResult, Encode, EncodeError, EncodeResult, ReadCursor, WriteBuf,
    decode_exact, encode_vec,
};
pub use object::{
    ClassType, Decoration, Encoding, EncodingUnit, InstanceNoClass, InstanceType, MAX_DEPTH, ObjectBlock, ObjectFlags,
    PropertyError, SIGNATURE,
};
pub use path::{ObjectPath, PathParts, path_class, query_classes};
pub use qualifier::{Qualifier, QualifierFlavor, find_qualifier};
