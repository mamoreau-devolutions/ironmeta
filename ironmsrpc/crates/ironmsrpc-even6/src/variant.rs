//! `EvtRpcVariant` ([MS-EVEN6] 2.2.7): the properties of channels and publishers, and the values of messages.

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{WideString, ndr_struct, ndr_union};

/// The value of a property.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Variant {
    #[default]
    Null,
    Boolean(bool),
    UInt32(u32),
    UInt64(u64),
    String(String),
    Guid(Uuid),
    BooleanArray(Vec<bool>),
    UInt32Array(Vec<u32>),
    UInt64Array(Vec<u64>),
    StringArray(Vec<String>),
    GuidArray(Vec<Uuid>),
}

macro_rules! arrays {
    ($($name:ident($ty:ty)),+) => {
        $(ndr_struct! {
            #[derive(Debug, Clone, PartialEq, Eq, Default)]
            pub(crate) struct $name {
                count: u32,
                items: Option<Vec<$ty>>,
            }
        }

        impl From<Vec<$ty>> for $name {
            fn from(items: Vec<$ty>) -> Self {
                Self {
                    count: u32::try_from(items.len()).unwrap_or(u32::MAX),
                    items: Some(items),
                }
            }
        })+
    };
}

arrays!(
    BooleanArray(bool),
    UInt32Array(u32),
    UInt64Array(u64),
    StringArray(Option<WideString>),
    GuidArray(Uuid),
    EvtRpcVariantList(EvtRpcVariant)
);

ndr_union! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum VariantUnion: u32 {
        0 => Null(i32),
        1 => Boolean(bool),
        2 => UInt32(u32),
        3 => UInt64(u64),
        4 => String(Option<WideString>),
        5 => Guid(Option<Uuid>),
        6 => BooleanArray(BooleanArray),
        7 => UInt32Array(UInt32Array),
        8 => UInt64Array(UInt64Array),
        9 => StringArray(StringArray),
        10 => GuidArray(GuidArray),
    }
}

ndr_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct EvtRpcVariant {
        kind: u32,
        flags: u32,
        value: VariantUnion,
    }
}

impl From<&Variant> for EvtRpcVariant {
    fn from(value: &Variant) -> Self {
        let value = match value {
            Variant::Null => VariantUnion::Null(0),
            Variant::Boolean(v) => VariantUnion::Boolean(*v),
            Variant::UInt32(v) => VariantUnion::UInt32(*v),
            Variant::UInt64(v) => VariantUnion::UInt64(*v),
            Variant::String(v) => VariantUnion::String(Some(v.as_str().into())),
            Variant::Guid(v) => VariantUnion::Guid(Some(*v)),
            Variant::BooleanArray(v) => VariantUnion::BooleanArray(v.clone().into()),
            Variant::UInt32Array(v) => VariantUnion::UInt32Array(v.clone().into()),
            Variant::UInt64Array(v) => VariantUnion::UInt64Array(v.clone().into()),
            Variant::StringArray(v) => {
                let items: Vec<_> = v.iter().map(|s| Some(WideString::from(s.as_str()))).collect();
                VariantUnion::StringArray(items.into())
            }
            Variant::GuidArray(v) => VariantUnion::GuidArray(v.clone().into()),
        };
        Self {
            // At most 10.
            kind: u32::try_from(value.discriminant()).unwrap_or(0),
            flags: 0,
            value,
        }
    }
}

impl From<EvtRpcVariant> for Variant {
    fn from(variant: EvtRpcVariant) -> Self {
        match variant.value {
            VariantUnion::Null(_) | VariantUnion::String(None) | VariantUnion::Guid(None) => Self::Null,
            VariantUnion::Boolean(v) => Self::Boolean(v),
            VariantUnion::UInt32(v) => Self::UInt32(v),
            VariantUnion::UInt64(v) => Self::UInt64(v),
            VariantUnion::String(Some(v)) => Self::String(v.0),
            VariantUnion::Guid(Some(v)) => Self::Guid(v),
            VariantUnion::BooleanArray(v) => Self::BooleanArray(v.items.unwrap_or_default()),
            VariantUnion::UInt32Array(v) => Self::UInt32Array(v.items.unwrap_or_default()),
            VariantUnion::UInt64Array(v) => Self::UInt64Array(v.items.unwrap_or_default()),
            // One for each: they are matched by position with the arrays of other properties.
            VariantUnion::StringArray(v) => {
                let items = v.items.unwrap_or_default().into_iter();
                Self::StringArray(items.map(|s| s.map(|s| s.0).unwrap_or_default()).collect())
            }
            VariantUnion::GuidArray(v) => Self::GuidArray(v.items.unwrap_or_default()),
        }
    }
}

impl From<&[Variant]> for EvtRpcVariantList {
    fn from(values: &[Variant]) -> Self {
        values.iter().map(EvtRpcVariant::from).collect::<Vec<_>>().into()
    }
}

impl From<EvtRpcVariantList> for Vec<Variant> {
    fn from(list: EvtRpcVariantList) -> Self {
        list.items.unwrap_or_default().into_iter().map(Variant::from).collect()
    }
}
