/// Declares a structure and implements the NDR traits for it.
///
/// Members are marshaled in declaration order; the structure is aligned to its largest member, and NDR64 pads
/// it to a multiple of that alignment (before its conformant array, when it ends with one). A trailing member
/// of a conformant type (`Vec<T>`, [`ConformantVaryingArray`](crate::ConformantVaryingArray),
/// [`WideString`](crate::WideString), or another such structure) makes the structure conformant: its maximum
/// count is written in front of it.
///
/// ```ignore
/// ironmsrpc_ndr::ndr_struct! {
///     #[derive(Debug, Clone, PartialEq, Eq, Default)]
///     pub struct ShareInfo1 {
///         pub netname: Option<WideString>,
///         pub share_type: u32,
///         pub remark: Option<WideString>,
///     }
/// }
/// ```
#[macro_export]
macro_rules! ndr_struct {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident {
            $( $(#[$fmeta:meta])* $fvis:vis $field:ident : $ty:ty ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        $vis struct $name {
            $( $(#[$fmeta])* $fvis $field: $ty, )*
        }

        impl $crate::NdrType for $name {
            const CONFORMANT: bool = false $( || <$ty as $crate::NdrType>::CONFORMANT )*;

            fn alignment(syntax: $crate::NdrSyntax) -> usize {
                let align = 1;
                $( let align = ::core::cmp::max(align, <$ty as $crate::NdrType>::alignment(syntax)); )*
                align
            }
        }

        impl $crate::NdrEncode for $name {
            fn encode_conformance(&self, e: &mut $crate::NdrEncoder) -> $crate::EncodeResult<()> {
                $( $crate::NdrEncode::encode_conformance(&self.$field, e)?; )*
                let _ = e;
                Ok(())
            }

            fn encode_inline(&self, e: &mut $crate::NdrEncoder) -> $crate::EncodeResult<()> {
                let align = <Self as $crate::NdrType>::alignment(e.syntax());
                e.align(align);
                $(
                    if <$ty as $crate::NdrType>::CONFORMANT {
                        e.align_ndr64(align);
                    }
                    $crate::NdrEncode::encode_inline(&self.$field, e)?;
                )*
                if !<Self as $crate::NdrType>::CONFORMANT {
                    e.align_ndr64(align);
                }
                Ok(())
            }

            fn encode_deferred(&self, e: &mut $crate::NdrEncoder) -> $crate::EncodeResult<()> {
                $( $crate::NdrEncode::encode_deferred(&self.$field, e)?; )*
                let _ = e;
                Ok(())
            }
        }

        impl $crate::NdrDecode for $name {
            fn decode_conformance(d: &mut $crate::NdrDecoder<'_>) -> $crate::DecodeResult<()> {
                $( <$ty as $crate::NdrDecode>::decode_conformance(d)?; )*
                let _ = d;
                Ok(())
            }

            fn decode_inline(d: &mut $crate::NdrDecoder<'_>) -> $crate::DecodeResult<Self> {
                let align = <Self as $crate::NdrType>::alignment(d.syntax());
                d.align(align)?;
                let value = Self {
                    $(
                        $field: {
                            if <$ty as $crate::NdrType>::CONFORMANT {
                                d.align_ndr64(align)?;
                            }
                            <$ty as $crate::NdrDecode>::decode_inline(d)?
                        },
                    )*
                };
                if !<Self as $crate::NdrType>::CONFORMANT {
                    d.align_ndr64(align)?;
                }
                Ok(value)
            }

            fn decode_deferred(&mut self, d: &mut $crate::NdrDecoder<'_>) -> $crate::DecodeResult<()> {
                $( $crate::NdrDecode::decode_deferred(&mut self.$field, d)?; )*
                let _ = d;
                Ok(())
            }
        }
    };
}

/// Declares a (non-encapsulated) union as an enum and implements the NDR traits for it.
///
/// Each variant holds the member of one arm, selected by a discriminant literal; an empty arm holds `()`.
/// The discriminant is a [`NdrDiscriminant`](crate::NdrDiscriminant) type: an integer, or
/// [`NdrEnum`](crate::NdrEnum) for `switch_type` enumerations. The discriminant is marshaled in front of the
/// arm, as for every non-encapsulated union (even when the enclosing structure also holds it in a
/// `switch_is` member). NDR aligns the discriminant and the arm to their own types; NDR64 aligns both to the
/// largest alignment of the arms. Unknown discriminants fail to decode.
///
/// ```ignore
/// ironmsrpc_ndr::ndr_union! {
///     #[derive(Debug, Clone, PartialEq, Eq)]
///     pub enum ShareEnumUnion: u32 {
///         0 => Level0(Option<ShareInfo0Container>),
///         1 => Level1(Option<ShareInfo1Container>),
///     }
/// }
/// ```
#[macro_export]
macro_rules! ndr_union {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident : $disc_ty:ty {
            $( $(#[$vmeta:meta])* $disc:literal => $variant:ident ( $ty:ty ) ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        $vis enum $name {
            $( $(#[$vmeta])* $variant($ty), )+
        }

        impl $name {
            /// The discriminant that selects the arm of this value.
            $vis fn discriminant(&self) -> u64 {
                match self {
                    $( Self::$variant(_) => $disc, )+
                }
            }

            fn arms_alignment(syntax: $crate::NdrSyntax) -> usize {
                let align = 1;
                $( let align = ::core::cmp::max(align, <$ty as $crate::NdrType>::alignment(syntax)); )+
                align
            }
        }

        impl $crate::NdrType for $name {
            fn alignment(syntax: $crate::NdrSyntax) -> usize {
                ::core::cmp::max(
                    <$disc_ty as $crate::NdrType>::alignment(syntax),
                    Self::arms_alignment(syntax),
                )
            }
        }

        impl $crate::NdrEncode for $name {
            fn encode_inline(&self, e: &mut $crate::NdrEncoder) -> $crate::EncodeResult<()> {
                let arms = Self::arms_alignment(e.syntax());
                let disc = self.discriminant();
                let tag = <$disc_ty as $crate::NdrDiscriminant>::from_u64(disc).ok_or_else(|| {
                    $crate::EncodeError::invalid_field(
                        stringify!($name),
                        "discriminant",
                        ::std::format!("{disc} does not fit in {}", stringify!($disc_ty)),
                    )
                })?;
                e.align_ndr64(::core::cmp::max(arms, <$disc_ty as $crate::NdrType>::alignment(e.syntax())));
                $crate::NdrEncode::encode_inline(&tag, e)?;
                e.align_ndr64(arms);
                match self {
                    $( Self::$variant(arm) => $crate::NdrEncode::encode_inline(arm, e), )+
                }
            }

            fn encode_deferred(&self, e: &mut $crate::NdrEncoder) -> $crate::EncodeResult<()> {
                match self {
                    $( Self::$variant(arm) => $crate::NdrEncode::encode_deferred(arm, e), )+
                }
            }
        }

        impl $crate::NdrDecode for $name {
            fn decode_inline(d: &mut $crate::NdrDecoder<'_>) -> $crate::DecodeResult<Self> {
                let arms = Self::arms_alignment(d.syntax());
                d.align_ndr64(::core::cmp::max(arms, <$disc_ty as $crate::NdrType>::alignment(d.syntax())))?;
                let tag = <$disc_ty as $crate::NdrDecode>::decode_inline(d)?;
                d.align_ndr64(arms)?;
                match $crate::NdrDiscriminant::to_u64(tag) {
                    $( $disc => Ok(Self::$variant(<$ty as $crate::NdrDecode>::decode_inline(d)?)), )+
                    other => Err($crate::DecodeError::invalid_field(
                        stringify!($name),
                        "discriminant",
                        ::std::format!("unknown arm {other}"),
                    )),
                }
            }

            fn decode_deferred(&mut self, d: &mut $crate::NdrDecoder<'_>) -> $crate::DecodeResult<()> {
                match self {
                    $( Self::$variant(arm) => $crate::NdrDecode::decode_deferred(arm, d), )+
                }
            }
        }
    };
}
