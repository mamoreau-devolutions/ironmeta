//! The messages of the methods: one type for each request and each response, which both sides can write and read.
//!
//! The parameters of a method are separate values on the wire: each one is complete, with the referents of its
//! pointers, before the next one starts. That is why a message is not one NDR structure.

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult};
use ironmsrpc_ndr::{ConformantVaryingArray, NdrSyntax};
use ironmsrpc_pdu::SyntaxId;

/// The parameters of a method, in one direction.
pub trait Message: Sized {
    /// Writes the stub data: a client for a request, a server for a response.
    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>>;

    /// Reads the stub data: a server for a request, a client for a response.
    fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self>;
}

/// The input parameters of a method.
pub trait Request: Message {
    const INTERFACE: SyntaxId;
    const OPNUM: u16;
    /// The name of the method in the specification.
    const NAME: &'static str;
    type Response: Response;
}

/// The output parameters of a method and its result.
pub trait Response: Message {
    /// The HRESULT or NTSTATUS of a call that failed. An HRESULT fails when it is negative; a method of `IcaApi`
    /// tells it apart, and with a status of 0 the server does not support it.
    fn failure(&self) -> Option<u32>;

    /// The response of a call that failed: nothing but the status. A client made by the MIDL compiler wants an array
    /// that it sent back in its size, so a server for such clients copies those from the request.
    fn failed(status: u32) -> Self;
}

/// What a `size_is` parameter counts.
pub(crate) trait Counted {
    /// The number of elements of the array on the wire; `None` for a null pointer.
    fn count(&self) -> Option<usize>;
}

impl<T> Counted for Vec<T> {
    fn count(&self) -> Option<usize> {
        Some(self.len())
    }
}

impl<T> Counted for ConformantVaryingArray<T> {
    fn count(&self) -> Option<usize> {
        Some(self.items.len())
    }
}

impl<T: Counted> Counted for Option<T> {
    fn count(&self) -> Option<usize> {
        self.as_ref().and_then(Counted::count)
    }
}

pub(crate) fn count_to_write(name: &'static str, count: Option<usize>, max: u32) -> EncodeResult<u32> {
    let count = count.unwrap_or_default();
    u32::try_from(count)
        .ok()
        .filter(|&count| count <= max)
        .ok_or_else(|| EncodeError::invalid_field(name, "count", format!("{count} is above {max}")))
}

/// Checks a count from the wire against the array it counts. The count of a null pointer means nothing.
pub(crate) fn check_count(name: &'static str, count: u32, actual: Option<usize>, max: u32) -> DecodeResult<()> {
    match actual {
        Some(actual) if usize::try_from(count).ok() != Some(actual) => Err(DecodeError::invalid_field(
            name,
            "count",
            format!("{count} for an array of {actual}"),
        )),
        Some(_) if count > max => Err(DecodeError::invalid_field(
            name,
            "count",
            format!("{count} is above {max}"),
        )),
        _ => Ok(()),
    }
}

/// Declares a message: `pub name: Type` is a parameter, `pub name: Type = range` one with a `range` attribute, and
/// `count name => array` (with an optional `max limit`) the parameter with the size of an array. A count is not a
/// field: it is written from the array, and checked against it.
macro_rules! message {
    ($(#[$meta:meta])* pub struct $name:ident { $($body:tt)* }) => {
        $crate::message::message!(@munch [$(#[$meta])*] $name [] [] $($body)*);
    };

    (@munch $meta:tt $name:ident [$($field:tt)*] [$($op:tt)*]
        count $count:ident => $of:ident $(max $max:literal)? , $($rest:tt)*) => {
        $crate::message::message!(@munch $meta $name [$($field)*] [$($op)* {count $count $of $($max)?}] $($rest)*);
    };
    (@munch $meta:tt $name:ident [$($field:tt)*] [$($op:tt)*]
        $(#[$fmeta:meta])* pub $f:ident : $t:ty $(= $range:expr)? , $($rest:tt)*) => {
        $crate::message::message!(@munch $meta $name
            [$($field)* {$(#[$fmeta])* $f : $t}] [$($op)* {value $f [$($range)?]}] $($rest)*);
    };
    (@munch [$(#[$meta:meta])*] $name:ident [$({$(#[$fmeta:meta])* $f:ident : $t:ty})*] [$($op:tt)*]) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Default)]
        pub struct $name {
            $( $(#[$fmeta])* pub $f: $t, )*
        }

        impl $crate::message::Message for $name {
            fn encode(&self, syntax: ::ironmsrpc_ndr::NdrSyntax) -> ::ironmsrpc_core::EncodeResult<Vec<u8>> {
                let mut e = ::ironmsrpc_ndr::NdrEncoder::new(syntax);
                // A message may have no parameter.
                let _ = &mut e;
                $( $crate::message::message!(@encode self e $name $op); )*
                Ok(e.into_inner())
            }

            fn decode(syntax: ::ironmsrpc_ndr::NdrSyntax, stub: &[u8]) -> ::ironmsrpc_core::DecodeResult<Self> {
                let mut d = ::ironmsrpc_ndr::NdrDecoder::new(syntax, stub);
                let _ = &mut d;
                $( $crate::message::message!(@decode d $name $op); )*
                $( $crate::message::message!(@check $name $op); )*
                Ok(Self { $($f,)* })
            }
        }
    };

    (@encode $this:ident $e:ident $name:ident {value $f:ident [$($range:expr)?]}) => {
        $(
            if !($range).contains(&$this.$f) {
                return Err(::ironmsrpc_core::EncodeError::invalid_field(
                    stringify!($name), stringify!($f), "out of range"));
            }
        )?
        $e.write_value(&$this.$f)?;
    };
    (@encode $this:ident $e:ident $name:ident {count $count:ident $of:ident $($max:literal)?}) => {
        let max = [$($max,)? u32::MAX][0];
        $e.write_value(&$crate::message::count_to_write(
            stringify!($name), $crate::message::Counted::count(&$this.$of), max)?)?;
    };
    (@decode $d:ident $name:ident {value $f:ident $range:tt}) => {
        let $f = $d.read_value()?;
    };
    (@decode $d:ident $name:ident {count $count:ident $($rest:tt)*}) => {
        let $count: u32 = $d.read_value()?;
    };
    (@check $name:ident {value $f:ident [$($range:expr)?]}) => {
        $(
            if !($range).contains(&$f) {
                return Err(::ironmsrpc_core::DecodeError::invalid_field(
                    stringify!($name), stringify!($f), "out of range"));
            }
        )?
    };
    (@check $name:ident {count $count:ident $of:ident $($max:literal)?}) => {
        let max = [$($max,)? u32::MAX][0];
        $crate::message::check_count(stringify!($name), $count, $crate::message::Counted::count(&$of), max)?;
    };
}
pub(crate) use message;

/// Declares the request of a method: its interface, opnum, name and response.
macro_rules! request {
    ($interface:ident, $opnum:expr, $method:literal => $response:ident;
     $(#[$meta:meta])* $name:ident { $($body:tt)* }) => {
        $crate::message::message! {
            #[doc = concat!("`", $method, "` request.")]
            $(#[$meta])*
            pub struct $name { $($body)* }
        }

        impl $crate::message::Request for $name {
            const INTERFACE: ::ironmsrpc_pdu::SyntaxId = $interface;
            const OPNUM: u16 = $opnum;
            const NAME: &'static str = $method;
            type Response = $response;
        }
    };
}
pub(crate) use request;

/// Declares a response that ends with an HRESULT.
macro_rules! hresult_response {
    ($(#[$meta:meta])* $name:ident { $($body:tt)* }) => {
        $crate::message::message! {
            $(#[$meta])*
            pub struct $name {
                $($body)*
                /// The HRESULT.
                pub status: u32,
            }
        }

        impl $crate::message::Response for $name {
            fn failure(&self) -> Option<u32> {
                // Windows answers 1 or 0x10000000 to some calls that it does.
                (self.status.cast_signed() < 0).then_some(self.status)
            }

            fn failed(status: u32) -> Self {
                let mut response = Self::default();
                response.status = status;
                response
            }
        }
    };
}
pub(crate) use hresult_response;

/// Declares a response of `IcaApi`: the NTSTATUS in front, and at the end whether the call succeeded.
macro_rules! ntstatus_response {
    ($(#[$meta:meta])* $name:ident { $($body:tt)* }) => {
        $crate::message::message! {
            $(#[$meta])*
            pub struct $name {
                /// The NTSTATUS.
                pub status: u32,
                $($body)*
                /// The result of the method. The status counts only when it is false.
                pub succeeded: bool,
            }
        }

        impl $crate::message::Response for $name {
            fn failure(&self) -> Option<u32> {
                (!self.succeeded).then_some(self.status)
            }

            fn failed(status: u32) -> Self {
                let mut response = Self::default();
                response.status = status;
                response
            }
        }
    };
}
pub(crate) use ntstatus_response;
