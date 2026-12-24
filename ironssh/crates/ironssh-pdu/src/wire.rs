//! Helpers shared by the message codecs.

use core::fmt::{Debug, Formatter};

use ironssh_core::{DecodeError, DecodeResult, EncodeResult, Mpint, NameList, ReadCursor, Size, WriteBuf};

/// A field of an SSH message, read and written with its [RFC 4251] encoding.
///
/// [RFC 4251]: https://www.rfc-editor.org/rfc/rfc4251#section-5
pub(crate) trait WireField: Sized + Debug {
    fn read(src: &mut ReadCursor<'_>) -> DecodeResult<Self>;
    fn write(&self, dst: &mut WriteBuf) -> EncodeResult<()>;

    /// The field in the `Debug` output of a message.
    fn show(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        self.fmt(f)
    }
}

/// Prints a field with [`WireField::show`].
pub(crate) struct Shown<'a, T>(pub(crate) &'a T);

impl<T: WireField> Debug for Shown<'_, T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        self.0.show(f)
    }
}

impl WireField for bool {
    fn read(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        src.read_bool()
    }

    fn write(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_bool(*self);
        Ok(())
    }
}

impl WireField for u32 {
    fn read(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        src.read_u32()
    }

    fn write(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u32(*self);
        Ok(())
    }
}

/// `string` holding UTF-8 text.
impl WireField for String {
    fn read(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Ok(src.read_utf8()?.to_owned())
    }

    fn write(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_utf8(self)
    }
}

/// `string` holding binary data.
impl WireField for Vec<u8> {
    fn read(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Ok(src.read_string()?.to_vec())
    }

    fn write(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_string(self)
    }

    /// Tokens and what goes over channels are secret, so no bytes are shown.
    fn show(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        Size(self).fmt(f)
    }
}

impl WireField for NameList {
    fn read(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        src.read_name_list()
    }

    fn write(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_name_list(self)
    }
}

impl WireField for Mpint {
    fn read(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        src.read_mpint()
    }

    fn write(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_mpint(self)
    }
}

/// Fixed-size raw bytes, such as the `KEXINIT` cookie.
impl<const N: usize> WireField for [u8; N] {
    fn read(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        src.read_array()
    }

    fn write(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_slice(self);
        Ok(())
    }
}

/// Reads the message number and checks it.
pub(crate) fn expect_number(src: &mut ReadCursor<'_>, context: &'static str, expected: u8) -> DecodeResult<()> {
    let number = src.read_u8()?;
    if number == expected {
        Ok(())
    } else {
        Err(DecodeError::invalid_field(
            context,
            "message number",
            format!("expected {expected}, got {number}"),
        ))
    }
}

/// Reads a `string` meant for people (a banner, an error description), replacing what is not UTF-8: servers
/// send Latin-1 banners, and text must not end the connection.
pub(crate) fn read_text(src: &mut ReadCursor<'_>) -> DecodeResult<String> {
    Ok(String::from_utf8_lossy(src.read_string()?).into_owned())
}

/// Declares a message made of a message number followed by [`WireField`]s, with its `Encode` and `Decode`
/// implementations. `=> function` after a field reads it with that function instead.
macro_rules! ssh_message {
    (
        $(#[$meta:meta])*
        pub struct $name:ident = $number:expr;
        {
            $( $(#[$fmeta:meta])* pub $field:ident : $ty:ty $(=> $read:path)? ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, Default)]
        pub struct $name {
            $( $(#[$fmeta])* pub $field: $ty, )*
        }

        impl $name {
            pub const NUMBER: u8 = $number;
            const NAME: &'static str = stringify!($name);
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_struct(Self::NAME)
                    $( .field(stringify!($field), &$crate::wire::Shown(&self.$field)) )*
                    .finish()
            }
        }

        impl ironssh_core::Encode for $name {
            fn encode(&self, dst: &mut ironssh_core::WriteBuf) -> ironssh_core::EncodeResult<()> {
                dst.write_u8(Self::NUMBER);
                $( $crate::wire::WireField::write(&self.$field, dst)?; )*
                Ok(())
            }

            fn name(&self) -> &'static str {
                Self::NAME
            }
        }

        impl ironssh_core::Decode<'_> for $name {
            fn decode(src: &mut ironssh_core::ReadCursor<'_>) -> ironssh_core::DecodeResult<Self> {
                $crate::wire::expect_number(src, Self::NAME, Self::NUMBER)?;
                Ok(Self {
                    $( $field: $crate::wire::read_field!(src $(, $read)?), )*
                })
            }
        }
    };
}

macro_rules! read_field {
    ($src:ident) => {
        $crate::wire::WireField::read($src)?
    };
    ($src:ident, $read:path) => {
        $read($src)?
    };
}

/// Declares a `uint32` code with named values, such as a disconnect reason.
macro_rules! wire_code {
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            $( $(#[$cmeta:meta])* $const:ident = $value:expr ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
        pub struct $name(pub u32);

        impl $name {
            $( $(#[$cmeta])* pub const $const: Self = Self($value); )*

            /// The specification name of the code, when known.
            pub fn as_str(self) -> Option<&'static str> {
                match self {
                    $( Self::$const => Some(stringify!($const)), )*
                    _ => None,
                }
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match self.as_str() {
                    Some(name) => write!(f, "{}::{name}", stringify!($name)),
                    None => write!(f, "{}({})", stringify!($name), self.0),
                }
            }
        }

        impl $crate::wire::WireField for $name {
            fn read(src: &mut ironssh_core::ReadCursor<'_>) -> ironssh_core::DecodeResult<Self> {
                Ok(Self(src.read_u32()?))
            }

            fn write(&self, dst: &mut ironssh_core::WriteBuf) -> ironssh_core::EncodeResult<()> {
                dst.write_u32(self.0);
                Ok(())
            }
        }
    };
}

pub(crate) use {read_field, ssh_message, wire_code};

#[cfg(test)]
pub(crate) mod test_util {
    use core::fmt::Debug;

    use ironssh_core::{Decode, Encode, decode_exact, encode_vec};

    /// Encodes `value`, checks the bytes when `expected` is given, and checks that decoding gives `value` back.
    pub(crate) fn roundtrip<T>(value: &T, expected: Option<&[u8]>) -> Vec<u8>
    where
        T: Encode + for<'a> Decode<'a> + PartialEq + Debug,
    {
        let bytes = encode_vec(value).unwrap();
        if let Some(expected) = expected {
            assert_eq!(bytes, expected, "{value:?}");
        }
        let decoded: T = decode_exact(&bytes).unwrap();
        assert_eq!(&decoded, value);
        bytes
    }

    /// Parses a hex string, ignoring whitespace.
    pub(crate) fn hex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }
}
