use core::fmt;

/// Bytes that may hold a secret (a token, an answer, what a user types): their `Debug` output is their number.
#[derive(Clone, Copy)]
pub struct Size<'a>(pub &'a [u8]);

impl fmt::Debug for Size<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", self.0.len())
    }
}

/// The body of a `Debug` implementation of an enum: the arms given first are for the variants that may hold a secret, and
/// the lists after them, of the unit, tuple (of one field) and struct variants, are written as `derive(Debug)` does. A
/// variant in none of them does not compile.
#[doc(hidden)]
#[macro_export]
macro_rules! debug_variants {
    (
        $self:ident, $f:ident, { $($arms:tt)* }
        unit: [$($unit:ident),* $(,)?]
        tuple: [$($tuple:ident),* $(,)?]
        fields: [$($name:ident { $($field:ident),* $(,)? }),* $(,)?]
    ) => {
        match $self {
            $($arms)*
            $( Self::$unit => $f.write_str(stringify!($unit)), )*
            $( Self::$tuple(value) => $f.debug_tuple(stringify!($tuple)).field(value).finish(), )*
            $( Self::$name { $($field),* } => $f
                .debug_struct(stringify!($name))
                $( .field(stringify!($field), $field) )*
                .finish(), )*
        }
    };
}
