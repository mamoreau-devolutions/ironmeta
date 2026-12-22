//! How the fields of the model are read from the elements of a task and put back into them.

use core::time::Duration;
use std::collections::BTreeSet;

use ironmsrpc_core::{DecodeError, EncodeError, EncodeResult, Uuid};

use crate::time::{TaskDateTime, format_duration, parse_duration};
use crate::xml::{XmlElement, check_text};

const CTX: &str = "TaskDefinition";

/// The error of an element without a valid value. It leaves out the text, which may be anything.
pub(crate) fn invalid(name: &'static str) -> DecodeError {
    DecodeError::invalid_field(CTX, name, "the value is not valid")
}

/// What an element holds.
pub(crate) trait Value: Sized + PartialEq {
    /// Reads the element `name`. Without a valid value, there is an error more and usually no value.
    fn read(element: &XmlElement, name: &'static str, errors: &mut Vec<DecodeError>) -> Option<Self>;

    /// Puts the value in the element, which keeps what the model does not know.
    fn write(&self, element: &mut XmlElement, name: &'static str) -> EncodeResult<()>;
}

/// Reads the element `name` in `parent`, if there is one.
pub(crate) fn read_child<T: Value>(
    parent: &XmlElement,
    name: &'static str,
    errors: &mut Vec<DecodeError>,
) -> Option<T> {
    T::read(parent.child(name)?, name, errors)
}

/// Puts `value` in the element `name` of `parent`. The element stays as it is if it already has this value, or if it
/// has no valid one and `value` is `None`.
pub(crate) fn write_child<T: Value>(
    parent: &mut XmlElement,
    name: &'static str,
    order: &[&str],
    value: &Option<T>,
) -> EncodeResult<()> {
    let current: Option<T> = read_child(parent, name, &mut Vec::new());
    match value {
        None if current.is_some() => parent.remove_children(name),
        Some(value) if current.as_ref() != Some(value) => value.write(parent.child_or_insert(name, order), name)?,
        _ => {}
    }
    Ok(())
}

/// A value that is the text of its element.
pub(crate) trait Text: Sized + PartialEq {
    /// Reads a text without the white space around it.
    fn parse(text: &str) -> Option<Self>;

    /// The text, `None` if the value is out of range.
    fn format(&self) -> Option<String>;
}

impl<T: Text> Value for T {
    fn read(element: &XmlElement, name: &'static str, errors: &mut Vec<DecodeError>) -> Option<Self> {
        let value = T::parse(element.text().trim());
        if value.is_none() {
            errors.push(invalid(name));
        }
        value
    }

    fn write(&self, element: &mut XmlElement, name: &'static str) -> EncodeResult<()> {
        let text = self
            .format()
            .ok_or_else(|| EncodeError::invalid_field(CTX, name, "the value is out of range"))?;
        element.set_text(text);
        Ok(())
    }
}

impl Value for String {
    fn read(element: &XmlElement, _name: &'static str, _errors: &mut Vec<DecodeError>) -> Option<Self> {
        Some(element.text())
    }

    fn write(&self, element: &mut XmlElement, name: &'static str) -> EncodeResult<()> {
        check_text(name, self)?;
        element.set_text(self.clone());
        Ok(())
    }
}

impl Text for bool {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        }
    }

    fn format(&self) -> Option<String> {
        Some(self.to_string())
    }
}

impl Text for u32 {
    fn parse(text: &str) -> Option<Self> {
        text.parse().ok()
    }

    fn format(&self) -> Option<String> {
        Some(self.to_string())
    }
}

impl Text for Uuid {
    fn parse(text: &str) -> Option<Self> {
        text.parse().ok()
    }

    fn format(&self) -> Option<String> {
        Some(format!("{{{self}}}"))
    }
}

impl Text for Duration {
    fn parse(text: &str) -> Option<Self> {
        parse_duration(text)
    }

    fn format(&self) -> Option<String> {
        format_duration(*self)
    }
}

impl Text for TaskDateTime {
    fn parse(text: &str) -> Option<Self> {
        Self::from_text(text)
    }

    fn format(&self) -> Option<String> {
        self.is_valid().then(|| self.to_string())
    }
}

/// Puts one element `name` for each of `texts` in the place of those that `element` has.
pub(crate) fn write_list<'a>(
    element: &mut XmlElement,
    name: &'static str,
    texts: impl IntoIterator<Item = &'a str>,
) -> EncodeResult<()> {
    element.remove_children(name);
    for text in texts {
        check_text(name, text)?;
        let mut child = element.new_child(name);
        child.set_text(text.to_owned());
        element.push(child);
    }
    Ok(())
}

/// The members of a set, each of them an empty element with its name.
pub(crate) trait FlagElement: Copy + Ord + 'static {
    const MEMBERS: &'static [Self];

    fn element_name(self) -> &'static str;
}

impl<T: FlagElement> Value for BTreeSet<T> {
    fn read(element: &XmlElement, _name: &'static str, _errors: &mut Vec<DecodeError>) -> Option<Self> {
        Some(
            T::MEMBERS
                .iter()
                .copied()
                .filter(|m| element.child(m.element_name()).is_some())
                .collect(),
        )
    }

    fn write(&self, element: &mut XmlElement, _name: &'static str) -> EncodeResult<()> {
        for member in T::MEMBERS {
            element.remove_children(member.element_name());
        }
        for member in self {
            element.push(element.new_child(member.element_name()));
        }
        Ok(())
    }
}

/// An enumeration whose values have names in the XML.
macro_rules! names {
    (
        $(#[$meta:meta])*
        pub enum $name:ident { $($(#[$variant_meta:meta])* $variant:ident = $text:literal,)+ }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name { $($(#[$variant_meta])* $variant,)+ }

        impl $name {
            /// All the values, in order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The name in the XML.
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
        }

        impl $crate::value::Text for $name {
            fn parse(text: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|v| v.as_str() == text)
            }

            fn format(&self) -> Option<String> {
                Some(self.as_str().to_owned())
            }
        }
    };
}

/// A structure whose fields are optional elements, in the order of the schema. Fields after `with` are not elements.
macro_rules! section {
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            $($(#[$field_meta:meta])* pub $field:ident: $ty:ty = $element:literal,)*
        }
        $(with { $($(#[$extra_meta:meta])* pub $extra:ident: $extra_ty:ty,)* })?
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Default)]
        pub struct $name {
            $($(#[$field_meta])* pub $field: $ty,)*
            $($($(#[$extra_meta])* pub $extra: $extra_ty,)*)?
        }

        impl $name {
            pub(crate) const ORDER: &'static [&'static str] = &[$($element),*];

            pub(crate) fn read_fields(
                element: &$crate::xml::XmlElement,
                errors: &mut Vec<ironmsrpc_core::DecodeError>,
            ) -> Self {
                Self {
                    $($field: $crate::value::read_child(element, $element, errors),)*
                    $($($extra: Default::default(),)*)?
                }
            }

            /// `order` is that of all the elements that `element` may have.
            pub(crate) fn write_fields(
                &self,
                element: &mut $crate::xml::XmlElement,
                order: &[&str],
            ) -> ironmsrpc_core::EncodeResult<()> {
                $($crate::value::write_child(element, $element, order, &self.$field)?;)*
                Ok(())
            }
        }

        impl $crate::value::Value for $name {
            fn read(
                element: &$crate::xml::XmlElement,
                _name: &'static str,
                errors: &mut Vec<ironmsrpc_core::DecodeError>,
            ) -> Option<Self> {
                Some(Self::read_fields(element, errors))
            }

            fn write(
                &self,
                element: &mut $crate::xml::XmlElement,
                _name: &'static str,
            ) -> ironmsrpc_core::EncodeResult<()> {
                self.write_fields(element, Self::ORDER)
            }
        }
    };
}

pub(crate) use {names, section};
