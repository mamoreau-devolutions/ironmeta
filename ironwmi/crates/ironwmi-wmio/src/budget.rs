//! The bound on what one object decodes to: heap references can share a string or an embedded object, at every
//! level of nesting, so that a few kilobytes would otherwise decode to gigabytes.

use core::cell::Cell;

use ironwmi_core::{DecodeError, DecodeResult};

/// The octets of strings and embedded objects decoded, in all, for one object (a shared string or embedded object
/// counts each time it is referenced).
pub const MAX_DECODED_BYTES: usize = 64 * 1024 * 1024;

std::thread_local! {
    /// What is left of [`MAX_DECODED_BYTES`] for the object being decoded on this thread; `None` outside of any.
    static LEFT: Cell<Option<usize>> = const { Cell::new(None) };
}

/// The decoding of one object, opened by each public decoder: the outermost one refills the budget, and ends it
/// when dropped.
pub(crate) struct Scope {
    outermost: bool,
}

pub(crate) fn scope() -> Scope {
    LEFT.with(|left| {
        let outermost = left.get().is_none();
        if outermost {
            left.set(Some(MAX_DECODED_BYTES));
        }
        Scope { outermost }
    })
}

impl Drop for Scope {
    fn drop(&mut self) {
        if self.outermost {
            LEFT.with(|left| left.set(None));
        }
    }
}

/// Counts `octets` decoded against the budget of the current object.
pub(crate) fn spend(context: &'static str, octets: usize) -> DecodeResult<()> {
    LEFT.with(|left| match left.get() {
        Some(available) if available < octets => Err(DecodeError::unsupported(
            context,
            format!("an object decoding to more than {MAX_DECODED_BYTES} octets of strings and embedded objects"),
        )),
        Some(available) => {
            left.set(Some(available - octets));
            Ok(())
        }
        None => Ok(()),
    })
}
