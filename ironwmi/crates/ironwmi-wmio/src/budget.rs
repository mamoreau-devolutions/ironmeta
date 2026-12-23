//! The bound on what one object decodes to: heap references can share a string, an array, a set of qualifiers or
//! an embedded object, at every level of nesting, so that a few kilobytes would otherwise decode to gigabytes. The
//! objects of one message share a bound too ([`PageBudget`]).

use core::cell::Cell;
use core::marker::PhantomData;

use ironwmi_core::{DecodeError, DecodeResult};

/// The octets of strings, arrays, qualifiers and embedded objects decoded, in all, for one object (a shared one
/// counts each time it is referenced). An item of an array counts for 4 octets at least.
pub const MAX_DECODED_BYTES: usize = 64 * 1024 * 1024;

std::thread_local! {
    /// What is left of [`MAX_DECODED_BYTES`] for the object being decoded on this thread; `None` outside of any.
    static LEFT: Cell<Option<usize>> = const { Cell::new(None) };
    /// What is left for the objects of the message being decoded on this thread; `None` outside of any.
    static PAGE_LEFT: Cell<Option<usize>> = const { Cell::new(None) };
    /// All that was spent on this thread: only differences mean something.
    static SPENT: Cell<usize> = const { Cell::new(0) };
}

/// A common bound for the objects that this thread decodes while the value lives: those of one message, which would
/// otherwise each have [`MAX_DECODED_BYTES`]. Inside another one, it changes nothing.
#[derive(Debug)]
#[must_use = "the bound ends when the value is dropped"]
pub struct PageBudget {
    outermost: bool,
    /// The budget belongs to the thread.
    _not_send: PhantomData<*const ()>,
}

impl PageBudget {
    /// For a message of `length` octets. Objects that share nothing decode to a few times their length, however
    /// many there are.
    pub fn new(length: usize) -> Self {
        PAGE_LEFT.with(|left| {
            let outermost = left.get().is_none();
            if outermost {
                left.set(Some(length.saturating_mul(8).saturating_add(MAX_DECODED_BYTES)));
            }
            Self {
                outermost,
                _not_send: PhantomData,
            }
        })
    }
}

impl Drop for PageBudget {
    fn drop(&mut self) {
        if self.outermost {
            PAGE_LEFT.with(|left| left.set(None));
        }
    }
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

/// What was spent so far on this thread: see [`SPENT`].
pub(crate) fn spent() -> usize {
    SPENT.with(Cell::get)
}

/// Counts `octets` decoded against the budgets of the current object and of its message.
pub(crate) fn spend(context: &'static str, octets: usize) -> DecodeResult<()> {
    for budget in [&LEFT, &PAGE_LEFT] {
        budget.with(|left| match left.get() {
            Some(available) if available < octets => Err(DecodeError::unsupported(
                context,
                "objects decoding to too many octets of strings, arrays, qualifiers and embedded objects",
            )),
            Some(available) => {
                left.set(Some(available - octets));
                Ok(())
            }
            None => Ok(()),
        })?;
    }
    SPENT.with(|spent| spent.set(spent.get().wrapping_add(octets)));
    Ok(())
}
