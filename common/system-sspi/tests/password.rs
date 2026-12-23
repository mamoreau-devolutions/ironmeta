//! What stays in memory of a password.
#![cfg(windows)]
#![allow(clippy::unwrap_used)]
#![expect(unsafe_code, reason = "watches the memory that is freed")]

use core::sync::atomic::{AtomicUsize, Ordering};
use std::alloc::{GlobalAlloc, Layout, System};

use system_sspi::{Context, Identity, Options, Package};
use tracing as _;
use windows_sys as _;

/// The start of the password, in UTF-16.
const START: &[u8] = b"Z\0q\0Z\0q\0-\0h\0";

static FREED_WITH_IT: AtomicUsize = AtomicUsize::new(0);

/// Looks at the memory that is freed. A block that grows always moves, which the one of the system may do.
struct Watch;

// SAFETY: the memory is of the system's allocator.
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as of the caller. The zeros make all of it readable.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: the block is of that size, and was written whole when allocated.
        let bytes = unsafe { core::slice::from_raw_parts(block, layout.size()) };
        if bytes.windows(START.len()).any(|w| w == START) {
            FREED_WITH_IT.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: as of the caller.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watch = Watch;

/// The only test here: the memory is that of the whole program.
#[test]
fn a_password_is_wiped() {
    let identity = Identity::account("nobody-of-this-machine", Some("."), "ZqZq-h\u{e9} and a long rest");
    for package in [Package::Ntlm, Package::Negotiate] {
        drop(Context::new(identity, package, "host/localhost", Options::default()).unwrap());
    }
    assert_eq!(FREED_WITH_IT.load(Ordering::Relaxed), 0);

    // It would be seen.
    drop("ZqZq-h".encode_utf16().collect::<Vec<_>>());
    assert_eq!(FREED_WITH_IT.load(Ordering::Relaxed), 1);
}
