//! What decoding allocates for counts the sender chose: bounded by the input, not by the count times the size of
//! an element.

#![allow(clippy::unwrap_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use ironmsrpc_ndr::{NdrDecoder, NdrSyntax};

/// The system allocator, recording the largest allocation.
struct Largest;

static LARGEST: AtomicUsize = AtomicUsize::new(0);

// SAFETY: forwards to the system allocator unchanged.
unsafe impl GlobalAlloc for Largest {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LARGEST.fetch_max(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller's guarantees for `layout` hold for the system allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` was allocated by `alloc` above, with `layout`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LARGEST.fetch_max(new_size, Ordering::Relaxed);
        // SAFETY: as for `alloc` and `dealloc`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Largest = Largest;

/// A pipe chunk announcing as many 64-byte elements as the input has bytes: the count passes the bytes-left
/// check, and the decoder used to reserve 64 times the input for it before finding the input too short.
#[test]
fn a_pipe_chunk_reserves_what_arrives() {
    const COUNT: u32 = 100_000;
    let mut bytes = COUNT.to_le_bytes().to_vec();
    bytes.resize(4 + COUNT as usize, 0);
    LARGEST.store(0, Ordering::Relaxed);
    let mut decoder = NdrDecoder::new(NdrSyntax::Ndr20, &bytes);
    assert!(decoder.read_pipe_chunk::<[u64; 8]>().is_err());
    let largest = LARGEST.load(Ordering::Relaxed);
    assert!(largest < 1 << 20, "{largest} bytes allocated at once");
}
