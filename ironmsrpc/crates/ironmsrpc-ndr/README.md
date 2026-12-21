# ironmsrpc-ndr

NDR marshaling for the stub data of MS-RPC calls: the NDR 2.0 transfer syntax ([C706] chapter 14) and NDR64
([MS-RPCE] 2.2.5), through one set of types. Interface crates write their stubs on it.

This crate performs no I/O.

## Model

A type implements `NdrEncode` / `NdrDecode`, which marshal it in three parts: the maximum count NDR hoists in
front of a conformant structure, the inline representation, and the deferred referents of embedded pointers
(depth first, in pointer order). `NdrEncoder::write_value` and `NdrDecoder::read_value` do all three, which is
how each top-level parameter is marshaled; `ndr_struct!` and `ndr_union!` implement the traits for structures
and non-encapsulated unions.

| IDL | Rust |
| --- | --- |
| `byte`, `char`, `small`, `short`, `long`, `hyper`, `float`, `double` | `u8`, `i8`, `i16`, `i32`, `i64`, … |
| `boolean` | `bool` |
| `enum` (16 bits in NDR, 32 in NDR64) | `NdrEnum` (`u32` for `[v1_enum]`) |
| `GUID`, `policy_handle` | `Uuid`, `ContextHandle` |
| `T a[N]` | `[T; N]` |
| `[size_is(n)] T a[]` | `Vec<T>` |
| `[size_is(m), length_is(n)] T a[]` | `ConformantVaryingArray<T>` |
| `[length_is(n)] T a[N]` | `VaryingArray<T, N>` |
| `[size_is(a, b)] T a[][]` | `MultiConformantArray<T, 2>` |
| `[size_is(a, b), length_is(c, d)] T a[][]` | `MultiConformantVaryingArray<T, 2>` |
| `[range(lo, hi)] T` (an integer, or the maximum count of an array) | `Ranged<T, LO, HI>` |
| `pipe T` | `Pipe<T>`, or `NdrEncoder::write_pipe_chunk` / `NdrDecoder::read_pipe_chunk` |

A pipe streams across PDUs when its stub data is cut where alignment allows: `NdrEncoder::take_written` returns
what was written up to a multiple of 8 bytes, and `StreamDecoder` decodes values and pipe chunks
(`PipeRead::Chunk`, `NeedMore`, `End`) from stub data fed in pieces.
| `[string] wchar_t*`, `[string] char*` | `WideString`, `AnsiString` |
| `RPC_UNICODE_STRING` | `RpcUnicodeString` |
| top-level `[ref] T*` | `T` |
| `[unique] T*` | `Option<T>` |
| embedded `[ref] T*` | `Ref<T>` |
| `[ptr] T*` (full pointer) | `Full<T>` |
| `struct` | `ndr_struct!` |
| `[switch_is(x)] union` | `ndr_union!` |

```rust,ignore
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrSyntax, WideString, ndr_struct};

ndr_struct! {
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ShareInfo1 {
        pub netname: Option<WideString>,
        pub share_type: u32,
        pub remark: Option<WideString>,
    }
}

let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
e.write_value(&Some(WideString::from("\\\\server")))?; // [in, unique, string] wchar_t* ServerName
e.write_value(&1_u32)?;
let stub = e.into_inner();
```

Decoding a pointer builds a `Default` placeholder for its referent in the inline phase and fills it in the
deferred phase, so pointer referents implement `Default`. Decoding bounds every count by the remaining input, so
a forged count cannot make it allocate more than the stub.

## Limitations

- Little-endian data representation only, which is what every Windows and Samba peer sends.
- No interface pointers (those are DCOM's).
- Full pointers are decoded with aliasing, but encoded without it: every non-null pointer gets its own referent.
- NDR64 alignment of conformant structures follows [MS-RPCE] 2.2.5.3.4: the maximum count is aligned to 8 in
  front of the structure, the structure to its largest member, and the padding to that alignment goes before
  the conformant array (after the last member otherwise).

[C706]: https://pubs.opengroup.org/onlinepubs/9629399/
[MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/
