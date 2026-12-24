use ironmsrpc_core::Uuid;

use crate::{
    AnsiString, ConformantVaryingArray, ContextHandle, Full, NdrDecoder, NdrEncoder, NdrEnum, NdrSyntax, Ref, RpcSid,
    RpcUnicodeString, VaryingArray, WideString, decode, encode, ndr_struct, ndr_union,
};

const BOTH: [NdrSyntax; 2] = [NdrSyntax::Ndr20, NdrSyntax::Ndr64];

fn round_trip<T>(syntax: NdrSyntax, value: &T) -> Vec<u8>
where
    T: crate::NdrEncode + crate::NdrDecode + PartialEq + core::fmt::Debug,
{
    let bytes = encode(syntax, value).expect("encode");
    let decoded: T = decode(syntax, &bytes).expect("decode");
    assert_eq!(&decoded, value, "{syntax:?}");
    bytes
}

ndr_struct! {
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct StructWithPad {
        l: i32,
        s: i16,
    }
}

#[test]
fn ndr64_trailing_gap() {
    // [MS-RPCE] 4.8: the structure is padded to 8 bytes in NDR64, a multiple of its alignment (4).
    let value = StructWithPad { l: -1, s: 2 };
    assert_eq!(round_trip(NdrSyntax::Ndr20, &value), [0xFF, 0xFF, 0xFF, 0xFF, 2, 0]);
    assert_eq!(
        round_trip(NdrSyntax::Ndr64, &value),
        [0xFF, 0xFF, 0xFF, 0xFF, 2, 0, 0, 0]
    );
}

#[test]
fn rpc_unicode_string() {
    // [MS-RPCE] 4.7.
    let value = RpcUnicodeString::from("abc");
    assert_eq!(
        round_trip(NdrSyntax::Ndr20, &value),
        [
            6, 0, 6, 0, // Length, MaximumLength
            0, 0, 2, 0, // referent ID
            3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, // maximum count, offset, actual count
            b'a', 0, b'b', 0, b'c', 0,
        ]
    );
    assert_eq!(
        round_trip(NdrSyntax::Ndr64, &value),
        [
            6, 0, 6, 0, 0, 0, 0, 0, // Length, MaximumLength, padding to the pointer
            0, 0, 2, 0, 0, 0, 0, 0, // referent ID
            3, 0, 0, 0, 0, 0, 0, 0, // maximum count
            0, 0, 0, 0, 0, 0, 0, 0, // offset
            3, 0, 0, 0, 0, 0, 0, 0, // actual count
            b'a', 0, b'b', 0, b'c', 0,
        ]
    );
    for syntax in BOTH {
        round_trip(syntax, &RpcUnicodeString(None));
        round_trip(syntax, &RpcUnicodeString::from(""));
    }
}

#[test]
fn rpc_unicode_string_ignores_extra_capacity() {
    // MaximumLength 8 (4 characters), Length 2 (1 character).
    let bytes = [2, 0, 8, 0, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, b'x', 0];
    let value: RpcUnicodeString = decode(NdrSyntax::Ndr20, &bytes).unwrap();
    assert_eq!(value, RpcUnicodeString::from("x"));
}

// The srvsvc NetrShareEnum call ([MS-SRVS] 3.1.4.8) at level 1: unique pointers, a union, a conformant array of
// structures whose members point to strings.
ndr_struct! {
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct ShareInfo1 {
        netname: Option<WideString>,
        share_type: u32,
        remark: Option<WideString>,
    }
}

ndr_struct! {
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct ShareInfo1Container {
        entries_read: u32,
        buffer: Option<Vec<ShareInfo1>>,
    }
}

ndr_union! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum ShareEnumUnion: u32 {
        1 => Level1(Option<ShareInfo1Container>),
        2 => Level2(Option<u32>),
    }
}

impl Default for ShareEnumUnion {
    fn default() -> Self {
        Self::Level1(None)
    }
}

ndr_struct! {
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct ShareEnumStruct {
        level: u32,
        share_info: ShareEnumUnion,
    }
}

#[derive(Debug, PartialEq)]
struct NetrShareEnumRequest {
    server_name: Option<WideString>,
    info: ShareEnumStruct,
    prefered_maximum_length: u32,
    resume_handle: Option<u32>,
}

impl NetrShareEnumRequest {
    fn encode(&self, syntax: NdrSyntax) -> Vec<u8> {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&self.server_name).unwrap();
        e.write_value(&self.info).unwrap();
        e.write_value(&self.prefered_maximum_length).unwrap();
        e.write_value(&self.resume_handle).unwrap();
        e.into_inner()
    }

    fn decode(syntax: NdrSyntax, bytes: &[u8]) -> Self {
        let mut d = NdrDecoder::new(syntax, bytes);
        let value = Self {
            server_name: d.read_value().unwrap(),
            info: d.read_value().unwrap(),
            prefered_maximum_length: d.read_value().unwrap(),
            resume_handle: d.read_value().unwrap(),
        };
        assert!(d.remaining().is_empty());
        value
    }
}

#[test]
fn share_enum_request() {
    let request = NetrShareEnumRequest {
        server_name: Some(WideString::from("\\\\srv")),
        info: ShareEnumStruct {
            level: 1,
            share_info: ShareEnumUnion::Level1(Some(ShareInfo1Container::default())),
        },
        prefered_maximum_length: u32::MAX,
        resume_handle: Some(0),
    };
    let bytes = request.encode(NdrSyntax::Ndr20);
    #[rustfmt::skip]
    let expected = [
        0x00, 0x00, 0x02, 0x00, // ServerName referent ID
        6, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, // maximum count, offset, actual count
        b'\\', 0, b'\\', 0, b's', 0, b'r', 0, b'v', 0, 0, 0,
        1, 0, 0, 0, // Level
        1, 0, 0, 0, // union discriminant
        0x04, 0x00, 0x02, 0x00, // Level1 container referent ID
        0, 0, 0, 0, // EntriesRead
        0, 0, 0, 0, // Buffer: null
        0xFF, 0xFF, 0xFF, 0xFF, // PreferedMaximumLength
        0x08, 0x00, 0x02, 0x00, // ResumeHandle referent ID
        0, 0, 0, 0, // *ResumeHandle
    ];
    assert_eq!(bytes, expected);
    assert_eq!(NetrShareEnumRequest::decode(NdrSyntax::Ndr20, &bytes), request);

    let bytes = request.encode(NdrSyntax::Ndr64);
    #[rustfmt::skip]
    let expected = [
        0x00, 0x00, 0x02, 0x00, 0, 0, 0, 0, // ServerName referent ID
        6, 0, 0, 0, 0, 0, 0, 0, // maximum count
        0, 0, 0, 0, 0, 0, 0, 0, // offset
        6, 0, 0, 0, 0, 0, 0, 0, // actual count
        b'\\', 0, b'\\', 0, b's', 0, b'r', 0, b'v', 0, 0, 0,
        0, 0, 0, 0, // padding to the structure alignment (8, from the union's pointer arms)
        1, 0, 0, 0, // Level
        0, 0, 0, 0, // padding to the union alignment
        1, 0, 0, 0, // union discriminant
        0, 0, 0, 0, // padding to the arm alignment
        0x04, 0x00, 0x02, 0x00, 0, 0, 0, 0, // Level1 container referent ID
        0, 0, 0, 0, // EntriesRead
        0, 0, 0, 0, // padding to the pointer
        0, 0, 0, 0, 0, 0, 0, 0, // Buffer: null
        0xFF, 0xFF, 0xFF, 0xFF, // PreferedMaximumLength
        0, 0, 0, 0, // padding to the pointer
        0x08, 0x00, 0x02, 0x00, 0, 0, 0, 0, // ResumeHandle referent ID
        0, 0, 0, 0, // *ResumeHandle
    ];
    assert_eq!(bytes, expected);
    assert_eq!(NetrShareEnumRequest::decode(NdrSyntax::Ndr64, &bytes), request);
}

#[test]
fn share_enum_response_order() {
    let info = ShareEnumStruct {
        level: 1,
        share_info: ShareEnumUnion::Level1(Some(ShareInfo1Container {
            entries_read: 2,
            buffer: Some(vec![
                ShareInfo1 {
                    netname: Some(WideString::from("C$")),
                    share_type: 0x8000_0000,
                    remark: Some(WideString::from("")),
                },
                ShareInfo1 {
                    netname: Some(WideString::from("IPC$")),
                    share_type: 0x8000_0003,
                    remark: None,
                },
            ]),
        })),
    };
    let bytes = round_trip(NdrSyntax::Ndr20, &info);
    #[rustfmt::skip]
    let expected = [
        1, 0, 0, 0, 1, 0, 0, 0, // Level, discriminant
        0x00, 0x00, 0x02, 0x00, // container referent ID
        2, 0, 0, 0, // EntriesRead
        0x04, 0x00, 0x02, 0x00, // Buffer referent ID
        2, 0, 0, 0, // conformance of the array
        0x08, 0x00, 0x02, 0x00, 0, 0, 0, 0x80, 0x0C, 0x00, 0x02, 0x00, // [0]: netname, type, remark
        0x10, 0x00, 0x02, 0x00, 3, 0, 0, 0x80, 0, 0, 0, 0, // [1]: netname, type, null remark
        3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, b'C', 0, b'$', 0, 0, 0, // [0].netname
        0, 0, // alignment
        1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, // [0].remark
        0, 0, // alignment
        5, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, b'I', 0, b'P', 0, b'C', 0, b'$', 0, 0, 0, // [1].netname
    ];
    assert_eq!(bytes, expected);
    round_trip(NdrSyntax::Ndr64, &info);
    round_trip(
        NdrSyntax::Ndr20,
        &ShareEnumStruct {
            level: 2,
            share_info: ShareEnumUnion::Level2(Some(7)),
        },
    );
}

ndr_struct! {
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct Inner {
        q: Option<u16>,
    }
}

ndr_struct! {
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct Outer {
        a: Option<Inner>,
        b: Option<u32>,
        c: Ref<u8>,
    }
}

#[test]
fn deferred_referents_are_depth_first() {
    let value = Outer {
        a: Some(Inner { q: Some(7) }),
        b: Some(9),
        c: Ref(1),
    };
    #[rustfmt::skip]
    let expected = [
        0x00, 0x00, 0x02, 0x00, 0x04, 0x00, 0x02, 0x00, 0x08, 0x00, 0x02, 0x00, // a, b, c
        0x0C, 0x00, 0x02, 0x00, // *a: q
        7, 0, // *q, before *b
        0, 0, 9, 0, 0, 0, // *b
        1, // *c
    ];
    assert_eq!(round_trip(NdrSyntax::Ndr20, &value), expected);
    round_trip(NdrSyntax::Ndr64, &value);

    // An embedded reference pointer is never null.
    let bytes = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(decode::<Outer>(NdrSyntax::Ndr20, &bytes).is_err());
}

ndr_struct! {
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct Counted {
        count: u32,
        data: Vec<u16>,
    }
}

ndr_struct! {
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct Nested {
        tag: u8,
        counted: Counted,
    }
}

#[test]
fn conformance_is_hoisted() {
    let value = Counted {
        count: 3,
        data: vec![1, 2, 3],
    };
    assert_eq!(
        round_trip(NdrSyntax::Ndr20, &value),
        [3, 0, 0, 0, 3, 0, 0, 0, 1, 0, 2, 0, 3, 0]
    );
    assert_eq!(
        round_trip(NdrSyntax::Ndr64, &value),
        [3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1, 0, 2, 0, 3, 0]
    );

    // The maximum count of a nested conformant structure goes in front of the outermost one.
    let nested = Nested { tag: 5, counted: value };
    assert_eq!(
        round_trip(NdrSyntax::Ndr20, &nested),
        [3, 0, 0, 0, 5, 0, 0, 0, 3, 0, 0, 0, 1, 0, 2, 0, 3, 0]
    );
    round_trip(NdrSyntax::Ndr64, &nested);
    round_trip(NdrSyntax::Ndr20, &Some(nested));
}

ndr_struct! {
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct Named {
        id: u16,
        name: WideString,
    }
}

#[test]
fn conformant_varying_string_in_structure() {
    let value = Named {
        id: 1,
        name: WideString::from("ab"),
    };
    assert_eq!(
        round_trip(NdrSyntax::Ndr20, &value),
        [3, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, b'a', 0, b'b', 0, 0, 0]
    );
    let bytes = round_trip(NdrSyntax::Ndr64, &value);
    assert_eq!(bytes.len(), 8 + 8 + 8 + 8 + 6);
}

ndr_union! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Value: NdrEnum {
        1 => Short(u16),
        2 => Hyper(u64),
        3 => Empty(()),
    }
}

#[test]
fn union_alignment() {
    let short = Value::Short(0x0102);
    assert_eq!(round_trip(NdrSyntax::Ndr20, &short), [1, 0, 2, 1]);
    assert_eq!(round_trip(NdrSyntax::Ndr64, &short), [1, 0, 0, 0, 0, 0, 0, 0, 2, 1]);
    assert_eq!(
        round_trip(NdrSyntax::Ndr20, &Value::Hyper(1)),
        [2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(round_trip(NdrSyntax::Ndr20, &Value::Empty(())), [3, 0]);
    assert_eq!(Value::Hyper(1).discriminant(), 2);

    let err = decode::<Value>(NdrSyntax::Ndr20, &[9, 0]).unwrap_err();
    assert!(err.to_string().contains("unknown arm 9"), "{err}");
}

ndr_struct! {
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct Aliases {
        first: Full<u32>,
        second: Full<u32>,
        third: Full<u32>,
    }
}

#[test]
fn full_pointers_alias() {
    // Both pointers have the same referent ID; the referent is transmitted once.
    let bytes = [0, 0, 2, 0, 0, 0, 2, 0, 0, 0, 0, 0, 42, 0, 0, 0];
    let value: Aliases = decode(NdrSyntax::Ndr20, &bytes).unwrap();
    assert_eq!(value.first.get(), Some(&42));
    assert_eq!(value.second.get(), Some(&42));
    assert_eq!(value.third.get(), None);

    // Encoding does not detect aliasing.
    let encoded = encode(NdrSyntax::Ndr20, &value).unwrap();
    assert_eq!(encoded, [0, 0, 2, 0, 4, 0, 2, 0, 0, 0, 0, 0, 42, 0, 0, 0, 42, 0, 0, 0]);
    round_trip(NdrSyntax::Ndr64, &value);
    assert_eq!(Full::new(Some(1)).into_inner(), Some(1));
    assert_eq!(Full::<u8>::null(), Full::from(None));
}

ndr_struct! {
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct Node {
        value: u32,
        next: Option<Box<Node>>,
    }
}

#[test]
fn linked_list() {
    let list = Node {
        value: 1,
        next: Some(Box::new(Node {
            value: 2,
            next: Some(Box::new(Node { value: 3, next: None })),
        })),
    };
    assert_eq!(
        round_trip(NdrSyntax::Ndr20, &list),
        [1, 0, 0, 0, 0, 0, 2, 0, 2, 0, 0, 0, 4, 0, 2, 0, 3, 0, 0, 0, 0, 0, 0, 0]
    );
    round_trip(NdrSyntax::Ndr64, &list);
}

/// A list deeper than `MAX_DEPTH` fails to decode instead of overflowing the stack (a few bytes per node).
#[test]
fn nesting_is_bounded() {
    let list = |len: u32| {
        let mut node = Node { value: len, next: None };
        for value in (0..len).rev() {
            node = Node {
                value,
                next: Some(Box::new(node)),
            };
        }
        node
    };
    let deep = u32::try_from(crate::decoder::MAX_DEPTH).unwrap();
    round_trip(NdrSyntax::Ndr20, &list(deep - 2));
    let bytes = encode(NdrSyntax::Ndr20, &list(deep + 10)).unwrap();
    assert!(decode::<Node>(NdrSyntax::Ndr20, &bytes).is_err());
}

/// Full pointers naming one large referent again and again cost a copy each: their total is bounded by the
/// input's size, instead of 14 KB of input decoding to 10 MB.
#[test]
fn full_pointer_aliases_are_bounded() {
    let decode_aliases = |pointers: u32, referent: u32| {
        let mut bytes = pointers.to_le_bytes().to_vec();
        for _ in 0..pointers {
            bytes.extend_from_slice(&0x0002_0000_u32.to_le_bytes());
        }
        bytes.extend_from_slice(&referent.to_le_bytes());
        bytes.resize(bytes.len() + referent as usize, 7);
        decode::<Vec<Full<Vec<u8>>>>(NdrSyntax::Ndr20, &bytes)
    };
    let few = decode_aliases(3, 100).unwrap();
    assert_eq!(few.len(), 3);
    assert!(
        few.iter()
            .all(|pointer| pointer.clone().into_inner() == Some(vec![7; 100]))
    );
    assert!(decode_aliases(1000, 10_000).is_err());
}

/// The counts of an `RPC_UNICODE_STRING`'s buffer must match its lengths (`size_is(MaximumLength/2)`,
/// `length_is(Length/2)`): a buffer of 1000 characters behind a `Length` of 2 is refused, as Windows refuses it.
#[test]
fn unicode_string_counts_match_the_lengths() {
    let string = |length: u16, maximum: u16, max_count: u32, actual: u32| {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&length.to_le_bytes());
        bytes.extend_from_slice(&maximum.to_le_bytes());
        bytes.extend_from_slice(&0x0002_0000_u32.to_le_bytes());
        bytes.extend_from_slice(&max_count.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&actual.to_le_bytes());
        for _ in 0..actual {
            bytes.extend_from_slice(&[0x41, 0]);
        }
        decode::<RpcUnicodeString>(NdrSyntax::Ndr20, &bytes)
    };
    assert_eq!(string(4, 8, 4, 2).unwrap(), RpcUnicodeString::from("AA"));
    assert!(string(2, 2, 1000, 1000).is_err(), "a buffer longer than the lengths");
    assert!(string(4, 8, 4, 1).is_err(), "an actual count other than Length / 2");
    assert!(
        string(4, 8, 8, 2).is_err(),
        "a maximum count other than MaximumLength / 2"
    );
    assert!(string(8, 4, 2, 2).is_err(), "Length above MaximumLength");
    round_trip(NdrSyntax::Ndr64, &RpcUnicodeString::from("wïde"));
    round_trip(NdrSyntax::Ndr20, &RpcUnicodeString(None));
}

#[test]
fn primitives_and_arrays() {
    for syntax in BOTH {
        round_trip(syntax, &0x0102_0304_0506_0708_u64);
        round_trip(syntax, &-2_i64);
        round_trip(syntax, &1.5_f64);
        round_trip(syntax, &-1.5_f32);
        round_trip(syntax, &true);
        round_trip(syntax, &[1_u16, 2, 3]);
        round_trip(syntax, &vec![Some(1_u32), None, Some(3)]);
        round_trip(syntax, &Vec::<u32>::new());
        round_trip(syntax, &AnsiString::from("hello"));
        round_trip(syntax, &Some(WideString::from("wïde")));
        round_trip(
            syntax,
            &ConformantVaryingArray {
                max_count: 10,
                offset: 2,
                items: vec![1_u8, 2, 3],
            },
        );
        round_trip(syntax, &VaryingArray::<u16, 4>::new(vec![1, 2]));
        round_trip(syntax, &Box::new(7_u16));
        round_trip(syntax, &NdrEnum(3));
    }
    assert_eq!(encode(NdrSyntax::Ndr20, &NdrEnum(3)).unwrap(), [3, 0]);
    assert_eq!(encode(NdrSyntax::Ndr64, &NdrEnum(3)).unwrap(), [3, 0, 0, 0]);
    assert_eq!(encode(NdrSyntax::Ndr20, &vec![1_u8, 2]).unwrap(), [2, 0, 0, 0, 1, 2]);
    assert_eq!(
        encode(NdrSyntax::Ndr20, &VaryingArray::<u8, 4>::new(vec![9])).unwrap(),
        [0, 0, 0, 0, 1, 0, 0, 0, 9]
    );
    assert!(encode(NdrSyntax::Ndr20, &VaryingArray::<u8, 1>::new(vec![1, 2])).is_err());
    assert!(
        encode(
            NdrSyntax::Ndr20,
            &ConformantVaryingArray {
                max_count: 1,
                offset: 1,
                items: vec![1_u8],
            }
        )
        .is_err()
    );
}

#[test]
fn context_handle() {
    let handle = ContextHandle {
        attributes: 0,
        uuid: Uuid::new(0x0102_0304, 0x0506, 0x0708, [9, 10, 11, 12, 13, 14, 15, 16]),
    };
    let bytes = round_trip(NdrSyntax::Ndr20, &handle);
    assert_eq!(bytes.len(), 20);
    assert_eq!(&bytes[4..8], &[4, 3, 2, 1]);
    assert_eq!(round_trip(NdrSyntax::Ndr64, &handle).len(), 20);
    assert!(!handle.is_null());
    assert!(ContextHandle::default().is_null());
}

#[test]
fn sid_count_matches_the_array() {
    for syntax in BOTH {
        round_trip(syntax, &RpcSid::new(5, vec![21, 1, 2, 3]).with_rid(500));
        round_trip(syntax, &RpcSid::new(5, vec![1; 15]));

        // [MS-DTYP] 2.4.2.3: the count is that of the array, and 15 at most.
        for (count, parts) in [(255, 1), (0, 1), (2, 1), (16, 16), (255, 255)] {
            let sid = RpcSid {
                sub_authority_count: count,
                ..RpcSid::new(5, vec![21; parts])
            };
            let bytes = encode(syntax, &sid).unwrap();
            assert!(decode::<RpcSid>(syntax, &bytes).is_err(), "{count} for {parts}");
        }
    }
}

#[test]
fn hostile_input() {
    // Truncated input asks for more data.
    let bytes = encode(NdrSyntax::Ndr20, &WideString::from("abcdef")).unwrap();
    for len in 0..bytes.len() {
        let err = decode::<WideString>(NdrSyntax::Ndr20, &bytes[..len]).unwrap_err();
        assert!(err.is_incomplete(), "{len}: {err}");
    }

    // A huge count fails before allocating.
    let bytes = [0xFF, 0xFF, 0xFF, 0xFF, 1, 0, 0, 0];
    assert!(
        decode::<Vec<u64>>(NdrSyntax::Ndr20, &bytes)
            .unwrap_err()
            .is_incomplete()
    );
    let bytes = [0xFF; 24];
    assert!(decode::<Vec<u8>>(NdrSyntax::Ndr64, &bytes).is_err());

    // The actual count must fit in the maximum count.
    let bytes = [1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, b'a', 0, 0, 0];
    assert!(
        !decode::<WideString>(NdrSyntax::Ndr20, &bytes)
            .unwrap_err()
            .is_incomplete()
    );

    // Enumerations are 16-bit values.
    assert!(decode::<NdrEnum>(NdrSyntax::Ndr64, &[0, 0, 1, 0]).is_err());

    // Trailing data.
    assert!(decode::<u16>(NdrSyntax::Ndr20, &[1, 0, 0, 0]).is_ok());
    assert!(decode::<u16>(NdrSyntax::Ndr20, &[1, 0, 1]).is_err());
}

#[test]
fn transfer_syntax_ids() {
    assert_eq!(
        NdrSyntax::NDR20_UUID.to_string(),
        "8a885d04-1ceb-11c9-9fe8-08002b104860"
    );
    assert_eq!(
        NdrSyntax::NDR64_UUID.to_string(),
        "71710533-beba-4937-8319-b5dbef9ccc36"
    );
    for syntax in BOTH {
        let (uuid, version) = syntax.id();
        assert_eq!(NdrSyntax::from_id(uuid, version), Some(syntax));
    }
    assert_eq!(NdrSyntax::from_id(NdrSyntax::NDR64_UUID, 2), None);
}

ndr_struct! {
    /// `[range(1, 4)] DWORD count; [size_is(count)] ...` with the array's maximum count also bounded.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct RangedRequest {
        count: crate::Ranged<u32, 1, 4>,
        names: Option<crate::Ranged<Vec<u16>, 0, 3>>,
    }
}

#[test]
fn range_checks() {
    use crate::Ranged;
    for syntax in BOTH {
        let value = RangedRequest {
            count: Ranged::new(2).unwrap(),
            names: Some(Ranged::new(vec![1, 2, 3]).unwrap()),
        };
        let bytes = round_trip(syntax, &value);
        // Out of range on the wire: count 9, then an array of 4.
        let mut forged = bytes;
        forged[0] = 9;
        assert!(decode::<RangedRequest>(syntax, &forged).is_err());
        let four = RangedRequest {
            count: Ranged::new(2).unwrap(),
            names: Some(Ranged(vec![1, 2, 3, 4])),
        };
        assert!(encode(syntax, &four).is_err(), "encoding checks the range too");
        let unchecked: Vec<u8> = {
            let mut e = NdrEncoder::new(syntax);
            e.write_value(&2_u32).unwrap();
            e.write_value(&Some(vec![1_u16, 2, 3, 4])).unwrap();
            e.into_inner()
        };
        assert!(decode::<RangedRequest>(syntax, &unchecked).is_err());
    }
    assert!(Ranged::<i16, -5, 5>::new(-6).is_err());
    assert_eq!(*Ranged::<i16, -5, 5>::new(-5).unwrap(), -5);
}

/// `[range(1, 10)] T *p`: the range bounds the referent, known only after the inline part, and a null pointer is
/// not checked. The inline phase used to check a placeholder (0), rejecting every valid value.
#[test]
fn range_of_a_pointer() {
    use crate::Ranged;
    type Names = Ranged<Option<Vec<u16>>, 1, 10>;
    for syntax in BOTH {
        round_trip(syntax, &Names::new(Some(vec![1, 2, 3])).unwrap());
        round_trip(syntax, &Names::new(None).unwrap());
        for outside in [Vec::new(), vec![0; 11]] {
            assert!(Names::new(Some(outside.clone())).is_err());
            let bytes = encode(syntax, &Some(outside)).unwrap();
            assert!(decode::<Names>(syntax, &bytes).is_err());
        }
    }
}

#[test]
fn pipes() {
    use crate::Pipe;
    let pipe = Pipe::new(vec![vec![1_u16, 2, 3], vec![4]]);
    // NDR: each chunk is its count (4 bytes) and elements; an empty chunk ends the pipe.
    assert_eq!(
        round_trip(NdrSyntax::Ndr20, &pipe),
        [3, 0, 0, 0, 1, 0, 2, 0, 3, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0]
    );
    // NDR64: 64-bit count, elements, negated count; the last chunk is two zeros.
    let bytes = round_trip(NdrSyntax::Ndr64, &pipe);
    let mut expected = vec![3, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 0, 3, 0, 0, 0];
    expected.extend_from_slice(&(-3_i64).to_le_bytes());
    expected.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0]);
    expected.extend_from_slice(&(-1_i64).to_le_bytes());
    expected.extend_from_slice(&[0; 16]);
    assert_eq!(bytes, expected);
    // Chunk by chunk, after another parameter.
    for syntax in BOTH {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&7_u8).unwrap();
        e.write_pipe_chunk(&[10_u32, 11]).unwrap();
        e.write_pipe_end::<u32>().unwrap();
        let bytes = e.into_inner();
        let mut d = NdrDecoder::new(syntax, &bytes);
        assert_eq!(d.read_value::<u8>().unwrap(), 7);
        assert_eq!(d.read_pipe_chunk::<u32>().unwrap(), Some(vec![10, 11]));
        assert_eq!(d.read_pipe_chunk::<u32>().unwrap(), None);
        // A forged count: more elements than the input.
        let mut forged = bytes;
        forged[syntax.pointer_size()] = 0xFF;
        let mut d = NdrDecoder::new(syntax, &forged);
        d.read_value::<u8>().unwrap();
        assert!(d.read_pipe_chunk::<u32>().is_err());
    }
    // NDR64: the trailing count must negate the leading one.
    let mut forged = bytes;
    forged[16] = 0xFE;
    assert!(decode::<Pipe<u16>>(NdrSyntax::Ndr64, &forged).is_err());
}

ndr_struct! {
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct Matrix {
        tag: u8,
        cells: crate::MultiConformantArray<u16, 2>,
    }
}

#[test]
fn multidimensional_arrays() {
    use crate::{MultiConformantArray, MultiConformantVaryingArray};
    let cells = MultiConformantArray::new([2, 3], vec![1, 2, 3, 4, 5, 6]).unwrap();
    assert_eq!(cells.get([1, 0]), Some(&4));
    assert_eq!(cells.get([0, 3]), None);
    assert!(MultiConformantArray::new([2, 3], vec![1_u16]).is_none());
    let matrix = Matrix { tag: 9, cells };
    // Both maximum counts are hoisted in front of the structure.
    assert_eq!(
        round_trip(NdrSyntax::Ndr20, &matrix),
        [2, 0, 0, 0, 3, 0, 0, 0, 9, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0]
    );
    round_trip(NdrSyntax::Ndr64, &matrix);

    let varying = MultiConformantVaryingArray {
        max_counts: [3, 4],
        offsets: [1, 0],
        lengths: [2, 2],
        items: vec![7_u32, 8, 9, 10],
    };
    assert_eq!(
        round_trip(NdrSyntax::Ndr20, &varying),
        [
            3, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 7, 0, 0, 0, 8, 0, 0, 0, 9, 0, 0, 0,
            10, 0, 0, 0
        ]
    );
    round_trip(NdrSyntax::Ndr64, &varying);
    let all: MultiConformantVaryingArray<u16, 2> = MultiConformantArray::new([1, 2], vec![5, 6]).unwrap().into();
    round_trip(NdrSyntax::Ndr20, &all);
    // A variance beyond its maximum count.
    let too_long = MultiConformantVaryingArray {
        lengths: [3, 2],
        items: vec![0_u32; 6],
        ..varying
    };
    assert!(encode(NdrSyntax::Ndr20, &too_long).is_err());
    // A forged dimension that overflows the element count.
    let mut e = NdrEncoder::new(NdrSyntax::Ndr64);
    e.write_u64(u64::MAX);
    e.write_u64(u64::MAX);
    assert!(decode::<MultiConformantArray<u8, 2>>(NdrSyntax::Ndr64, &e.into_inner()).is_err());
}

/// Bytes of MIDL-generated stubs (procedure serialization, NDR 2.0) of
/// `[in, size_is(n, m)] short cells[][]` and `[in, size_is(n, m), length_is(ln, lm)] short cells[][]`, after
/// the `long` parameters that size them.
#[test]
fn multidimensional_arrays_as_midl_marshals_them() {
    use crate::{MultiConformantArray, MultiConformantVaryingArray};
    let cells = MultiConformantArray::new([2, 3], vec![1_i16, 2, 3, 4, 5, 6]).unwrap();
    assert_eq!(
        encode(NdrSyntax::Ndr20, &cells).unwrap(),
        [2, 0, 0, 0, 3, 0, 0, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0]
    );
    // n = 3, m = 4, ln = lm = 2: the elements [0][0], [0][1], [1][0], [1][1] of a 3 x 4 array.
    let midl = [
        3, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0x10, 0, 0x11, 0, 0x14, 0, 0x15, 0,
    ];
    let varying: MultiConformantVaryingArray<i16, 2> = decode(NdrSyntax::Ndr20, &midl).unwrap();
    assert_eq!(varying.max_counts, [3, 4]);
    assert_eq!(varying.lengths, [2, 2]);
    assert_eq!(varying.items, [0x10, 0x11, 0x14, 0x15]);
    assert_eq!(encode(NdrSyntax::Ndr20, &varying).unwrap(), midl);
}

/// A pipe marshaled in pieces cut anywhere, after another parameter, decodes as the whole stub does.
#[test]
fn pipes_in_pieces() {
    use crate::{PipeRead, StreamDecoder};
    for syntax in BOTH {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&5_u16).unwrap();
        let mut pieces = vec![e.take_written()];
        for chunk in 0..20_u32 {
            let items: Vec<u32> = (0..chunk * 3).map(|i| i * chunk).collect();
            if !items.is_empty() {
                e.write_pipe_chunk(&items).unwrap();
            }
            pieces.push(e.take_written());
        }
        e.write_pipe_end::<u32>().unwrap();
        e.write_value(&7_u8).unwrap();
        pieces.push(e.into_inner());
        assert!(pieces.iter().rev().skip(1).all(|p| p.len() % 8 == 0));
        let stub: Vec<u8> = pieces.concat();

        // Fed 5 bytes at a time.
        let mut d = StreamDecoder::new(syntax);
        let mut fed = stub.chunks(5);
        let mut first = None;
        while first.is_none() {
            d.feed(fed.next().unwrap()).unwrap();
            first = d.read_value::<u16>().unwrap();
        }
        assert_eq!(first, Some(5));
        let mut items = Vec::new();
        loop {
            match d.read_pipe_chunk::<u32>().unwrap() {
                PipeRead::NeedMore => d.feed(fed.next().expect("more stub")).unwrap(),
                PipeRead::Chunk(chunk) => items.extend(chunk),
                PipeRead::End => break,
            }
        }
        for piece in fed {
            d.feed(piece).unwrap();
        }
        assert_eq!(d.read_value::<u8>().unwrap(), Some(7));
        let expected: Vec<u32> = (0..20_u32).flat_map(|c| (0..c * 3).map(move |i| i * c)).collect();
        assert_eq!(items, expected);
        let mut whole = NdrDecoder::new(syntax, &stub);
        assert_eq!(whole.read_value::<u16>().unwrap(), 5);
        assert_eq!(whole.read_value::<crate::Pipe<u32>>().unwrap().into_items(), expected);
    }
}

/// Each element of a pipe is decoded once, whatever the pieces its chunk comes in: a large chunk in small
/// fragments took quadratic time.
#[test]
fn a_chunk_in_pieces_is_decoded_once() {
    use core::sync::atomic::{AtomicUsize, Ordering};

    use crate::{PipeRead, StreamDecoder};

    static DECODED: AtomicUsize = AtomicUsize::new(0);

    #[derive(Debug)]
    struct Counted(u32);

    impl crate::NdrType for Counted {
        fn alignment(syntax: NdrSyntax) -> usize {
            u32::alignment(syntax)
        }
    }

    impl crate::NdrDecode for Counted {
        fn decode_inline(d: &mut NdrDecoder<'_>) -> crate::DecodeResult<Self> {
            DECODED.fetch_add(1, Ordering::Relaxed);
            u32::decode_inline(d).map(Self)
        }
    }

    for syntax in BOTH {
        DECODED.store(0, Ordering::Relaxed);
        let expected: Vec<u32> = (0..10_000).collect();
        let mut e = NdrEncoder::new(syntax);
        e.write_pipe_chunk(&expected).unwrap();
        e.write_pipe_end::<u32>().unwrap();
        let stub = e.into_inner();
        let mut d = StreamDecoder::new(syntax);
        let mut pieces = stub.chunks(100);
        let mut items = Vec::new();
        loop {
            match d.read_pipe_chunk::<Counted>().unwrap() {
                PipeRead::NeedMore => d.feed(pieces.next().expect("more stub")).unwrap(),
                PipeRead::Chunk(chunk) => items.extend(chunk.into_iter().map(|c| c.0)),
                PipeRead::End => break,
            }
        }
        assert_eq!(items, expected);
        // At most one more try for each piece.
        let decoded = DECODED.load(Ordering::Relaxed);
        assert!(
            decoded <= expected.len() + stub.len() / 100 + 1,
            "{decoded} elements decoded"
        );
    }
}
