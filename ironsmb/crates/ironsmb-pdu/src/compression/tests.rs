#![allow(clippy::unwrap_used)]

use super::{
    CompressionAlgorithm, CompressionCapabilities, CompressionContext, compress, compress_message, decompress,
    decompress_message,
};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| u8::try_from(c.to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|pair| (pair[0] << 4) | pair[1]).collect()
}

fn alphabet() -> Vec<u8> {
    b"abcdefghijklmnopqrstuvwxyz".to_vec()
}

fn abc300() -> Vec<u8> {
    b"abc".repeat(100)
}

/// [MS-XCA] 3.1.
#[test]
fn lz77_examples() {
    let compressed = hex("3f000000 6162636465666768696a6b6c6d6e6f707172737475767778797a");
    assert_eq!(compress(CompressionAlgorithm::LZ77, &alphabet()).unwrap(), compressed);
    assert_eq!(
        decompress(CompressionAlgorithm::LZ77, &compressed, 26).unwrap(),
        alphabet()
    );

    let compressed = hex("ffffff1f 616263 1700 0f ff 2601");
    assert_eq!(compress(CompressionAlgorithm::LZ77, &abc300()).unwrap(), compressed);
    assert_eq!(
        decompress(CompressionAlgorithm::LZ77, &compressed, 300).unwrap(),
        abc300()
    );
}

/// [MS-XCA] 3.2.
#[test]
fn lz77_huffman_examples() {
    let alphabet_compressed = hex(&format!(
        "{}5055555555555555555555454404{}04{}d8523ed794115be9195ff9d67cdf8d0400000000",
        "00".repeat(48),
        "00".repeat(66),
        "00".repeat(127),
    ));
    assert_eq!(alphabet_compressed.len(), 256 + 20);
    assert_eq!(
        decompress(CompressionAlgorithm::LZ77_HUFFMAN, &alphabet_compressed, 26).unwrap(),
        alphabet()
    );
    let abc_compressed = hex(&format!(
        "{}3023{}02{}20{}a8dc0000ff2601",
        "00".repeat(48),
        "00".repeat(78),
        "00".repeat(14),
        "00".repeat(112),
    ));
    assert_eq!(abc_compressed.len(), 256 + 7);
    assert_eq!(
        decompress(CompressionAlgorithm::LZ77_HUFFMAN, &abc_compressed, 300).unwrap(),
        abc300()
    );
    // Ours differ in code choice but decode the same.
    for data in [alphabet(), abc300()] {
        let compressed = compress(CompressionAlgorithm::LZ77_HUFFMAN, &data).unwrap();
        assert_eq!(
            decompress(CompressionAlgorithm::LZ77_HUFFMAN, &compressed, data.len()).unwrap(),
            data
        );
    }
}

/// [MS-XCA] 3.3.
#[test]
fn lznt1_example() {
    let mut text = b"F# F# G A A G F# E D D E F# F# E E F# F# G A A G F# E D D E F# E D D E E F# D E F# G F# D E F# G F# E D E A F# F# G A A G F# E D D E F# E D D".to_vec();
    text.push(0);
    assert_eq!(text.len(), 142);
    let compressed = hex(
        "38b08846232000204720410010a24701a045204400084501507900c045200524138805b4024a44ef0358028c091601484500be009e00040118900\
         0",
    );
    assert_eq!(compressed.len(), 59);
    assert_eq!(decompress(CompressionAlgorithm::LZNT1, &compressed, 142).unwrap(), text);
    let ours = compress(CompressionAlgorithm::LZNT1, &text).unwrap();
    assert_eq!(decompress(CompressionAlgorithm::LZNT1, &ours, 142).unwrap(), text);
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

/// Text-like data: words from a small vocabulary, so there are matches at every distance.
fn words(len: usize, seed: u64) -> Vec<u8> {
    const VOCABULARY: [&str; 12] = [
        "server ",
        "share ",
        "the ",
        "lease ",
        "oplock ",
        "credit ",
        "SMB2 ",
        "of ",
        "and ",
        "\r\n",
        "compression ",
        "a ",
    ];
    let choices = noise(len, seed);
    let mut out = Vec::with_capacity(len + 16);
    let mut i = 0;
    while out.len() < len {
        out.extend_from_slice(VOCABULARY[usize::from(choices[i % choices.len()]) % VOCABULARY.len()].as_bytes());
        i += 1;
    }
    out.truncate(len);
    out
}

#[test]
fn round_trips() {
    let sizes = [0, 1, 2, 3, 4, 31, 4095, 4096, 4097, 8193, 65535, 65536, 65537, 140_000];
    for algorithm in [
        CompressionAlgorithm::LZ77,
        CompressionAlgorithm::LZ77_HUFFMAN,
        CompressionAlgorithm::LZNT1,
        CompressionAlgorithm::LZ4,
    ] {
        for &size in &sizes {
            for (kind, data) in [
                ("zeros", vec![0u8; size]),
                ("noise", noise(size, size as u64)),
                ("words", words(size, size as u64 + 7)),
                ("runs", (0..size).map(|i| (i / 300) as u8).collect()),
            ] {
                let compressed = compress(algorithm, &data).unwrap();
                let back = decompress(algorithm, &compressed, data.len())
                    .unwrap_or_else(|e| panic!("{} {kind} {size}: {e}", algorithm.name()));
                assert!(back == data, "{} {kind} {size}", algorithm.name());
                if kind != "noise" && size >= 4096 {
                    assert!(
                        compressed.len() < data.len() / 2,
                        "{} {kind} {size}: {}",
                        algorithm.name(),
                        compressed.len()
                    );
                }
                // A wrong size is an error, not a panic.
                assert!(decompress(algorithm, &compressed, data.len() + 1).is_err());
                // LZ77+Huffman stops at the announced size, as [MS-XCA] 2.2.4 does.
                if !data.is_empty() && algorithm != CompressionAlgorithm::LZ77_HUFFMAN {
                    assert!(decompress(algorithm, &compressed, data.len() - 1).is_err());
                }
            }
        }
    }
}

#[test]
fn garbage_never_panics() {
    for seed in 0..300u64 {
        let data = noise(64 + (seed as usize * 37) % 2000, seed);
        for algorithm in [
            CompressionAlgorithm::LZ77,
            CompressionAlgorithm::LZ77_HUFFMAN,
            CompressionAlgorithm::LZNT1,
            CompressionAlgorithm::LZ4,
        ] {
            let _ = decompress(algorithm, &data, 10_000);
        }
        let mut frame = super::COMPRESSION_PROTOCOL_ID.to_vec();
        frame.extend_from_slice(&data);
        let _ = decompress_message(&frame, &CompressionContext::supported(), 1 << 20);
    }
}

fn message(len: usize) -> Vec<u8> {
    let mut message = vec![0xFE, b'S', b'M', b'B'];
    message.extend_from_slice(&noise(108, 3));
    message.extend(words(len, 11));
    message
}

#[test]
fn messages_round_trip_chained_and_unchained() {
    let contexts = [
        CompressionContext::supported(),
        CompressionContext {
            algorithms: vec![CompressionAlgorithm::LZNT1],
            chained: false,
        },
        CompressionContext {
            algorithms: vec![CompressionAlgorithm::LZ4],
            chained: false,
        },
        CompressionContext {
            algorithms: vec![CompressionAlgorithm::LZ77_HUFFMAN, CompressionAlgorithm::PATTERN_V1],
            chained: true,
        },
    ];
    for context in &contexts {
        for keep in [0, 112] {
            let plain = message(200_000);
            let frame = compress_message(&plain, keep, context).expect("compressible");
            assert!(frame.len() < plain.len() / 2);
            assert_eq!(decompress_message(&frame, context, 1 << 24).unwrap(), plain);
            // Over the limit.
            assert!(decompress_message(&frame, context, 1000).is_err());
        }
        // Random data does not shrink: sent as is.
        assert!(compress_message(&noise(10_000, 9), 0, context).is_none());
    }
}

#[test]
fn patterns_compress_runs_at_both_ends() {
    let context = CompressionContext {
        algorithms: vec![CompressionAlgorithm::PATTERN_V1],
        chained: true,
    };
    let mut plain = message(0);
    plain.extend(std::iter::repeat_n(0u8, 100_000));
    plain.extend(noise(500, 1));
    plain.extend(std::iter::repeat_n(0xAAu8, 50_000));
    let frame = compress_message(&plain, 112, &context).unwrap();
    assert!(frame.len() < 1000, "{}", frame.len());
    assert_eq!(decompress_message(&frame, &context, 1 << 20).unwrap(), plain);

    // Only zeros after the header.
    let mut zeros = message(0);
    zeros.extend(std::iter::repeat_n(0u8, 1 << 20));
    let frame = compress_message(&zeros, 112, &context).unwrap();
    assert_eq!(decompress_message(&frame, &context, 2 << 20).unwrap(), zeros);
}

#[test]
fn algorithms_must_be_negotiated() {
    let plain = message(50_000);
    let lznt1 = CompressionContext {
        algorithms: vec![CompressionAlgorithm::LZNT1],
        chained: true,
    };
    let frame = compress_message(&plain, 0, &lznt1).unwrap();
    let lz77 = CompressionContext {
        algorithms: vec![CompressionAlgorithm::LZ77],
        chained: true,
    };
    assert!(decompress_message(&frame, &lz77, 1 << 20).is_err());
    let unchained = CompressionContext {
        algorithms: vec![CompressionAlgorithm::LZNT1],
        chained: false,
    };
    assert!(decompress_message(&frame, &unchained, 1 << 20).is_err());
}

#[test]
fn capabilities_and_negotiation() {
    let offer = CompressionCapabilities {
        algorithms: vec![
            CompressionAlgorithm::LZ4,
            CompressionAlgorithm::LZNT1,
            CompressionAlgorithm::PATTERN_V1,
        ],
        chained: true,
    };
    assert_eq!(CompressionCapabilities::decode(&offer.encode()).unwrap(), offer);
    let agreed = CompressionContext::negotiate(&offer, &CompressionContext::supported()).unwrap();
    assert_eq!(
        agreed.algorithms,
        [
            CompressionAlgorithm::LZ4,
            CompressionAlgorithm::LZNT1,
            CompressionAlgorithm::PATTERN_V1
        ]
    );
    assert!(agreed.chained);
    let pattern_only = CompressionCapabilities {
        algorithms: vec![CompressionAlgorithm::PATTERN_V1],
        chained: false,
    };
    assert!(CompressionContext::negotiate(&pattern_only, &CompressionContext::supported()).is_none());
}

/// Sequences with long literal runs and long matches, as the LZ4 block format describes them.
#[test]
fn lz4_blocks() {
    // "abc" then a 297-byte match at distance 3, then the five final literals.
    let mut data = abc300();
    data.extend_from_slice(b"12345");
    let compressed = compress(CompressionAlgorithm::LZ4, &data).unwrap();
    assert_eq!(compressed, hex("3f 616263 0300 ff 17 50 3132333435"));
    assert_eq!(
        decompress(CompressionAlgorithm::LZ4, &compressed, data.len()).unwrap(),
        data
    );

    // Too short to hold a match: literals only.
    let compressed = compress(CompressionAlgorithm::LZ4, &alphabet()).unwrap();
    assert_eq!(compressed[0], 0xF0);
    assert_eq!(compressed[1], 26 - 15);
    assert_eq!(
        decompress(CompressionAlgorithm::LZ4, &compressed, 26).unwrap(),
        alphabet()
    );
    assert_eq!(compress(CompressionAlgorithm::LZ4, &[]).unwrap(), [0]);
    assert!(decompress(CompressionAlgorithm::LZ4, &[0], 0).unwrap().is_empty());

    let mut text = Vec::new();
    for i in 0..20_000u32 {
        text.extend_from_slice(format!("line {} of {}\n", i % 977, i % 13).as_bytes());
    }
    let compressed = compress(CompressionAlgorithm::LZ4, &text).unwrap();
    assert!(compressed.len() < text.len() / 3);
    assert_eq!(
        decompress(CompressionAlgorithm::LZ4, &compressed, text.len()).unwrap(),
        text
    );

    // Corrupt blocks are refused.
    assert!(
        decompress(CompressionAlgorithm::LZ4, &hex("10 61 0000"), 10).is_err(),
        "offset 0"
    );
    assert!(
        decompress(CompressionAlgorithm::LZ4, &hex("10 61 0200"), 10).is_err(),
        "before the start"
    );
    assert!(
        decompress(CompressionAlgorithm::LZ4, &hex("f0 ff"), 1000).is_err(),
        "truncated length"
    );
    assert!(
        decompress(CompressionAlgorithm::LZ4, &hex("30 6161"), 3).is_err(),
        "truncated literals"
    );
    assert!(decompress(CompressionAlgorithm::LZ4, &hex("1f 61 0100 ff ff ff"), 100).is_err());
    assert!(
        decompress(CompressionAlgorithm::LZ4, &hex("20 6162"), 3).is_err(),
        "less than announced"
    );
}
