//! DFS referrals ([MS-DFSC] 2.2): the input and output of FSCTL_DFS_GET_REFERRALS.

use bitflags::bitflags;
use ironsmb_core::{DecodeError, DecodeResult, EncodeResult, ReadCursor, WriteBuf, from_utf16le, utf16le};

use crate::body::len_u16;

/// Highest referral version this crate understands.
pub const MAX_REFERRAL_LEVEL: u16 = 4;

/// REQ_GET_DFS_REFERRAL ([MS-DFSC] 2.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DfsReferralRequest {
    pub max_referral_level: u16,
    /// Path to resolve, such as `\server\share\link\file` (one leading backslash).
    pub request_file_name: String,
}

impl DfsReferralRequest {
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            max_referral_level: MAX_REFERRAL_LEVEL,
            request_file_name: path.into(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut dst = WriteBuf::new();
        dst.write_u16(self.max_referral_level);
        dst.write_slice(&utf16le(&self.request_file_name));
        dst.write_u16(0);
        dst.into_inner()
    }

    pub fn decode(bytes: &[u8]) -> DecodeResult<Self> {
        let mut src = ReadCursor::new(bytes);
        let max_referral_level = src.read_u16()?;
        let request_file_name = null_terminated(Self::CTX, src.remaining())?;
        Ok(Self {
            max_referral_level,
            request_file_name,
        })
    }

    const CTX: &'static str = "DfsReferralRequest";
}

bitflags! {
    /// `ReferralHeaderFlags` of RESP_GET_DFS_REFERRAL.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct ReferralHeaderFlags: u32 {
        /// The targets are DFS root targets, which answer referral requests.
        const REFERRAL_SERVERS = 0x0000_0001;
        /// The targets need no further referral.
        const STORAGE_SERVERS = 0x0000_0002;
        const TARGET_FAILBACK = 0x0000_0004;
    }
}

bitflags! {
    /// `ReferralEntryFlags` of a referral entry.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct ReferralEntryFlags: u16 {
        const NAME_LIST_REFERRAL = 0x0002;
        const TARGET_SET_BOUNDARY = 0x0004;
    }
}

/// `ServerType` of a referral entry.
pub const SERVER_TYPE_ROOT: u16 = 0x0001;

/// One referral entry (any version).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DfsReferral {
    pub version: u16,
    pub server_type: u16,
    pub flags: ReferralEntryFlags,
    pub time_to_live: u32,
    /// The DFS root or link the entry resolves (for name list referrals: the domain name).
    pub dfs_path: String,
    pub dfs_alternate_path: String,
    /// The target, such as `\server\share\dir` (V1: the share name).
    pub network_address: String,
    /// Domain controllers of a DC referral (name list referrals only).
    pub expanded_names: Vec<String>,
}

impl DfsReferral {
    /// `true` when the target is a DFS root, which answers further referral requests.
    pub fn is_root(&self) -> bool {
        self.server_type == SERVER_TYPE_ROOT
    }
}

/// RESP_GET_DFS_REFERRAL ([MS-DFSC] 2.2.4).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DfsReferralResponse {
    /// Bytes (UTF-16) of the request path matched by the referrals.
    pub path_consumed: u16,
    pub header_flags: ReferralHeaderFlags,
    pub referrals: Vec<DfsReferral>,
}

/// Size of a V3 or V4 entry that is not a name list referral.
const V3_ENTRY_SIZE: usize = 34;

impl DfsReferralResponse {
    const CTX: &'static str = "DfsReferralResponse";

    /// Encodes V3 or V4 entries (by their `version`). A name list referral (domain or DC referral, [MS-DFSC]
    /// 2.2.5.3.2) carries its domain in `dfs_path` and its DCs in `expanded_names`.
    pub fn encode(&self) -> EncodeResult<Vec<u8>> {
        let mut dst = WriteBuf::new();
        dst.write_u16(self.path_consumed);
        dst.write_u16(len_u16(Self::CTX, self.referrals.len())?);
        dst.write_u32(self.header_flags.bits());

        let entries_start = dst.len();
        let strings_start = entries_start + self.referrals.len() * V3_ENTRY_SIZE;
        let mut strings = WriteBuf::new();
        let mut string_offset = |s: &str, entry: usize| -> EncodeResult<u16> {
            let offset = strings_start + strings.len() - entry;
            strings.write_slice(&utf16le(s));
            strings.write_u16(0);
            len_u16(Self::CTX, offset)
        };
        for (index, referral) in self.referrals.iter().enumerate() {
            let entry = entries_start + index * V3_ENTRY_SIZE;
            dst.write_u16(referral.version);
            dst.write_u16(V3_ENTRY_SIZE as u16);
            dst.write_u16(referral.server_type);
            dst.write_u16(referral.flags.bits());
            dst.write_u32(referral.time_to_live);
            if referral.flags.contains(ReferralEntryFlags::NAME_LIST_REFERRAL) {
                dst.write_u16(string_offset(&referral.dfs_path, entry)?);
                dst.write_u16(len_u16(Self::CTX, referral.expanded_names.len())?);
                let mut first = 0;
                for (index, name) in referral.expanded_names.iter().enumerate() {
                    let offset = string_offset(name, entry)?;
                    if index == 0 {
                        first = offset;
                    }
                }
                dst.write_u16(first);
                dst.write_zeroes(16);
            } else {
                dst.write_u16(string_offset(&referral.dfs_path, entry)?);
                dst.write_u16(string_offset(&referral.dfs_alternate_path, entry)?);
                dst.write_u16(string_offset(&referral.network_address, entry)?);
                dst.write_zeroes(16);
            }
        }
        dst.write_slice(strings.as_slice());
        Ok(dst.into_inner())
    }

    pub fn decode(bytes: &[u8]) -> DecodeResult<Self> {
        let mut src = ReadCursor::new(bytes);
        let path_consumed = src.read_u16()?;
        let count = usize::from(src.read_u16()?);
        let header_flags = ReferralHeaderFlags::from_bits_retain(src.read_u32()?);
        // Each entry takes 8 bytes at least: the count, from the server, cannot reserve more than the reply holds.
        let mut referrals = Vec::with_capacity(count.min(bytes.len() / 8));
        let mut budget = Budget {
            names: bytes.len() / 4,
            text: MAX_TEXT,
        };
        let mut entry = 8;
        for _ in 0..count {
            let referral = decode_entry(bytes, entry, &mut budget)?;
            entry += referral.1;
            referrals.push(referral.0);
        }
        Ok(Self {
            path_consumed,
            header_flags,
            referrals,
        })
    }

    /// The part of `request_path` that the referrals did not consume (with its leading backslash, if any).
    pub fn remaining_path<'a>(&self, request_path: &'a str) -> &'a str {
        let mut consumed = 0usize;
        for (index, c) in request_path.char_indices() {
            if consumed >= usize::from(self.path_consumed) {
                return request_path.get(index..).unwrap_or_default();
            }
            consumed += c.len_utf16() * 2;
        }
        ""
    }
}

/// Decodes the entry at `entry`; returns it and its size.
/// The most text of a reply, in bytes of UTF-16: a thousand targets of a long path take less.
const MAX_TEXT: usize = 4 << 20;

/// What the strings of a reply may take. Its entries may share them, so that its size alone is no bound.
struct Budget {
    names: usize,
    text: usize,
}

fn decode_entry(message: &[u8], entry: usize, budget: &mut Budget) -> DecodeResult<(DfsReferral, usize)> {
    const CTX: &str = "DfsReferral";
    let mut src = ReadCursor::new(
        message
            .get(entry..)
            .ok_or_else(|| DecodeError::not_enough_bytes(CTX, 0, 8))?,
    );
    let version = src.read_u16()?;
    let size = usize::from(src.read_u16()?);
    let server_type = src.read_u16()?;
    let flags = ReferralEntryFlags::from_bits_retain(src.read_u16()?);
    if size < 8 {
        return Err(DecodeError::invalid_field(CTX, "Size", "smaller than the entry header"));
    }
    let mut string = |offset: u16| -> DecodeResult<String> {
        let start = entry + usize::from(offset);
        let tail = message
            .get(start..)
            .ok_or_else(|| DecodeError::invalid_field(CTX, "offset", "past the end of the response"))?;
        let text = until_null(tail);
        budget.text = budget
            .text
            .checked_sub(text.len())
            .ok_or_else(|| DecodeError::invalid_field(CTX, "strings", "too much text"))?;
        from_utf16le(CTX, text)
    };
    let mut referral = DfsReferral {
        version,
        server_type,
        flags,
        ..DfsReferral::default()
    };
    match version {
        1 => {
            let body = message
                .get(entry + 8..entry + size)
                .ok_or_else(|| DecodeError::not_enough_bytes(CTX, message.len(), entry + size))?;
            referral.network_address = null_terminated(CTX, body)?;
        }
        2 => {
            let _proximity = src.read_u32()?;
            referral.time_to_live = src.read_u32()?;
            referral.dfs_path = string(src.read_u16()?)?;
            referral.dfs_alternate_path = string(src.read_u16()?)?;
            referral.network_address = string(src.read_u16()?)?;
        }
        3 | 4 => {
            referral.time_to_live = src.read_u32()?;
            if flags.contains(ReferralEntryFlags::NAME_LIST_REFERRAL) {
                referral.dfs_path = string(src.read_u16()?)?;
                let names = src.read_u16()?;
                let mut offset = usize::from(src.read_u16()?);
                for _ in 0..names {
                    budget.names = budget.names.checked_sub(1).ok_or_else(|| {
                        DecodeError::invalid_field(CTX, "NumberOfExpandedNames", "more than the reply holds")
                    })?;
                    let name = string(
                        u16::try_from(offset)
                            .map_err(|_| DecodeError::invalid_field(CTX, "ExpandedNameOffset", "out of range"))?,
                    )?;
                    offset += (name.encode_utf16().count() + 1) * 2;
                    referral.expanded_names.push(name);
                }
            } else {
                referral.dfs_path = string(src.read_u16()?)?;
                referral.dfs_alternate_path = string(src.read_u16()?)?;
                referral.network_address = string(src.read_u16()?)?;
            }
        }
        other => {
            return Err(DecodeError::unsupported(CTX, format!("referral version {other}")));
        }
    }
    // An entry's Size covers its fixed part at least: entries cannot overlap.
    let fixed = message.len() - entry - src.remaining().len();
    if size < fixed {
        return Err(DecodeError::invalid_field(CTX, "Size", "smaller than the entry"));
    }
    Ok((referral, size))
}

/// Decodes a UTF-16LE string up to its terminator (or the end of `bytes`).
fn until_null(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .position(|c| *c == [0, 0])
        .map_or(bytes.len() & !1, |i| i * 2);
    bytes.get(..end).unwrap_or_default()
}

fn null_terminated(context: &'static str, bytes: &[u8]) -> DecodeResult<String> {
    from_utf16le(context, until_null(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn referral_entries_cannot_overlap() {
        // Two V3 entries 8 bytes apart, though each reads 18: overlapping entries let a reply repeat its work.
        let mut reply = vec![0u8; 64];
        reply[2..4].copy_from_slice(&2u16.to_le_bytes());
        for entry in [8usize, 16] {
            reply[entry..entry + 2].copy_from_slice(&3u16.to_le_bytes());
            reply[entry + 2..entry + 4].copy_from_slice(&8u16.to_le_bytes());
        }
        assert!(DfsReferralResponse::decode(&reply).is_err());
        // Expanded names beyond what the reply can hold.
        let mut names = vec![0u8; 64];
        names[2..4].copy_from_slice(&1u16.to_le_bytes());
        names[8..10].copy_from_slice(&3u16.to_le_bytes());
        names[10..12].copy_from_slice(&40u16.to_le_bytes());
        names[14..16].copy_from_slice(&ReferralEntryFlags::NAME_LIST_REFERRAL.bits().to_le_bytes());
        names[20..22].copy_from_slice(&40u16.to_le_bytes());
        names[22..24].copy_from_slice(&u16::MAX.to_le_bytes());
        names[24..26].copy_from_slice(&40u16.to_le_bytes());
        assert!(DfsReferralResponse::decode(&names).is_err());
    }

    /// Entries may share a string: a reply of 64 KiB must not take hundreds of megabytes.
    #[test]
    fn shared_strings_are_bounded() {
        let reply = |entries: u16, length: usize| {
            let strings_at = 8 + usize::from(entries) * 18;
            let mut bytes = vec![0, 0];
            bytes.extend(entries.to_le_bytes());
            bytes.extend([0; 4]);
            for index in 0..usize::from(entries) {
                let offset = u16::try_from(strings_at - 8 - index * 18)
                    .expect("offset")
                    .to_le_bytes();
                bytes.extend([3, 0, 18, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
                bytes.extend([offset, offset, offset].concat());
            }
            bytes.extend(utf16le(&"x".repeat(length)));
            bytes.extend([0, 0]);
            bytes
        };
        let shared = DfsReferralResponse::decode(&reply(1000, 260)).expect("a long path for a thousand targets");
        assert_eq!(shared.referrals.len(), 1000);
        assert_eq!(shared.referrals[999].dfs_path.len(), 260);
        DfsReferralResponse::decode(&reply(1700, 16_000)).expect_err("163 MB");
    }

    #[test]
    fn name_list_referrals_round_trip() {
        let response = DfsReferralResponse {
            path_consumed: 0,
            header_flags: ReferralHeaderFlags::empty(),
            referrals: vec![
                DfsReferral {
                    version: 3,
                    flags: ReferralEntryFlags::NAME_LIST_REFERRAL,
                    time_to_live: 600,
                    dfs_path: String::from("\\corp.example"),
                    expanded_names: vec![String::from("\\dc1.corp.example"), String::from("\\dc2.corp.example")],
                    ..DfsReferral::default()
                },
                DfsReferral {
                    version: 3,
                    flags: ReferralEntryFlags::NAME_LIST_REFERRAL,
                    time_to_live: 600,
                    dfs_path: String::from("\\CORP"),
                    ..DfsReferral::default()
                },
            ],
        };
        let encoded = response.encode().expect("encode");
        assert_eq!(DfsReferralResponse::decode(&encoded).expect("decode"), response);
    }

    #[test]
    fn request_round_trip() {
        let request = DfsReferralRequest::new("\\server\\dfs\\link");
        let bytes = request.encode();
        assert_eq!(&bytes[..2], &[4, 0]);
        assert_eq!(&bytes[bytes.len() - 2..], &[0, 0]);
        assert_eq!(DfsReferralRequest::decode(&bytes).expect("decode"), request);
    }

    #[test]
    fn response_round_trip() {
        let path = "\\server\\dfs\\link";
        let response = DfsReferralResponse {
            path_consumed: (path.len() * 2) as u16,
            header_flags: ReferralHeaderFlags::STORAGE_SERVERS,
            referrals: ["\\a\\share", "\\b\\share\\dir"]
                .iter()
                .enumerate()
                .map(|(i, target)| DfsReferral {
                    version: 4,
                    server_type: 0,
                    flags: if i == 0 {
                        ReferralEntryFlags::TARGET_SET_BOUNDARY
                    } else {
                        ReferralEntryFlags::empty()
                    },
                    time_to_live: 300,
                    dfs_path: path.to_owned(),
                    dfs_alternate_path: path.to_owned(),
                    network_address: (*target).to_owned(),
                    expanded_names: Vec::new(),
                })
                .collect(),
        };
        let bytes = response.encode().expect("encode");
        assert_eq!(DfsReferralResponse::decode(&bytes).expect("decode"), response);
        assert_eq!(response.remaining_path("\\server\\dfs\\link\\x\\y.txt"), "\\x\\y.txt");
        assert_eq!(response.remaining_path(path), "");
    }

    #[test]
    fn decodes_v3_root_referral() {
        // A V3 root referral for \contoso.com\dfs with one target, \FS1\dfs.
        let mut bytes = vec![
            0x24, 0x00, // PathConsumed
            0x01, 0x00, // NumberOfReferrals
            0x03, 0x00, 0x00, 0x00, // ReferralServers | StorageServers
            0x03, 0x00, 0x22, 0x00, 0x01, 0x00, 0x00, 0x00, // V3, size 34, root
            0x2c, 0x01, 0x00, 0x00, // TTL 300
            0x22, 0x00, 0x22, 0x00, 0x22, 0x00, // offsets
        ];
        bytes.extend([0u8; 16]);
        let strings_at = bytes.len();
        bytes.extend(utf16le("\\contoso.com\\dfs"));
        bytes.extend([0, 0]);
        let second = bytes.len();
        bytes.extend(utf16le("\\FS1\\dfs"));
        bytes.extend([0, 0]);
        let entry = 8;
        bytes[20..22].copy_from_slice(&((strings_at - entry) as u16).to_le_bytes());
        bytes[22..24].copy_from_slice(&((strings_at - entry) as u16).to_le_bytes());
        bytes[24..26].copy_from_slice(&((second - entry) as u16).to_le_bytes());

        let response = DfsReferralResponse::decode(&bytes).expect("decode");
        assert_eq!(response.referrals.len(), 1);
        let referral = &response.referrals[0];
        assert!(referral.is_root());
        assert_eq!(referral.time_to_live, 300);
        assert_eq!(referral.dfs_path, "\\contoso.com\\dfs");
        assert_eq!(referral.network_address, "\\FS1\\dfs");
    }
}
