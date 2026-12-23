//! Resource records and nodes ([MS-DNSP] 2.2.2.2): a packed little-endian layout of its own, not NDR.
//!
//! A buffer of `R_DnssrvEnumRecords2` is a sequence of nodes. A node is its header, its name, the bytes that align it
//! to 4, and then its records; a record is its header, its data, and the bytes that align it to 4. The names inside
//! the data of a record are packed, without alignment.

use std::net::{Ipv4Addr, Ipv6Addr};

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, WriteBuf, len_u8, len_u16};

use self::record_type as t;
use crate::text::DnsText;

/// `DNS_RECORD_TYPE` ([MS-DNSP] 2.2.2.1.1).
pub mod record_type {
    /// The mark of a deleted node in the directory.
    pub const ZERO: u16 = 0x0000;
    pub const A: u16 = 0x0001;
    pub const NS: u16 = 0x0002;
    pub const MD: u16 = 0x0003;
    pub const MF: u16 = 0x0004;
    pub const CNAME: u16 = 0x0005;
    pub const SOA: u16 = 0x0006;
    pub const MB: u16 = 0x0007;
    pub const MG: u16 = 0x0008;
    pub const MR: u16 = 0x0009;
    pub const NULL: u16 = 0x000A;
    pub const WKS: u16 = 0x000B;
    pub const PTR: u16 = 0x000C;
    pub const HINFO: u16 = 0x000D;
    pub const MINFO: u16 = 0x000E;
    pub const MX: u16 = 0x000F;
    pub const TXT: u16 = 0x0010;
    pub const RP: u16 = 0x0011;
    pub const AFSDB: u16 = 0x0012;
    pub const X25: u16 = 0x0013;
    pub const ISDN: u16 = 0x0014;
    pub const RT: u16 = 0x0015;
    pub const SIG: u16 = 0x0018;
    pub const KEY: u16 = 0x0019;
    pub const AAAA: u16 = 0x001C;
    pub const LOC: u16 = 0x001D;
    pub const NXT: u16 = 0x001E;
    pub const SRV: u16 = 0x0021;
    pub const ATMA: u16 = 0x0022;
    pub const NAPTR: u16 = 0x0023;
    pub const DNAME: u16 = 0x0027;
    pub const DS: u16 = 0x002B;
    pub const RRSIG: u16 = 0x002E;
    pub const NSEC: u16 = 0x002F;
    pub const DNSKEY: u16 = 0x0030;
    pub const DHCID: u16 = 0x0031;
    pub const NSEC3: u16 = 0x0032;
    pub const NSEC3PARAM: u16 = 0x0033;
    pub const TLSA: u16 = 0x0034;
    /// Every type, in a request.
    pub const ALL: u16 = 0x00FF;
    pub const WINS: u16 = 0xFF01;
    pub const WINSR: u16 = 0xFF02;
}

/// `DNS_RPC_RECORD_FLAGS` ([MS-DNSP] 2.2.2.1.2) of nodes and records.
pub mod record_flags {
    pub const CACHE_DATA: u32 = 0x8000_0000;
    pub const ZONE_ROOT: u32 = 0x4000_0000;
    pub const AUTH_ZONE_ROOT: u32 = 0x2000_0000;
    pub const ZONE_DELEGATION: u32 = 0x1000_0000;
    /// The TTL is the default of the zone.
    pub const DEFAULT_TTL: u32 = 0x0800_0000;
    /// The update changes only the TTL.
    pub const TTL_CHANGE: u32 = 0x0400_0000;
    /// Make the PTR record that goes with a new address.
    pub const CREATE_PTR: u32 = 0x0200_0000;
    pub const NODE_STICKY: u32 = 0x0100_0000;
    pub const NODE_COMPLETE: u32 = 0x0080_0000;
    /// Do not touch the PTR record of the address.
    pub const SUPPRESS_PTR_UPDATE: u32 = 0x0020_0000;
    /// The data is as DNS sends it, not in the layout of the type here.
    pub const WIRE_FORMAT: u32 = 0x0010_0000;
    /// Let any authenticated user change the new node.
    pub const OPEN_ACL: u32 = 0x0004_0000;
    pub const AGING_ON: u32 = 0x0002_0000;
    pub const SUPPRESS_NOTIFY: u32 = 0x0001_0000;
    /// The low byte of the flags of a record: where it comes from.
    pub const RANK_MASK: u32 = 0x0000_00FF;
    pub const RANK_ROOT_HINT: u32 = 0x0000_0008;
    pub const RANK_GLUE: u32 = 0x0000_0080;
    pub const RANK_NS_GLUE: u32 = 0x0000_0082;
    /// The record is authoritative data of a zone.
    pub const RANK_ZONE: u32 = 0x0000_00F0;
}

/// The mapping flags of WINS and WINSR records.
pub mod wins_flags {
    /// The server asks remote WINS servers.
    pub const SCOPE: u32 = 0x8000_0000;
    /// The server does the lookups itself.
    pub const LOCAL: u32 = 0x0001_0000;
}

/// The data of a record, by the layout of its type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordData {
    /// A.
    A(Ipv4Addr),
    /// AAAA.
    Aaaa(Ipv6Addr),
    /// NS, MD, MF, CNAME, MB, MG, MR, PTR and DNAME: a name.
    Name(DnsText),
    /// SOA.
    Soa(Soa),
    /// MX, AFSDB and RT: a name with a number that ranks it (for AFSDB, its subtype).
    Preference { preference: u16, name: DnsText },
    /// MINFO (the mailboxes of a list and of its errors) and RP (the mailbox of a person and the name of a TXT record).
    Mailboxes { mailbox: DnsText, second: DnsText },
    /// TXT, HINFO, ISDN, X25 and LOC: strings of up to 255 bytes.
    Strings(Vec<DnsText>),
    /// WKS.
    Wks(Wks),
    /// SRV.
    Srv(Srv),
    /// NAPTR.
    Naptr(Naptr),
    /// KEY and DNSKEY.
    Key(Key),
    /// SIG and RRSIG.
    Signature(Signature),
    /// DS.
    Ds(Ds),
    /// NSEC: the next name and the bitmap of the types.
    Nsec { next: DnsText, type_bitmap: Vec<u8> },
    /// NSEC3.
    Nsec3(Nsec3),
    /// NSEC3PARAM.
    Nsec3Param(Nsec3Param),
    /// DHCID.
    Dhcid(Vec<u8>),
    /// TLSA.
    Tlsa(Tlsa),
    /// ATMA: the format of the address and the address.
    Atma { format: u8, address: Vec<u8> },
    /// NXT: the bitmap of the types, in words, and the next name.
    Nxt { type_words: Vec<u16>, next: DnsText },
    /// WINS.
    Wins(Wins),
    /// WINSR.
    WinsR(WinsR),
    /// The mark of a deleted node: when, in units of 100 ns since 1601.
    Tombstone(u64),
    /// Any other type, data in the wire format of DNS, and data that does not have the layout of its type.
    Raw(Vec<u8>),
}

/// The data of an SOA record. The intervals are in seconds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Soa {
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum_ttl: u32,
    pub primary_server: DnsText,
    pub administrator: DnsText,
}

/// The data of a WKS record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wks {
    pub address: Ipv4Addr,
    /// The IP protocol number.
    pub protocol: u8,
    /// Names or port numbers of services, separated by spaces. The specification counts a terminating zero byte, which
    /// is then part of this text.
    pub services: DnsText,
}

/// The data of an SRV record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Srv {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: DnsText,
}

/// The data of an NAPTR record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Naptr {
    pub order: u16,
    pub preference: u16,
    pub flags: DnsText,
    pub service: DnsText,
    pub substitution: DnsText,
    pub replacement: DnsText,
}

/// The data of a KEY or DNSKEY record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Key {
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: u8,
    pub key: Vec<u8>,
}

/// The data of a SIG or RRSIG record. The times are in seconds since 1970.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Signature {
    pub type_covered: u16,
    pub algorithm: u8,
    pub label_count: u8,
    pub original_ttl: u32,
    pub expiration: u32,
    pub inception: u32,
    pub key_tag: u16,
    pub signer: DnsText,
    pub signature: Vec<u8>,
}

/// The data of a DS record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ds {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest: Vec<u8>,
}

/// The data of an NSEC3 record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Nsec3 {
    pub algorithm: u8,
    pub flags: u8,
    pub iterations: u16,
    pub salt: Vec<u8>,
    pub next_hashed_owner: Vec<u8>,
    pub type_bitmap: Vec<u8>,
}

/// The data of an NSEC3PARAM record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Nsec3Param {
    pub algorithm: u8,
    pub flags: u8,
    pub iterations: u16,
    pub salt: Vec<u8>,
}

/// The data of a TLSA record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tlsa {
    pub usage: u8,
    pub selector: u8,
    pub matching_type: u8,
    pub data: Vec<u8>,
}

/// The data of a WINS record. The times are in seconds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Wins {
    /// See [`wins_flags`].
    pub mapping_flags: u32,
    pub lookup_timeout: u32,
    pub cache_timeout: u32,
    pub servers: Vec<Ipv4Addr>,
}

/// The data of a WINSR record. The times are in seconds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WinsR {
    /// See [`wins_flags`].
    pub mapping_flags: u32,
    pub lookup_timeout: u32,
    pub cache_timeout: u32,
    pub result_domain: DnsText,
}

/// `DNS_RPC_NAME`: a length and the bytes.
fn read_text(src: &mut ReadCursor<'_>) -> DecodeResult<DnsText> {
    let len = src.read_u8()?;
    Ok(DnsText::new(src.read_slice(len.into())?))
}

fn write_text(dst: &mut WriteBuf, text: &DnsText) -> EncodeResult<()> {
    dst.write_u8(len_u8("DNS_RPC_NAME", "cchNameLength", text.len())?);
    dst.write_slice(text.as_bytes());
    Ok(())
}

fn rest(src: &mut ReadCursor<'_>) -> DecodeResult<Vec<u8>> {
    Ok(src.read_slice(src.len())?.to_vec())
}

fn read_ipv4(src: &mut ReadCursor<'_>) -> DecodeResult<Ipv4Addr> {
    Ok(Ipv4Addr::from(src.read_array::<4>()?))
}

impl RecordData {
    /// Reads the data of a record of that type and flags ([`record_flags`]).
    ///
    /// Encoding the result always gives the same bytes back. That is what a server needs to find the record to delete,
    /// so data with something that its type does not explain is [`Raw`](Self::Raw), not an error.
    pub fn decode(record_type: u16, flags: u32, data: &[u8]) -> Self {
        if flags & record_flags::WIRE_FORMAT != 0 {
            return Self::Raw(data.to_vec());
        }
        let mut src = ReadCursor::new(data);
        match Self::read(record_type, &mut src) {
            Ok(value) if src.is_empty() && value.encode().is_ok_and(|bytes| bytes == data) => value,
            _ => Self::Raw(data.to_vec()),
        }
    }

    fn read(record_type: u16, src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Ok(match record_type {
            t::A => Self::A(read_ipv4(src)?),
            t::AAAA => Self::Aaaa(Ipv6Addr::from(src.read_array::<16>()?)),
            t::NS | t::MD | t::MF | t::CNAME | t::MB | t::MG | t::MR | t::PTR | t::DNAME => Self::Name(read_text(src)?),
            t::SOA => Self::Soa(Soa {
                serial: src.read_u32()?,
                refresh: src.read_u32()?,
                retry: src.read_u32()?,
                expire: src.read_u32()?,
                minimum_ttl: src.read_u32()?,
                primary_server: read_text(src)?,
                administrator: read_text(src)?,
            }),
            t::MX | t::AFSDB | t::RT => Self::Preference {
                preference: src.read_u16()?,
                name: read_text(src)?,
            },
            t::MINFO | t::RP => Self::Mailboxes {
                mailbox: read_text(src)?,
                second: read_text(src)?,
            },
            t::TXT | t::HINFO | t::ISDN | t::X25 | t::LOC => {
                let mut strings = Vec::new();
                while !src.is_empty() {
                    strings.push(read_text(src)?);
                }
                Self::Strings(strings)
            }
            t::WKS => Self::Wks(Wks {
                address: read_ipv4(src)?,
                protocol: src.read_u8()?,
                services: read_text(src)?,
            }),
            t::SRV => Self::Srv(Srv {
                priority: src.read_u16()?,
                weight: src.read_u16()?,
                port: src.read_u16()?,
                target: read_text(src)?,
            }),
            t::NAPTR => Self::Naptr(Naptr {
                order: src.read_u16()?,
                preference: src.read_u16()?,
                flags: read_text(src)?,
                service: read_text(src)?,
                substitution: read_text(src)?,
                replacement: read_text(src)?,
            }),
            t::KEY | t::DNSKEY => Self::Key(Key {
                flags: src.read_u16()?,
                protocol: src.read_u8()?,
                algorithm: src.read_u8()?,
                key: rest(src)?,
            }),
            t::SIG | t::RRSIG => Self::Signature(Signature {
                type_covered: src.read_u16()?,
                algorithm: src.read_u8()?,
                label_count: src.read_u8()?,
                original_ttl: src.read_u32()?,
                expiration: src.read_u32()?,
                inception: src.read_u32()?,
                key_tag: src.read_u16()?,
                signer: read_text(src)?,
                signature: rest(src)?,
            }),
            t::DS => Self::Ds(Ds {
                key_tag: src.read_u16()?,
                algorithm: src.read_u8()?,
                digest_type: src.read_u8()?,
                digest: rest(src)?,
            }),
            t::NSEC => Self::Nsec {
                next: read_text(src)?,
                type_bitmap: rest(src)?,
            },
            t::NSEC3 => {
                let algorithm = src.read_u8()?;
                let flags = src.read_u8()?;
                let iterations = src.read_u16()?;
                let salt_len = src.read_u8()?;
                let hash_len = src.read_u8()?;
                Self::Nsec3(Nsec3 {
                    algorithm,
                    flags,
                    iterations,
                    salt: src.read_slice(salt_len.into())?.to_vec(),
                    next_hashed_owner: src.read_slice(hash_len.into())?.to_vec(),
                    type_bitmap: rest(src)?,
                })
            }
            t::NSEC3PARAM => {
                let algorithm = src.read_u8()?;
                let flags = src.read_u8()?;
                let iterations = src.read_u16()?;
                let salt_len = src.read_u8()?;
                Self::Nsec3Param(Nsec3Param {
                    algorithm,
                    flags,
                    iterations,
                    salt: src.read_slice(salt_len.into())?.to_vec(),
                })
            }
            t::DHCID => Self::Dhcid(rest(src)?),
            t::TLSA => Self::Tlsa(Tlsa {
                usage: src.read_u8()?,
                selector: src.read_u8()?,
                matching_type: src.read_u8()?,
                data: rest(src)?,
            }),
            t::ATMA => Self::Atma {
                format: src.read_u8()?,
                address: rest(src)?,
            },
            t::NXT => {
                let count = src.read_u16()?;
                let mut type_words = Vec::new();
                for _ in 0..count {
                    type_words.push(src.read_u16()?);
                }
                Self::Nxt {
                    type_words,
                    next: read_text(src)?,
                }
            }
            t::WINS => {
                let mapping_flags = src.read_u32()?;
                let lookup_timeout = src.read_u32()?;
                let cache_timeout = src.read_u32()?;
                let count = src.read_u32()?;
                let mut servers = Vec::new();
                for _ in 0..count {
                    servers.push(read_ipv4(src)?);
                }
                Self::Wins(Wins {
                    mapping_flags,
                    lookup_timeout,
                    cache_timeout,
                    servers,
                })
            }
            t::WINSR => Self::WinsR(WinsR {
                mapping_flags: src.read_u32()?,
                lookup_timeout: src.read_u32()?,
                cache_timeout: src.read_u32()?,
                result_domain: read_text(src)?,
            }),
            t::ZERO => Self::Tombstone(src.read_u64()?),
            _ => Self::Raw(rest(src)?),
        })
    }

    /// Whether a record of that type may have this data: raw data goes with any type.
    pub fn fits(&self, record_type: u16) -> bool {
        match self {
            Self::A(_) => record_type == t::A,
            Self::Aaaa(_) => record_type == t::AAAA,
            Self::Name(_) => matches!(
                record_type,
                t::NS | t::MD | t::MF | t::CNAME | t::MB | t::MG | t::MR | t::PTR | t::DNAME
            ),
            Self::Soa(_) => record_type == t::SOA,
            Self::Preference { .. } => matches!(record_type, t::MX | t::AFSDB | t::RT),
            Self::Mailboxes { .. } => matches!(record_type, t::MINFO | t::RP),
            Self::Strings(_) => matches!(record_type, t::TXT | t::HINFO | t::ISDN | t::X25 | t::LOC),
            Self::Wks(_) => record_type == t::WKS,
            Self::Srv(_) => record_type == t::SRV,
            Self::Naptr(_) => record_type == t::NAPTR,
            Self::Key(_) => matches!(record_type, t::KEY | t::DNSKEY),
            Self::Signature(_) => matches!(record_type, t::SIG | t::RRSIG),
            Self::Ds(_) => record_type == t::DS,
            Self::Nsec { .. } => record_type == t::NSEC,
            Self::Nsec3(_) => record_type == t::NSEC3,
            Self::Nsec3Param(_) => record_type == t::NSEC3PARAM,
            Self::Dhcid(_) => record_type == t::DHCID,
            Self::Tlsa(_) => record_type == t::TLSA,
            Self::Atma { .. } => record_type == t::ATMA,
            Self::Nxt { .. } => record_type == t::NXT,
            Self::Wins(_) => record_type == t::WINS,
            Self::WinsR(_) => record_type == t::WINSR,
            Self::Tombstone(_) => record_type == t::ZERO,
            Self::Raw(_) => true,
        }
    }

    /// The bytes of the data, without the alignment after them.
    pub fn encode(&self) -> EncodeResult<Vec<u8>> {
        let mut dst = WriteBuf::new();
        match self {
            Self::A(address) => dst.write_slice(&address.octets()),
            Self::Aaaa(address) => dst.write_slice(&address.octets()),
            Self::Name(name) => write_text(&mut dst, name)?,
            Self::Soa(soa) => {
                dst.write_u32(soa.serial);
                dst.write_u32(soa.refresh);
                dst.write_u32(soa.retry);
                dst.write_u32(soa.expire);
                dst.write_u32(soa.minimum_ttl);
                write_text(&mut dst, &soa.primary_server)?;
                write_text(&mut dst, &soa.administrator)?;
            }
            Self::Preference { preference, name } => {
                dst.write_u16(*preference);
                write_text(&mut dst, name)?;
            }
            Self::Mailboxes { mailbox, second } => {
                write_text(&mut dst, mailbox)?;
                write_text(&mut dst, second)?;
            }
            Self::Strings(strings) => strings.iter().try_for_each(|s| write_text(&mut dst, s))?,
            Self::Wks(wks) => {
                dst.write_slice(&wks.address.octets());
                dst.write_u8(wks.protocol);
                write_text(&mut dst, &wks.services)?;
            }
            Self::Srv(srv) => {
                dst.write_u16(srv.priority);
                dst.write_u16(srv.weight);
                dst.write_u16(srv.port);
                write_text(&mut dst, &srv.target)?;
            }
            Self::Naptr(naptr) => {
                dst.write_u16(naptr.order);
                dst.write_u16(naptr.preference);
                write_text(&mut dst, &naptr.flags)?;
                write_text(&mut dst, &naptr.service)?;
                write_text(&mut dst, &naptr.substitution)?;
                write_text(&mut dst, &naptr.replacement)?;
            }
            Self::Key(key) => {
                dst.write_u16(key.flags);
                dst.write_u8(key.protocol);
                dst.write_u8(key.algorithm);
                dst.write_slice(&key.key);
            }
            Self::Signature(signature) => {
                dst.write_u16(signature.type_covered);
                dst.write_u8(signature.algorithm);
                dst.write_u8(signature.label_count);
                dst.write_u32(signature.original_ttl);
                dst.write_u32(signature.expiration);
                dst.write_u32(signature.inception);
                dst.write_u16(signature.key_tag);
                write_text(&mut dst, &signature.signer)?;
                dst.write_slice(&signature.signature);
            }
            Self::Ds(ds) => {
                dst.write_u16(ds.key_tag);
                dst.write_u8(ds.algorithm);
                dst.write_u8(ds.digest_type);
                dst.write_slice(&ds.digest);
            }
            Self::Nsec { next, type_bitmap } => {
                write_text(&mut dst, next)?;
                dst.write_slice(type_bitmap);
            }
            Self::Nsec3(nsec3) => {
                dst.write_u8(nsec3.algorithm);
                dst.write_u8(nsec3.flags);
                dst.write_u16(nsec3.iterations);
                dst.write_u8(len_u8("NSEC3", "salt", nsec3.salt.len())?);
                dst.write_u8(len_u8("NSEC3", "next hashed owner", nsec3.next_hashed_owner.len())?);
                dst.write_slice(&nsec3.salt);
                dst.write_slice(&nsec3.next_hashed_owner);
                dst.write_slice(&nsec3.type_bitmap);
            }
            Self::Nsec3Param(param) => {
                dst.write_u8(param.algorithm);
                dst.write_u8(param.flags);
                dst.write_u16(param.iterations);
                dst.write_u8(len_u8("NSEC3PARAM", "salt", param.salt.len())?);
                dst.write_slice(&param.salt);
            }
            Self::Tlsa(tlsa) => {
                dst.write_u8(tlsa.usage);
                dst.write_u8(tlsa.selector);
                dst.write_u8(tlsa.matching_type);
                dst.write_slice(&tlsa.data);
            }
            Self::Atma { format, address } => {
                dst.write_u8(*format);
                dst.write_slice(address);
            }
            Self::Nxt { type_words, next } => {
                dst.write_u16(len_u16("NXT", "wNumRecordTypes", type_words.len())?);
                type_words.iter().for_each(|word| dst.write_u16(*word));
                write_text(&mut dst, next)?;
            }
            Self::Wins(wins) => {
                dst.write_u32(wins.mapping_flags);
                dst.write_u32(wins.lookup_timeout);
                dst.write_u32(wins.cache_timeout);
                dst.write_u32(ironmsrpc_core::len_u32("WINS", "cWinsServerCount", wins.servers.len())?);
                wins.servers.iter().for_each(|server| dst.write_slice(&server.octets()));
            }
            Self::WinsR(wins) => {
                dst.write_u32(wins.mapping_flags);
                dst.write_u32(wins.lookup_timeout);
                dst.write_u32(wins.cache_timeout);
                write_text(&mut dst, &wins.result_domain)?;
            }
            Self::Tombstone(time) => dst.write_u64(*time),
            Self::Dhcid(data) | Self::Raw(data) => dst.write_slice(data),
        }
        Ok(dst.into_inner())
    }
}

/// Seconds between 1601 and 1970.
const UNIX_EPOCH: i64 = 11_644_473_600;

/// A resource record (`DNS_RPC_RECORD`), without the name of its node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    /// See [`record_type`].
    pub record_type: u16,
    /// See [`record_flags`]. The low byte is the rank.
    pub flags: u32,
    /// Kept as read; a new record has 0.
    pub serial: u32,
    /// In seconds.
    pub ttl: u32,
    /// The hours from 1601 to the last refresh, 0 for a static record: one that does not age.
    pub time_stamp: u32,
    /// Kept as read; a new record has 0.
    pub reserved: u32,
    pub data: RecordData,
}

impl DnsRecord {
    /// The bytes of the header.
    const HEADER: usize = 24;

    /// A static record of a zone.
    pub fn new(record_type: u16, ttl: u32, data: RecordData) -> Self {
        Self {
            record_type,
            flags: record_flags::RANK_ZONE,
            serial: 0,
            ttl,
            time_stamp: 0,
            reserved: 0,
            data,
        }
    }

    pub fn a(ttl: u32, address: Ipv4Addr) -> Self {
        Self::new(record_type::A, ttl, RecordData::A(address))
    }

    pub fn aaaa(ttl: u32, address: Ipv6Addr) -> Self {
        Self::new(record_type::AAAA, ttl, RecordData::Aaaa(address))
    }

    pub fn cname(ttl: u32, target: impl Into<DnsText>) -> Self {
        Self::new(record_type::CNAME, ttl, RecordData::Name(target.into()))
    }

    pub fn ns(ttl: u32, server: impl Into<DnsText>) -> Self {
        Self::new(record_type::NS, ttl, RecordData::Name(server.into()))
    }

    pub fn ptr(ttl: u32, target: impl Into<DnsText>) -> Self {
        Self::new(record_type::PTR, ttl, RecordData::Name(target.into()))
    }

    pub fn mx(ttl: u32, preference: u16, exchange: impl Into<DnsText>) -> Self {
        let name = exchange.into();
        Self::new(record_type::MX, ttl, RecordData::Preference { preference, name })
    }

    pub fn srv(ttl: u32, srv: Srv) -> Self {
        Self::new(record_type::SRV, ttl, RecordData::Srv(srv))
    }

    /// A TXT record. Each string has up to 255 bytes.
    pub fn txt(ttl: u32, strings: impl IntoIterator<Item = impl Into<DnsText>>) -> Self {
        let strings = strings.into_iter().map(Into::into).collect();
        Self::new(record_type::TXT, ttl, RecordData::Strings(strings))
    }

    /// Whether the record does not age.
    pub fn is_static(&self) -> bool {
        self.time_stamp == 0
    }

    /// The time stamp in seconds since 1970, `None` for a static record.
    pub fn time_stamp_unix(&self) -> Option<i64> {
        (!self.is_static()).then(|| i64::from(self.time_stamp) * 3600 - UNIX_EPOCH)
    }

    /// The data as bytes, once it is known to go with the type.
    pub(crate) fn encode_data(&self) -> EncodeResult<Vec<u8>> {
        if !self.data.fits(self.record_type) {
            return Err(EncodeError::invalid_field(
                "DnsRecord",
                "data",
                format!("not the data of a record of type {}", self.record_type),
            ));
        }
        self.data.encode()
    }

    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let data = self.encode_data()?;
        dst.write_u16(len_u16("DNS_RPC_RECORD", "wDataLength", data.len())?);
        dst.write_u16(self.record_type);
        dst.write_u32(self.flags);
        dst.write_u32(self.serial);
        dst.write_u32(self.ttl);
        dst.write_u32(self.time_stamp);
        dst.write_u32(self.reserved);
        dst.write_slice(&data);
        dst.align(4);
        Ok(())
    }

    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let data_length = src.read_u16()?;
        let record_type = src.read_u16()?;
        let flags = src.read_u32()?;
        let serial = src.read_u32()?;
        let ttl = src.read_u32()?;
        let time_stamp = src.read_u32()?;
        let reserved = src.read_u32()?;
        let data = src.read_slice(data_length.into())?;
        skip_padding(src)?;
        Ok(Self {
            record_type,
            flags,
            serial,
            ttl,
            time_stamp,
            reserved,
            data: RecordData::decode(record_type, flags, data),
        })
    }
}

/// Moves to the next multiple of 4, or to the end: a server may leave out the padding of the last record.
fn skip_padding(src: &mut ReadCursor<'_>) -> DecodeResult<()> {
    let padding = src.pos().next_multiple_of(4) - src.pos();
    src.advance(padding.min(src.len()))
}

/// A node with its records, as `R_DnssrvEnumRecords2` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DnsNode {
    /// The label of a child, or an empty name for the node that was asked for.
    pub name: DnsText,
    /// See [`record_flags`].
    pub flags: u32,
    /// How many children the node has.
    pub child_count: u32,
    pub records: Vec<DnsRecord>,
}

impl DnsNode {
    /// The bytes of the header, without the name.
    const HEADER: usize = 12;

    /// Reads the buffer of an enumeration.
    pub fn decode_all(buffer: &[u8]) -> DecodeResult<Vec<Self>> {
        let mut src = ReadCursor::new(buffer);
        let mut nodes = Vec::new();
        while !src.is_empty() {
            nodes.push(Self::decode(&mut src)?);
        }
        Ok(nodes)
    }

    /// Writes the buffer of an enumeration.
    pub fn encode_all(nodes: &[Self]) -> EncodeResult<Vec<u8>> {
        let mut dst = WriteBuf::new();
        nodes.iter().try_for_each(|node| node.encode(&mut dst))?;
        Ok(dst.into_inner())
    }

    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        const NAME: &str = "DNS_RPC_NODE";

        let length = usize::from(src.read_u16()?);
        let record_count = src.read_u16()?;
        let flags = src.read_u32()?;
        let child_count = src.read_u32()?;
        // The length counts the header, the name and its padding.
        let name_length = length
            .checked_sub(Self::HEADER)
            .filter(|len| *len > 0 && length.is_multiple_of(4))
            .ok_or_else(|| DecodeError::invalid_field(NAME, "wLength", format!("{length}")))?;
        let name = read_text(&mut src.split(name_length)?)?;
        if src.len() / DnsRecord::HEADER < usize::from(record_count) {
            return Err(DecodeError::invalid_field(
                NAME,
                "wRecordCount",
                format!("{record_count} records in {} bytes", src.len()),
            ));
        }
        let records = (0..record_count)
            .map(|_| DnsRecord::decode(src))
            .collect::<DecodeResult<_>>()?;
        Ok(Self {
            name,
            flags,
            child_count,
            records,
        })
    }

    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let length = (Self::HEADER + 1 + self.name.len()).next_multiple_of(4);
        dst.write_u16(len_u16("DNS_RPC_NODE", "wLength", length)?);
        dst.write_u16(len_u16("DNS_RPC_NODE", "wRecordCount", self.records.len())?);
        dst.write_u32(self.flags);
        dst.write_u32(self.child_count);
        write_text(dst, &self.name)?;
        dst.align(4);
        self.records.iter().try_for_each(|record| record.encode(dst))
    }
}
