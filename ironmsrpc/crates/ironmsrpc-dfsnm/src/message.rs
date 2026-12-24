//! The requests and responses of the methods, which both sides can write and read ([MS-DFSNM] 3.1.4).
//!
//! The parameters are separate values on the wire: each one is complete, with the referents of its pointers, before
//! the next one starts.

use ironmsrpc_core::{DecodeResult, EncodeResult};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrEnum, NdrSyntax, WideString};

use crate::structures::{EnumInfo, Info, SupportedVersions, error};

/// A method: its request, with the number to call it by and its response.
pub trait Method: Sized {
    const OPNUM: u16;
    /// The name in the specification.
    const NAME: &'static str;
    type Response: Reply;

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>>;

    fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self>;
}

/// What a method answers.
pub trait Reply: Sized {
    /// A Win32 error, see [`error`].
    fn status(&self) -> u32;

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>>;

    fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self>;
}

macro_rules! methods {
    ($(
        $(#[$meta:meta])*
        $name:ident = $opnum:literal $wire:literal
        { $($(#[$fmeta:meta])* $field:ident: $ty:ty),* $(,)? } -> $response:ty;
    )*) => {$(
        #[doc = concat!("`", $wire, "`.")]
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name {
            $($(#[$fmeta])* pub $field: $ty,)*
        }

        impl Method for $name {
            const OPNUM: u16 = $opnum;
            const NAME: &'static str = $wire;
            type Response = $response;

            fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
                let mut e = NdrEncoder::new(syntax);
                $(e.write_value(&self.$field)?;)*
                Ok(e.into_inner())
            }

            fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
                let mut d = NdrDecoder::new(syntax, stub);
                Ok(Self { $($field: d.read_value()?,)* })
            }
        }
    )*};
}

macro_rules! replies {
    ($(
        $(#[$meta:meta])*
        $name:ident { $($(#[$fmeta:meta])* $field:ident: $ty:ty),* $(,)? }
    )*) => {$(
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name {
            $($(#[$fmeta])* pub $field: $ty,)*
            /// A Win32 error, see [`error`].
            pub status: u32,
        }

        impl Reply for $name {
            fn status(&self) -> u32 {
                self.status
            }

            fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
                let mut e = NdrEncoder::new(syntax);
                $(e.write_value(&self.$field)?;)*
                e.write_value(&self.status)?;
                Ok(e.into_inner())
            }

            fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
                let mut d = NdrDecoder::new(syntax, stub);
                Ok(Self {
                    $($field: d.read_value()?,)*
                    status: d.read_value()?,
                })
            }
        }
    )*};
}

/// `NetrDfsManagerGetVersion`, which has no parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManagerGetVersion;

impl Method for ManagerGetVersion {
    const OPNUM: u16 = 0;
    const NAME: &'static str = "NetrDfsManagerGetVersion";
    type Response = VersionResponse;

    fn encode(&self, _syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        Ok(Vec::new())
    }

    fn decode(_syntax: NdrSyntax, _stub: &[u8]) -> DecodeResult<Self> {
        Ok(Self)
    }
}

/// The response of [`ManagerGetVersion`], which has no status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionResponse {
    pub version: u32,
}

impl Reply for VersionResponse {
    fn status(&self) -> u32 {
        error::SUCCESS
    }

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        ironmsrpc_ndr::encode(syntax, &self.version)
    }

    fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let version = NdrDecoder::new(syntax, stub).read_value()?;
        Ok(Self { version })
    }
}

replies! {
    /// The response of [`GetInfo`].
    InfoResponse {
        info: Info,
    }
    /// The response of [`EnumEx`].
    EnumResponse {
        info: Option<EnumInfo>,
        resume_handle: Option<u32>,
    }
    /// The response of [`GetSupportedNamespaceVersion`].
    SupportedVersionsResponse {
        versions: SupportedVersions,
    }
}

methods! {
    GetInfo = 4 "NetrDfsGetInfo" {
        entry_path: WideString,
        /// The server ignores it.
        server_name: Option<WideString>,
        /// The server ignores it.
        share_name: Option<WideString>,
        /// The number of one of the arms of [`Info`].
        level: u32,
    } -> InfoResponse;
    EnumEx = 21 "NetrDfsEnumEx" {
        /// A domain, a server or a namespace, as the level wants it.
        entry_path: WideString,
        level: u32,
        /// The server divides it by the size of the structure of the level to get the number of entries.
        preferred_length: u32,
        /// The level again, with an empty container.
        info: Option<EnumInfo>,
        /// 0 at first, then what the server gave.
        resume_handle: Option<u32>,
    } -> EnumResponse;
    GetSupportedNamespaceVersion = 25 "NetrDfsGetSupportedNamespaceVersion" {
        /// `DFS_NAMESPACE_VERSION_ORIGIN`: 0 for what both have, which Windows Server refuses, 1 for
        /// the server, 2 for the domain.
        origin: NdrEnum,
        /// The server ignores it.
        name: Option<WideString>,
    } -> SupportedVersionsResponse;
}
