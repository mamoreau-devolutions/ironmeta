//! What a proxy sees of an association, and what it decides.

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_pdu::{AuthLevel, AuthType, SyntaxId, status};

/// How much of a request's stub data a relay can see, from the association's authentication level
/// ([MS-RPCE] 3.3.1.5.2).
///
/// Whatever the level, the PDU headers are in the clear: the interface of each presentation context (from the
/// bind or alter_context), and in each request its context, `opnum`, call ID and object UUID. Header signing
/// (`PFC_SUPPORT_HEADER_SIGN`) makes the headers tamper-evident, not secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StubVisibility {
    /// No packet protection (`NONE`, `CONNECT`, `CALL`, `PKT`): the stub can be read and rewritten.
    Clear,
    /// Packet integrity: the stub can be read, but a change breaks its signature, so it cannot be rewritten.
    Signed,
    /// Packet privacy: the stub is encrypted. Only the headers can be filtered; terminate the association and
    /// originate another (re-origination, credential injection) to see the stub.
    Sealed,
}

impl StubVisibility {
    pub fn of(level: AuthLevel) -> Self {
        if level >= AuthLevel::PKT_PRIVACY {
            Self::Sealed
        } else if level >= AuthLevel::PKT_INTEGRITY {
            Self::Signed
        } else {
            Self::Clear
        }
    }
}

/// A bind or alter_context from the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindInfo {
    pub call_id: u32,
    /// `true` for an alter_context.
    pub alter_context: bool,
    /// The interfaces of the presentation contexts offered, each once.
    pub interfaces: Vec<SyntaxId>,
    /// The security package and level the client authenticates with, if it does.
    pub auth: Option<(AuthType, AuthLevel)>,
}

/// The client a terminating proxy authenticated: what it verified, for [`Filter::on_client`] and the upstream
/// connector of [`reoriginate_to`](crate::reoriginate_to).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    /// The name the security package gave: `DOMAIN\user` for NTLM, the principal (`user@REALM`) for Kerberos.
    pub name: String,
    /// The `auth_type` of the bind (`WINNT`, `GSS_KERBEROS`, `GSS_NEGOTIATE`).
    pub auth_type: AuthType,
    /// The authentication level of the client's association.
    pub auth_level: AuthLevel,
}

/// A request from the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestInfo {
    pub call_id: u32,
    pub context_id: u16,
    /// The interface of the presentation context; `None` for a context the relay did not see bound.
    pub interface: Option<SyntaxId>,
    /// The transfer syntax of the stub, once the server accepted the context.
    pub syntax: Option<NdrSyntax>,
    pub opnum: u16,
    pub object: Option<Uuid>,
    pub auth_level: AuthLevel,
    pub visibility: StubVisibility,
}

/// What to do with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Forward it unchanged.
    Allow,
    /// Do not forward it: the client gets a fault with this status (such as `ERROR_ACCESS_DENIED`).
    Deny(u32),
    /// Forward it with this stub instead. Only possible when the stub is [`StubVisibility::Clear`] (or when the
    /// proxy terminates the association); otherwise the request is denied.
    Rewrite(Vec<u8>),
}

impl Verdict {
    /// [`Verdict::Deny`] with `ERROR_ACCESS_DENIED`.
    pub const fn deny() -> Self {
        Self::Deny(status::ERROR_ACCESS_DENIED)
    }
}

/// The decisions of a proxy. Every method has a default that lets everything through.
pub trait Filter: Send {
    /// A bind or alter_context: allowed, or denied (a bind_nak, or a fault for an alter_context).
    fn on_bind(&mut self, bind: &BindInfo) -> bool {
        let _ = bind;
        true
    }

    /// The client a terminating proxy ([`reoriginate_to`](crate::reoriginate_to) and the other `reoriginate`
    /// functions) authenticated, once, before its first call is forwarded (`None` for a client that did not
    /// authenticate). `false` denies every call of the connection (`ERROR_ACCESS_DENIED`) and the proxy never
    /// connects to the server. A relay that forwards the PDUs as they are never asks.
    fn on_client(&mut self, client: Option<&ClientIdentity>) -> bool {
        let _ = client;
        true
    }

    /// Whether to wait for the whole stub of this request before deciding: its fragments are then held until
    /// the last one. Only asked when the stub is not [`StubVisibility::Sealed`].
    fn wants_stub(&mut self, request: &RequestInfo) -> bool {
        let _ = request;
        false
    }

    /// A request: `stub` is its whole stub data when [`Filter::wants_stub`] said so, `None` otherwise. A
    /// verification trailer after the stub data is not part of it; the alignment padding before the trailer (0 to 3
    /// bytes) is.
    fn on_request(&mut self, request: &RequestInfo, stub: Option<&[u8]>) -> Verdict {
        let _ = (request, stub);
        Verdict::Allow
    }

    /// The end of a call forwarded to the server: its response (`Ok`, with the stub when not sealed and the
    /// relay reassembles responses) or fault (`Err(status)`).
    fn on_response(&mut self, request: &RequestInfo, result: Result<Option<&[u8]>, u32>) {
        let _ = (request, result);
    }
}

/// A filter that lets everything through.
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowAll;

impl Filter for AllowAll {}
