//! Common types of the RPC interfaces.

use ironmsrpc_core::Uuid;

crate::ndr_struct! {
    /// A context handle (`policy_handle`, [MS-RPCE] 2.2.1.1.4 and \[C706\] appendix N): 20 opaque bytes that
    /// name server state across calls.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct ContextHandle {
        pub attributes: u32,
        pub uuid: Uuid,
    }
}

impl ContextHandle {
    /// Whether this is the null handle that a closing call returns.
    pub const fn is_null(&self) -> bool {
        self.attributes == 0 && self.uuid.is_nil()
    }
}
