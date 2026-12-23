//! A client whose calls carry a WMI context of their own for a while.

use std::ops::{Deref, DerefMut};

use ironwmi_pdu::WbemContext;

use crate::WmiClient;

/// An empty context, to fill with [`WbemContext::with`]: `new_context().with("LocalPort", vec!["1433"].into())`.
pub fn new_context() -> WbemContext {
    WbemContext::new(ironmsrpc_tokio::dcom::new_cid())
}

/// A client with another WMI context until it is dropped: what `with_context` gives.
#[derive(Debug)]
pub struct WithContext<'a, C: Contextual> {
    client: &'a mut C,
    previous: Option<C::Context>,
}

/// A client whose calls carry a WMI context.
pub trait Contextual: private::Sealed {
    #[doc(hidden)]
    type Context;
    #[doc(hidden)]
    fn swap_context(&mut self, context: Self::Context) -> Self::Context;
}

mod private {
    pub trait Sealed {}
    impl Sealed for crate::WmiClient {}
    #[cfg(feature = "winrm")]
    impl Sealed for crate::WinRmClient {}
    #[cfg(feature = "winrm")]
    impl Sealed for crate::WmiQueryClient {}
}

impl<'a, C: Contextual> WithContext<'a, C> {
    pub(crate) fn new(client: &'a mut C, context: C::Context) -> Self {
        let previous = Some(client.swap_context(context));
        Self { client, previous }
    }
}

impl<C: Contextual> Deref for WithContext<'_, C> {
    type Target = C;

    fn deref(&self) -> &C {
        self.client
    }
}

impl<C: Contextual> DerefMut for WithContext<'_, C> {
    fn deref_mut(&mut self) -> &mut C {
        self.client
    }
}

impl<C: Contextual> Drop for WithContext<'_, C> {
    fn drop(&mut self) {
        if let Some(previous) = self.previous.take() {
            self.client.swap_context(previous);
        }
    }
}

impl Contextual for WmiClient {
    type Context = Option<WbemContext>;

    fn swap_context(&mut self, context: Self::Context) -> Self::Context {
        let previous = self.context().cloned();
        self.set_context(context);
        previous
    }
}

#[cfg(feature = "winrm")]
impl Contextual for crate::WinRmClient {
    type Context = Vec<ironwmi_wsman::WsOption>;

    fn swap_context(&mut self, context: Self::Context) -> Self::Context {
        self.replace_options(context)
    }
}
