//! DCOM from the browser: activation and ORPC calls over one JMUX WebSocket.

use std::sync::Arc;

use ironmsrpc_async::dcom::{self, DcomClient, JmuxConnect};
use ironmsrpc_async::dcom_pdu::OrpcResponse;
use ironmsrpc_core::Uuid;
use wasm_bindgen::prelude::*;

use crate::network::FetchNetworkClient;
use crate::session::{ConnectOptions, JmuxConnection, js_error};

fn parse_uuid(text: &str) -> Result<Uuid, JsValue> {
    text.trim().parse().map_err(|_| js_error(format!("bad UUID {text:?}")))
}

/// A DCOM client of one server, its connections channels of a JMUX connection to `tcp://<host>:<port>` (the
/// token's `dst_hst` must allow the object resolver's port 135 and the exporters' dynamic ports).
#[wasm_bindgen]
pub struct DcomSession {
    client: DcomClient<JmuxConnect>,
}

#[wasm_bindgen]
impl DcomSession {
    /// The credentials of `options` (its interfaces are ignored) authenticate every connection.
    pub fn connect(jmux: &JmuxConnection, host: String, options: ConnectOptions) -> Result<DcomSession, JsValue> {
        // Fail now on bad options rather than at the first connection.
        options
            .binder_for(vec![ironmsrpc_async::dcom_pdu::IREM_UNKNOWN2], false)
            .map_err(js_error)?;
        let make_binder: dcom::MakeBinder = Box::new(move |interfaces| options.binder_for(interfaces, false));
        let connect = JmuxConnect {
            jmux: jmux.mux.clone(),
            host,
        };
        Ok(Self {
            client: DcomClient::new(connect, make_binder, Some(Arc::new(FetchNetworkClient))),
        })
    }

    /// Activates the class `clsid` and returns its interface `iid` (UUIDs in text form).
    pub async fn activate(&self, clsid: String, iid: String) -> Result<ComObject, JsValue> {
        let object = self
            .client
            .activate(parse_uuid(&clsid)?, parse_uuid(&iid)?)
            .await
            .map_err(js_error)?;
        Ok(ComObject { object: Some(object) })
    }

    /// Keeps the live objects from being collected: call it at least every 6 minutes (every 2 is the rule).
    /// Returns `false` when there was nothing to ping.
    pub async fn ping(&self) -> Result<bool, JsValue> {
        self.client.ping().await.map_err(js_error)
    }

    /// The number of objects being pinged.
    #[wasm_bindgen(js_name = liveObjects)]
    pub fn live_objects(&self) -> usize {
        self.client.live_oids()
    }
}

/// An interface pointer on a remote object.
#[wasm_bindgen]
pub struct ComObject {
    object: Option<dcom::ComObject<JmuxConnect>>,
}

impl ComObject {
    fn object(&self) -> Result<&dcom::ComObject<JmuxConnect>, JsValue> {
        self.object.as_ref().ok_or_else(|| js_error("the object was released"))
    }
}

#[wasm_bindgen]
impl ComObject {
    /// The interface's IID.
    pub fn iid(&self) -> Result<String, JsValue> {
        Ok(self.object()?.iid().to_string())
    }

    /// The interface pointer's IPID.
    pub fn ipid(&self) -> Result<String, JsValue> {
        Ok(self.object()?.ipid().to_string())
    }

    /// The object's OID, in decimal.
    pub fn oid(&self) -> Result<String, JsValue> {
        Ok(self.object()?.oid().to_string())
    }

    /// Calls `opnum` with a whole request stub (`ORPCTHIS` included); returns the whole response stub.
    pub async fn call(&self, opnum: u16, stub: Vec<u8>) -> Result<Vec<u8>, JsValue> {
        self.object()?.call(opnum, &stub).await.map_err(js_error)
    }

    /// Calls `opnum` with `params`, NDR20 as if they started 8-byte aligned, after a fresh `ORPCTHIS` (32
    /// bytes); returns the results after the `ORPCTHAT`, whose length is a multiple of 8 when it has no
    /// extensions.
    #[wasm_bindgen(js_name = callOrpc)]
    pub async fn call_orpc(&self, opnum: u16, params: Vec<u8>) -> Result<Vec<u8>, JsValue> {
        let mut stub = ironmsrpc_async::dcom_pdu::orpc_request(&dcom::orpc_this().map_err(js_error)?, |_| Ok(()))
            .map_err(js_error)?;
        stub.extend_from_slice(&params);
        let response = self.object()?.call(opnum, &stub).await.map_err(js_error)?;
        let response = OrpcResponse::decode(&response).map_err(js_error)?;
        Ok(response.decoder.remaining().to_vec())
    }

    /// Another interface of the object (`RemQueryInterface`).
    #[wasm_bindgen(js_name = queryInterface)]
    pub async fn query_interface(&self, iid: String) -> Result<ComObject, JsValue> {
        let object = self
            .object()?
            .query_interface(parse_uuid(&iid)?)
            .await
            .map_err(js_error)?;
        Ok(ComObject { object: Some(object) })
    }

    /// Releases the interface pointer (`RemRelease`).
    pub async fn release(&mut self) -> Result<(), JsValue> {
        match self.object.take() {
            Some(object) => object.release().await.map_err(js_error),
            None => Ok(()),
        }
    }
}
