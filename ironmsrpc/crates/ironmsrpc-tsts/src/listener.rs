//! The `RCMListener` methods ([MS-TSTS] 3.5.4.2): the listeners of a server, such as `RDP-Tcp`.

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{ContextHandle, WideString};
use ironmsrpc_pdu::SyntaxId;

use crate::message::request;
use crate::session::{HandleResponse, NumberResponse, StatusResponse};

/// `RCMListener` v1.0, on the pipe of [`RCM_PIPE`](crate::RCM_PIPE).
pub const RCM_LISTENER: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x497D_95A6,
        0x2D27,
        0x4BF5,
        [0x9B, 0xBD, 0xA6, 0x04, 0x69, 0x57, 0x13, 0x3C],
    ),
    1,
    0,
);

request! {
    RCM_LISTENER, 0, "RpcOpenListener" => HandleResponse;
    OpenListenerRequest {
        /// `RDP-Tcp`, usually.
        pub name: WideString,
    }
}

request! {
    RCM_LISTENER, 1, "RpcCloseListener" => HandleResponse;
    CloseListenerRequest {
        pub listener: ContextHandle,
    }
}

request! {
    RCM_LISTENER, 2, "RpcStopListener" => StatusResponse;
    StopListenerRequest {
        pub listener: ContextHandle,
    }
}

request! {
    RCM_LISTENER, 3, "RpcStartListener" => StatusResponse;
    StartListenerRequest {
        pub listener: ContextHandle,
    }
}

request! {
    RCM_LISTENER, 4, "RpcIsListening" => NumberResponse;
    /// The value of the response is not 0 when it is listening.
    IsListeningRequest {
        pub listener: ContextHandle,
    }
}
