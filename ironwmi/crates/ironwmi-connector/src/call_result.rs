//! Semisynchronous object calls: the `IWbemCallResult` returned by a call made with
//! `WBEM_FLAG_RETURN_IMMEDIATELY` ([MS-WMI] 3.1.4.5).

use ironmsrpc_dcom::{ObjRef, OrpcThis};
use ironwmi_pdu::{
    InterfaceResponse, NamespaceResponse, OPNUM_GET_CALL_STATUS, OPNUM_GET_RESULT_OBJECT, OPNUM_GET_RESULT_SERVICES,
    OPNUM_GET_RESULT_STRING, ObjectResponse, StatusResponse, WbemStatus, call_result_request, decode_call_status,
    decode_result_object, decode_result_string,
};
use ironwmi_wmio::EncodingUnit;

use crate::error::{Error, Result, check};

/// The state of a semisynchronous operation.
#[derive(Debug, Clone, PartialEq)]
pub enum Poll<T> {
    /// Not finished within the timeout (`WBEM_S_TIMEDOUT`): ask again.
    Pending,
    Ready(T),
}

/// The calls on an `IWbemCallResult`. Each takes a timeout; a failure of the operation itself comes back as
/// the error the synchronous call would have returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallResult;

impl CallResult {
    /// `GetResultObject`: the object of `GetObject`, or the output parameters of `ExecMethod`.
    pub const OBJECT_OPNUM: u16 = OPNUM_GET_RESULT_OBJECT;
    /// `GetResultString`: the path of the instance written by `PutInstance`.
    pub const STRING_OPNUM: u16 = OPNUM_GET_RESULT_STRING;
    /// `GetResultServices`: the `IWbemServices` of a semisynchronous `OpenNamespace`.
    pub const SERVICES_OPNUM: u16 = OPNUM_GET_RESULT_SERVICES;
    /// `GetCallStatus`: the status of the operation.
    pub const STATUS_OPNUM: u16 = OPNUM_GET_CALL_STATUS;

    /// The stub of any of the calls, waiting at most `timeout` milliseconds.
    pub fn request(orpc_this: &OrpcThis, timeout: i32) -> Result<Vec<u8>> {
        Ok(call_result_request(orpc_this, timeout)?)
    }

    pub fn object_response(stub: &[u8]) -> Result<Poll<Option<EncodingUnit>>> {
        let (object, status) = decode_result_object(stub)?;
        Self::poll("IWbemCallResult::GetResultObject", status, object)
    }

    pub fn string_response(stub: &[u8]) -> Result<Poll<String>> {
        let (string, status) = decode_result_string(stub)?;
        Self::poll("IWbemCallResult::GetResultString", status, string)
    }

    /// The `IWbemServices` reference of the namespace; the caller owns its references.
    pub fn services_response(stub: &[u8]) -> Result<Poll<ObjRef>> {
        let response = InterfaceResponse::decode(stub)?;
        match Self::poll(
            "IWbemCallResult::GetResultServices",
            response.status,
            response.interface,
        )? {
            Poll::Ready(services) => services
                .map(Poll::Ready)
                .ok_or_else(|| Error::Protocol("GetResultServices succeeded without IWbemServices".into())),
            Poll::Pending => Ok(Poll::Pending),
        }
    }

    /// The status of the operation: a failed operation is an `Err` of the operation.
    pub fn status_response(stub: &[u8]) -> Result<Poll<WbemStatus>> {
        let (operation, status) = decode_call_status(stub)?;
        match Self::poll("IWbemCallResult::GetCallStatus", status, operation)? {
            Poll::Ready(operation) => {
                check("semisynchronous operation", operation)?;
                Ok(Poll::Ready(operation))
            }
            Poll::Pending => Ok(Poll::Pending),
        }
    }

    fn poll<T>(operation: &'static str, status: WbemStatus, value: T) -> Result<Poll<T>> {
        check(operation, status)?;
        Ok(if status == WbemStatus::WBEM_S_TIMEDOUT {
            Poll::Pending
        } else {
            Poll::Ready(value)
        })
    }
}

/// The `IWbemCallResult` of a semisynchronous `GetObject` or `ExecMethod` response.
pub(crate) fn object_call_result(operation: &'static str, stub: &[u8]) -> Result<ObjRef> {
    let response = ObjectResponse::decode(stub)?;
    check(operation, response.status)?;
    response
        .call_result
        .ok_or_else(|| Error::Protocol(format!("{operation} returned no IWbemCallResult")))
}

/// The `IWbemCallResult` of a semisynchronous `OpenNamespace` response.
pub(crate) fn namespace_call_result(stub: &[u8]) -> Result<ObjRef> {
    let response = NamespaceResponse::decode(stub)?;
    check("IWbemServices::OpenNamespace", response.status)?;
    response
        .call_result
        .ok_or_else(|| Error::Protocol("IWbemServices::OpenNamespace returned no IWbemCallResult".into()))
}

/// The `IWbemCallResult` of a semisynchronous `PutInstance` or `DeleteInstance` response.
pub(crate) fn status_call_result(operation: &'static str, stub: &[u8]) -> Result<ObjRef> {
    let response = StatusResponse::decode(stub)?;
    check(operation, response.status)?;
    response
        .call_result
        .ok_or_else(|| Error::Protocol(format!("{operation} returned no IWbemCallResult")))
}
