//! The StartTLS extended operation ([RFC 4511] 4.14, [RFC 4513] 3).
//!
//! [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511
//! [RFC 4513]: https://www.rfc-editor.org/rfc/rfc4513

use ironldap_pdu::extended::START_TLS_OID;
use ironldap_pdu::{ExtendedRequest, ExtendedResponse, ResultCode};

use crate::{ConnectorError, ConnectorResult};

/// The StartTLS request. Send it with no other operation outstanding; once [`check_start_tls_response`] accepts
/// the response, start the TLS handshake on the connection.
pub fn start_tls_request() -> ExtendedRequest {
    ExtendedRequest::start_tls()
}

/// Checks the response to a StartTLS request: `Ok` when the client must now start the TLS handshake.
pub fn check_start_tls_response(response: &ExtendedResponse) -> ConnectorResult<()> {
    if let Some(name) = &response.response_name
        && name != START_TLS_OID
    {
        return Err(ConnectorError::protocol(format!("StartTLS response named `{name}`")));
    }
    if response.result.result_code != ResultCode::SUCCESS {
        return Err(ConnectorError::Refused {
            operation: "StartTLS",
            result: response.result.clone(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ironldap_pdu::LdapResult;

    use super::*;

    fn response(code: ResultCode, name: Option<&str>) -> ExtendedResponse {
        ExtendedResponse {
            result: LdapResult::new(code, ""),
            response_name: name.map(String::from),
            response_value: None,
        }
    }

    #[test]
    fn responses() {
        assert_eq!(start_tls_request().request_name, START_TLS_OID);
        assert!(check_start_tls_response(&response(ResultCode::SUCCESS, Some(START_TLS_OID))).is_ok());
        assert!(check_start_tls_response(&response(ResultCode::SUCCESS, None)).is_ok());
        assert!(matches!(
            check_start_tls_response(&response(ResultCode::SUCCESS, Some("1.2.3"))),
            Err(ConnectorError::Protocol(_))
        ));
        let error = check_start_tls_response(&response(ResultCode::UNAVAILABLE, Some(START_TLS_OID))).unwrap_err();
        assert_eq!(error.result_code(), Some(ResultCode::UNAVAILABLE));
    }
}
