//! Errors.

use core::fmt;

/// A SOAP fault ([MS-WSMV] 2.2.4.43, DSP0226 14).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fault {
    /// `s:Code/s:Value`, such as `s:Sender`.
    pub code: String,
    /// `s:Subcode/s:Value`, such as `w:InvalidSelectors`.
    pub subcode: Option<String>,
    /// `s:Reason/s:Text`.
    pub reason: String,
    /// The `Code` of the `WSManFault` detail, or the `error_Code` of the `MSFT_WmiError` instance: a Win32 error or an
    /// HRESULT such as `0x80041002`.
    pub wsman_code: Option<u32>,
    /// The `Message` of the `WSManFault` detail, or of the `MSFT_WmiError` instance.
    pub message: Option<String>,
    /// What the `MSFT_WmiError` instance says, when the detail has one.
    pub cim_error: Option<Box<CimError>>,
}

/// The `CIM_Error` part of the `MSFT_WmiError` instance in a fault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CimError {
    /// `CIMStatusCode`, such as 5 for a class that does not exist.
    pub status: u32,
    /// `MessageID`, such as `HRESULT 0x80338000`.
    pub message_id: String,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code)?;
        if let Some(subcode) = &self.subcode {
            write!(f, " ({subcode})")?;
        }
        write!(f, ": {}", self.reason.trim())?;
        if let Some(code) = self.wsman_code {
            write!(f, " [0x{code:08X}]")?;
        }
        if let Some(message) = &self.message
            && message.trim() != self.reason.trim()
        {
            write!(f, ": {}", message.trim())?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The document is not well-formed XML.
    Xml(String),
    /// A required element is missing or malformed.
    Protocol(String),
    /// The server answered with a SOAP fault.
    Fault(Fault),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Xml(message) => write!(f, "malformed XML: {message}"),
            Self::Protocol(message) => write!(f, "WS-Management protocol error: {message}"),
            Self::Fault(fault) => write!(f, "WS-Management fault: {fault}"),
        }
    }
}

impl core::error::Error for Error {}

pub type Result<T> = core::result::Result<T, Error>;
