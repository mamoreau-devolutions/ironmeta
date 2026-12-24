//! The messages of `ICertPassage`, and the parameters of `ICertRequestD` and `ICertRequestD2`.

use core::fmt;

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrSyntax, WideString, ndr_struct};

use crate::constants::MAX_STRING;

ndr_struct! {
    struct RawBlob {
        size: u32,
        bytes: Option<Vec<u8>>,
    }
}

/// `CERTTRANSBLOB` ([MS-WCCE] 2.2.2.2): bytes, or nothing. Its `Debug` shows how many.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct CertTransBlob(pub Option<Vec<u8>>);

impl fmt::Debug for CertTransBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(bytes) => write!(f, "CertTransBlob({} bytes)", bytes.len()),
            None => write!(f, "CertTransBlob(None)"),
        }
    }
}

impl From<Vec<u8>> for CertTransBlob {
    fn from(bytes: Vec<u8>) -> Self {
        Self(Some(bytes))
    }
}

impl CertTransBlob {
    /// UTF-16 with its terminator.
    pub fn from_text(text: &str) -> Self {
        Self(Some(
            text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect(),
        ))
    }

    /// The text of [`from_text`](Self::from_text), up to its terminator; empty without one.
    pub fn text(&self) -> String {
        let (units, _) = self.0.as_deref().unwrap_or_default().as_chunks::<2>();
        let units = units.iter().map(|unit| u16::from_le_bytes(*unit));
        let units = units.take_while(|unit| *unit != 0);
        char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect()
    }

    pub fn write(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        let size = self.0.as_deref().unwrap_or_default().len();
        e.write_value(&RawBlob {
            size: u32::try_from(size)
                .map_err(|_| EncodeError::invalid_field("CERTTRANSBLOB", "cb", "a buffer of 4 GiB or more"))?,
            bytes: self.0.clone(),
        })
    }

    pub fn read(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let RawBlob { size, bytes } = d.read_value()?;
        if usize::try_from(size) != Ok(bytes.as_deref().unwrap_or_default().len()) {
            return Err(DecodeError::invalid_field(
                "CERTTRANSBLOB",
                "pb",
                "a buffer of another length than its size",
            ));
        }
        Ok(Self(bytes))
    }
}

fn read_text(d: &mut NdrDecoder<'_>) -> DecodeResult<Option<String>> {
    Ok(d.read_value::<Option<WideString>>()?.map(|text| text.0))
}

/// Writes a string that a CA takes up to a length, with its terminator.
fn write_text(e: &mut NdrEncoder, text: Option<&str>, field: &'static str, maximum: usize) -> EncodeResult<()> {
    if text.is_some_and(|text| text.encode_utf16().count() >= maximum) {
        return Err(EncodeError::invalid_field(
            "ICertRequestD",
            field,
            "a longer text than a CA takes",
        ));
    }
    e.write_value(&text.map(WideString::from))
}

/// Writes the name of a CA, in the DCOM interfaces.
pub(crate) fn write_authority(e: &mut NdrEncoder, authority: Option<&str>) -> EncodeResult<()> {
    write_text(e, authority, "pwszAuthority", MAX_STRING)
}

/// What asks a CA for a certificate, or for the state of a request: `CertServerRequest`, `Request` and `Request2`. Its
/// `Debug` leaves the attributes out, because one of them can be a password.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct RequestCall {
    /// [`request_flags`](crate::request_flags).
    pub flags: u32,
    pub authority: Option<String>,
    /// 0 for a new request.
    pub request_id: u32,
    /// The serial number, in hexadecimal digits, of a certificate to ask for again. Only `Request2` has it.
    pub serial_number: Option<String>,
    /// Lines of `name:value`.
    pub attributes: Option<String>,
    /// Nothing, when asking for the state of a request.
    pub request: CertTransBlob,
}

impl fmt::Debug for RequestCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestCall")
            .field("flags", &format_args!("{:#X}", self.flags))
            .field("authority", &self.authority)
            .field("request_id", &self.request_id)
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

impl RequestCall {
    /// The stub of `CertServerRequest`, for a client or a proxy.
    pub fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&self.flags)?;
        e.write_value(&self.authority.as_deref().map(WideString::from))?;
        e.write_value(&self.request_id)?;
        let attributes = self.attributes.as_deref();
        attributes
            .map(CertTransBlob::from_text)
            .unwrap_or_default()
            .write(&mut e)?;
        self.request.write(&mut e)?;
        Ok(e.into_inner())
    }

    /// Reads the stub of `CertServerRequest`, for a server or a proxy.
    pub fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let flags = d.read_value()?;
        let authority = read_text(&mut d)?;
        let request_id = d.read_value()?;
        let attributes = CertTransBlob::read(&mut d)?;
        // [MS-ICPR] 3.2.4.1.1: the size must be that of the text with its terminator.
        let text = attributes.text();
        if attributes.0.is_some() && attributes != CertTransBlob::from_text(&text) {
            return Err(DecodeError::invalid_field(
                "CertServerRequest",
                "pctbAttribs",
                "not a text with its terminator at the end",
            ));
        }
        Ok(Self {
            flags,
            authority,
            request_id,
            serial_number: None,
            attributes: attributes.0.map(|_| text),
            request: CertTransBlob::read(&mut d)?,
        })
    }

    /// The parameters of `ICertRequestD::Request`.
    pub fn write_request(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        e.write_value(&self.flags)?;
        write_authority(e, self.authority.as_deref())?;
        e.write_value(&self.request_id)?;
        write_text(e, self.attributes.as_deref(), "pwszAttributes", MAX_STRING)?;
        self.request.write(e)
    }

    pub fn read_request(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        Ok(Self {
            flags: d.read_value()?,
            authority: read_text(d)?,
            request_id: d.read_value()?,
            serial_number: None,
            attributes: read_text(d)?,
            request: CertTransBlob::read(d)?,
        })
    }

    /// The parameters of `ICertRequestD2::Request2`.
    pub fn write_request2(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        write_authority(e, self.authority.as_deref())?;
        e.write_value(&self.flags)?;
        write_text(e, self.serial_number.as_deref(), "pwszSerialNumber", 64)?;
        e.write_value(&self.request_id)?;
        write_text(e, self.attributes.as_deref(), "pwszAttributes", MAX_STRING)?;
        self.request.write(e)
    }

    pub fn read_request2(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let authority = read_text(d)?;
        Ok(Self {
            flags: d.read_value()?,
            authority,
            serial_number: read_text(d)?,
            request_id: d.read_value()?,
            attributes: read_text(d)?,
            request: CertTransBlob::read(d)?,
        })
    }
}

/// The answer to a [`RequestCall`], the same for the three calls.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RequestAnswer {
    pub request_id: u32,
    /// [`disposition`](crate::disposition), or an error.
    pub disposition: u32,
    /// The certificate and its issuers in a CMS, or a CMC response.
    pub chain: CertTransBlob,
    pub certificate: CertTransBlob,
    /// Text.
    pub message: CertTransBlob,
    /// An HRESULT.
    pub status: u32,
}

impl RequestAnswer {
    pub fn message_text(&self) -> String {
        self.message.text().trim_end().to_owned()
    }

    /// The stub of `CertServerRequest`, for a server or a proxy.
    pub fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        self.write(&mut e)?;
        Ok(e.into_inner())
    }

    pub fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        Self::read(&mut NdrDecoder::new(syntax, stub))
    }

    /// The results of `Request` and `Request2`, with the HRESULT.
    pub fn write(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        e.write_value(&self.request_id)?;
        e.write_value(&self.disposition)?;
        for blob in [&self.chain, &self.certificate, &self.message] {
            blob.write(e)?;
        }
        e.write_value(&self.status)
    }

    pub fn read(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        Ok(Self {
            request_id: d.read_value()?,
            disposition: d.read_value()?,
            chain: CertTransBlob::read(d)?,
            certificate: CertTransBlob::read(d)?,
            message: CertTransBlob::read(d)?,
            status: d.read_value()?,
        })
    }
}
