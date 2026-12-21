//! `BSTR` ([MS-OAUT] 2.2.23): a unique pointer to a `FLAGGED_WORD_BLOB`.

use ironmsrpc_ndr::{DecodeResult, EncodeResult, NdrDecoder, NdrEncoder};

ironmsrpc_ndr::ndr_struct! {
    /// `FLAGGED_WORD_BLOB`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct FlaggedWordBlob {
        c_bytes: u32,
        cl_size: u32,
        as_data: Vec<u16>,
    }
}

/// A non-NULL `BSTR`: a string without terminator.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Bstr(pub String);

impl From<&str> for Bstr {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl Bstr {
    fn blob(&self) -> EncodeResult<FlaggedWordBlob> {
        let units: Vec<u16> = self.0.encode_utf16().collect();
        let cl_size = u32::try_from(units.len())
            .map_err(|_| ironmsrpc_ndr::EncodeError::invalid_field("BSTR", "clSize", "string too long"))?;
        Ok(FlaggedWordBlob {
            c_bytes: cl_size * 2,
            cl_size,
            as_data: units,
        })
    }
}

impl Bstr {
    /// Writes the `BSTR` as a top-level `[in]` parameter: a unique pointer, then its referent.
    pub fn write(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        e.write_value(&Some(self.blob()?))
    }

    /// Reads a top-level `BSTR` that may be NULL.
    pub fn read_optional(d: &mut NdrDecoder<'_>) -> DecodeResult<Option<String>> {
        let blob: Option<FlaggedWordBlob> = d.read_value()?;
        Ok(blob.map(|b| {
            char::decode_utf16(b.as_data)
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect()
        }))
    }

    /// Reads a top-level `BSTR`; a NULL `BSTR` reads as an empty string.
    pub fn read(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let blob: Option<FlaggedWordBlob> = d.read_value()?;
        let units = blob.map(|b| b.as_data).unwrap_or_default();
        Ok(Self(
            char::decode_utf16(units)
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironmsrpc_ndr::NdrSyntax;

    #[test]
    fn wire_format() {
        let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
        Bstr::from("WQL").write(&mut e).unwrap();
        let bytes = e.into_inner();
        assert_eq!(
            bytes[4..],
            [3, 0, 0, 0, 6, 0, 0, 0, 3, 0, 0, 0, b'W', 0, b'Q', 0, b'L', 0]
        );
        assert_ne!(bytes[..4], [0, 0, 0, 0]);
        let decoded = Bstr::read(&mut NdrDecoder::new(NdrSyntax::Ndr20, &bytes)).unwrap();
        assert_eq!(decoded.0, "WQL");
    }
}
