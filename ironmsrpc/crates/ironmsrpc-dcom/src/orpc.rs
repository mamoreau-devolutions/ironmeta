//! ORPC calls ([MS-DCOM] 3.2.4.2): an RPC request on the interface's IPID (the object UUID of the request)
//! whose stub starts with `ORPCTHIS`, and whose response starts with `ORPCTHAT`. Both are NDR20.

use ironmsrpc_core::{DecodeResult, EncodeResult};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrSyntax};

use crate::types::{OrpcThat, OrpcThis};

/// The stub of an ORPC request: `ORPCTHIS`, then the parameters that `params` marshals, each with
/// [`NdrEncoder::write_value`].
pub fn orpc_request(
    orpc_this: &OrpcThis,
    params: impl FnOnce(&mut NdrEncoder) -> EncodeResult<()>,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
    e.write_value(orpc_this)?;
    params(&mut e)?;
    Ok(e.into_inner())
}

/// The stub of an ORPC response: `ORPCTHAT`, then a decoder positioned on the results.
#[derive(Debug)]
pub struct OrpcResponse<'a> {
    pub orpc_that: OrpcThat,
    pub decoder: NdrDecoder<'a>,
}

impl<'a> OrpcResponse<'a> {
    pub fn decode(stub: &'a [u8]) -> DecodeResult<Self> {
        let mut decoder = NdrDecoder::new(NdrSyntax::Ndr20, stub);
        let orpc_that = decoder.read_value()?;
        Ok(Self { orpc_that, decoder })
    }
}
