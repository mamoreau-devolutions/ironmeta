#![no_main]
use ironmsrpc_core::Uuid;
use ironmsrpc_dcom::*;
use ironmsrpc_ndr::NdrSyntax;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let [which, data @ ..] = input else { return };
    let syntax = if which & 0x80 == 0 {
        NdrSyntax::Ndr20
    } else {
        NdrSyntax::Ndr64
    };
    let iids = [Uuid::new(1, 2, 3, [4; 8]), Uuid::new(2, 2, 3, [4; 8])];
    match which & 0x7F {
        0 => {
            if let Ok(objref) = ObjRef::from_bytes(data) {
                let bytes = objref.to_bytes();
                assert_eq!(ObjRef::from_bytes(&bytes).expect("our own objref"), objref);
                let _ = activation::ActivationRequest::from_objref(&objref);
                let _ = activation::ActivationResult::from_objref(&objref);
            }
        }
        1 => {
            if let Ok((this, request)) = activation::ActivationRequest::from_stub(data, 4) {
                if let Ok(stub) = request.to_stub(&this, 4) {
                    let (_, again) = activation::ActivationRequest::from_stub(&stub, 4).expect("our own activation");
                    assert_eq!(again, request);
                }
            }
        }
        2 => drop(activation::ActivationRequest::from_stub(data, 3)),
        3 => drop(activation::parse_blob(data)),
        4 => {
            if let Ok(response) = activation::ActivationResponse::from_stub(data) {
                let _ = response.result();
            }
        }
        5 => drop(activation::ActivationRequest::from_remote_activation_stub(data)),
        7 => drop(exporter::ResolveOxid2Response::from_stub(syntax, data)),
        8 => drop(exporter::ComplexPingResponse::from_stub(syntax, data)),
        9 => drop(exporter::ServerAlive2Response::from_stub(syntax, data)),
        10 => drop(exporter::status_from_stub(syntax, data)),
        11 => drop(OrpcResponse::decode(data)),
        6 => drop(activation::RemoteActivationResponse::from_stub(&iids, data)),
        12 => drop(server::RemQueryInterfaceRequest::from_stub(data)),
        13 => drop(remunknown::RemQueryInterfaceResponse::from_stub(data)),
        14 => drop(remunknown::RemAddRefResponse::from_stub(data)),
        18 => drop(remunknown::RemReleaseResponse::from_stub(data)),
        19 => drop(exporter::ComplexPingRequest::from_stub(syntax, data)),
        20 => drop(exporter::ResolveOxid2Request::from_stub(syntax, data)),
        15 => drop(server::simple_ping_set_id(syntax, data)),
        16 => drop(server::rem_refs_from_stub(data)),
        17 => {
            let (offset, units) = data.split_first().map_or((0, data), |(o, d)| (u16::from(*o), d));
            let units: Vec<u16> = units
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let _ = DualStringArray::from_units(&units, offset);
        }
        _ => {}
    }
});
