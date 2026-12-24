use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{NdrEncoder, NdrSyntax};

use crate::activation::{
    ActivationContextInfoData, ActivationRequest, ActivationResponse, ActivationResult, CustomHeader,
    InstantiationInfoData, LocationInfoData, OPNUM_REMOTE_CREATE_INSTANCE, OPNUM_REMOTE_GET_CLASS_OBJECT, PropsOutInfo,
    RemoteReplyScmInfo, ScmReplyInfoData, ScmRequestInfoData, build_blob, parse_blob,
};
use crate::exporter::{ResolveOxid2Request, ResolveOxid2Response, ServerAlive2Response};
use crate::remunknown::{RemQueryInterfaceResponse, RemReleaseResponse, rem_query_interface_stub, rem_release_stub};
use crate::serialization::{deserialize, serialize};
use crate::{
    CLSID_ACTIVATION_CONTEXT_INFO, CLSID_ACTIVATION_PROPERTIES_IN, CLSID_ACTIVATION_PROPERTIES_OUT,
    CLSID_INSTANTIATION_INFO, CLSID_PROPS_OUT_INFO, CLSID_SCM_REPLY_INFO, CLSID_SCM_REQUEST_INFO,
    CLSID_SERVER_LOCATION_INFO, ComVersion, DualStringArray, DualStringArrayNdr, IID_IACTIVATION_PROPERTIES_IN,
    IID_IACTIVATION_PROPERTIES_OUT, IID_IUNKNOWN, MInterfacePointer, ObjRef, ObjRefKind, OrpcExtent, OrpcExtentArray,
    OrpcResponse, OrpcThat, OrpcThis, RemInterfaceRef, RemQiResult, SecurityBinding, StdObjRef, StringBinding, hresult,
    tower_id,
};

const CLSID: Uuid = Uuid::new(
    0x8BC3_F05E,
    0xD86B,
    0x11D0,
    [0xA0, 0x75, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20],
);
const IID: Uuid = Uuid::new(
    0xF309_AD18,
    0xD86A,
    0x11D0,
    [0xA0, 0x75, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20],
);
const IPID: Uuid = Uuid::new(
    0x0000_1C02,
    0x0A88,
    0xFFFF,
    [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
);
const CID: Uuid = Uuid::new(1, 2, 3, [4; 8]);

fn bindings() -> DualStringArray {
    DualStringArray {
        string_bindings: vec![
            StringBinding::new(tower_id::NCACN_IP_TCP, "SERVER[49667]"),
            StringBinding::new(tower_id::NCACN_IP_TCP, "192.0.2.10[49667]"),
        ],
        security_bindings: vec![
            SecurityBinding {
                authn_svc: 0x0A,
                authz_svc: 0xFFFF,
                principal_name: String::new(),
            },
            SecurityBinding {
                authn_svc: 0x10,
                authz_svc: 0xFFFF,
                principal_name: String::from("host/server.example.com"),
            },
        ],
    }
}

fn std_objref() -> StdObjRef {
    StdObjRef {
        flags: 0,
        public_refs: 5,
        oxid: 0x1122_3344_5566_7788,
        oid: 0x99AA_BBCC_DDEE_FF00,
        ipid: IPID,
    }
}

#[test]
fn dual_string_array() {
    // The smallest DUALSTRINGARRAY ([MS-DCOM] 2.2.19.1): four zeros, security bindings at 2.
    let empty = DualStringArray::default();
    assert_eq!(empty.to_units(), (vec![0, 0, 0, 0], 2));
    assert_eq!(DualStringArray::from_units(&[0, 0, 0, 0], 2).unwrap(), empty);

    let array = bindings();
    let (units, offset) = array.to_units();
    // "SERVER[49667]": tower ID, 13 characters, NUL; then the second binding and the terminator.
    assert_eq!(units[0], tower_id::NCACN_IP_TCP);
    assert_eq!(units[14], 0);
    assert_eq!(usize::from(offset), 15 + 19 + 1);
    assert_eq!(DualStringArray::from_units(&units, offset).unwrap(), array);
    assert!(DualStringArray::from_units(&units[..20], offset).is_err());

    let binding = array.tcp_binding().unwrap();
    assert_eq!(binding.host(), "SERVER");
    assert_eq!(binding.endpoint(), Some("49667"));
    assert_eq!(binding.tcp_port(), Some(49667));
    assert_eq!(StringBinding::new(tower_id::NCACN_IP_TCP, "SERVER").tcp_port(), None);
    assert_eq!(
        StringBinding::new(tower_id::NCACN_NP, "SERVER[\\pipe\\x]").tcp_port(),
        None
    );

    let ndr = DualStringArrayNdr::from(&array);
    assert_eq!(usize::from(ndr.num_entries), units.len());
    assert_eq!(ndr.bindings().unwrap(), array);

    // The count is that of the array ([MS-DCOM] 2.2.19.2).
    for num_entries in [0, ndr.num_entries - 1, ndr.num_entries + 1] {
        let ndr = DualStringArrayNdr {
            num_entries,
            ..ndr.clone()
        };
        assert!(ndr.bindings().is_err(), "{num_entries} entries");
    }
}

#[test]
fn objref_formats() {
    let standard = ObjRef {
        iid: IID,
        kind: ObjRefKind::Standard {
            std: std_objref(),
            resolver_address: bindings(),
        },
    };
    let bytes = standard.to_bytes();
    assert_eq!(&bytes[..8], b"MEOW\x01\x00\x00\x00");
    assert_eq!(&bytes[8..24], &IID.to_le_bytes());
    assert_eq!(&bytes[24..28], &0u32.to_le_bytes());
    assert_eq!(&bytes[28..32], &5u32.to_le_bytes());
    assert_eq!(&bytes[32..40], &0x1122_3344_5566_7788u64.to_le_bytes());
    assert_eq!(&bytes[48..64], &IPID.to_le_bytes());
    assert_eq!(ObjRef::from_bytes(&bytes).unwrap(), standard);
    assert_eq!(standard.std(), Some(&std_objref()));

    let handler = ObjRef {
        iid: IID,
        kind: ObjRefKind::Handler {
            std: std_objref(),
            clsid: CLSID,
            resolver_address: DualStringArray::default(),
        },
    };
    assert_eq!(ObjRef::from_bytes(&handler.to_bytes()).unwrap(), handler);

    let custom = ObjRef {
        iid: IID_IACTIVATION_PROPERTIES_IN,
        kind: ObjRefKind::Custom {
            clsid: CLSID_ACTIVATION_PROPERTIES_IN,
            object_data: vec![1, 2, 3],
        },
    };
    let bytes = custom.to_bytes();
    assert_eq!(&bytes[4..8], &4u32.to_le_bytes());
    assert_eq!(&bytes[44..48], &3u32.to_le_bytes());
    assert_eq!(ObjRef::from_bytes(&bytes).unwrap(), custom);
    assert!(custom.std().is_none());

    let extended = ObjRef {
        iid: IID,
        kind: ObjRefKind::Extended {
            std: std_objref(),
            resolver_address: bindings(),
            elements: vec![crate::DataElement {
                data_id: CID,
                data: vec![9; 13],
            }],
        },
    };
    assert_eq!(ObjRef::from_bytes(&extended.to_bytes()).unwrap(), extended);

    let mut bad = standard.to_bytes();
    bad[0] = b'X';
    assert!(ObjRef::from_bytes(&bad).is_err());
    let mut bad = standard.to_bytes();
    bad[4] = 0x10;
    assert!(ObjRef::from_bytes(&bad).is_err());
}

#[test]
fn orpc_this_ndr20() {
    let orpc_this = OrpcThis::new(CID);
    let bytes = ironmsrpc_ndr::encode(NdrSyntax::Ndr20, &orpc_this).unwrap();
    let mut expected = vec![5, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    expected.extend_from_slice(&CID.to_le_bytes());
    expected.extend_from_slice(&[0; 4]);
    assert_eq!(bytes, expected);
    assert_eq!(
        ironmsrpc_ndr::decode::<OrpcThis>(NdrSyntax::Ndr20, &bytes).unwrap(),
        orpc_this
    );
}

#[test]
fn orpc_extensions_round_trip() {
    let extent = OrpcExtent::new(crate::CLSID_ERROR_EXTENSION, vec![0xAB; 13]);
    assert_eq!(extent.data.len(), 16);
    assert_eq!(extent.payload(), &[0xAB; 13]);
    let that = OrpcThat {
        flags: 0,
        extensions: Some(OrpcExtentArray::new(vec![extent.clone()])),
    };
    let array = that.extensions.as_ref().unwrap();
    // Rounded up to an even number of entries.
    assert_eq!(array.extent.as_ref().unwrap().len(), 2);
    let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
    e.write_value(&that).unwrap();
    e.write_value(&0x8000_4002u32).unwrap();
    let stub = e.into_inner();
    let mut response = OrpcResponse::decode(&stub).unwrap();
    assert_eq!(response.orpc_that, that);
    assert_eq!(
        response.orpc_that.extensions.unwrap().extents().collect::<Vec<_>>(),
        vec![&extent]
    );
    assert_eq!(response.decoder.read_value::<u32>().unwrap(), hresult::E_NOINTERFACE);
}

#[test]
fn type_serialization() {
    let version = ComVersion { major: 5, minor: 7 };
    let bytes = serialize(&version).unwrap();
    assert_eq!(
        bytes,
        [
            1, 0x10, 8, 0, 0xCC, 0xCC, 0xCC, 0xCC, 8, 0, 0, 0, 0, 0, 0, 0, 5, 0, 7, 0, 0, 0, 0, 0
        ]
    );
    let (decoded, consumed) = deserialize::<ComVersion>(&bytes).unwrap();
    assert_eq!((decoded, consumed), (version, bytes.len()));
    let mut big_endian = bytes.clone();
    big_endian[1] = 0;
    assert!(deserialize::<ComVersion>(&big_endian).is_err());
    assert!(deserialize::<ComVersion>(&bytes[..20]).is_err());
}

/// The last of two classes won: a filter could see another one than the server.
#[test]
fn an_activation_names_one_class() {
    let blob = |clsid| ActivationRequest::new(clsid, vec![IID]).properties_blob().unwrap();
    let (first, second) = (blob(CLSID), blob(IID));
    let mut properties = parse_blob(&first).unwrap();
    properties.push(parse_blob(&second).unwrap()[0]);
    let properties: Vec<_> = properties.into_iter().map(|(id, data)| (id, data.to_vec())).collect();
    let objref = ObjRef {
        iid: IID_IACTIVATION_PROPERTIES_IN,
        kind: ObjRefKind::Custom {
            clsid: CLSID_ACTIVATION_PROPERTIES_IN,
            object_data: build_blob(&properties).unwrap(),
        },
    };
    assert!(ActivationRequest::from_objref(&objref).is_err());
}

#[test]
fn activation_properties_in() {
    let request = ActivationRequest::new(CLSID, vec![IID]);
    let blob = request.properties_blob().unwrap();
    let properties = parse_blob(&blob).unwrap();
    let clsids: Vec<_> = properties.iter().map(|(clsid, _)| *clsid).collect();
    assert_eq!(
        clsids,
        vec![
            CLSID_INSTANTIATION_INFO,
            CLSID_ACTIVATION_CONTEXT_INFO,
            CLSID_SERVER_LOCATION_INFO,
            CLSID_SCM_REQUEST_INFO,
        ]
    );
    // dwSize covers the header and the properties.
    let (header, header_len) = deserialize::<CustomHeader>(&blob[8..]).unwrap();
    assert_eq!(header.total_size as usize, blob.len() - 8);
    assert_eq!(header.header_size as usize, header_len);
    assert_eq!(header.property_count, 4);
    assert_eq!(header.dest_ctx, 2);

    let (instantiation, len) = deserialize::<InstantiationInfoData>(properties[0].1).unwrap();
    assert_eq!(instantiation.class_id, CLSID);
    assert_eq!(instantiation.iids, Some(vec![IID]));
    assert_eq!(instantiation.client_version, ComVersion { major: 5, minor: 7 });
    // 48 bytes of structure, 20 of IID array, padded to 72, behind 16 bytes of headers.
    assert_eq!(instantiation.this_size, 88);
    assert_eq!(len, 88);
    let (context, _) = deserialize::<ActivationContextInfoData>(properties[1].1).unwrap();
    assert_eq!(context, ActivationContextInfoData::default());
    let (location, _) = deserialize::<LocationInfoData>(properties[2].1).unwrap();
    assert_eq!(location, LocationInfoData::default());
    let (scm, _) = deserialize::<ScmRequestInfoData>(properties[3].1).unwrap();
    assert_eq!(
        scm.remote_request.unwrap().requested_protseqs,
        Some(vec![tower_id::NCACN_IP_TCP])
    );

    // RemoteCreateInstance: ORPCTHIS, a null pUnkOuter, then the properties.
    let stub = request
        .to_stub(&OrpcThis::new(CID), OPNUM_REMOTE_CREATE_INSTANCE)
        .unwrap();
    assert_eq!(&stub[32..36], &[0; 4]);
    assert_eq!(&stub[36..40], &0x0002_0000u32.to_le_bytes());
    let objref_len = request.objref().unwrap().to_bytes().len();
    assert_eq!(&stub[40..44], &u32::try_from(objref_len).unwrap().to_le_bytes());
    assert_eq!(&stub[48..52], b"MEOW");
    let decoded = ActivationRequest::from_stub(&stub, OPNUM_REMOTE_CREATE_INSTANCE).unwrap();
    assert_eq!(decoded, (OrpcThis::new(CID), request.clone()));
    // RemoteGetClassObject has no pUnkOuter.
    let stub = request
        .to_stub(&OrpcThis::new(CID), OPNUM_REMOTE_GET_CLASS_OBJECT)
        .unwrap();
    assert_eq!(&stub[32..36], &0x0002_0000u32.to_le_bytes());
    let decoded = ActivationRequest::from_stub(&stub, OPNUM_REMOTE_GET_CLASS_OBJECT).unwrap();
    assert_eq!(decoded.1, request);
    // Cut short, or with the opnum of the other layout, it does not decode.
    assert!(ActivationRequest::from_stub(&stub[..stub.len() - 8], OPNUM_REMOTE_GET_CLASS_OBJECT).is_err());
    assert!(ActivationRequest::from_stub(&stub, OPNUM_REMOTE_CREATE_INSTANCE).is_err());
}

fn activation_response_stub(hresult: u32, interfaces: Vec<(Uuid, u32, Option<ObjRef>)>) -> Vec<u8> {
    let scm_reply = ScmReplyInfoData {
        reserved: None,
        remote_reply: Some(RemoteReplyScmInfo {
            oxid: std_objref().oxid,
            oxid_bindings: Some(DualStringArrayNdr::from(&bindings())),
            ipid_rem_unknown: CID,
            authn_hint: 2,
            server_version: ComVersion { major: 5, minor: 7 },
        }),
    };
    let props_out = PropsOutInfo {
        interface_count: u32::try_from(interfaces.len()).unwrap(),
        iids: Some(interfaces.iter().map(|i| i.0).collect()),
        hresults: Some(interfaces.iter().map(|i| i.1).collect()),
        interface_data: Some(
            interfaces
                .iter()
                .map(|i| i.2.as_ref().map(MInterfacePointer::from_objref))
                .collect(),
        ),
    };
    let blob = build_blob(&[
        (CLSID_PROPS_OUT_INFO, serialize(&props_out).unwrap()),
        (CLSID_SCM_REPLY_INFO, serialize(&scm_reply).unwrap()),
    ])
    .unwrap();
    let objref = ObjRef {
        iid: IID_IACTIVATION_PROPERTIES_OUT,
        kind: ObjRefKind::Custom {
            clsid: CLSID_ACTIVATION_PROPERTIES_OUT,
            object_data: blob,
        },
    };
    let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
    e.write_value(&OrpcThat::default()).unwrap();
    e.write_value(&Some(MInterfacePointer::from_objref(&objref))).unwrap();
    e.write_value(&hresult).unwrap();
    e.into_inner()
}

#[test]
fn activation_properties_out() {
    let interface = ObjRef {
        iid: IID,
        kind: ObjRefKind::Standard {
            std: std_objref(),
            resolver_address: bindings(),
        },
    };
    let stub = activation_response_stub(
        hresult::S_OK,
        vec![
            (IID, hresult::S_OK, Some(interface.clone())),
            (IID_IUNKNOWN, hresult::E_NOINTERFACE, None),
        ],
    );
    let response = ActivationResponse::from_stub(&stub).unwrap();
    let result: ActivationResult = response.result().unwrap().unwrap();
    assert_eq!(result.oxid, std_objref().oxid);
    assert_eq!(result.oxid_bindings, bindings());
    assert_eq!(result.ipid_rem_unknown, CID);
    assert_eq!(result.server_version, ComVersion { major: 5, minor: 7 });
    assert_eq!(result.interface(&IID), Some(&interface));
    assert_eq!(result.interface(&IID_IUNKNOWN), None);
    assert_eq!(result.interfaces[1].hresult, hresult::E_NOINTERFACE);

    // A failed activation has no properties.
    let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
    e.write_value(&OrpcThat::default()).unwrap();
    e.write_value(&None::<MInterfacePointer>).unwrap();
    e.write_value(&hresult::E_ACCESSDENIED).unwrap();
    let response = ActivationResponse::from_stub(&e.into_inner()).unwrap();
    assert_eq!(response.result().unwrap_err(), hresult::E_ACCESSDENIED);
}

#[test]
fn object_exporter_calls() {
    let stub = ResolveOxid2Request::new(0x0102_0304_0506_0708)
        .to_stub(NdrSyntax::Ndr20)
        .unwrap();
    assert_eq!(stub, [8, 7, 6, 5, 4, 3, 2, 1, 1, 0, 0, 0, 1, 0, 0, 0, 7, 0]);

    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&ComVersion { major: 5, minor: 7 }).unwrap();
        e.write_value(&Some(DualStringArrayNdr::from(&bindings()))).unwrap();
        e.write_value(&0u32).unwrap();
        e.write_value(&0u32).unwrap();
        let alive = ServerAlive2Response::from_stub(syntax, &e.into_inner()).unwrap();
        assert_eq!(alive.bindings, bindings());
        assert_eq!(alive.com_version.minor, 7);

        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(DualStringArrayNdr::from(&bindings()))).unwrap();
        e.write_value(&IPID).unwrap();
        e.write_value(&2u32).unwrap();
        e.write_value(&ComVersion { major: 5, minor: 7 }).unwrap();
        e.write_value(&0u32).unwrap();
        let resolved = ResolveOxid2Response::from_stub(syntax, &e.into_inner()).unwrap();
        assert_eq!(resolved.ipid_rem_unknown, IPID);
        assert_eq!(resolved.bindings.tcp_binding().unwrap().tcp_port(), Some(49667));
    }
}

#[test]
fn rem_unknown_calls() {
    let stub = rem_query_interface_stub(&OrpcThis::new(CID), IPID, 1, &[IID_IUNKNOWN]).unwrap();
    // ORPCTHIS, the IPID, cRefs, cIids, then the conformant IID array.
    assert_eq!(stub.len(), 32 + 16 + 4 + 2 + 2 + 4 + 16);
    assert_eq!(&stub[32..48], &IPID.to_le_bytes());
    assert_eq!(&stub[48..52], &1u32.to_le_bytes());
    assert_eq!(&stub[52..54], &1u16.to_le_bytes());
    assert_eq!(&stub[56..60], &1u32.to_le_bytes());
    assert_eq!(&stub[60..], &IID_IUNKNOWN.to_le_bytes());

    let refs = [RemInterfaceRef {
        ipid: IPID,
        public_refs: 5,
        private_refs: 0,
    }];
    let stub = rem_release_stub(&OrpcThis::new(CID), &refs).unwrap();
    assert_eq!(stub.len(), 32 + 2 + 2 + 4 + 24);

    let result = RemQiResult {
        hresult: 0,
        std: std_objref(),
    };
    let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
    e.write_value(&OrpcThat::default()).unwrap();
    e.write_value(&Some(vec![result])).unwrap();
    e.write_value(&0u32).unwrap();
    let response = RemQueryInterfaceResponse::from_stub(&e.into_inner()).unwrap();
    assert_eq!(response.results, vec![result]);
    assert_eq!(response.hresult, 0);

    let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
    e.write_value(&OrpcThat::default()).unwrap();
    e.write_value(&hresult::RPC_E_INVALID_OBJECT).unwrap();
    let response = RemReleaseResponse::from_stub(&e.into_inner()).unwrap();
    assert!(hresult::failed(response.hresult));
}

#[test]
fn complex_ping() {
    use crate::exporter::{ComplexPingRequest, ComplexPingResponse};

    let request = ComplexPingRequest {
        set_id: 0,
        sequence_num: 1,
        add_to_set: vec![0x0102_0304_0506_0708],
        del_from_set: Vec::new(),
    };
    let stub = request.to_stub(NdrSyntax::Ndr20).unwrap();
    // SETID, sequence, counts, then each top-level pointer followed by its referent.
    assert_eq!(&stub[..8], &[0; 8]);
    assert_eq!(&stub[8..14], &[1, 0, 1, 0, 0, 0]);
    assert_eq!(&stub[16..20], &0x0002_0000u32.to_le_bytes());
    assert_eq!(&stub[20..24], &1u32.to_le_bytes());
    assert_eq!(&stub[24..32], &0x0102_0304_0506_0708u64.to_le_bytes());
    assert_eq!(&stub[32..], &[0; 4]);

    let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
    e.write_value(&42u64).unwrap();
    e.write_value(&0u16).unwrap();
    e.write_value(&0u32).unwrap();
    let response = ComplexPingResponse::from_stub(NdrSyntax::Ndr20, &e.into_inner()).unwrap();
    assert_eq!(response.set_id, 42);
    assert_eq!(response.status, 0);
}

#[test]
fn remote_activation() {
    use crate::activation::RemoteActivationResponse;

    let request = ActivationRequest::new(CLSID, vec![IID]);
    let stub = request.to_remote_activation_stub(&OrpcThis::new(CID), 0).unwrap();
    // ORPCTHIS, the CLSID, two null pointers, ClientImpLevel, Mode, Interfaces, pIIDs, the protocol sequences.
    assert_eq!(&stub[32..48], &CLSID.to_le_bytes());
    assert_eq!(&stub[48..56], &[0; 8]);
    assert_eq!(&stub[56..68], &[2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&stub[68..72], &0x0002_0000u32.to_le_bytes());
    assert_eq!(&stub[72..76], &1u32.to_le_bytes());
    assert_eq!(&stub[76..92], &IID.to_le_bytes());
    assert_eq!(&stub[92..], &[1, 0, 0, 0, 1, 0, 0, 0, 7, 0]);
    let (orpc_this, decoded, mode) = ActivationRequest::from_remote_activation_stub(&stub).unwrap();
    assert_eq!((orpc_this.cid, mode), (CID, 0));
    assert_eq!(decoded, request);

    let interface = ObjRef {
        iid: IID,
        kind: ObjRefKind::Standard {
            std: std_objref(),
            resolver_address: DualStringArray::default(),
        },
    };
    let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
    e.write_value(&OrpcThat::default()).unwrap();
    e.write_value(&std_objref().oxid).unwrap();
    e.write_value(&Some(DualStringArrayNdr::from(&bindings()))).unwrap();
    e.write_value(&CID).unwrap();
    e.write_value(&2u32).unwrap();
    e.write_value(&ComVersion { major: 5, minor: 7 }).unwrap();
    e.write_value(&hresult::S_OK).unwrap();
    e.write_value(&vec![Some(MInterfacePointer::from_objref(&interface))])
        .unwrap();
    e.write_value(&vec![hresult::S_OK]).unwrap();
    e.write_value(&0u32).unwrap();
    let response = RemoteActivationResponse::from_stub(&[IID], &e.into_inner()).unwrap();
    assert_eq!(response.status, 0);
    let result = response.result.unwrap();
    assert_eq!(result.oxid_bindings, bindings());
    assert_eq!(result.ipid_rem_unknown, CID);
    assert_eq!(result.interface(&IID), Some(&interface));
}
