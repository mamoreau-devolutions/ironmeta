#![doc = include_str!("../README.md")]
#![expect(clippy::panic, reason = "fuzzing oracles report broken invariants by panicking")]

use std::sync::{Arc, Mutex};

use ironwmi_pdu::{
    EnumNextResponse, InterfaceResponse, NamespaceResponse, ObjectArrayDecoder, ObjectResponse, SmartNextResponse,
    StatusResponse, WbemContext, decode_call_status, decode_result_object, decode_result_string,
};
use ironwmi_wmio::{CimValue, Encoding, EncodingUnit, decode_exact, encode_vec};
use ironwmi_wsman::{ClassSchema, Instance, Value, response, schema};

/// Reads everything a client reads from a decoded object.
fn walk(unit: &EncodingUnit) {
    match &unit.object.encoding {
        Encoding::Instance(_) => {
            if let Some(instance) = unit.object.as_instance() {
                let _ = instance.relative_path();
                for (_, value) in instance.properties() {
                    if let Some(value) = value {
                        let _ = Value::from_cim(value);
                        let _ = value.as_str();
                    }
                }
            }
        }
        Encoding::Class(_) => {}
    }
}

/// Decodes an MS-WMIO encoding unit; a decoded unit must encode, and its encoding must decode and encode again
/// to the same bytes.
pub fn encoding_unit(data: &[u8]) {
    let Ok(unit) = decode_exact::<EncodingUnit>(data) else {
        return;
    };
    walk(&unit);
    // Some decoded objects cannot be encoded again (offsets out of range, say).
    let Ok(bytes) = encode_vec(&unit) else {
        return;
    };
    let again: EncodingUnit =
        decode_exact(&bytes).unwrap_or_else(|e| panic!("a re-encoded object does not decode: {e}\n{unit:?}"));
    let bytes_again = encode_vec(&again).unwrap_or_else(|e| panic!("a re-decoded object does not encode: {e}"));
    assert_eq!(bytes, bytes_again, "the encoding changed in a round trip");
}

/// Decodes a smart enumerator ObjectArray, twice with the same decoder (classes are cached across calls).
pub fn object_array(data: &[u8]) {
    let mut decoder = ObjectArrayDecoder::new();
    for _ in 0..2 {
        if let Ok(units) = decoder.decode(data) {
            units.iter().for_each(walk);
        }
    }
}

/// Decodes a DCOM response stub: the first byte picks the decoder, the rest is the stub.
pub fn dcom_response(data: &[u8]) {
    let Some((&selector, stub)) = data.split_first() else {
        return;
    };
    // The same bytes as a request stub, as a DCOM proxy reads it.
    let opnum = u16::from(selector % 32);
    for interface in ironwmi_pdu::inspect::INSPECTED_INTERFACES {
        if let Ok(call) = ironwmi_pdu::inspect::WmiCall::decode(interface, opnum, stub) {
            drop(call.classes());
        }
    }
    // The calls a client-hosted sink and the test server read.
    let mut d = ironmsrpc_ndr::NdrDecoder::new(ironmsrpc_ndr::NdrSyntax::Ndr20, stub);
    match selector % 4 {
        0 => drop(ironwmi_pdu::Indicate::decode(&mut d)),
        1 => drop(ironwmi_pdu::SetStatus::decode(&mut d)),
        2 => drop(ironwmi_pdu::read_set_client_info(&mut d)),
        _ => drop(ironwmi_pdu::read_sink(&mut d)),
    }
    match selector % 15 {
        0 => {
            if let Ok(response) = ObjectResponse::decode(stub)
                && let Some(object) = &response.object
            {
                walk(object);
            }
        }
        1 => drop(StatusResponse::decode(stub)),
        2 => drop(NamespaceResponse::decode(stub)),
        3 => drop(InterfaceResponse::decode(stub)),
        4 => {
            if let Ok(response) = EnumNextResponse::decode(stub) {
                drop(response);
            }
        }
        5 => {
            if let Ok(response) = SmartNextResponse::decode(stub)
                && let Some(buffer) = &response.buffer
            {
                object_array(buffer);
            }
        }
        6 => {
            if let Ok((Some(object), _)) = decode_result_object(stub) {
                walk(&object);
            }
        }
        7 => drop(decode_result_string(stub)),
        8 => drop(decode_call_status(stub)),
        9 => drop(ironwmi_connector::GetObject::response(stub)),
        10 => drop(ironwmi_connector::ExecMethod::response(stub)),
        11 => {
            if let Ok(response) = ironwmi_pdu::RefreshInfoResponse::decode(stub)
                && let Ok(ironwmi_pdu::RefreshInfoKind::Remote { template, .. }) = response.info.kind()
            {
                walk(&template);
            }
        }
        12 => {
            // Refreshed objects, decoded with an empty class.
            if let Ok(response) = ironwmi_pdu::RemoteRefreshResponse::decode(stub) {
                let class = ironwmi_wmio::ClassPart::default();
                for object in &response.objects {
                    drop(object.instances(&class));
                }
            }
        }
        13 => drop(ironwmi_pdu::ReconnectResponse::decode(stub)),
        _ => drop(ironwmi_connector::Login::response(stub)),
    }
}

/// Decodes an `IWbemContext` buffer; a decoded context must encode and decode again to the same bytes.
pub fn context(data: &[u8]) {
    let Ok(context) = WbemContext::decode(data) else {
        return;
    };
    let Ok(bytes) = context.encode() else {
        return;
    };
    let again = WbemContext::decode(&bytes).unwrap_or_else(|e| panic!("a re-encoded context does not decode: {e}"));
    assert_eq!(
        again.encode().ok().as_deref(),
        Some(bytes.as_slice()),
        "the context changed in a round trip"
    );
}

/// What a client does with an instance: reads, converts and types it.
fn use_instance(instance: &Instance, class: Option<&ClassSchema>) {
    for (_, value) in &instance.properties {
        let _ = value.to_cim_untyped();
        if let Value::Reference(reference) = value {
            let _ = reference.to_path();
        }
    }
    if let Some(class) = class {
        let _ = class.type_instance(instance);
        for method in &class.methods {
            let _ = method.type_output(instance);
        }
        let _ = ironwmi_wsman::TypedInstance::new(class, instance);
    }
    for (_, value) in &instance.properties {
        if let Value::DateTime(text) = value
            && let Some(dmtf) = ironwmi_wsman::cim::datetime_to_dmtf(text)
        {
            let _ = ironwmi_wsman::cim::dmtf_to_datetime(&dmtf);
        }
        let _ = value.as_date_time();
    }
}

/// Decodes a WS-Management response envelope with every response decoder, and types what it holds with the
/// class it may define.
pub fn wsman_response(data: &[u8]) {
    let Ok(document) = core::str::from_utf8(data) else {
        return;
    };
    let class = schema::decode_class(document).ok();
    if let Ok(instance) = response::instance(document) {
        use_instance(&instance, class.as_ref());
    }
    if let Ok(output) = response::method_output(document) {
        use_instance(&output, class.as_ref());
    }
    if let Ok(page) = ironwmi_wsman::EnumerationPage::decode(document) {
        for item in &page.items {
            use_instance(item, class.as_ref());
        }
    }
    if let Ok(page) = response::events(document, "uuid:context") {
        drop(page);
    }
    if let Ok(subscription) = response::Subscription::decode(document) {
        drop(ironwmi_wsman::request::unsubscribe(&subscription.manager));
    }
    drop(response::created(document));
    drop(response::Identity::decode(document));
    let _ = schema::wql_class(document);
    if let Ok(value) = CimValue::String(document.to_owned()).conform(ironwmi_wmio::CimType {
        base: ironwmi_wmio::CimBaseType::DateTime,
        array: false,
    }) {
        drop(value);
    }
}

/// Decodes a WinRM encrypted multipart body.
pub fn encrypted(data: &[u8]) {
    if let Ok(parts) = ironwmi_wsman::encryption::decode_all(data) {
        for part in parts {
            assert!(u32::try_from(part.plain_length).is_ok());
        }
    }
    drop(ironwmi_wsman::encryption::decode(data));
}

/// Gives a request envelope to the responder of `ironwmi-server`, which must answer with an envelope.
pub fn server_request(data: &[u8]) {
    let Ok(request) = core::str::from_utf8(data) else {
        return;
    };
    // What a proxy reads of the request, and its rewrites: a rewritten envelope still parses, with the new
    // text in place.
    if let Ok(info) = ironwmi_wsman::inspect::RequestInfo::parse(request) {
        let _ = ironwmi_wsman::inspect::fault_envelope(&info.message_id, &ironwmi_wsman::inspect::access_denied("x"));
        if let Some(rewritten) =
            ironwmi_wsman::inspect::replace_text(request, &["Header", "To"], "http://upstream/wsman")
        {
            let reread = ironwmi_wsman::inspect::RequestInfo::parse(&rewritten);
            assert!(
                reread.is_ok_and(|r| r.to == "http://upstream/wsman"),
                "rewrite broke {request:?}"
            );
        }
    }
    let mut repository = ironwmi_server::Repository::new();
    repository.add(
        "root\\cimv2",
        Instance::new("Win32_Process", "")
            .with("Name", Value::Text("cmd.exe".into()))
            .with("Handle", Value::Text("4".into())),
    );
    repository.add(
        "root\\cimv2",
        Instance::new("Win32_SessionProcess", "")
            .with(
                "Dependent",
                Value::Reference(ironwmi_wsman::Reference::new(
                    "root\\cimv2",
                    "Win32_Process",
                    &[("Handle", "4")],
                )),
            )
            .with(
                "Antecedent",
                Value::Reference(ironwmi_wsman::Reference::new(
                    "root\\cimv2",
                    "Win32_LogonSession",
                    &[("LogonId", "1")],
                )),
            ),
    );
    let mut responder = ironwmi_server::Responder::new(Arc::new(Mutex::new(repository)));
    let response = responder.respond(request);
    if let Err(e) = response::body(&response) {
        assert!(
            matches!(e, ironwmi_wsman::Error::Fault(_)),
            "the server answered with a malformed envelope: {e}\n{response}"
        );
    }
}
