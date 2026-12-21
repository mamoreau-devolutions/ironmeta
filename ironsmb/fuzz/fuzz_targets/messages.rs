//! Every decoder that reads what a peer sent: SMB2 requests and responses, compound chains, transform headers,
//! DFS referrals, network interfaces, DCE/RPC PDUs and share enumerations.

#![no_main]

use ironsmb_pdu::dfs::{DfsReferralRequest, DfsReferralResponse};
use ironsmb_pdu::network::NetworkInterfaceInfo;
use ironsmb_pdu::rpc::{NetShareEnumRequest, NetShareEnumResponse, Pdu};
use ironsmb_pdu::{Message, ReadCursor, TransformHeader, split_compound};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(messages) = split_compound(data) {
        for message in messages {
            let _ = Message::decode_request(message);
            let _ = Message::decode_response(message);
        }
    }
    let _ = TransformHeader::decode(&mut ReadCursor::new(data));
    let _ = DfsReferralRequest::decode(data);
    let _ = DfsReferralResponse::decode(data);
    let _ = NetworkInterfaceInfo::decode_list(data);
    let _ = Pdu::decode(data);
    let _ = NetShareEnumRequest::decode(data);
    let _ = NetShareEnumResponse::decode(data);
});
