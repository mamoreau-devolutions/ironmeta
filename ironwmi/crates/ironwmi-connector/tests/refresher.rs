//! A refresher whose server side was lost: the numbers of its entries are no longer theirs.

#![expect(clippy::unwrap_used, reason = "test code")]

use ironmsrpc_core::Uuid;
use ironmsrpc_dcom::{MInterfacePointer, ObjRef, ObjRefKind, OrpcThat, OrpcThis};
use ironmsrpc_ndr::{NdrEncoder, NdrSyntax};
use ironwmi_connector::{RefreshTarget, RefresherState};
use ironwmi_pdu::{ReconnectResult, RefreshInfo, RefreshedObject, RemoteRefreshResponse, WbemStatus};
use ironwmi_wmio::{CimBaseType, ClassPart, InstanceType, Property};

const FIRST: Uuid = Uuid::new(1, 0, 0, [0; 8]);
const SECOND: Uuid = Uuid::new(2, 0, 0, [0; 8]);

fn state() -> RefresherState {
    RefresherState::new("CLIENT", 42, Uuid::new(9, 9, 9, [9; 8]))
}

fn instance() -> InstanceType {
    InstanceType::of_class(ClassPart {
        name: Some("A".into()),
        properties: vec![Property::new("K", CimBaseType::String.into(), 0, 0)],
        ..ClassPart::default()
    })
}

fn objref() -> ObjRef {
    ObjRef {
        iid: ironwmi_pdu::IID_IWBEM_REMOTE_REFRESHER,
        kind: ObjRefKind::Custom {
            clsid: Uuid::new(3, 0, 0, [0; 8]),
            object_data: vec![1],
        },
    }
}

fn response(write: impl FnOnce(&mut NdrEncoder)) -> Vec<u8> {
    let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
    e.write_value(&OrpcThat {
        flags: 0,
        extensions: None,
    })
    .unwrap();
    write(&mut e);
    e.as_slice().to_vec()
}

fn add(state: &mut RefresherState, path: &str, refresher: Uuid, cancel_id: i32) -> u32 {
    let info = RefreshInfo::remote(&objref(), &instance().into(), refresher, cancel_id).unwrap();
    let stub = response(|e| {
        e.write_value(&info).unwrap();
        e.write_u32(1);
        e.write_u32(0);
    });
    state
        .add_response(&RefreshTarget::Object(path.into()), &stub)
        .unwrap()
        .id
}

/// Whether the refresher that the server has is a new one.
fn find(state: &mut RefresherState, refresher: Uuid) -> bool {
    let stub = response(|e| {
        e.write_value(&Some(MInterfacePointer::from_objref(&objref()))).unwrap();
        e.write_value(&refresher).unwrap();
        e.write_u32(1);
        e.write_u32(0);
    });
    state.get_remote_response(&stub).unwrap().1
}

fn reconnected(ids: &[i32], status: WbemStatus) -> Vec<u8> {
    response(|e| {
        let results: Vec<_> = ids.iter().map(|&id| ReconnectResult { id, status: 0 }).collect();
        e.write_value(&results).unwrap();
        e.write_u32(1);
        e.write_u32(status.0);
    })
}

/// The ids of the entries that get the objects numbered `ids`.
fn refresh(state: &RefresherState, ids: &[i32]) -> Vec<u32> {
    let instance = instance();
    let objects = ids
        .iter()
        .map(|&id| RefreshedObject::single(id, &instance.instance, &instance.class).unwrap())
        .collect();
    let stub = response(|e| {
        RemoteRefreshResponse {
            objects,
            status: WbemStatus::WBEM_S_NO_ERROR,
        }
        .encode(e)
        .unwrap();
    });
    state.refresh_response(&stub).unwrap().iter().map(|r| r.id).collect()
}

/// The call that adds the entries back failed: the next attempt must make it again.
#[test]
fn a_reconnection_that_failed_is_not_forgotten() {
    let mut state = state();
    add(&mut state, "A.K=1", FIRST, 1);
    assert!(!find(&mut state, FIRST));
    assert!(find(&mut state, SECOND));
    assert!(
        state
            .reconnect_response(&reconnected(&[], WbemStatus::WBEM_E_FAILED))
            .is_err()
    );
    assert!(find(&mut state, SECOND));
    state
        .reconnect_response(&reconnected(&[5], WbemStatus::WBEM_S_NO_ERROR))
        .unwrap();
    assert!(!find(&mut state, SECOND));
}

/// An entry added to another refresher has the number that an earlier entry had in the first.
#[test]
fn values_are_those_of_their_entry() {
    let mut state = state();
    let earlier = add(&mut state, "A.K=1", FIRST, 1);
    let later = add(&mut state, "A.K=2", SECOND, 1);
    assert_eq!(refresh(&state, &[1]), [later]);

    // The earlier one still has to go back.
    assert!(find(&mut state, SECOND));
    state
        .reconnect_response(&reconnected(&[2, 3], WbemStatus::WBEM_S_NO_ERROR))
        .unwrap();
    assert!(!find(&mut state, SECOND));
    assert_eq!(refresh(&state, &[2, 3]), [earlier, later]);
}

/// To stop an entry that the server lost would stop the one that has its number now.
#[test]
fn a_lost_entry_is_removed_without_the_server() {
    let mut state = state();
    let this = OrpcThis::new(Uuid::new(4, 0, 0, [0; 8]));
    let earlier = add(&mut state, "A.K=1", FIRST, 1);
    let later = add(&mut state, "A.K=2", SECOND, 1);
    assert_eq!(state.remove(&this, earlier).unwrap(), None);
    assert!(state.remove(&this, later).unwrap().is_some());
}
