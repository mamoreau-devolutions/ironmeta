//! Security descriptors: owners and access control lists ([MS-SMB2] 3.3.5.20.3, 3.3.5.21.3).

use ironsmb_tokio::pdu::fscc::{AccessMask, SecurityInformation};
use ironsmb_tokio::pdu::{Dialect, NtStatus};
use ironsmb_tokio::{ClientConfig, OpenOptions};

use crate::common::Fixture;

pub(crate) const EVERYTHING: SecurityInformation = SecurityInformation::OWNER
    .union(SecurityInformation::GROUP)
    .union(SecurityInformation::DACL);

/// A descriptor with only an access control list, protected from inheritance, whose entries all let everyone in.
pub(crate) fn with_list(entries: u16) -> Vec<u8> {
    let size = 8 + 20 * entries;
    let mut out = vec![1, 0, 0x04, 0x90, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 2, 0];
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&entries.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    for _ in 0..entries {
        out.extend_from_slice(&[0, 0, 20, 0, 0xFF, 0x01, 0x1F, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
    }
    out
}

/// The owner and the access control list, empty when it has none.
pub(crate) fn parts_of(descriptor: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let at = |field: usize| u32::from_le_bytes(*descriptor[field..].first_chunk().expect("header")) as usize;
    let (owner, dacl) = (at(4), at(16));
    let part = |offset: usize, length: usize| {
        if offset == 0 {
            Vec::new()
        } else {
            descriptor[offset..offset + length].to_vec()
        }
    };
    let list = usize::from(u16::from_le_bytes([descriptor[dacl + 2], descriptor[dacl + 3]]));
    (
        part(owner, 8 + 4 * usize::from(descriptor[owner + 1])),
        part(dacl, list),
    )
}

#[tokio::test]
async fn access_control_lists() {
    for dialect in Dialect::ALL {
        let fixture = Fixture::start().await;
        let tree = fixture
            .tree(ClientConfig::default().with_dialect_range(dialect, dialect))
            .await;
        tree.write_file("a.txt", b"content").await.expect("write");
        let list = with_list(1);
        let rights = AccessMask::READ_CONTROL | AccessMask::WRITE_DAC | AccessMask::WRITE_OWNER;
        let file = tree
            .open("a.txt", &OpenOptions::new().access(rights))
            .await
            .expect("open");
        let (owner, _) = parts_of(&file.security(EVERYTHING).await.expect("security"));

        // The list changes, not the owner.
        file.set_security(SecurityInformation::DACL, list.clone())
            .await
            .expect("set the list");
        assert_eq!(file.security(SecurityInformation::DACL).await.expect("list"), list);
        let changed = file.security(EVERYTHING).await.expect("security");
        assert_eq!(parts_of(&changed), (owner, parts_of(&list).1));

        // Too long for the first buffer; with 2.0.2, for any.
        file.set_security(SecurityInformation::DACL, with_list(3275))
            .await
            .expect("set a long list");
        let long = file.security(EVERYTHING).await;
        if dialect == Dialect::SMB_2_0_2 {
            let error = long.expect_err("64 KiB at most");
            assert_eq!(error.status(), Some(NtStatus::BUFFER_TOO_SMALL));
        } else {
            assert!(long.expect("long list").len() > 65536);
        }

        let error = file
            .set_security(SecurityInformation::DACL, vec![0; 10])
            .await
            .expect_err("not a descriptor");
        assert_eq!(error.status(), Some(NtStatus::INVALID_PARAMETER));
        let error = file
            .set_security(SecurityInformation::OWNER, list.clone())
            .await
            .expect_err("no owner");
        assert_eq!(error.status(), Some(NtStatus::INVALID_PARAMETER));
        let error = file
            .security(SecurityInformation::SACL)
            .await
            .expect_err("no ACCESS_SYSTEM_SECURITY");
        assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED));
        file.set_security(SecurityInformation::DACL, list.clone())
            .await
            .expect("set the list");
        file.close().await.expect("close");

        let reading = OpenOptions::new().read(true);
        let file = tree.open("a.txt", &reading).await.expect("open");
        let error = file
            .set_security(SecurityInformation::DACL, list.clone())
            .await
            .expect_err("no WRITE_DAC");
        assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED));
        file.close().await.expect("close");

        // They follow a rename, and go with the file.
        tree.rename("a.txt", "b.txt", false).await.expect("rename");
        let file = tree.open("b.txt", &reading).await.expect("open");
        assert_eq!(file.security(SecurityInformation::DACL).await.expect("list"), list);
        file.close().await.expect("close");
        tree.remove_file("b.txt").await.expect("remove");
        tree.write_file("b.txt", b"content").await.expect("write");
        let file = tree.open("b.txt", &reading).await.expect("open");
        assert_ne!(file.security(SecurityInformation::DACL).await.expect("list"), list);
        file.close().await.expect("close");
    }
}
