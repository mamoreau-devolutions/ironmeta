//! `IWbemLoginClientID::SetClientInfo` and `IWbemBackupRestore(Ex)` ([MS-WMI] 3.1.4.8, 3.1.4.10, 3.1.4.11).
//! Their responses are `ORPCTHAT` and an HRESULT ([`crate::decode_status`]).
//!
//! [MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/

use ironmsrpc_core::{DecodeResult, EncodeResult};
use ironmsrpc_dcom::{OrpcThis, orpc_request};
use ironmsrpc_ndr::{NdrDecoder, WideString};

/// The stub of `IWbemLoginClientID::SetClientInfo`: the client's NetBIOS name and a number of its choice
/// (Windows sends its process id), before `NTLMLogin`.
pub fn set_client_info_request(orpc_this: &OrpcThis, machine: &str, process_id: i32) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |e| {
        e.write_value(&Some(WideString::from(machine)))?;
        e.write_i32(process_id);
        // lReserved.
        e.write_i32(0);
        Ok(())
    })
}

/// The parameters of `SetClientInfo`, after `ORPCTHIS`: the machine name (`None` when null) and the number.
pub fn read_set_client_info(d: &mut NdrDecoder<'_>) -> DecodeResult<(Option<String>, i32)> {
    let machine: Option<WideString> = d.read_value()?;
    let process_id = d.read_i32()?;
    let _reserved = d.read_i32()?;
    Ok((machine.map(|m| m.0), process_id))
}

/// The stub of `IWbemBackupRestore::Backup`: back the CIM database up to `file`, a path on the server.
pub fn backup_request(orpc_this: &OrpcThis, file: &str) -> EncodeResult<Vec<u8>> {
    file_request(orpc_this, file, 0)
}

/// The stub of `IWbemBackupRestore::Restore`: restore the CIM database from `file`. `flags` is
/// [`crate::flags::BACKUP_RESTORE_FORCE_SHUTDOWN`] (Windows refuses a restore without it).
pub fn restore_request(orpc_this: &OrpcThis, file: &str, flags: i32) -> EncodeResult<Vec<u8>> {
    file_request(orpc_this, file, flags)
}

fn file_request(orpc_this: &OrpcThis, file: &str, flags: i32) -> EncodeResult<Vec<u8>> {
    // `[in, string] LPCWSTR`: a reference pointer, so the string itself.
    orpc_request(orpc_this, |e| {
        e.write_value(&WideString::from(file))?;
        e.write_i32(flags);
        Ok(())
    })
}

/// The parameters of `Backup` and `Restore`, after `ORPCTHIS`: the file and the flags.
pub fn read_file_request(d: &mut NdrDecoder<'_>) -> DecodeResult<(String, i32)> {
    let file: WideString = d.read_value()?;
    Ok((file.0, d.read_i32()?))
}

/// The stub of `IWbemBackupRestoreEx::Pause` and `Resume`, which take no parameter.
pub fn pause_resume_request(orpc_this: &OrpcThis) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |_| Ok(()))
}

#[cfg(test)]
mod tests {
    use ironmsrpc_ndr::NdrSyntax;

    use super::*;

    fn params(stub: &[u8]) -> NdrDecoder<'_> {
        let mut d = NdrDecoder::new(NdrSyntax::Ndr20, stub);
        let _: OrpcThis = d.read_value().unwrap();
        d
    }

    #[test]
    fn requests() {
        let this = OrpcThis::new(ironmsrpc_core::Uuid::new(1, 0, 0, [0; 8]));
        let stub = set_client_info_request(&this, "CLIENT", 4242).unwrap();
        assert_eq!(
            read_set_client_info(&mut params(&stub)).unwrap(),
            (Some("CLIENT".into()), 4242)
        );

        let stub = backup_request(&this, "C:\\backup.rec").unwrap();
        assert_eq!(
            read_file_request(&mut params(&stub)).unwrap(),
            ("C:\\backup.rec".into(), 0)
        );
        let stub = restore_request(&this, "C:\\backup.rec", crate::flags::BACKUP_RESTORE_FORCE_SHUTDOWN).unwrap();
        assert_eq!(
            read_file_request(&mut params(&stub)).unwrap(),
            ("C:\\backup.rec".into(), 1)
        );

        let stub = pause_resume_request(&this).unwrap();
        assert!(params(&stub).read_u8().is_err(), "nothing after ORPCTHIS");
    }
}
