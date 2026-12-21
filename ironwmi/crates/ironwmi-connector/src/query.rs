//! WQL queries: `IWbemServices::ExecQuery`, then pages of `IEnumWbemClassObject::Next`.

use ironmsrpc_core::Uuid;
use ironmsrpc_dcom::{ObjRef, OrpcThis};
use ironwmi_pdu::{
    EnumNextResponse, InterfaceResponse, OPNUM_ENUM_NEXT, OPNUM_EXEC_QUERY, OPNUM_GET_SMART_ENUM,
    OPNUM_SMART_ENUM_NEXT, ObjectArrayDecoder, SmartNextResponse, WbemStatus, enum_next_request, exec_query_request,
    flags, get_smart_enum_request, smart_next_request,
};
use ironwmi_wmio::{Encoding, EncodingUnit, InstanceType};

use crate::error::{Error, Result, check};
use ironwmi_pdu::WbemContext;
use ironwmi_pdu::{
    OPNUM_ENUM_CLONE, OPNUM_ENUM_RESET, OPNUM_ENUM_SKIP, OPNUM_EXEC_NOTIFICATION_QUERY, decode_status,
    enum_reset_request, enum_skip_request,
};

/// A WQL query, run semisynchronously with a forward-only enumerator.
#[derive(Debug, Clone, PartialEq)]
pub struct Query {
    pub text: String,
    /// `lFlags` of `ExecQuery`: `RETURN_IMMEDIATELY | FORWARD_ONLY` by default.
    pub flags: i32,
    /// The `IWbemContext` sent with the call.
    pub context: Option<WbemContext>,
}

impl Query {
    pub const OPNUM: u16 = OPNUM_EXEC_QUERY;

    pub fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            flags: flags::RETURN_IMMEDIATELY | flags::FORWARD_ONLY,
            context: None,
        }
    }

    /// The stub of the `ExecQuery` request.
    pub fn request(&self, orpc_this: &OrpcThis) -> Result<Vec<u8>> {
        Ok(exec_query_request(
            orpc_this,
            "WQL",
            &self.text,
            self.flags,
            self.context.as_ref(),
        )?)
    }

    /// The `IEnumWbemClassObject` reference of the response; the caller owns its references.
    pub fn response(stub: &[u8]) -> Result<ObjRef> {
        let response = InterfaceResponse::decode(stub)?;
        check("IWbemServices::ExecQuery", response.status)?;
        response
            .interface
            .ok_or_else(|| Error::Protocol("ExecQuery succeeded without IEnumWbemClassObject".into()))
    }
}

/// A WQL event query (`IWbemServices::ExecNotificationQuery`), such as
/// `SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'`. The server
/// accepts it only semisynchronously with a forward-only enumerator; read the events with
/// `IEnumWbemClassObject::Next` and a timeout ([`QueryEnumeration::with_timeout`]): a page that times out
/// holds the events received so far, and the enumeration never ends by itself.
#[derive(Debug, Clone, PartialEq)]
pub struct NotificationQuery {
    pub text: String,
    /// `RETURN_IMMEDIATELY | FORWARD_ONLY`, which the server requires.
    pub flags: i32,
    /// The `IWbemContext` sent with the call.
    pub context: Option<WbemContext>,
}

impl NotificationQuery {
    pub const OPNUM: u16 = OPNUM_EXEC_NOTIFICATION_QUERY;

    pub fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            flags: flags::RETURN_IMMEDIATELY | flags::FORWARD_ONLY,
            context: None,
        }
    }

    /// The stub of the request, laid out as that of `ExecQuery`.
    pub fn request(&self, orpc_this: &OrpcThis) -> Result<Vec<u8>> {
        Ok(exec_query_request(
            orpc_this,
            "WQL",
            &self.text,
            self.flags,
            self.context.as_ref(),
        )?)
    }

    /// The `IEnumWbemClassObject` reference of the response; the caller owns its references.
    pub fn response(stub: &[u8]) -> Result<ObjRef> {
        let response = InterfaceResponse::decode(stub)?;
        check("IWbemServices::ExecNotificationQuery", response.status)?;
        response
            .interface
            .ok_or_else(|| Error::Protocol("ExecNotificationQuery succeeded without IEnumWbemClassObject".into()))
    }
}

/// A page of results.
#[derive(Debug, Clone, PartialEq)]
pub struct Page {
    pub objects: Vec<EncodingUnit>,
    /// The enumeration has no more objects.
    pub done: bool,
}

impl Page {
    /// The instances of the page; classes (which a schema query returns) are skipped.
    pub fn instances(&self) -> impl Iterator<Item = &InstanceType> {
        self.objects.iter().filter_map(|unit| match &unit.object.encoding {
            Encoding::Instance(instance) => Some(instance),
            Encoding::Class(_) => None,
        })
    }
}

/// The paging of an `IEnumWbemClassObject`: call `IEnumWbemClassObject::Next` with [`QueryEnumeration::request`]
/// until a page is [`Page::done`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryEnumeration {
    batch_size: u32,
    timeout: i32,
    done: bool,
}

impl Default for QueryEnumeration {
    fn default() -> Self {
        Self::new(64)
    }
}

impl QueryEnumeration {
    pub const OPNUM: u16 = OPNUM_ENUM_NEXT;

    pub fn new(batch_size: u32) -> Self {
        Self {
            batch_size: batch_size.max(1),
            timeout: ironwmi_pdu::WBEM_INFINITE,
            done: false,
        }
    }

    /// Milliseconds the server may wait for a page; [`WBEM_INFINITE`](ironwmi_pdu::WBEM_INFINITE) by default.
    #[must_use]
    pub fn with_timeout(mut self, timeout: i32) -> Self {
        self.timeout = timeout;
        self
    }

    /// Objects asked for per page.
    pub fn batch_size(&self) -> u32 {
        self.batch_size
    }

    pub fn timeout(&self) -> i32 {
        self.timeout
    }

    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Pages again from the start, after `IEnumWbemClassObject::Reset`.
    pub fn restart(&mut self) {
        self.done = false;
    }

    /// The stub of the next `Next` request; `None` once the enumeration is done.
    pub fn request(&self, orpc_this: &OrpcThis) -> Result<Option<Vec<u8>>> {
        if self.done {
            return Ok(None);
        }
        Ok(Some(enum_next_request(orpc_this, self.timeout, self.batch_size)?))
    }

    /// Takes the response of `Next`.
    ///
    /// `WBEM_S_FALSE` (fewer objects than asked for) ends the enumeration; `WBEM_S_TIMEDOUT` returns the
    /// objects received so far and keeps it going.
    pub fn response(&mut self, stub: &[u8]) -> Result<Page> {
        let response = EnumNextResponse::decode(stub)?;
        check("IEnumWbemClassObject::Next", response.status)?;
        let done = page_done(response.status, response.objects.is_empty());
        self.done = done;
        Ok(Page {
            objects: response.objects,
            done,
        })
    }
}

/// The other calls of an `IEnumWbemClassObject`: `Reset`, `Skip` and `Clone` ([MS-WMI] 3.1.4.4). A
/// forward-only enumerator (the default flags of queries and enumerations) refuses `Reset` and `Clone`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnumeratorControl;

impl EnumeratorControl {
    pub const RESET_OPNUM: u16 = OPNUM_ENUM_RESET;
    pub const SKIP_OPNUM: u16 = OPNUM_ENUM_SKIP;
    pub const CLONE_OPNUM: u16 = OPNUM_ENUM_CLONE;

    /// The stub of `Reset`; the response goes to [`EnumeratorControl::reset_response`].
    pub fn reset_request(orpc_this: &OrpcThis) -> Result<Vec<u8>> {
        Ok(enum_reset_request(orpc_this)?)
    }

    pub fn reset_response(stub: &[u8]) -> Result<()> {
        check("IEnumWbemClassObject::Reset", decode_status(stub)?)
    }

    /// The stub of `Skip`: passes over `count` objects, waiting at most `timeout` milliseconds.
    pub fn skip_request(orpc_this: &OrpcThis, timeout: i32, count: u32) -> Result<Vec<u8>> {
        Ok(enum_skip_request(orpc_this, timeout, count)?)
    }

    /// The status of `Skip`: `WBEM_S_FALSE` when fewer objects than asked for remained, `WBEM_S_TIMEDOUT` when
    /// the time ran out first.
    pub fn skip_response(stub: &[u8]) -> Result<WbemStatus> {
        let status = decode_status(stub)?;
        check("IEnumWbemClassObject::Skip", status)?;
        Ok(status)
    }

    /// The stub of `Clone`; the response goes to [`EnumeratorControl::clone_response`].
    pub fn clone_request(orpc_this: &OrpcThis) -> Result<Vec<u8>> {
        Ok(enum_reset_request(orpc_this)?)
    }

    /// The copy of the enumerator, at the same position; the caller owns its references.
    pub fn clone_response(stub: &[u8]) -> Result<ObjRef> {
        let response = InterfaceResponse::decode(stub)?;
        check("IEnumWbemClassObject::Clone", response.status)?;
        response
            .interface
            .ok_or_else(|| Error::Protocol("Clone succeeded without IEnumWbemClassObject".into()))
    }
}

fn page_done(status: WbemStatus, empty: bool) -> bool {
    match status {
        WbemStatus::WBEM_S_TIMEDOUT => false,
        WbemStatus::WBEM_S_NO_ERROR => empty,
        _ => true,
    }
}

/// The paging of the network-optimized enumerator ([MS-WMI] 3.2.4.1.1): query `IWbemFetchSmartEnum` on the
/// `IEnumWbemClassObject` of a query, call [`SmartEnumeration::fetch_request`] on it for an
/// `IWbemWCOSmartEnum`, then call `IWbemWCOSmartEnum::Next` with [`SmartEnumeration::request`] until a page
/// is [`Page::done`]. Each class travels once per enumeration, so pages are smaller than with
/// [`QueryEnumeration`].
#[derive(Debug, Clone)]
pub struct SmartEnumeration {
    proxy_guid: Uuid,
    batch_size: u32,
    timeout: i32,
    done: bool,
    decoder: ObjectArrayDecoder,
}

impl SmartEnumeration {
    /// `IWbemFetchSmartEnum::GetSmartEnum`.
    pub const FETCH_OPNUM: u16 = OPNUM_GET_SMART_ENUM;
    /// `IWbemWCOSmartEnum::Next`.
    pub const OPNUM: u16 = OPNUM_SMART_ENUM_NEXT;

    /// `proxy_guid` identifies the client to the server: a random GUID.
    pub fn new(proxy_guid: Uuid, batch_size: u32) -> Self {
        Self {
            proxy_guid,
            batch_size: batch_size.max(1),
            timeout: ironwmi_pdu::WBEM_INFINITE,
            done: false,
            decoder: ObjectArrayDecoder::new(),
        }
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: i32) -> Self {
        self.timeout = timeout;
        self
    }

    /// Objects asked for per page.
    pub fn batch_size(&self) -> u32 {
        self.batch_size
    }

    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Pages again from the start, after `IEnumWbemClassObject::Reset`; the classes received so far are kept,
    /// since the server does not send them again.
    pub fn restart(&mut self) {
        self.done = false;
    }

    /// The stub of `IWbemFetchSmartEnum::GetSmartEnum`.
    pub fn fetch_request(orpc_this: &OrpcThis) -> Result<Vec<u8>> {
        Ok(get_smart_enum_request(orpc_this)?)
    }

    /// The `IWbemWCOSmartEnum` reference of the `GetSmartEnum` response; the caller owns its references.
    pub fn fetch_response(stub: &[u8]) -> Result<ObjRef> {
        let response = InterfaceResponse::decode(stub)?;
        check("IWbemFetchSmartEnum::GetSmartEnum", response.status)?;
        response
            .interface
            .ok_or_else(|| Error::Protocol("GetSmartEnum succeeded without IWbemWCOSmartEnum".into()))
    }

    /// The stub of the next `IWbemWCOSmartEnum::Next` request; `None` once the enumeration is done.
    pub fn request(&self, orpc_this: &OrpcThis) -> Result<Option<Vec<u8>>> {
        if self.done {
            return Ok(None);
        }
        Ok(Some(smart_next_request(
            orpc_this,
            self.proxy_guid,
            self.timeout,
            self.batch_size,
        )?))
    }

    /// Takes the response of `IWbemWCOSmartEnum::Next`, with the same paging rules as
    /// [`QueryEnumeration::response`].
    pub fn response(&mut self, stub: &[u8]) -> Result<Page> {
        let response = SmartNextResponse::decode(stub)?;
        check("IWbemWCOSmartEnum::Next", response.status)?;
        let objects = match response.buffer.as_deref() {
            Some(buffer) if !buffer.is_empty() => self.decoder.decode(buffer)?,
            _ => Vec::new(),
        };
        if objects.len() != response.returned as usize {
            return Err(Error::Protocol(format!(
                "IWbemWCOSmartEnum::Next announced {} objects and sent {}",
                response.returned,
                objects.len()
            )));
        }
        let done = page_done(response.status, objects.is_empty());
        self.done = done;
        Ok(Page { objects, done })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironmsrpc_core::Uuid;
    use ironmsrpc_dcom::{MInterfacePointer, ObjRefKind, OrpcThat};
    use ironmsrpc_ndr::{ConformantVaryingArray, NdrEncoder, NdrSyntax};
    use ironwmi_wmio::{ClassPart, InstancePart, ObjectBlock, encode_vec};

    fn next_response(count: usize, status: u32) -> Vec<u8> {
        let unit = EncodingUnit {
            object: ObjectBlock::instance(InstanceType {
                class: ClassPart {
                    name: Some("C".into()),
                    ..ClassPart::default()
                },
                instance: InstancePart {
                    class_name: "C".into(),
                    ..InstancePart::default()
                },
            }),
        };
        let pointer = MInterfacePointer::from_objref(&ObjRef {
            iid: ironwmi_pdu::IID_IWBEM_CLASS_OBJECT,
            kind: ObjRefKind::Custom {
                clsid: ironwmi_pdu::CLSID_WBEM_CLASS_OBJECT_UNMARSHALER,
                object_data: encode_vec(&unit).unwrap(),
            },
        });
        let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
        e.write_value(&OrpcThat {
            flags: 0,
            extensions: None,
        })
        .unwrap();
        e.write_value(&ConformantVaryingArray {
            max_count: 2,
            offset: 0,
            items: vec![Some(pointer); count],
        })
        .unwrap();
        e.write_u32(count as u32);
        e.write_u32(status);
        e.into_inner()
    }

    #[test]
    fn paging_ends_on_s_false() {
        let this = OrpcThis::new(Uuid::new(1, 0, 0, [0; 8]));
        let mut enumeration = QueryEnumeration::new(2);
        assert!(enumeration.request(&this).unwrap().is_some());

        let page = enumeration.response(&next_response(2, 0)).unwrap();
        assert_eq!((page.objects.len(), page.done), (2, false));
        assert_eq!(page.instances().count(), 2);

        let page = enumeration.response(&next_response(0, 0x0004_0004)).unwrap();
        assert!(!page.done);

        let page = enumeration.response(&next_response(1, 1)).unwrap();
        assert_eq!((page.objects.len(), page.done), (1, true));
        assert!(enumeration.is_done());
        assert!(enumeration.request(&this).unwrap().is_none());
    }

    #[test]
    fn failures_are_errors() {
        let mut enumeration = QueryEnumeration::new(2);
        let error = enumeration.response(&next_response(0, 0x8004_1017)).unwrap_err();
        assert_eq!(error.status(), Some(WbemStatus::WBEM_E_INVALID_QUERY));
    }
}
