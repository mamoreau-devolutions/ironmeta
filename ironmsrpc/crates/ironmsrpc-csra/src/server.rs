//! The administration of the CA in memory of `ironmsrpc-icpr`, for tests.
//!
//! A request that a client of [MS-WCCE] or [MS-ICPR] sent to the CA shows here, and what is decided here is what the
//! client gets.

use core::fmt;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use ironmsrpc_core::Uuid;
use ironmsrpc_icpr::server::{CertificationAuthority, RequestRecord};
use ironmsrpc_icpr::{CertTransBlob, disposition, property, read_templates, status as ca_status};
use ironmsrpc_ndr::{NdrDecode, NdrDecoder, NdrEncoder, WideString};
use ironmsrpc_pdu::{AuthLevel, status as rpc_status};
use ironmsrpc_server::CallInfo;
use ironmsrpc_server::dcom::{ComClass, ComObject, DcomServer};

use crate::constants::{
    CLSID_CERT_ADMIN, IID_CERT_ADMIN, IID_CERT_ADMIN2, RELEASE_FROM_HOLD, RevocationReason, column, opnum,
    request_disposition, status,
};
use crate::security::{CaPermissions, CaRights};
use crate::table::{Attribute, Cell, Column, FileTime, ResultRow, RowPage, Value, ValueType, write_column_ids};
use crate::view::{Restriction, SeekOperator, SortOrder, ViewQuery};

/// A CRL that an administrator had the CA publish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Publication {
    /// [`crl_flags`](crate::crl_flags).
    pub flags: u32,
    /// 0 for the settings of the CA.
    pub next_update: FileTime,
}

#[derive(Default)]
struct State {
    /// By account.
    rights: BTreeMap<String, CaRights>,
    permissions: Vec<u8>,
    /// The reason and the date, by request.
    revocations: BTreeMap<u32, (u32, FileTime)>,
    publications: Vec<Publication>,
    crl: Vec<u8>,
}

/// The administration of a CA.
pub struct CaAdministration {
    ca: Arc<CertificationAuthority>,
    state: Mutex<State>,
}

impl fmt::Debug for CaAdministration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaAdministration")
            .field("ca", &self.ca)
            .finish_non_exhaustive()
    }
}

/// The columns of the requests. A real CA has many more.
const COLUMNS: [(&str, ValueType); 16] = [
    (column::REQUEST_ID, ValueType::Integer),
    (column::RAW_REQUEST, ValueType::Binary),
    (column::DISPOSITION, ValueType::Integer),
    (column::DISPOSITION_MESSAGE, ValueType::Text),
    (column::STATUS_CODE, ValueType::Integer),
    (column::REVOKED_WHEN, ValueType::Date),
    (column::REVOKED_EFFECTIVE_WHEN, ValueType::Date),
    (column::REVOKED_REASON, ValueType::Integer),
    (column::REQUESTER_NAME, ValueType::Text),
    (column::CALLER_NAME, ValueType::Text),
    (column::RAW_CERTIFICATE, ValueType::Binary),
    (column::CERTIFICATE_TEMPLATE, ValueType::Text),
    (column::SERIAL_NUMBER, ValueType::Text),
    (column::NOT_BEFORE, ValueType::Date),
    (column::NOT_AFTER, ValueType::Date),
    (column::COMMON_NAME, ValueType::Text),
];

/// The number of the first column, as on Windows.
const FIRST_COLUMN: u32 = 0x1000;

fn position(index: usize) -> u32 {
    u32::try_from(index).unwrap_or(u32::MAX)
}

fn columns() -> Vec<Column> {
    let columns = COLUMNS
        .iter()
        .zip(FIRST_COLUMN..)
        .map(|((name, value_type), index)| Column {
            index,
            value_type: *value_type,
            indexed: index == FIRST_COLUMN,
            max_length: 4096,
            name: (*name).to_owned(),
            display_name: name.trim_start_matches("Request.").to_owned(),
        });
    columns.collect()
}

fn column_at(index: u32) -> Result<(&'static str, ValueType), u32> {
    let index = index.checked_sub(FIRST_COLUMN);
    let index = index.and_then(|index| usize::try_from(index).ok());
    let column = index.and_then(|index| COLUMNS.get(index));
    column.copied().ok_or(ca_status::E_INVALIDARG)
}

impl CaAdministration {
    /// The administration of `ca`. Nobody may do anything before [`set_rights`](Self::set_rights).
    pub fn new(ca: &Arc<CertificationAuthority>) -> Arc<Self> {
        Arc::new(Self {
            ca: Arc::clone(ca),
            state: Mutex::default(),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What an account, `DOMAIN\user`, may do. The permissions that the CA shows are separate.
    pub fn set_rights(&self, account: &str, rights: CaRights) {
        self.state().rights.insert(account.to_owned(), rights);
    }

    /// The permissions that the CA shows.
    pub fn show_permissions(&self, permissions: &CaPermissions) {
        self.state().permissions = write_permissions(permissions);
    }

    /// What `GetCRL` gives: the CA makes no CRL itself.
    pub fn set_crl(&self, crl: &[u8]) {
        self.state().crl = crl.to_vec();
    }

    pub fn publications(&self) -> Vec<Publication> {
        self.state().publications.clone()
    }

    /// The class `CCertAdminD`.
    pub fn com_class(self: &Arc<Self>) -> ComClass {
        let administration = Arc::clone(self);
        ComClass::new(CLSID_CERT_ADMIN, vec![IID_CERT_ADMIN, IID_CERT_ADMIN2], move || {
            Arc::new(Object {
                administration: Arc::clone(&administration),
                view: Mutex::default(),
            })
        })
    }

    /// A DCOM server that has the CA for its clients, and its administration.
    pub fn dcom(self: &Arc<Self>) -> Arc<DcomServer> {
        DcomServer::new(vec![self.ca.com_class(), self.com_class()])
    }

    fn rights_of(&self, call: &CallInfo<'_>) -> CaRights {
        if call.auth_level < AuthLevel::PKT_PRIVACY {
            return CaRights::default();
        }
        let state = self.state();
        let rights = call.client.and_then(|client| state.rights.get(client));
        rights.copied().unwrap_or_default()
    }

    fn check(&self, call: &CallInfo<'_>, authority: Option<&str>, needed: CaRights) -> Result<(), u32> {
        if !self.rights_of(call).contains(needed) {
            Err(ca_status::E_ACCESSDENIED)
        } else if authority.is_some_and(|name| name.eq_ignore_ascii_case(self.ca.name())) {
            Ok(())
        } else {
            Err(ca_status::E_INVALIDARG)
        }
    }

    fn record(&self, request_id: u32) -> Option<RequestRecord> {
        let mut records = self.ca.records().into_iter();
        records.find(|record| record.received.id == request_id)
    }

    /// The disposition of a request that is approved.
    fn approve(&self, request_id: u32) -> u32 {
        if self.record(request_id).is_none() {
            status::PROPERTY_EMPTY
        } else if self.ca.approve(request_id) {
            disposition::ISSUED
        } else {
            status::BAD_REQUEST_STATUS
        }
    }

    fn deny(&self, request_id: u32) -> Result<(), u32> {
        if self.record(request_id).is_none() {
            return Err(status::PROPERTY_EMPTY);
        }
        let denied = self.ca.deny(request_id);
        denied.then_some(()).ok_or(status::BAD_REQUEST_STATUS)
    }

    /// Case matters, as on Windows.
    fn by_serial_number(&self, serial_number: &str) -> Option<RequestRecord> {
        let mut records = self.ca.records().into_iter();
        records.find(|record| record.serial_number.as_deref() == Some(serial_number))
    }

    fn revoke(&self, serial_number: &str, reason: u32, when: FileTime) -> Result<(), u32> {
        let hold = RevocationReason::CertificateHold.value();
        let record = self.by_serial_number(serial_number).ok_or(status::PROPERTY_EMPTY)?;
        let id = record.received.id;
        let mut state = self.state();
        let before = state.revocations.get(&id).map(|(reason, _)| *reason);
        match (reason, before) {
            (RELEASE_FROM_HOLD, Some(before)) if before == hold => {
                self.ca.restore(id);
                state.revocations.remove(&id);
                Ok(())
            }
            (RELEASE_FROM_HOLD, _) => Err(status::INVALID_DATA),
            (new, Some(before)) if new == hold && before != hold => Err(status::INVALID_DATA),
            (0..=6 | 8, _) => {
                self.ca.revoke(id);
                state.revocations.insert(id, (reason, when));
                Ok(())
            }
            _ => Err(ca_status::E_INVALIDARG),
        }
    }

    /// The reason and the disposition of `IsValidCertificate`.
    fn certificate_state(&self, serial_number: &str) -> (u32, u32) {
        let Some(record) = self.by_serial_number(serial_number) else {
            return (0, 4);
        };
        let state = self.state();
        match state.revocations.get(&record.received.id) {
            Some((reason, when)) if *when <= FileTime::from_system_time(SystemTime::now()) => (*reason, 2),
            _ => (0, 3),
        }
    }

    fn value(&self, record: &RequestRecord, name: &str) -> Option<Value> {
        // The validity of every certificate of the CA.
        const NOT_BEFORE: u64 = 132_223_104_000_000_000;
        const NOT_AFTER: u64 = 141_375_456_000_000_000;
        let issued = record.certificate.is_some();
        let summary = &record.received.summary;
        let revocation = self.state().revocations.get(&record.received.id).copied();
        let text = |text: &str| Some(Value::Text(text.to_owned()));
        match name {
            column::REQUEST_ID => Some(Value::Integer(record.received.id)),
            column::RAW_REQUEST => Some(Value::Binary(record.request.clone())),
            column::DISPOSITION => Some(Value::Integer(match record.disposition {
                disposition::ISSUED => request_disposition::ISSUED,
                disposition::UNDER_SUBMISSION => request_disposition::WAITING,
                disposition::REVOKED => request_disposition::REVOKED,
                disposition::DENIED => request_disposition::DENIED,
                _ => request_disposition::FAILED,
            })),
            column::DISPOSITION_MESSAGE => match record.disposition {
                disposition::ISSUED => text("Issued"),
                disposition::UNDER_SUBMISSION => text("Taken Under Submission"),
                disposition::REVOKED => text("Revoked"),
                _ => text("Denied"),
            },
            column::STATUS_CODE => Some(Value::Integer(if record.disposition > 0xFFFF {
                record.disposition
            } else {
                0
            })),
            column::REVOKED_WHEN | column::REVOKED_EFFECTIVE_WHEN => revocation.map(|(_, when)| Value::Date(when)),
            column::REVOKED_REASON => revocation.map(|(reason, _)| Value::Integer(reason)),
            column::REQUESTER_NAME => text(summary.on_behalf_of.as_ref().unwrap_or(&record.received.caller)),
            column::CALLER_NAME => text(&record.received.caller),
            column::RAW_CERTIFICATE => record.certificate.clone().map(Value::Binary),
            column::CERTIFICATE_TEMPLATE => summary.templates.first().and_then(|template| text(template)),
            column::SERIAL_NUMBER => record.serial_number.clone().map(Value::Text),
            column::NOT_BEFORE => issued.then_some(Value::Date(FileTime(NOT_BEFORE))),
            column::NOT_AFTER => issued.then_some(Value::Date(FileTime(NOT_AFTER))),
            column::COMMON_NAME => issued.then(|| Value::Text(record.received.caller.clone())),
            _ => None,
        }
    }

    /// The rows of a view, all of them.
    fn select(&self, query: &ViewQuery) -> Result<Vec<ResultRow>, u32> {
        for index in &query.columns {
            column_at(*index)?;
        }
        let mut restrictions = Vec::new();
        let mut sorted_by = None;
        for restriction in &query.restrictions {
            let (name, value_type) = column_at(restriction.column)?;
            let value = Value::from_bytes(value_type, &restriction.value).ok_or(ca_status::E_INVALIDARG)?;
            if restriction.sort != SortOrder::None && sorted_by.replace((name, restriction.sort)).is_some() {
                return Err(ca_status::E_INVALIDARG);
            }
            restrictions.push((name, restriction, value));
        }
        let mut records = self.ca.records();
        records.retain(|record| {
            let holds = |(name, restriction, value): &(&str, &Restriction, Value)| {
                let own = self.value(record, name);
                own.is_some_and(|own| compares(&own, restriction.operator, value))
            };
            restrictions.iter().all(holds)
        });
        if let Some((name, sort)) = sorted_by {
            records.sort_by_key(|record| self.value(record, name).as_ref().map(sort_key));
            if sort == SortOrder::Descending {
                records.reverse();
            }
        }
        let row = |record: &RequestRecord| {
            let cells = query.columns.iter().map(|index| {
                let (name, value_type) = column_at(*index)?;
                Ok(Cell {
                    column: *index,
                    value_type,
                    value: self.value(record, name),
                })
            });
            Ok(ResultRow {
                id: record.received.id,
                cells: cells.collect::<Result<_, u32>>()?,
            })
        };
        records.iter().map(row).collect()
    }

    fn set_templates(&self, text: &str) -> Result<(), u32> {
        let templates = read_templates(text);
        let names: Vec<_> = templates.iter().map(|(name, _)| name.as_str()).collect();
        let kept = !names.is_empty() && self.ca.keep_templates(&names);
        kept.then_some(()).ok_or(ca_status::E_INVALIDARG)
    }
}

/// Bytes in the order of the values, for values of one type.
fn sort_key(value: &Value) -> Vec<u8> {
    match value {
        Value::Integer(value) => value.to_be_bytes().to_vec(),
        Value::Date(time) => time.0.to_be_bytes().to_vec(),
        Value::Binary(bytes) => bytes.clone(),
        Value::Text(text) => text.to_lowercase().into_bytes(),
    }
}

fn compares(own: &Value, operator: SeekOperator, value: &Value) -> bool {
    let order = sort_key(own).cmp(&sort_key(value));
    match operator {
        SeekOperator::Equal => order.is_eq(),
        SeekOperator::Less => order.is_lt(),
        SeekOperator::LessOrEqual => order.is_le(),
        SeekOperator::GreaterOrEqual => order.is_ge(),
        SeekOperator::Greater => order.is_gt(),
    }
}

/// A self-relative security descriptor with a DACL only.
fn write_permissions(permissions: &CaPermissions) -> Vec<u8> {
    let Some(entries) = &permissions.entries else {
        let mut descriptor = vec![1, 0, 0x04, 0x80];
        descriptor.resize(20, 0);
        return descriptor;
    };
    let mut aces = Vec::new();
    for entry in entries {
        let parts = &entry.sid.sub_authority;
        let size = u16::try_from(16 + parts.len() * 4).unwrap_or(u16::MAX);
        aces.extend([u8::from(!entry.allowed), 0]);
        aces.extend(size.to_le_bytes());
        aces.extend(entry.rights.0.to_le_bytes());
        aces.extend([entry.sid.revision, entry.sid.sub_authority_count]);
        aces.extend(entry.sid.identifier_authority);
        aces.extend(parts.iter().copied().flat_map(u32::to_le_bytes));
    }
    let short = |value: usize| u16::try_from(value).unwrap_or(u16::MAX).to_le_bytes();
    let mut descriptor = vec![1, 0, 0x04, 0x80];
    descriptor.resize(16, 0);
    descriptor.extend(20_u32.to_le_bytes());
    descriptor.extend([2, 0]);
    descriptor.extend(short(aces.len() + 8));
    descriptor.extend(short(entries.len()));
    descriptor.extend([0, 0]);
    descriptor.extend(aces);
    descriptor
}

/// An object of a client, which has one view.
struct Object {
    administration: Arc<CaAdministration>,
    view: Mutex<Option<Vec<ResultRow>>>,
}

fn bad<E>(_: E) -> u32 {
    rpc_status::RPC_X_BAD_STUB_DATA
}

fn read<T: NdrDecode>(params: &mut NdrDecoder<'_>) -> Result<T, u32> {
    params.read_value().map_err(bad)
}

fn read_text(params: &mut NdrDecoder<'_>) -> Result<Option<String>, u32> {
    Ok(read::<Option<WideString>>(params)?.map(|text| text.0))
}

fn read_time(params: &mut NdrDecoder<'_>) -> Result<FileTime, u32> {
    let (low, high): (u32, u32) = (read(params)?, read(params)?);
    Ok(FileTime(u64::from(high) << 32 | u64::from(low)))
}

fn write_status(results: &mut NdrEncoder, result: Result<(), u32>) -> Result<(), u32> {
    results.write_value(&result.err().unwrap_or(0)).map_err(bad)
}

fn write_numbers<const COUNT: usize>(results: &mut NdrEncoder, numbers: Result<[u32; COUNT], u32>) -> Result<(), u32> {
    for number in numbers.unwrap_or([0; COUNT]) {
        results.write_value(&number).map_err(bad)?;
    }
    write_status(results, numbers.map(|_| ()))
}

fn write_blob(results: &mut NdrEncoder, blob: Result<CertTransBlob, u32>) -> Result<(), u32> {
    let (blob, result) = match blob {
        Ok(blob) => (blob, Ok(())),
        Err(status) => (CertTransBlob::default(), Err(status)),
    };
    blob.write(results).map_err(bad)?;
    write_status(results, result)
}

/// Writes a count, a table and the status.
fn write_table(results: &mut NdrEncoder, table: Result<(usize, Vec<u8>), u32>) -> Result<(), u32> {
    let (count, blob) = match table {
        Ok((count, bytes)) => (count, Ok(bytes.into())),
        Err(status) => (0, Err(status)),
    };
    results.write_value(&position(count)).map_err(bad)?;
    write_blob(results, blob)
}

/// The entries that a client asks for by the number of the first and how many.
fn window<T: Clone>(entries: &[T], start: u32, count: u32) -> Vec<T> {
    let size = |value: u32| usize::try_from(value).unwrap_or(usize::MAX);
    entries.iter().skip(size(start)).take(size(count)).cloned().collect()
}

impl Object {
    fn rows(&self, start: u32, count: u32) -> Result<(usize, Vec<u8>), u32> {
        let view = self.view.lock().unwrap_or_else(PoisonError::into_inner);
        let all = view.as_ref().ok_or(status::INVALID_HANDLE)?;
        let start = start.checked_sub(1).ok_or(ca_status::E_INVALIDARG)?;
        let rows = window(all, start, count);
        let is_last = position(rows.len()) < count;
        let page = RowPage {
            total: is_last.then(|| position(all.len())),
            rows,
        };
        Ok((page.rows.len(), page.write()))
    }

    fn open(&self, query: &ViewQuery) -> Result<(), u32> {
        let rows = self.administration.select(query)?;
        let mut view = self.view.lock().unwrap_or_else(PoisonError::into_inner);
        if view.is_some() {
            // ERROR_UNEXPECTED_ERROR
            return Err(0x8000_FFFF);
        }
        *view = Some(rows);
        Ok(())
    }

    fn close(&self) -> Result<(), u32> {
        let mut view = self.view.lock().unwrap_or_else(PoisonError::into_inner);
        view.take().map(|_| ()).ok_or(status::INVALID_HANDLE)
    }
}

impl ComObject for Object {
    fn call(
        &self,
        call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        let administration = &self.administration;
        if iid != IID_CERT_ADMIN2 && opnum > opnum::RESTORE_GET_DATABASE_LOCATIONS {
            return Err(rpc_status::NCA_S_OP_RNG_ERROR);
        }
        let authority = read_text(params)?;
        let check = |needed| administration.check(call, authority.as_deref(), needed);
        let reads = check(CaRights::READ);
        match opnum {
            opnum::PING | opnum::PING2 => write_status(results, reads),
            opnum::GET_SERVER_STATE => {
                // Everyone may ask.
                write_numbers(results, check(CaRights::default()).map(|()| [u32::from(reads.is_ok())]))
            }
            opnum::GET_MY_ROLES => {
                let rights = administration.rights_of(call);
                write_numbers(results, check(CaRights::default()).map(|()| [rights.0]))
            }
            opnum::GET_AUDIT_FILTER => write_numbers(results, reads.map(|()| [0x7F])),
            opnum::GET_CA_SECURITY => write_blob(
                results,
                reads.map(|()| administration.state().permissions.clone().into()),
            ),
            opnum::GET_OFFICER_RIGHTS => {
                results.write_value(&0_u32).map_err(bad)?;
                write_blob(results, reads.map(|()| vec![0; 4].into()))
            }
            opnum::GET_CRL => {
                let crl = administration.state().crl.clone();
                write_blob(results, reads.map(|()| crl.into()))
            }
            opnum::GET_CA_PROPERTY => {
                let (id, index, _type): (i32, i32, i32) = (read(params)?, read(params)?, read(params)?);
                write_blob(results, reads.and_then(|()| administration.ca.property(id, index)))
            }
            opnum::GET_CA_PROPERTY_INFO => {
                let (count, table) = ironmsrpc_icpr::server::property_infos();
                let count = usize::try_from(count).unwrap_or_default();
                write_table(results, reads.map(|()| (count, table)))
            }
            opnum::SET_CA_PROPERTY => {
                let (id, index, _type): (i32, i32, i32) = (read(params)?, read(params)?, read(params)?);
                let value = CertTransBlob::read(params).map_err(bad)?;
                let result = check(CaRights::ADMINISTRATOR).and_then(|()| match (id, index) {
                    (property::TEMPLATES, 0) => administration.set_templates(&value.text()),
                    _ => Err(ca_status::E_INVALIDARG),
                });
                write_status(results, result)
            }
            opnum::ENUM_VIEW_COLUMN | opnum::ENUM_VIEW_COLUMN_TABLE => {
                let table: u32 = if opnum == opnum::ENUM_VIEW_COLUMN {
                    0
                } else {
                    read(params)?
                };
                let (start, count): (u32, u32) = (read(params)?, read(params)?);
                let columns = reads.and_then(|()| {
                    if table != 0 {
                        return Err(ca_status::E_INVALIDARG);
                    }
                    let columns = window(&columns(), start, count);
                    if columns.is_empty() {
                        return Err(status::ARITHMETIC_OVERFLOW);
                    }
                    Ok((columns.len(), Column::write_all(&columns)))
                });
                write_table(results, columns)
            }
            opnum::GET_VIEW_DEFAULT_COLUMN_SET => {
                let _set: u32 = read(params)?;
                write_table(
                    results,
                    reads.map(|()| (3, write_column_ids(&[0x1000, 0x1002, 0x1008]))),
                )
            }
            opnum::ENUM_ATTRIBUTES_OR_EXTENSIONS => {
                let (id, flags): (u32, u32) = (read(params)?, read(params)?);
                let last = read_text(params)?;
                let count: u32 = read(params)?;
                let entries = reads.and_then(|()| {
                    let record = administration.record(id).ok_or(status::PROPERTY_EMPTY)?;
                    // The CA has no extensions to show.
                    if flags != 0 {
                        return Ok((0, Vec::new()));
                    }
                    let templates = record.received.summary.templates.into_iter();
                    let attributes: Vec<_> = templates
                        .map(|value| Attribute {
                            name: String::from("CertificateTemplate"),
                            value,
                        })
                        .collect();
                    let start = if last.is_some() { u32::MAX } else { 0 };
                    let attributes = window(&attributes, start, count);
                    Ok((attributes.len(), Attribute::write_all(&attributes)))
                });
                write_table(results, entries)
            }
            opnum::OPEN_VIEW => {
                let query = ViewQuery::read(params).map_err(bad)?;
                let (start, count): (u32, u32) = (read(params)?, read(params)?);
                let rows = reads.and_then(|()| {
                    self.open(&query)?;
                    self.rows(start, count)
                });
                write_table(results, rows)
            }
            opnum::ENUM_VIEW => {
                let (start, count): (u32, u32) = (read(params)?, read(params)?);
                write_table(results, reads.and_then(|()| self.rows(start, count)))
            }
            opnum::CLOSE_VIEW => write_status(results, reads.and_then(|()| self.close())),
            opnum::RESUBMIT_REQUEST => {
                let id = read(params)?;
                let result = check(CaRights::OFFICER).map(|()| [administration.approve(id)]);
                write_numbers(results, result)
            }
            opnum::DENY_REQUEST => {
                let id = read(params)?;
                write_status(results, check(CaRights::OFFICER).and_then(|()| administration.deny(id)))
            }
            opnum::IS_VALID_CERTIFICATE => {
                let serial_number = read_text(params)?.unwrap_or_default();
                let result = reads.map(|()| {
                    let (reason, disposition) = administration.certificate_state(&serial_number);
                    [reason, disposition]
                });
                write_numbers(results, result)
            }
            opnum::REVOKE_CERTIFICATE => {
                let serial_number = read_text(params)?.unwrap_or_default();
                let reason = read(params)?;
                let when = read_time(params)?;
                let result = check(CaRights::OFFICER);
                write_status(
                    results,
                    result.and_then(|()| administration.revoke(&serial_number, reason, when)),
                )
            }
            opnum::PUBLISH_CRLS => {
                let next_update = read_time(params)?;
                let flags = read(params)?;
                let result = check(CaRights::ADMINISTRATOR).map(|()| {
                    let publication = Publication { flags, next_update };
                    administration.state().publications.push(publication);
                });
                write_status(results, result)
            }
            _ => Err(rpc_status::NCA_S_OP_RNG_ERROR),
        }
    }
}
