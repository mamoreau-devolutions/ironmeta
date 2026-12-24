//! The client.

use std::time::SystemTime;

use ironmsrpc_dcom::OrpcResponse;
use ironmsrpc_icpr::{CertTransBlob, PropertyInfo, PropertyType, ca_cert, property, read_number, read_templates};
use ironmsrpc_ndr::{DecodeResult, EncodeResult, NdrDecoder, NdrEncoder, WideString};
use ironmsrpc_pdu::AuthLevel;
use ironmsrpc_tokio::dcom::{ComObject, DcomClient, orpc_this};
use ironmsrpc_tokio::{Error, Result, check_entries};

use crate::constants::{
    CLSID_CERT_ADMIN, DefaultColumns, IID_CERT_ADMIN2, RELEASE_FROM_HOLD, RevocationReason, Table, crl_flags, opnum,
    status,
};
use crate::security::{CaPermissions, CaRights, OfficerRights};
use crate::table::{Attribute, Column, Extension, FileTime, RowPage, read_column_ids};
use crate::view::{Schema, ViewQuery};

/// How many entries to ask for at a time.
const PAGE: u32 = 256;

fn protocol(reason: &str) -> Error {
    Error::Protocol(reason.to_owned())
}

/// Fails for an HRESULT that is an error. The others, such as `S_FALSE`, tell how a call succeeded.
fn check(operation: &'static str, status: u32) -> Result<()> {
    if status.cast_signed() >= 0 {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}

/// A serial number as the database of a CA has it: whole bytes, in lower case.
fn serial_number(digits: &str) -> Result<String> {
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() || !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
        return Err(protocol("the serial number is not in hexadecimal digits"));
    }
    let zero = if digits.len().is_multiple_of(2) { "" } else { "0" };
    Ok(format!("{zero}{}", digits.to_ascii_lowercase()))
}

/// Writes a `FILETIME`; 0 for the choice of the CA.
fn write_time(e: &mut NdrEncoder, time: Option<SystemTime>) -> EncodeResult<()> {
    let time = time.map(FileTime::from_system_time).unwrap_or_default().0;
    let [b0, b1, b2, b3, b4, b5, b6, b7] = time.to_le_bytes();
    e.write_value(&u32::from_le_bytes([b0, b1, b2, b3]))?;
    e.write_value(&u32::from_le_bytes([b4, b5, b6, b7]))
}

fn write_text(e: &mut NdrEncoder, text: &str) -> EncodeResult<()> {
    e.write_value(&Some(WideString::from(text)))
}

/// What became of a request that was approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Resubmission {
    Issued,
    /// It still waits.
    Waiting,
    /// The policy of the CA denied it.
    Denied,
}

/// What a CA says of a serial number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CertificateState {
    /// It is not revoked. It may have expired.
    Valid,
    Revoked(RevocationReason),
    NeverIssued,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CrlKind {
    Base,
    Delta,
    BaseAndDelta,
}

/// The administration of a CA ([MS-CSRA], `ICertAdminD2`).
///
/// [MS-CSRA]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-csra/
#[derive(Debug)]
pub struct CaAdminClient {
    dcom: DcomClient,
    object: ComObject,
    authority: String,
}

async fn call<T>(
    object: &ComObject,
    opnum: u16,
    write: impl FnOnce(&mut NdrEncoder) -> EncodeResult<()>,
    read: impl FnOnce(&mut NdrDecoder<'_>) -> DecodeResult<T>,
) -> Result<T> {
    let stub = ironmsrpc_dcom::orpc_request(&orpc_this(), write)?;
    let stub = object.call(opnum, &stub).await?;
    Ok(read(&mut OrpcResponse::decode(&stub)?.decoder)?)
}

/// Reads a count, a table and an HRESULT.
fn read_table(d: &mut NdrDecoder<'_>) -> DecodeResult<(u32, CertTransBlob, u32)> {
    Ok((d.read_value()?, CertTransBlob::read(d)?, d.read_value()?))
}

impl CaAdminClient {
    /// The CA called `authority` on the server of `dcom`.
    ///
    /// The connections are encrypted, whatever level `dcom` had. Only one made by [`DcomClient::unauthenticated`] stays
    /// in clear, for a test: a CA refuses it by default.
    pub async fn connect(dcom: &DcomClient, authority: impl Into<String>) -> Result<Self> {
        let dcom = dcom.clone().with_auth_level(AuthLevel::PKT_PRIVACY);
        Ok(Self {
            object: dcom.activate(CLSID_CERT_ADMIN, IID_CERT_ADMIN2).await?,
            dcom,
            authority: authority.into(),
        })
    }

    /// The CA on the server of `dcom`, by the name that the CA itself gives, which `CertRequestClient` of
    /// `ironmsrpc-icpr` asks for. See [`connect`](Self::connect).
    pub async fn connect_by_server(dcom: &DcomClient) -> Result<Self> {
        let requests = ironmsrpc_icpr::CertRequestClient::connect(dcom, "").await?;
        let authority = requests.ca_cert(ca_cert::CA_NAME).await?.text();
        Self::connect(dcom, authority).await
    }

    pub const fn com_object(&self) -> &ComObject {
        &self.object
    }

    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// A call that starts with the name of the CA.
    async fn call<T>(
        &self,
        opnum: u16,
        write: impl FnOnce(&mut NdrEncoder) -> EncodeResult<()>,
        read: impl FnOnce(&mut NdrDecoder<'_>) -> DecodeResult<T>,
    ) -> Result<T> {
        let write = |e: &mut NdrEncoder| {
            write_text(e, &self.authority)?;
            write(e)
        };
        call(&self.object, opnum, write, read).await
    }

    /// A call that gives nothing but whether it succeeded.
    async fn act(
        &self,
        operation: &'static str,
        opnum: u16,
        write: impl FnOnce(&mut NdrEncoder) -> EncodeResult<()>,
    ) -> Result<()> {
        check(operation, self.call(opnum, write, |d| d.read_value()).await?)
    }

    async fn number(&self, operation: &'static str, opnum: u16) -> Result<u32> {
        let read = |d: &mut NdrDecoder<'_>| Ok((d.read_value()?, d.read_value()?));
        let (value, status) = self.call(opnum, |_| Ok(()), read).await?;
        check(operation, status)?;
        Ok(value)
    }

    async fn blob(
        &self,
        operation: &'static str,
        opnum: u16,
        write: impl FnOnce(&mut NdrEncoder) -> EncodeResult<()>,
    ) -> Result<CertTransBlob> {
        let read = |d: &mut NdrDecoder<'_>| Ok((CertTransBlob::read(d)?, d.read_value()?));
        let (blob, status) = self.call(opnum, write, read).await?;
        check(operation, status)?;
        Ok(blob)
    }

    /// Checks that the CA answers.
    pub async fn ping(&self) -> Result<()> {
        self.act("ICertAdminD2::Ping2", opnum::PING2, |_| Ok(())).await
    }

    /// Whether the caller may read the database.
    pub async fn may_read(&self) -> Result<bool> {
        let state = self
            .number("ICertAdminD::GetServerState", opnum::GET_SERVER_STATE)
            .await?;
        Ok(state != 0)
    }

    /// What the caller may do.
    pub async fn my_rights(&self) -> Result<CaRights> {
        let roles = self.number("ICertAdminD2::GetMyRoles", opnum::GET_MY_ROLES).await?;
        Ok(CaRights(roles))
    }

    /// Who may do what.
    pub async fn permissions(&self) -> Result<CaPermissions> {
        let descriptor = self
            .blob("ICertAdminD2::GetCASecurity", opnum::GET_CA_SECURITY, |_| Ok(()))
            .await?;
        let permissions = CaPermissions::from_security_descriptor(descriptor.0.as_deref().unwrap_or_default());
        permissions.ok_or_else(|| protocol("a malformed security descriptor"))
    }

    /// The limits of officers and enrollment agents.
    pub async fn officer_rights(&self) -> Result<OfficerRights> {
        let read = |d: &mut NdrDecoder<'_>| Ok((d.read_value::<u32>()?, CertTransBlob::read(d)?, d.read_value()?));
        let (enabled, blob, status) = self.call(opnum::GET_OFFICER_RIGHTS, |_| Ok(()), read).await?;
        check("ICertAdminD2::GetOfficerRights", status)?;
        let rights = OfficerRights::read(enabled != 0, blob.0.as_deref().unwrap_or_default());
        rights.ok_or_else(|| protocol("malformed rights of officers"))
    }

    /// What the CA writes to the event log, as a set of bits.
    pub async fn audit_filter(&self) -> Result<u32> {
        self.number("ICertAdminD2::GetAuditFilter", opnum::GET_AUDIT_FILTER)
            .await
    }

    /// A [`property`] of `ironmsrpc-icpr`, as the CA sends it. `index` is 0 for one that is not indexed.
    pub async fn property(&self, id: i32, index: i32, property_type: PropertyType) -> Result<CertTransBlob> {
        let write = |e: &mut NdrEncoder| {
            [id, index, property_type.value()]
                .iter()
                .try_for_each(|value| e.write_value(value))
        };
        self.blob("ICertAdminD2::GetCAProperty", opnum::GET_CA_PROPERTY, write)
            .await
    }

    pub async fn text_property(&self, id: i32, index: i32) -> Result<String> {
        Ok(self.property(id, index, PropertyType::String).await?.text())
    }

    pub async fn number_property(&self, id: i32, index: i32) -> Result<i32> {
        Ok(read_number(id, &self.property(id, index, PropertyType::Long).await?)?)
    }

    /// The properties that the CA has.
    pub async fn property_infos(&self) -> Result<Vec<PropertyInfo>> {
        let (count, blob, status) = self.call(opnum::GET_CA_PROPERTY_INFO, |_| Ok(()), read_table).await?;
        check("ICertAdminD2::GetCAPropertyInfo", status)?;
        Ok(PropertyInfo::read_all(count, &blob)?)
    }

    /// The templates that the CA issues, each with its object identifier.
    pub async fn templates(&self) -> Result<Vec<(String, Option<String>)>> {
        Ok(read_templates(&self.text_property(property::TEMPLATES, 0).await?))
    }

    /// Has the CA issue these templates **and no others**: add to or remove from what [`templates`](Self::templates)
    /// gives. A CA reads the names (`cn`) alone, and takes no empty list.
    pub async fn set_templates(&self, templates: &[(String, Option<String>)]) -> Result<()> {
        if templates.is_empty() {
            return Err(protocol("a CA does not take an empty list of templates"));
        }
        let mut text = String::new();
        for (name, oid) in templates {
            let oid = oid.as_deref().unwrap_or_default();
            // Another line would be another template.
            if name.is_empty() || [name, oid].iter().any(|text| text.contains(['\n', '\0'])) {
                return Err(protocol("not the name of a template"));
            }
            text.extend([name, "\n", oid, "\n"]);
        }
        let write = |e: &mut NdrEncoder| {
            for value in [property::TEMPLATES, 0, PropertyType::String.value()] {
                e.write_value(&value)?;
            }
            CertTransBlob::from_text(&text).write(e)
        };
        self.act("ICertAdminD2::SetCAProperty", opnum::SET_CA_PROPERTY, write)
            .await
    }

    /// The columns of a table.
    pub async fn columns(&self, table: Table) -> Result<Schema> {
        const OPERATION: &str = "ICertAdminD2::EnumViewColumnTable";
        let mut columns = Vec::new();
        loop {
            check_entries(OPERATION, columns.len())?;
            let start = u32::try_from(columns.len()).unwrap_or(u32::MAX);
            let write = |e: &mut NdrEncoder| {
                [table.value(), start, PAGE]
                    .iter()
                    .try_for_each(|value| e.write_value(value))
            };
            let (count, blob, status) = self.call(opnum::ENUM_VIEW_COLUMN_TABLE, write, read_table).await?;
            // There is nothing after the last column.
            if status == status::ARITHMETIC_OVERFLOW && start != 0 {
                break;
            }
            check(OPERATION, status)?;
            columns.extend(Column::read_all(count, &blob)?);
            if count < PAGE {
                break;
            }
        }
        Ok(Schema { columns })
    }

    /// The numbers of the columns that the CA proposes for a view.
    pub async fn default_columns(&self, set: DefaultColumns) -> Result<Vec<u32>> {
        let write = |e: &mut NdrEncoder| e.write_value(&set.value());
        let (count, blob, status) = self.call(opnum::GET_VIEW_DEFAULT_COLUMN_SET, write, read_table).await?;
        check("ICertAdminD::GetViewDefaultColumnSet", status)?;
        Ok(read_column_ids(count, &blob)?)
    }

    /// The rows of a query. Several views can be open at the same time, though not many: see [`CaView`].
    pub async fn view(&self, query: ViewQuery) -> Result<CaView> {
        if query.columns.is_empty() {
            return Err(protocol("a view needs a column"));
        }
        Ok(CaView {
            session: Some(Session {
                // An object of the CA has one view.
                object: self.dcom.activate(CLSID_CERT_ADMIN, IID_CERT_ADMIN2).await?,
                authority: self.authority.clone(),
                is_open: false,
            }),
            query,
            position: 0,
        })
    }

    async fn enumerate<T>(
        &self,
        request_id: u32,
        flags: u32,
        read: impl Fn(u32, &CertTransBlob) -> DecodeResult<Vec<T>>,
        name: impl Fn(&T) -> &str,
    ) -> Result<Vec<T>> {
        const OPERATION: &str = "ICertAdminD::EnumAttributesOrExtensions";
        let mut entries: Vec<T> = Vec::new();
        loop {
            check_entries(OPERATION, entries.len())?;
            let write = |e: &mut NdrEncoder| {
                e.write_value(&request_id)?;
                e.write_value(&flags)?;
                e.write_value(&entries.last().map(|last| WideString::from(name(last))))?;
                e.write_value(&PAGE)
            };
            let (count, blob, status) = self
                .call(opnum::ENUM_ATTRIBUTES_OR_EXTENSIONS, write, read_table)
                .await?;
            // As Windows says that there are none, or no more.
            if status == status::PROPERTY_EMPTY && (count == 0 || !entries.is_empty()) {
                return Ok(entries);
            }
            check(OPERATION, status)?;
            entries.extend(read(count, &blob)?);
            if count < PAGE {
                return Ok(entries);
            }
        }
    }

    /// The attributes of a request; none for one that does not exist.
    pub async fn attributes(&self, request_id: u32) -> Result<Vec<Attribute>> {
        self.enumerate(request_id, 0, Attribute::read_all, |attribute| &attribute.name)
            .await
    }

    /// The extensions of a certificate, and those that its request asked for.
    pub async fn extensions(&self, request_id: u32) -> Result<Vec<Extension>> {
        self.enumerate(request_id, 1, Extension::read_all, |extension| &extension.oid)
            .await
    }

    /// Approves a request that waits, or one that was denied: the CA goes through it again.
    pub async fn approve(&self, request_id: u32) -> Result<Resubmission> {
        const OPERATION: &str = "ICertAdminD::ResubmitRequest";
        let write = |e: &mut NdrEncoder| e.write_value(&request_id);
        let read = |d: &mut NdrDecoder<'_>| Ok((d.read_value::<u32>()?, d.read_value()?));
        let (disposition, status) = self.call(opnum::RESUBMIT_REQUEST, write, read).await?;
        check(OPERATION, status)?;
        match disposition {
            3 => Ok(Resubmission::Issued),
            5 => Ok(Resubmission::Waiting),
            2 => Ok(Resubmission::Denied),
            status => Err(Error::Status {
                operation: OPERATION,
                status,
            }),
        }
    }

    /// Denies a request that waits.
    pub async fn deny(&self, request_id: u32) -> Result<()> {
        self.act("ICertAdminD::DenyRequest", opnum::DENY_REQUEST, |e| {
            e.write_value(&request_id)
        })
        .await
    }

    async fn set_revocation(&self, digits: &str, reason: u32, when: SystemTime) -> Result<()> {
        let serial = serial_number(digits)?;
        let write = |e: &mut NdrEncoder| {
            write_text(e, &serial)?;
            e.write_value(&reason)?;
            write_time(e, Some(when))
        };
        self.act("ICertAdminD::RevokeCertificate", opnum::REVOKE_CERTIFICATE, write)
            .await
    }

    /// Revokes a certificate, by its serial number in hexadecimal digits, since `when`: now, or a date when it was still
    /// good. The world knows it with the next CRL: see [`publish_crl`](Self::publish_crl).
    ///
    /// Only [`CertificateHold`](RevocationReason::CertificateHold) can be taken back.
    pub async fn revoke(&self, serial_number: &str, reason: RevocationReason, when: SystemTime) -> Result<()> {
        if matches!(reason, RevocationReason::Other(_)) {
            return Err(protocol("not a reason to revoke a certificate for"));
        }
        self.set_revocation(serial_number, reason.value(), when).await
    }

    /// Lifts the hold of a certificate, which is good again.
    pub async fn release_from_hold(&self, serial_number: &str) -> Result<()> {
        self.set_revocation(serial_number, RELEASE_FROM_HOLD, SystemTime::now())
            .await
    }

    /// What the CA says of a serial number in hexadecimal digits. A certificate is good until the clock of the CA has passed
    /// the date since which it is revoked: just after a revocation, that can take a moment.
    pub async fn certificate_state(&self, digits: &str) -> Result<CertificateState> {
        let serial = serial_number(digits)?;
        let read = |d: &mut NdrDecoder<'_>| Ok((d.read_value()?, d.read_value::<u32>()?, d.read_value()?));
        let (reason, disposition, status) = self
            .call(opnum::IS_VALID_CERTIFICATE, |e| write_text(e, &serial), read)
            .await?;
        check("ICertAdminD::IsValidCertificate", status)?;
        match disposition {
            2 => Ok(CertificateState::Revoked(RevocationReason::from_value(reason))),
            3 => Ok(CertificateState::Valid),
            4 => Ok(CertificateState::NeverIssued),
            _ => Err(protocol("an unknown state of a certificate")),
        }
    }

    async fn publish(&self, flags: u32, next_update: Option<SystemTime>) -> Result<()> {
        let write = |e: &mut NdrEncoder| {
            write_time(e, next_update)?;
            e.write_value(&flags)
        };
        self.act("ICertAdminD2::PublishCRLs", opnum::PUBLISH_CRLS, write).await
    }

    /// Has the CA make new CRLs and publish them. They are good until `next_update`, or as long as the settings of the CA
    /// say.
    pub async fn publish_crl(&self, kind: CrlKind, next_update: Option<SystemTime>) -> Result<()> {
        let flags = match kind {
            CrlKind::Base => crl_flags::BASE,
            CrlKind::Delta => crl_flags::DELTA,
            CrlKind::BaseAndDelta => crl_flags::BASE | crl_flags::DELTA,
        };
        self.publish(flags, next_update).await
    }

    /// Has the CA publish the CRLs that it has once more, for example after a place was out of reach.
    pub async fn republish_crls(&self) -> Result<()> {
        self.publish(crl_flags::BASE | crl_flags::DELTA | crl_flags::REPUBLISH, None)
            .await
    }

    /// The latest base CRL, in DER.
    pub async fn crl(&self) -> Result<Vec<u8>> {
        let blob = self.blob("ICertAdminD::GetCRL", opnum::GET_CRL, |_| Ok(())).await?;
        Ok(blob.0.unwrap_or_default())
    }
}

/// The rows of a query, page by page.
///
/// A CA has few sessions for all its clients, and each view takes one. [`close`](Self::close) gives it back, or dropping
/// this inside a Tokio runtime does it in the background. When neither can happen, the CA keeps it for some minutes.
#[derive(Debug)]
pub struct CaView {
    /// `None` when closed.
    session: Option<Session>,
    query: ViewQuery,
    position: u32,
}

#[derive(Debug)]
struct Session {
    object: ComObject,
    authority: String,
    is_open: bool,
}

impl Session {
    async fn close(self) -> Result<()> {
        let mut result = Ok(());
        if self.is_open {
            let write = |e: &mut NdrEncoder| write_text(e, &self.authority);
            let status = call(&self.object, opnum::CLOSE_VIEW, write, |d| d.read_value()).await;
            result = status.and_then(|status| check("ICertAdminD::CloseView", status));
        }
        self.object.release().await.and(result)
    }
}

impl CaView {
    /// The next rows, at most `count`. None are left when there are fewer.
    pub async fn next_page(&mut self, count: u32) -> Result<RowPage> {
        if count == 0 {
            return Err(protocol("a page of 0 rows"));
        }
        let session = self.session.as_mut().ok_or_else(|| protocol("the view is closed"))?;
        // The rows are counted from 1.
        let start = self.position.saturating_add(1);
        let (operation, opnum) = if session.is_open {
            ("ICertAdminD::EnumView", opnum::ENUM_VIEW)
        } else {
            ("ICertAdminD::OpenView", opnum::OPEN_VIEW)
        };
        let write = |e: &mut NdrEncoder| {
            write_text(e, &session.authority)?;
            if !session.is_open {
                self.query.write(e)?;
            }
            e.write_value(&start)?;
            e.write_value(&count)
        };
        let (fetched, blob, status) = call(&session.object, opnum, write, read_table).await?;
        check(operation, status)?;
        session.is_open = true;
        if fetched > count {
            return Err(protocol("more rows than asked for"));
        }
        self.position = self.position.saturating_add(fetched);
        Ok(RowPage::read(fetched, &blob)?)
    }

    /// Goes to the row after the first `rows`.
    pub fn skip_to(&mut self, rows: u32) {
        self.position = rows;
    }

    pub async fn close(mut self) -> Result<()> {
        match self.session.take() {
            Some(session) => session.close().await,
            None => Ok(()),
        }
    }
}

impl Drop for CaView {
    fn drop(&mut self) {
        if let (Some(session), Ok(runtime)) = (self.session.take(), tokio::runtime::Handle::try_current()) {
            // Nobody is left to tell when it fails, and the CA forgets the view later.
            runtime.spawn(async move { session.close().await.ok() });
        }
    }
}
