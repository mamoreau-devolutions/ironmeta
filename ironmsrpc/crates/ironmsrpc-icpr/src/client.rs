//! The clients.

use ironmsrpc_dcom::OrpcResponse;
use ironmsrpc_ndr::{DecodeResult, EncodeResult, NdrDecoder, NdrEncoder};
use ironmsrpc_pdu::AuthLevel;
use ironmsrpc_tokio::connector::{BindConfig, Credentials};
use ironmsrpc_tokio::dcom::{ComObject, DcomClient, orpc_this};
use ironmsrpc_tokio::epm::connect_tcp_mapped;
use ironmsrpc_tokio::{Error, Result, RpcClient, TcpTransport, Transport, sspi_binder};

use crate::constants::{
    CLSID_CERT_REQUEST, ICERT_PASSAGE, IID_CERT_REQUEST2, OPNUM_CERT_SERVER_REQUEST, opnum, property,
};
use crate::outcome::{AnswerError, Outcome};
use crate::properties::{CaInfo, PropertyInfo, PropertyType, read_number, read_templates};
use crate::request::CertificateRequest;
use crate::stubs::{CertTransBlob, RequestAnswer, RequestCall, write_authority};

fn protocol(reason: &str) -> Error {
    Error::Protocol(reason.to_owned())
}

/// The call that sends a request.
fn new_call(authority: &str, request: &CertificateRequest) -> RequestCall {
    RequestCall {
        flags: request.flags(),
        authority: Some(authority.to_owned()),
        attributes: Some(request.attributes_text()),
        request: request.der().to_vec().into(),
        ..RequestCall::default()
    }
}

/// The call that asks what became of a request.
fn state_call(authority: &str, request_id: u32) -> Result<RequestCall> {
    if request_id == 0 {
        return Err(protocol("0 is not the number of a request"));
    }
    Ok(RequestCall {
        authority: Some(authority.to_owned()),
        request_id,
        ..RequestCall::default()
    })
}

fn outcome(operation: &'static str, answer: RequestAnswer, request: Option<&CertificateRequest>) -> Result<Outcome> {
    let outcome = Outcome::read(answer, request.is_none()).map_err(|error| match error {
        AnswerError::Status(status) => Error::Status { operation, status },
        AnswerError::Protocol(reason) => protocol(reason),
    })?;
    if let (Outcome::Issued(issued), Some(request)) = (&outcome, request)
        && !request.is_answered_by(&issued.certificate)
    {
        return Err(protocol("the CA issued a certificate for another key"));
    }
    Ok(outcome)
}

/// `ICertPassage` ([MS-ICPR]): asks a CA for certificates over plain RPC.
#[derive(Debug)]
pub struct CertPassageClient<T: Transport> {
    rpc: RpcClient<T>,
}

impl CertPassageClient<TcpTransport> {
    /// Connects over TCP, encrypted, to the port that the endpoint mapper of `host` gives.
    pub async fn connect(host: &str, credentials: &Credentials) -> Result<Self> {
        let config = BindConfig::new(vec![ICERT_PASSAGE]).with_auth_level(AuthLevel::PKT_PRIVACY);
        let binder = sspi_binder(config, credentials, &format!("host/{host}"))?;
        Self::new(connect_tcp_mapped(host, ICERT_PASSAGE, binder).await?)
    }
}

impl<T: Transport> CertPassageClient<T> {
    /// A client on a connection bound to [`ICERT_PASSAGE`], such as one over the named pipe [`PIPE`](crate::PIPE).
    ///
    /// Fails unless RPC itself encrypts the connection (packet privacy): a CA refuses less by default, even in an
    /// encrypted SMB session, and a relay between the two could ask for a certificate of its own.
    pub fn new(rpc: RpcClient<T>) -> Result<Self> {
        if rpc.association().auth_level() != AuthLevel::PKT_PRIVACY {
            return Err(protocol("certificate requests need packet privacy"));
        }
        Ok(Self { rpc })
    }

    pub const fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    async fn call(&self, call: RequestCall) -> Result<RequestAnswer> {
        let syntax = self.rpc.context(&ICERT_PASSAGE)?.syntax;
        let stub = call.encode(syntax)?;
        let stub = self
            .rpc
            .call(&ICERT_PASSAGE, OPNUM_CERT_SERVER_REQUEST, None, &stub)
            .await?;
        Ok(RequestAnswer::decode(syntax, &stub)?)
    }

    /// Asks the CA called `authority` for a certificate.
    pub async fn submit(&self, authority: &str, request: &CertificateRequest) -> Result<Outcome> {
        let answer = self.call(new_call(authority, request)).await?;
        outcome("CertServerRequest", answer, Some(request))
    }

    /// What became of a request that was [`Pending`](Outcome::Pending). Compare a certificate with
    /// [`CertificateRequest::is_answered_by`] when the request is still at hand.
    pub async fn retrieve(&self, authority: &str, request_id: u32) -> Result<Outcome> {
        let answer = self.call(state_call(authority, request_id)?).await?;
        outcome("CertServerRequest", answer, None)
    }
}

/// `ICertRequestD2` ([MS-WCCE]): asks a CA for certificates and for its properties, over DCOM.
#[derive(Debug)]
pub struct CertRequestClient {
    object: ComObject,
    authority: String,
}

impl CertRequestClient {
    /// The CA called `authority` on the server of `dcom`.
    ///
    /// The connections are encrypted, whatever level `dcom` had. Only one made by [`DcomClient::unauthenticated`] stays
    /// in clear, for a test: a CA refuses it by default.
    pub async fn connect(dcom: &DcomClient, authority: impl Into<String>) -> Result<Self> {
        let dcom = dcom.clone().with_auth_level(AuthLevel::PKT_PRIVACY);
        Ok(Self {
            object: dcom.activate(CLSID_CERT_REQUEST, IID_CERT_REQUEST2).await?,
            authority: authority.into(),
        })
    }

    /// The CA on the server of `dcom`, by the name that the CA itself gives. See [`connect`](Self::connect).
    pub async fn connect_by_server(dcom: &DcomClient) -> Result<Self> {
        let mut client = Self::connect(dcom, "").await?;
        client.authority = client.ca_cert(crate::ca_cert::CA_NAME).await?.text();
        Ok(client)
    }

    pub const fn com_object(&self) -> &ComObject {
        &self.object
    }

    pub fn authority(&self) -> &str {
        &self.authority
    }

    async fn call<T>(
        &self,
        opnum: u16,
        write: impl FnOnce(&mut NdrEncoder) -> EncodeResult<()>,
        read: impl FnOnce(&mut NdrDecoder<'_>) -> DecodeResult<T>,
    ) -> Result<T> {
        let stub = ironmsrpc_dcom::orpc_request(&orpc_this(), write)?;
        let stub = self.object.call(opnum, &stub).await?;
        Ok(read(&mut OrpcResponse::decode(&stub)?.decoder)?)
    }

    /// Asks for a certificate.
    pub async fn submit(&self, request: &CertificateRequest) -> Result<Outcome> {
        let call = new_call(&self.authority, request);
        let answer = self
            .call(opnum::REQUEST, |e| call.write_request(e), RequestAnswer::read)
            .await?;
        outcome("ICertRequestD::Request", answer, Some(request))
    }

    /// What became of a request that was [`Pending`](Outcome::Pending). Compare a certificate with
    /// [`CertificateRequest::is_answered_by`] when the request is still at hand.
    pub async fn retrieve(&self, request_id: u32) -> Result<Outcome> {
        let call = state_call(&self.authority, request_id)?;
        let answer = self
            .call(opnum::REQUEST, |e| call.write_request(e), RequestAnswer::read)
            .await?;
        outcome("ICertRequestD::Request", answer, None)
    }

    /// What became of a certificate, by its serial number in hexadecimal digits.
    pub async fn retrieve_by_serial_number(&self, serial_number: &str) -> Result<Outcome> {
        // The CA wants whole bytes.
        let digits = serial_number.trim_start_matches('0');
        if digits.is_empty() || !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
            return Err(protocol("the serial number is not in hexadecimal digits"));
        }
        let zero = if digits.len().is_multiple_of(2) { "" } else { "0" };
        let call = RequestCall {
            authority: Some(self.authority.clone()),
            serial_number: Some(format!("{zero}{digits}")),
            ..RequestCall::default()
        };
        let answer = self
            .call(opnum::REQUEST2, |e| call.write_request2(e), RequestAnswer::read)
            .await?;
        outcome("ICertRequestD2::Request2", answer, None)
    }

    /// Checks that the CA answers.
    pub async fn ping(&self) -> Result<()> {
        let authority = Some(self.authority.as_str());
        let status = self
            .call(opnum::PING2, |e| write_authority(e, authority), |d| d.read_value())
            .await?;
        check("ICertRequestD2::Ping2", status)
    }

    /// `GetCACert`, with one of the values of [`ca_cert`](crate::ca_cert).
    pub async fn ca_cert(&self, what: u32) -> Result<CertTransBlob> {
        let write = |e: &mut NdrEncoder| {
            e.write_value(&what)?;
            write_authority(e, Some(&self.authority))
        };
        let read = |d: &mut NdrDecoder<'_>| Ok((CertTransBlob::read(d)?, d.read_value()?));
        let (blob, status) = self.call(opnum::GET_CA_CERT, write, read).await?;
        check("ICertRequestD::GetCACert", status)?;
        Ok(blob)
    }

    /// A [`property`], as the CA sends it. `index` is 0 for one that is not indexed.
    pub async fn property(&self, id: i32, index: i32, property_type: PropertyType) -> Result<CertTransBlob> {
        let write = |e: &mut NdrEncoder| {
            write_authority(e, Some(&self.authority))?;
            for value in [id, index, property_type.value()] {
                e.write_value(&value)?;
            }
            Ok(())
        };
        let read = |d: &mut NdrDecoder<'_>| Ok((CertTransBlob::read(d)?, d.read_value()?));
        let (blob, status) = self.call(opnum::GET_CA_PROPERTY, write, read).await?;
        check("ICertRequestD2::GetCAProperty", status)?;
        Ok(blob)
    }

    pub async fn text_property(&self, id: i32, index: i32) -> Result<String> {
        Ok(self.property(id, index, PropertyType::String).await?.text())
    }

    pub async fn number_property(&self, id: i32, index: i32) -> Result<i32> {
        Ok(read_number(id, &self.property(id, index, PropertyType::Long).await?)?)
    }

    pub async fn binary_property(&self, id: i32, index: i32) -> Result<Vec<u8>> {
        let blob = self.property(id, index, PropertyType::Binary).await?;
        Ok(blob.0.unwrap_or_default())
    }

    /// The properties that the CA has.
    pub async fn property_infos(&self) -> Result<Vec<PropertyInfo>> {
        let authority = Some(self.authority.as_str());
        let read = |d: &mut NdrDecoder<'_>| Ok((d.read_value()?, CertTransBlob::read(d)?, d.read_value()?));
        let (count, blob, status) = self
            .call(opnum::GET_CA_PROPERTY_INFO, |e| write_authority(e, authority), read)
            .await?;
        check("ICertRequestD2::GetCAPropertyInfo", status)?;
        Ok(PropertyInfo::read_all(count, &blob)?)
    }

    pub async fn info(&self) -> Result<CaInfo> {
        Ok(CaInfo::read(&self.ca_cert(crate::ca_cert::CA_INFO).await?)?)
    }

    /// The templates that the CA issues, each with its object identifier: what the caller may get is not told here, see
    /// [`CertificateTemplate`](crate::CertificateTemplate).
    pub async fn templates(&self) -> Result<Vec<(String, Option<String>)>> {
        Ok(read_templates(&self.text_property(property::TEMPLATES, 0).await?))
    }

    /// The latest signing certificate of the CA, in DER.
    pub async fn certificate(&self) -> Result<Vec<u8>> {
        self.binary_property(property::SIGNING_CERTIFICATE, property::LATEST)
            .await
    }
}

fn check(operation: &'static str, status: u32) -> Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}
