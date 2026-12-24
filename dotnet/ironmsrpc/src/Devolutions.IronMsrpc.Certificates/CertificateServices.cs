using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Certificates;

/// <summary>The interfaces of a Windows CA, their operations and the values that they use.</summary>
public static class CertificateServices
{
    /// <summary>
    /// The named pipe of <see cref="Passage"/>. It also has a TCP port, which the endpoint mapper knows.
    /// </summary>
    public const string Pipe = "cert";

    /// <summary><c>ICertPassage</c> v0.0 (MS-ICPR).</summary>
    public static readonly SyntaxId Passage = new("91ae6020-9e3c-11cf-8d7c-00aa00c091be", 0, 0);

    /// <summary>
    /// <c>CertServerRequest</c>, the only operation of <see cref="Passage"/>: it asks for a certificate or for the state of a
    /// request. A proxy can tell more from a <see cref="RequestSummary"/>.
    /// </summary>
    public static readonly RpcOperation<CertificateCall, CertificateAnswer> ServerRequest =
        new(Passage, 0, "CertServerRequest", CertificateCall.PassageNdr, CertificateAnswer.Ndr);

    /// <summary>The class <c>CCertRequestD</c> (MS-WCCE).</summary>
    public static readonly Guid ClsidCertRequest = new("d99e6e74-fc88-11d0-b498-00a0c90312f3");

    /// <summary><c>ICertRequestD</c>.</summary>
    public static readonly Guid IidCertRequest = new("d99e6e70-fc88-11d0-b498-00a0c90312f3");

    /// <summary><c>ICertRequestD2</c>, which has the operations of <c>ICertRequestD</c> too.</summary>
    public static readonly Guid IidCertRequest2 = new("5422fd3a-d4b8-4cef-a12e-e87d4ca22e90");

    /// <summary>
    /// What only reads in <see cref="IidCertRequest2"/>, the properties of the CA: for the policy of a proxy.
    /// </summary>
    public static IReadOnlyList<ushort> Reading { get; } =
        [CertRequestOpnum.GetCaCert, CertRequestOpnum.Ping, CertRequestOpnum.GetCaProperty,
         CertRequestOpnum.GetCaPropertyInfo, CertRequestOpnum.Ping2];

    /// <summary>
    /// What asks for a certificate, or for the state of a request, in <see cref="IidCertRequest2"/>.
    /// </summary>
    public static IReadOnlyList<ushort> Acting { get; } = [CertRequestOpnum.Request, CertRequestOpnum.Request2];
}

/// <summary>The operations of <c>ICertRequestD</c>, 3 to 5, and <c>ICertRequestD2</c>.</summary>
public static class CertRequestOpnum
{
    public const ushort Request = 3;
    public const ushort GetCaCert = 4;
    public const ushort Ping = 5;
    public const ushort Request2 = 6;
    public const ushort GetCaProperty = 7;
    public const ushort GetCaPropertyInfo = 8;
    public const ushort Ping2 = 9;
}

/// <summary><c>dwFlags</c> of a request (MS-WCCE 3.2.1.4.3.1.1).</summary>
public static class RequestFlags
{
    public const uint Pkcs10 = 0x100;
    public const uint Keygen = 0x200;

    /// <summary>CMS with a PKCS #10 in it.</summary>
    public const uint Cms = 0x300;
    public const uint Cmc = 0x400;
}

/// <summary>
/// The disposition of an answer. Any other value but 0 is the error that a request ended with.
/// </summary>
public static class CertificateDisposition
{
    public const uint Denied = 2;
    public const uint Issued = 3;
    public const uint UnderSubmission = 5;
    public const uint Revoked = 6;
}

/// <summary>Properties of a CA (MS-WCCE 3.2.1.4.3.2).</summary>
public static class CaProperty
{
    public const int FileVersion = 0x01;
    public const int ProductVersion = 0x02;
    public const int ExitModuleCount = 0x03;
    public const int PolicyDescription = 0x05;
    public const int CaName = 0x06;
    public const int SanitizedCaName = 0x07;
    public const int ParentCa = 0x09;
    public const int CaType = 0x0A;
    public const int SigningCertificateCount = 0x0B;
    public const int SigningCertificate = 0x0C;
    public const int SigningCertificateChain = 0x0D;
    public const int ExchangeCertificateCount = 0x0E;
    public const int ExchangeCertificate = 0x0F;
    public const int BaseCrl = 0x11;
    public const int DeltaCrl = 0x12;
    public const int CertificateState = 0x13;
    public const int CrlState = 0x14;
    public const int MaxPropertyId = 0x15;
    public const int DnsName = 0x16;
    public const int RoleSeparationEnabled = 0x17;
    public const int KraCertificateUsedCount = 0x18;
    public const int KraCertificateCount = 0x19;
    public const int AdvancedServer = 0x1C;
    public const int Templates = 0x1D;
    public const int CertificateStatusCode = 0x22;
    public const int SanitizedCaShortName = 0x28;
    public const int CdpUrls = 0x29;
    public const int AiaUrls = 0x2A;
    public const int OcspUrls = 0x2B;
    public const int LocaleName = 0x2C;

    /// <summary>The index of the latest certificate or CRL.</summary>
    public const int Latest = -1;
}

/// <summary><c>fchain</c> of <c>GetCACert</c>.</summary>
public static class CaCert
{
    public const uint SigningCertificate = 0;
    public const uint CaName = 0x6E61_6D65;
    public const uint SanitizedCaName = 0x7361_6E69;
    public const uint CaInfo = 0x696E_666F;
    public const uint CurrentCrl = 0x6363_726C;
}

/// <summary>Statuses that a CA answers with.</summary>
public static class CertificateStatus
{
    public const uint InvalidArgument = 0x8007_0057;
    public const uint AccessDenied = 0x8007_0005;
    public const uint NoRequest = 0x8009_4002;
    public const uint PropertyEmpty = 0x8009_4004;
    public const uint EnrollDenied = 0x8009_4011;
    public const uint TemplateDenied = 0x8009_4012;
    public const uint AdminDeniedRequest = 0x8009_4014;
    public const uint UnsupportedCertType = 0x8009_4800;
    public const uint SignatureRejected = 0x8009_480B;

    /// <summary>
    /// The name in <c>winerror.h</c> of an error of a CA, such as <c>CERTSRV_E_UNSUPPORTED_CERT_TYPE</c>; null for one that
    /// is not known here.
    /// </summary>
    public static string? Name(uint status) => status switch
    {
        InvalidArgument => "E_INVALIDARG",
        AccessDenied => "E_ACCESSDENIED",
        0x8009_4001 => "CERTSRV_E_BAD_REQUESTSUBJECT",
        NoRequest => "CERTSRV_E_NO_REQUEST",
        0x8009_4003 => "CERTSRV_E_BAD_REQUESTSTATUS",
        PropertyEmpty => "CERTSRV_E_PROPERTY_EMPTY",
        0x8009_4005 => "CERTSRV_E_INVALID_CA_CERTIFICATE",
        0x8009_4006 => "CERTSRV_E_SERVER_SUSPENDED",
        0x8009_4009 => "CERTSRV_E_RESTRICTEDOFFICER",
        EnrollDenied => "CERTSRV_E_ENROLL_DENIED",
        TemplateDenied => "CERTSRV_E_TEMPLATE_DENIED",
        AdminDeniedRequest => "CERTSRV_E_ADMIN_DENIED_REQUEST",
        0x8009_4016 => "CERTSRV_E_WEAK_SIGNATURE_OR_KEY",
        UnsupportedCertType => "CERTSRV_E_UNSUPPORTED_CERT_TYPE",
        0x8009_4801 => "CERTSRV_E_NO_CERT_TYPE",
        0x8009_4802 => "CERTSRV_E_TEMPLATE_CONFLICT",
        0x8009_4803 => "CERTSRV_E_SUBJECT_ALT_NAME_REQUIRED",
        0x8009_4804 => "CERTSRV_E_ARCHIVED_KEY_REQUIRED",
        0x8009_4807 => "CERTSRV_E_BAD_TEMPLATE_VERSION",
        0x8009_4808 => "CERTSRV_E_TEMPLATE_POLICY_REQUIRED",
        0x8009_4809 => "CERTSRV_E_SIGNATURE_POLICY_REQUIRED",
        0x8009_480A => "CERTSRV_E_SIGNATURE_COUNT",
        SignatureRejected => "CERTSRV_E_SIGNATURE_REJECTED",
        0x8009_480C => "CERTSRV_E_ISSUANCE_POLICY_REQUIRED",
        0x8009_480D => "CERTSRV_E_SUBJECT_UPN_REQUIRED",
        0x8009_480E => "CERTSRV_E_SUBJECT_DIRECTORY_GUID_REQUIRED",
        0x8009_480F => "CERTSRV_E_SUBJECT_DNS_REQUIRED",
        0x8009_4811 => "CERTSRV_E_KEY_LENGTH",
        0x8009_4812 => "CERTSRV_E_SUBJECT_EMAIL_REQUIRED",
        _ => null,
    };
}
