namespace Devolutions.IronMsrpc.Certificates;

/// <summary>The administration of a Windows CA (MS-CSRA): its interfaces, and what a proxy can let through.</summary>
public static class CaAdministrationServices
{
    /// <summary>The class <c>CCertAdminD</c>.</summary>
    public static readonly Guid ClsidCertAdmin = new("d99e6e73-fc88-11d0-b498-00a0c90312f3");

    /// <summary><c>ICertAdminD</c>.</summary>
    public static readonly Guid IidCertAdmin = new("d99e6e71-fc88-11d0-b498-00a0c90312f3");

    /// <summary><c>ICertAdminD2</c>, which has the operations of <c>ICertAdminD</c> too.</summary>
    public static readonly Guid IidCertAdmin2 = new("7fe0d935-dda6-443f-85d0-1cfb58fe41dd");

    /// <summary>What only reads in <see cref="IidCertAdmin2"/>: for the policy of a proxy.</summary>
    /// <remarks>
    /// Archived keys and the backup are not there: they read too, but what they give is secret. Neither is the configuration,
    /// which has more than this library knows.
    /// </remarks>
    public static IReadOnlyList<ushort> Reading { get; } =
        [CertAdminOpnum.IsValidCertificate, CertAdminOpnum.GetCrl, CertAdminOpnum.EnumViewColumn,
         CertAdminOpnum.GetViewDefaultColumnSet, CertAdminOpnum.EnumAttributesOrExtensions, CertAdminOpnum.OpenView,
         CertAdminOpnum.EnumView, CertAdminOpnum.CloseView, CertAdminOpnum.Ping, CertAdminOpnum.GetServerState,
         CertAdminOpnum.GetCaProperty, CertAdminOpnum.GetCaPropertyInfo, CertAdminOpnum.EnumViewColumnTable,
         CertAdminOpnum.GetCaSecurity, CertAdminOpnum.Ping2, CertAdminOpnum.GetAuditFilter,
         CertAdminOpnum.GetOfficerRights, CertAdminOpnum.GetMyRoles];

    /// <summary>
    /// What decides about requests and certificates in <see cref="IidCertAdmin2"/>: approve, deny, revoke, and publish CRLs.
    /// </summary>
    public static IReadOnlyList<ushort> Acting { get; } =
        [CertAdminOpnum.ResubmitRequest, CertAdminOpnum.DenyRequest, CertAdminOpnum.RevokeCertificate,
         CertAdminOpnum.PublishCrl, CertAdminOpnum.PublishCrls];
}

/// <summary>
/// The operations of <c>ICertAdminD</c>, 3 to 30, and <c>ICertAdminD2</c>. Those of the backup, 20 to 27, 29 and 30, are not
/// named.
/// </summary>
public static class CertAdminOpnum
{
    public const ushort SetExtension = 3;
    public const ushort SetAttributes = 4;
    public const ushort ResubmitRequest = 5;
    public const ushort DenyRequest = 6;
    public const ushort IsValidCertificate = 7;
    public const ushort PublishCrl = 8;
    public const ushort GetCrl = 9;
    public const ushort RevokeCertificate = 10;
    public const ushort EnumViewColumn = 11;
    public const ushort GetViewDefaultColumnSet = 12;
    public const ushort EnumAttributesOrExtensions = 13;
    public const ushort OpenView = 14;
    public const ushort EnumView = 15;
    public const ushort CloseView = 16;
    public const ushort ServerControl = 17;
    public const ushort Ping = 18;
    public const ushort GetServerState = 19;
    public const ushort ImportCertificate = 28;
    public const ushort PublishCrls = 31;
    public const ushort GetCaProperty = 32;
    public const ushort SetCaProperty = 33;
    public const ushort GetCaPropertyInfo = 34;
    public const ushort EnumViewColumnTable = 35;
    public const ushort GetCaSecurity = 36;
    public const ushort SetCaSecurity = 37;
    public const ushort Ping2 = 38;
    public const ushort GetArchivedKey = 39;
    public const ushort GetAuditFilter = 40;
    public const ushort SetAuditFilter = 41;
    public const ushort GetOfficerRights = 42;
    public const ushort SetOfficerRights = 43;
    public const ushort GetConfigEntry = 44;
    public const ushort SetConfigEntry = 45;
    public const ushort ImportKey = 46;
    public const ushort GetMyRoles = 47;
    public const ushort DeleteRow = 48;
}

/// <summary>A table of the database of a CA.</summary>
public enum CaTable : uint
{
    /// <summary>The requests, with their certificates.</summary>
    Requests = 0,

    /// <summary>
    /// The extensions of all certificates. Its columns can be asked for, but not its rows: see
    /// <see cref="CaAdministrationClient.GetExtensionsAsync"/>.
    /// </summary>
    Extensions = 0x3000,

    /// <summary>
    /// The attributes of all requests. Its columns can be asked for, but not its rows: see
    /// <see cref="CaAdministrationClient.GetAttributesAsync"/>.
    /// </summary>
    Attributes = 0x4000,
    Crls = 0x5000,
}

/// <summary>A list of columns that a CA proposes for a view.</summary>
public enum CaDefaultColumns : uint
{
    Waiting = 0xFFFF_FFFF,
    Issued = 0xFFFF_FFFE,
    Failed = 0xFFFF_FFFD,
    Extensions = 0xFFFF_FFFC,
    Attributes = 0xFFFF_FFFB,
    Crls = 0xFFFF_FFFA,
    Revoked = 0xFFFF_FFF9,
}

/// <summary>
/// Names of columns of <see cref="CaTable.Requests"/> that every Windows CA has. A <see cref="CaSchema"/> has all of them.
/// </summary>
public static class CaColumnName
{
    public const string RequestId = "Request.RequestID";

    /// <summary>The request itself, in DER.</summary>
    public const string RawRequest = "Request.RawRequest";

    /// <summary>One of <see cref="CaRequestDisposition"/>.</summary>
    public const string Disposition = "Request.Disposition";
    public const string DispositionMessage = "Request.DispositionMessage";

    /// <summary>The error that a request ended with, an HRESULT.</summary>
    public const string StatusCode = "Request.StatusCode";
    public const string SubmittedWhen = "Request.SubmittedWhen";
    public const string ResolvedWhen = "Request.ResolvedWhen";
    public const string RevokedWhen = "Request.RevokedWhen";
    public const string RevokedEffectiveWhen = "Request.RevokedEffectiveWhen";
    public const string RevokedReason = "Request.RevokedReason";
    public const string RequesterName = "Request.RequesterName";
    public const string CallerName = "Request.CallerName";

    /// <summary>The certificate, in DER.</summary>
    public const string RawCertificate = "RawCertificate";

    /// <summary>The <c>cn</c> of the template, or its object identifier when it has one.</summary>
    public const string CertificateTemplate = "CertificateTemplate";
    public const string SerialNumber = "SerialNumber";
    public const string NotBefore = "NotBefore";
    public const string NotAfter = "NotAfter";
    public const string CommonName = "CommonName";
    public const string DistinguishedName = "DistinguishedName";
}

/// <summary>What a CA has in <see cref="CaColumnName.Disposition"/>.</summary>
public static class CaRequestDisposition
{
    /// <summary>The CA works on it at this moment.</summary>
    public const uint Active = 8;
    public const uint Waiting = 9;

    /// <summary>A certificate that the CA did not issue, but that was imported.</summary>
    public const uint Foreign = 12;

    /// <summary>A certificate of the CA itself.</summary>
    public const uint CaCertificate = 15;
    public const uint Issued = 20;
    public const uint Revoked = 21;
    public const uint Failed = 30;
    public const uint Denied = 31;
}

/// <summary>Why a certificate is revoked (RFC 5280 5.3.1). A CA can have others.</summary>
public enum RevocationReason : uint
{
    Unspecified = 0,
    KeyCompromise = 1,
    CaCompromise = 2,
    AffiliationChanged = 3,
    Superseded = 4,
    CessationOfOperation = 5,

    /// <summary>The only one that can be taken back.</summary>
    CertificateHold = 6,
    RemoveFromCrl = 8,
}

/// <summary>What a CA says of a serial number.</summary>
public enum CaCertificateState
{
    /// <summary>It is not revoked. It may have expired.</summary>
    Valid,
    Revoked,
    NeverIssued,
}

/// <summary>What became of a request that was approved.</summary>
public enum Resubmission
{
    Issued,

    /// <summary>It still waits.</summary>
    Waiting,

    /// <summary>The policy of the CA denied it.</summary>
    Denied,
}

/// <summary>The CRLs to publish. They can be combined.</summary>
[Flags]
public enum CrlKinds : uint
{
    Base = 0x1,
    Delta = 0x2,

    /// <summary>With the others: the CRLs that there are, again to all places, instead of new ones.</summary>
    Republish = 0x10,
}

/// <summary>Statuses that a CA answers its administrators with, next to <see cref="CertificateStatus"/>.</summary>
public static class CaAdministrationStatus
{
    /// <summary>
    /// <c>ERROR_INVALID_DATA</c>: for example a hold that is not there, or on a certificate that is revoked for good.
    /// </summary>
    public const uint InvalidData = 0x8007_000D;

    /// <summary><c>ERROR_INVALID_HANDLE</c>: no view is open.</summary>
    public const uint InvalidHandle = 0x8007_0006;

    /// <summary><c>ERROR_ARITHMETIC_OVERFLOW</c>: a column after the last.</summary>
    public const uint ArithmeticOverflow = 0x8007_0216;

    /// <summary>
    /// <c>CERTSRV_E_NO_DB_SESSIONS</c>: too many views are open, those of other clients among them.
    /// </summary>
    public const uint NoDatabaseSessions = 0x8009_400F;

    /// <summary><c>CERTSRV_E_BAD_REQUESTSTATUS</c>: the request does not wait.</summary>
    public const uint BadRequestStatus = 0x8009_4003;
}
