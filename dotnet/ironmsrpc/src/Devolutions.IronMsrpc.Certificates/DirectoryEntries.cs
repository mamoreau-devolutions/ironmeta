using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Certificates;

/// <summary>Where the CAs and the templates of a domain are in its directory.</summary>
/// <remarks>
/// <para>
/// Nothing here speaks LDAP: a caller searches with these constants, with whichever client it has, and gives each entry as a
/// function from the name of an attribute to its values.
/// </para>
/// <para>
/// <c>nTSecurityDescriptor</c> comes only to an administrator, unless the search asks for the DACL alone with the control
/// <c>LDAP_SERVER_SD_FLAGS_OID</c> at 4.
/// </para>
/// </remarks>
public static class EnrollmentDirectory
{
    internal const string Name = "cn";
    internal const string DisplayName = "displayName";
    internal const string Descriptor = "nTSecurityDescriptor";

    /// <summary>Finds the CAs, one level under <see cref="AuthoritiesOf"/>.</summary>
    public const string AuthorityFilter = "(objectClass=pKIEnrollmentService)";

    /// <summary>Finds the templates, one level under <see cref="TemplatesOf"/>.</summary>
    public const string TemplateFilter = "(objectClass=pKICertificateTemplate)";

    /// <summary>What <see cref="EnterpriseCa.FromEntry"/> reads.</summary>
    public static IReadOnlyList<string> AuthorityAttributes { get; } =
        [Name, DisplayName, "dNSHostName", "cACertificate", "certificateTemplates", Descriptor];

    /// <summary>What <see cref="CertificateTemplate.FromEntry"/> reads.</summary>
    public static IReadOnlyList<string> TemplateAttributes { get; } =
        [Name, DisplayName, "flags", "revision", "pKIExpirationPeriod", "pKIOverlapPeriod", "pKIExtendedKeyUsage",
         "msPKI-Cert-Template-OID", "msPKI-Template-Schema-Version", "msPKI-Template-Minor-Revision", "msPKI-RA-Signature",
         "msPKI-Minimal-Key-Size", "msPKI-Certificate-Application-Policy", "msPKI-Enrollment-Flag",
         "msPKI-Private-Key-Flag", "msPKI-Certificate-Name-Flag", Descriptor];

    /// <summary>
    /// Where the CAs are, under the <c>configurationNamingContext</c> of the root DSE.
    /// </summary>
    public static string AuthoritiesOf(string configuration) =>
        $"CN=Enrollment Services,CN=Public Key Services,CN=Services,{configuration}";

    /// <summary>
    /// Where the templates are, under the <c>configurationNamingContext</c> of the root DSE.
    /// </summary>
    public static string TemplatesOf(string configuration) =>
        $"CN=Certificate Templates,CN=Public Key Services,CN=Services,{configuration}";

    internal static IReadOnlyList<string> Texts(IReadOnlyList<byte[]>? values) =>
        [.. (values ?? []).Select(Encoding.UTF8.GetString)];

    internal static string? Text(IReadOnlyList<byte[]>? values) => Texts(values).FirstOrDefault();

    internal static EnrollmentPermissions? Permissions(IReadOnlyList<byte[]>? values) =>
        values is [var descriptor, ..] ? EnrollmentPermissions.FromSecurityDescriptor(descriptor) : null;
}

/// <summary>A CA of the domain (<c>pKIEnrollmentService</c>).</summary>
public sealed record EnterpriseCa
{
    private EnterpriseCa()
    {
    }

    /// <summary>The name for the calls of a client.</summary>
    public required string Name { get; init; }

    public string? DisplayName { get; private init; }

    /// <summary>The server.</summary>
    public string? DnsHostName { get; private init; }

    /// <summary>Its signing certificates, in DER.</summary>
    public IReadOnlyList<byte[]> Certificates { get; private init; } = [];

    /// <summary>The <c>cn</c> of each template that it issues.</summary>
    public IReadOnlyList<string> Templates { get; private init; } = [];

    /// <summary>
    /// Who may ask this CA at all. The CA has its own copy, which is what counts. Null when the search did not give it.
    /// </summary>
    public EnrollmentPermissions? Permissions { get; private init; }

    /// <summary>Reads an entry; null without a name.</summary>
    /// <param name="values">The values of an attribute; null or empty without any.</param>
    public static EnterpriseCa? FromEntry(Func<string, IReadOnlyList<byte[]>?> values)
    {
        ArgumentNullException.ThrowIfNull(values);
        return EnrollmentDirectory.Text(values(EnrollmentDirectory.Name)) is { Length: > 0 } name
            ? new()
            {
                Name = name,
                DisplayName = EnrollmentDirectory.Text(values(EnrollmentDirectory.DisplayName)),
                DnsHostName = EnrollmentDirectory.Text(values("dNSHostName")),
                Certificates = values("cACertificate") ?? [],
                Templates = EnrollmentDirectory.Texts(values("certificateTemplates")),
                Permissions = EnrollmentDirectory.Permissions(values(EnrollmentDirectory.Descriptor)),
            }
            : null;
    }
}

/// <summary>A template (<c>pKICertificateTemplate</c>, MS-CRTD).</summary>
public sealed record CertificateTemplate
{
    private CertificateTemplate()
    {
    }

    /// <summary>The name for an <see cref="EnrollmentRequestBuilder"/>.</summary>
    public required string Name { get; init; }

    public string? DisplayName { get; private init; }

    public string? Oid { get; private init; }

    public uint SchemaVersion { get; private init; }

    public uint Revision { get; private init; }

    public uint MinorRevision { get; private init; }

    /// <summary><c>flags</c>.</summary>
    public uint GeneralFlags { get; private init; }

    /// <summary><c>msPKI-Enrollment-Flag</c>.</summary>
    public uint EnrollmentFlags { get; private init; }

    /// <summary><c>msPKI-Certificate-Name-Flag</c>.</summary>
    public uint NameFlags { get; private init; }

    /// <summary><c>msPKI-Private-Key-Flag</c>.</summary>
    public uint PrivateKeyFlags { get; private init; }

    /// <summary>In bits; 0 when the template sets none.</summary>
    public uint MinimalKeySize { get; private init; }

    /// <summary>How many signatures of enrollment agents a request needs.</summary>
    public uint AgentSignatures { get; private init; }

    /// <summary>Object identifiers.</summary>
    public IReadOnlyList<string> ExtendedKeyUsages { get; private init; } = [];

    /// <summary>Object identifiers.</summary>
    public IReadOnlyList<string> ApplicationPolicies { get; private init; } = [];

    public TimeSpan? Validity { get; private init; }

    /// <summary>How long before its end a certificate should be renewed.</summary>
    public TimeSpan? RenewalPeriod { get; private init; }

    /// <summary>Who may ask for a certificate. Null when the search did not give it.</summary>
    public EnrollmentPermissions? Permissions { get; private init; }

    /// <summary>Whether the certificates are for computers instead of users.</summary>
    public bool IsForComputers => (GeneralFlags & 0x40) != 0;

    /// <summary>Whether every request waits for an administrator of the CA.</summary>
    public bool NeedsApproval => (EnrollmentFlags & 0x2) != 0;

    /// <summary>
    /// Whether the request chooses the subject or the alternative names, and not the CA from the directory. Whoever may enrol
    /// for such a template gets a certificate for any name.
    /// </summary>
    public bool SubjectInRequest => (NameFlags & 0x0001_0001) != 0;

    /// <summary>Reads an entry; null without a name.</summary>
    /// <param name="values">The values of an attribute; null or empty without any.</param>
    public static CertificateTemplate? FromEntry(Func<string, IReadOnlyList<byte[]>?> values)
    {
        ArgumentNullException.ThrowIfNull(values);
        return EnrollmentDirectory.Text(values(EnrollmentDirectory.Name)) is { Length: > 0 } name
            ? new()
            {
                Name = name,
                DisplayName = EnrollmentDirectory.Text(values(EnrollmentDirectory.DisplayName)),
                Oid = EnrollmentDirectory.Text(values("msPKI-Cert-Template-OID")),
                SchemaVersion = Math.Max(1, Number("msPKI-Template-Schema-Version")),
                Revision = Number("revision"),
                MinorRevision = Number("msPKI-Template-Minor-Revision"),
                GeneralFlags = Number("flags"),
                EnrollmentFlags = Number("msPKI-Enrollment-Flag"),
                NameFlags = Number("msPKI-Certificate-Name-Flag"),
                PrivateKeyFlags = Number("msPKI-Private-Key-Flag"),
                MinimalKeySize = Number("msPKI-Minimal-Key-Size"),
                AgentSignatures = Number("msPKI-RA-Signature"),
                ExtendedKeyUsages = EnrollmentDirectory.Texts(values("pKIExtendedKeyUsage")),
                ApplicationPolicies = EnrollmentDirectory.Texts(values("msPKI-Certificate-Application-Policy")),
                Validity = Period("pKIExpirationPeriod"),
                RenewalPeriod = Period("pKIOverlapPeriod"),
                Permissions = EnrollmentDirectory.Permissions(values(EnrollmentDirectory.Descriptor)),
            }
            : null;

        // The directory has signed numbers, so the highest flag makes one negative.
        uint Number(string attribute) => int.TryParse(
            EnrollmentDirectory.Text(values(attribute)), NumberStyles.Integer, CultureInfo.InvariantCulture, out var number)
            ? unchecked((uint)number)
            : 0;

        // A negative number of 100 ns.
        TimeSpan? Period(string attribute) =>
            values(attribute) is [{ Length: 8 } bytes, ..]
            && BinaryPrimitives.ReadInt64LittleEndian(bytes) is <= 0 and > long.MinValue and var ticks
                ? TimeSpan.FromTicks(-ticks)
                : null;
    }
}
