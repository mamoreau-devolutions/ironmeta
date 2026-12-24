using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Certificates;

/// <summary>The type of a CA. Others can come.</summary>
public enum CaType : uint
{
    EnterpriseRoot = 0,
    EnterpriseSubordinate = 1,
    StandaloneRoot = 3,
    StandaloneSubordinate = 4,
    Unknown = 5,
}

/// <summary><c>CAINFO</c> (MS-WCCE 2.2.2.4), which <c>GetCACert</c> gives with <see cref="CaCert.CaInfo"/>.</summary>
public sealed record CaInfo
{
    private CaInfo()
    {
    }

    public CaType CaType { get; private init; }

    public uint SigningCertificates { get; private init; }

    public uint ExchangeCertificates { get; private init; }

    /// <summary>The highest property that the CA has.</summary>
    public uint MaxPropertyId { get; private init; }

    public bool RoleSeparation { get; private init; }

    /// <summary>
    /// Whether it issues by templates, and takes what it knows of a user from the directory.
    /// </summary>
    public bool IsEnterprise => CaType is CaType.EnterpriseRoot or CaType.EnterpriseSubordinate;

    public static CaInfo Read(ReadOnlySpan<byte> bytes) => new()
    {
        CaType = (CaType)Field(bytes, 1),
        SigningCertificates = Field(bytes, 2),
        ExchangeCertificates = Field(bytes, 3),
        MaxPropertyId = Field(bytes, 5),
        RoleSeparation = Field(bytes, 6) != 0,
    };

    /// <summary>Reads a <see cref="CaProperty"/> that is a number.</summary>
    public static int ReadNumber(int id, ReadOnlySpan<byte> bytes) => bytes.Length switch
    {
        // The states are in one byte.
        1 => bytes[0],
        4 => BinaryPrimitives.ReadInt32LittleEndian(bytes),

        // For the numbers of CAINFO, Windows sends all of it.
        _ => (int)Field(bytes, id switch
        {
            CaProperty.CaType => 1,
            CaProperty.SigningCertificateCount => 2,
            CaProperty.ExchangeCertificateCount => 3,
            CaProperty.ExitModuleCount => 4,
            CaProperty.MaxPropertyId => 5,
            CaProperty.RoleSeparationEnabled => 6,
            CaProperty.KraCertificateUsedCount => 7,
            CaProperty.KraCertificateCount => 8,
            CaProperty.AdvancedServer => 9,
            _ => throw new WireFormatException($"the property {id} of the CA is not a number"),
        }),
    };

    private static uint Field(ReadOnlySpan<byte> bytes, int index) => bytes.Length >= (index + 1) * 4
        ? BinaryPrimitives.ReadUInt32LittleEndian(bytes[(index * 4)..])
        : throw new WireFormatException("CAINFO: too short");
}

/// <summary>The type of a property. Another one can be shown, and not asked for.</summary>
public enum CaPropertyType : byte
{
    Number = 1,
    Date = 2,
    Binary = 3,
    Text = 4,
}

/// <summary><c>CATRANSPROP</c> (MS-WCCE 2.2.2.3): a property that a CA has.</summary>
/// <param name="Id">One of <see cref="CaProperty"/>.</param>
/// <param name="Type">Its type.</param>
/// <param name="IsIndexed">Whether it has a value for each certificate of the CA, or something else to count.</param>
/// <param name="DisplayName">Its name.</param>
public sealed record CaPropertyInfo(int Id, CaPropertyType Type, bool IsIndexed, string DisplayName)
{
    private const int Size = 12;

    /// <summary>Two properties can share a name, but no name is long: this keeps a small answer from growing.</summary>
    private const int MaximumName = 512;

    /// <summary>Reads the answer of <c>GetCAPropertyInfo</c>.</summary>
    public static IReadOnlyList<CaPropertyInfo> ReadAll(uint count, ReadOnlySpan<byte> bytes)
    {
        if (count > (uint)bytes.Length / Size)
        {
            throw new WireFormatException("CATRANSPROP: too short");
        }

        var infos = new List<CaPropertyInfo>((int)count);
        for (var i = 0; i < (int)count; i++)
        {
            var entry = bytes.Slice(i * Size, Size);
            var offset = BinaryPrimitives.ReadUInt32LittleEndian(entry[8..]);
            if (offset > bytes.Length)
            {
                throw new WireFormatException("CATRANSPROP: a name that is outside");
            }

            var name = bytes[(int)offset..];
            infos.Add(new(
                BinaryPrimitives.ReadInt32LittleEndian(entry),
                (CaPropertyType)entry[4],
                (entry[6] & 1) != 0,
                TransBlob.ToText(name[..Math.Min(name.Length, MaximumName)])));
        }

        return infos;
    }
}

/// <summary>A template that a CA issues.</summary>
/// <param name="Name">The name for an <see cref="EnrollmentRequestBuilder"/>.</param>
/// <param name="Oid">Its object identifier; null for a template of Windows 2000.</param>
public sealed record IssuedTemplate(string Name, string? Oid)
{
    /// <summary>Reads the property <see cref="CaProperty.Templates"/>.</summary>
    public static IReadOnlyList<IssuedTemplate> ReadAll(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var lines = text.Split('\n');
        var templates = new List<IssuedTemplate>();
        for (var i = 0; i < lines.Length && lines[i].Length > 0; i += 2)
        {
            var id = i + 1 < lines.Length ? lines[i + 1] : "";
            templates.Add(new(lines[i], id.Length > 0 ? id : null));
        }

        return templates;
    }
}
