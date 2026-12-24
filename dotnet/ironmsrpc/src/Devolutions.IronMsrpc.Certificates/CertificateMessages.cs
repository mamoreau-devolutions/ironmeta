using System.Buffers.Binary;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Certificates;

/// <summary>
/// What asks a CA for a certificate, or for the state of a request: <c>CertServerRequest</c>, <c>Request</c> and
/// <c>Request2</c>.
/// </summary>
/// <remarks>Do not log <see cref="Attributes"/>: one of them can be a password.</remarks>
public sealed class CertificateCall
{
    /// <summary>The parameters of <c>CertServerRequest</c>.</summary>
    internal static readonly NdrParameters<CertificateCall> PassageNdr = ParametersOf<CertificateCall>()
        .With(U32, c => c.Flags, (c, v) => c.Flags = v)
        .With(Unique(WideString), c => c.Authority, (c, v) => c.Authority = v)
        .With(U32, c => c.RequestId, (c, v) => c.RequestId = v)
        .With(
            TransBlob.Ndr,
            c => new(c.Attributes is null ? null : TransBlob.FromText(c.Attributes)),
            (c, v) => c.Attributes = ReadAttributes(v.Checked()))
        .With(TransBlob.Ndr, c => new(c.Request), (c, v) => c.Request = v.Checked());

    /// <summary>The parameters of <c>ICertRequestD::Request</c>.</summary>
    internal static readonly NdrParameters<CertificateCall> RequestNdr = ParametersOf<CertificateCall>()
        .With(U32, c => c.Flags, (c, v) => c.Flags = v)
        .With(Unique(WideString), c => CheckLength(c.Authority), (c, v) => c.Authority = v)
        .With(U32, c => c.RequestId, (c, v) => c.RequestId = v)
        .With(Unique(WideString), c => CheckLength(c.Attributes), (c, v) => c.Attributes = v)
        .With(TransBlob.Ndr, c => new(c.Request), (c, v) => c.Request = v.Checked());

    /// <summary>The parameters of <c>ICertRequestD2::Request2</c>.</summary>
    internal static readonly NdrParameters<CertificateCall> Request2Ndr = ParametersOf<CertificateCall>()
        .With(Unique(WideString), c => CheckLength(c.Authority), (c, v) => c.Authority = v)
        .With(U32, c => c.Flags, (c, v) => c.Flags = v)
        .With(Unique(WideString), c => CheckLength(c.SerialNumber, 64), (c, v) => c.SerialNumber = v)
        .With(U32, c => c.RequestId, (c, v) => c.RequestId = v)
        .With(Unique(WideString), c => CheckLength(c.Attributes), (c, v) => c.Attributes = v)
        .With(TransBlob.Ndr, c => new(c.Request), (c, v) => c.Request = v.Checked());

    /// <summary>The format of the request, one of <see cref="RequestFlags"/>.</summary>
    public uint Flags { get; set; }

    /// <summary>The name of the CA.</summary>
    public string? Authority { get; set; }

    /// <summary>0 for a new request.</summary>
    public uint RequestId { get; set; }

    /// <summary>
    /// The serial number, in hexadecimal digits, of a certificate to ask for again. Only <c>Request2</c> has it.
    /// </summary>
    public string? SerialNumber { get; set; }

    /// <summary>Lines of <c>name:value</c>.</summary>
    public string? Attributes { get; set; }

    /// <summary>Null when asking for the state of a request.</summary>
    public byte[]? Request { get; set; }

    /// <summary>A string that DCOM has room for, with its terminator.</summary>
    internal static string? CheckLength(string? text, int maximum = 1536) => text is null || text.Length < maximum
        ? text
        : throw new ArgumentException($"a CA takes texts of less than {maximum} characters over DCOM");

    private static string? ReadAttributes(byte[]? bytes)
    {
        if (bytes is null)
        {
            return null;
        }

        // MS-ICPR 3.2.4.1.1: the size must be that of the text with its terminator.
        var text = TransBlob.ToText(bytes);
        return TransBlob.FromText(text).AsSpan().SequenceEqual(bytes)
            ? text
            : throw new WireFormatException("CertServerRequest: attributes that do not end with their terminator");
    }
}

/// <summary>The answer to a <see cref="CertificateCall"/>, the same for the three calls.</summary>
public sealed class CertificateAnswer
{
    internal static readonly NdrParameters<CertificateAnswer> Ndr = ParametersOf<CertificateAnswer>()
        .With(U32, a => a.RequestId, (a, v) => a.RequestId = v)
        .With(U32, a => a.Disposition, (a, v) => a.Disposition = v)
        .With(TransBlob.Ndr, a => new(a.Chain), (a, v) => a.Chain = v.Checked())
        .With(TransBlob.Ndr, a => new(a.Certificate), (a, v) => a.Certificate = v.Checked())
        .With(
            TransBlob.Ndr,
            a => new(a.Message is null ? null : TransBlob.FromText(a.Message)),
            (a, v) => a.Message = v.Checked() is { } text ? TransBlob.ToText(text) : null)
        .With(U32, a => a.Status, (a, v) => a.Status = v);

    public uint RequestId { get; set; }

    /// <summary>One of <see cref="CertificateDisposition"/>, or an error.</summary>
    public uint Disposition { get; set; }

    /// <summary>The certificate and its issuers in a CMS, or a CMC response.</summary>
    public byte[]? Chain { get; set; }

    public byte[]? Certificate { get; set; }

    public string? Message { get; set; }

    /// <summary>An HRESULT.</summary>
    public uint Status { get; set; }
}

/// <summary><c>CERTTRANSBLOB</c> (MS-WCCE 2.2.2.2): bytes, or nothing.</summary>
internal sealed class TransBlob
{
    public static readonly NdrType<TransBlob> Ndr = Struct<TransBlob>()
        .Field(U32, b => b._size, (b, v) => b._size = v)
        .Field(Unique(ConformantBytes), b => b._bytes, (b, v) => b._bytes = v);

    private uint _size;
    private byte[]? _bytes;

    public TransBlob()
    {
    }

    public TransBlob(byte[]? bytes) => (_bytes, _size) = (bytes, (uint)(bytes?.Length ?? 0));

    public static byte[] FromText(string text) => Encoding.Unicode.GetBytes(text + "\0");

    /// <summary>The text up to its terminator.</summary>
    public static string ToText(ReadOnlySpan<byte> bytes)
    {
        var length = 0;
        while (length + 2 <= bytes.Length && BinaryPrimitives.ReadUInt16LittleEndian(bytes[length..]) != 0)
        {
            length += 2;
        }

        return Encoding.Unicode.GetString(bytes[..length]);
    }

    /// <summary>The bytes, once they are all read.</summary>
    public byte[]? Checked() => (_bytes?.Length ?? 0) == _size
        ? _bytes
        : throw new WireFormatException("CERTTRANSBLOB: a buffer of another length than its size");
}
