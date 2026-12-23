using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.GroupKeys;

/// <summary>
/// Which key <see cref="GroupKeyDistribution.GetKey"/> is asked for. The three indices are all -1, for the latest key,
/// or all of a period of time.
/// </summary>
public sealed class GetKeyRequest
{
    internal static readonly NdrParameters<GetKeyRequest> Ndr = ParametersOf<GetKeyRequest>()
        .With(U32, r => (uint)r.TargetSecurityDescriptor.Length, (r, v) => r._size = v)
        .With(
            ConformantBytes,
            r => r.TargetSecurityDescriptor,
            (r, v) => r.TargetSecurityDescriptor = GroupKeyDistribution.Sized(v, r._size))
        .With(UniqueValue(Uuid), r => r.RootKeyId, (r, v) => r.RootKeyId = v)
        .With(I32, r => r.L0, (r, v) => r.L0 = v)
        .With(I32, r => r.L1, (r, v) => r.L1 = v)
        .With(I32, r => r.L2, (r, v) => r.L2 = v);

    private uint _size;

    /// <summary>
    /// The security descriptor that the key is for, self-relative. Those to whom it gives the access 2 get a public
    /// key; those to whom it gives 3, the seed key.
    /// </summary>
    public byte[] TargetSecurityDescriptor { get; set; } = [];

    /// <summary>The root key to derive from; null to let the server choose.</summary>
    public Guid? RootKeyId { get; set; }

    public int L0 { get; set; } = -1;

    /// <summary>Up to 31.</summary>
    public int L1 { get; set; } = -1;

    /// <summary>Up to 31.</summary>
    public int L2 { get; set; } = -1;
}

/// <summary>The answer of <see cref="GroupKeyDistribution.GetKey"/>.</summary>
public sealed class GetKeyResponse
{
    internal static readonly NdrParameters<GetKeyResponse> Ndr = ParametersOf<GetKeyResponse>()
        .With(U32, r => (uint)(r.Envelope?.Length ?? 0), (r, v) => r._size = v)
        .With(
            Unique(ConformantBytes),
            r => r.Envelope,
            (r, v) => r.Envelope = v is null && r._size == 0 ? null : GroupKeyDistribution.Sized(v, r._size))
        .With(U32, r => r.Status, (r, v) => r.Status = v);

    private uint _size;

    /// <summary>
    /// A Group Key Envelope (MS-GKDI 2.2.4), which has secret keys, unless it is of a public key; null after a failure.
    /// </summary>
    public byte[]? Envelope { get; set; }

    /// <summary>An HRESULT: 0, or why there is no key.</summary>
    public uint Status { get; set; }
}

/// <summary>
/// <c>ISDKey</c>, the group key distribution protocol (MS-GKDI), which domain controllers serve over TCP. From it come
/// the keys of DPAPI for groups (DPAPI-NG), such as those of the passwords that LAPS encrypts.
/// </summary>
/// <remarks>
/// These are the messages only, for a server and for a proxy. The client, which also derives keys and decrypts, is in
/// <c>Devolutions.Sspi</c>. A server must refuse less than <see cref="AuthLevel.PacketPrivacy"/>.
/// </remarks>
public static class GroupKeyDistribution
{
    public static readonly SyntaxId Interface = new("b9785960-524f-11df-8b6d-83dcded72085", 1, 0);

    /// <summary><c>GetKey</c>: the group key of a security descriptor.</summary>
    public static readonly RpcOperation<GetKeyRequest, GetKeyResponse> GetKey =
        new(Interface, 0, "GetKey", GetKeyRequest.Ndr, GetKeyResponse.Ndr);

    /// <summary>
    /// What reads and what acts, for the rules of a proxy. The only operation counts among what acts: it gives secret keys,
    /// so it is for clients that decrypt, and in a forest without any root key, the first call has the server make one.
    /// </summary>
    public static InterfaceOperations Operations { get; } = new(Interface, [], [GetKey.Opnum]);

    /// <summary>The bytes of a buffer whose size came before. MS-GKDI 3.1.4 asks for a strict check of them.</summary>
    internal static byte[] Sized(byte[]? bytes, uint size) => bytes?.Length == size
        ? bytes
        : throw new WireFormatException($"GetKey: a buffer of {bytes?.Length ?? 0} bytes instead of {size}");
}
