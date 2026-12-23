using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.GroupKeys;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The NDR64 request is the vector of the tests of sspi-rs (<c>dpapi-pdu</c>, <c>gkdi.rs</c>), whose client uses NDR64
/// only. The other bytes are worked out from the IDL of MS-GKDI 6 and from what that client reads.
/// </summary>
public class GroupKeysTests
{
    /// <summary>E_INVALIDARG, and NTE_NO_KEY for a root key that the server does not have.</summary>
    private const uint InvalidArgument = 0x8007_0057;
    private const uint NoKey = 0x8009_000D;

    private static readonly Guid RootKey = new("73294420-917f-416a-9ec3-86082afafb9e");

    private static readonly byte[] RootKeyBytes =
        [0x20, 0x44, 0x29, 0x73, 0x7F, 0x91, 0x6A, 0x41, 0x9E, 0xC3, 0x86, 0x08, 0x2A, 0xFA, 0xFB, 0x9E];

    /// <summary>L0, L1 and L2.</summary>
    private static readonly byte[] Indices = [0xFF, 0xFF, 0xFF, 0xFF, 1, 0, 0, 0, 31, 0, 0, 0];

    /// <summary>The start of an envelope of the tests of sspi-rs: its version, KDSK, flags and indices.</summary>
    private static readonly byte[] Envelope =
        [1, 0, 0, 0, 75, 68, 83, 75, 2, 0, 0, 0, 105, 1, 0, 0, 17, 0, 0, 0, 8, 0, 0, 0, 0xAA];

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Fact]
    public void Interface()
    {
        // MS-GKDI 1.9.
        Assert.Equal(
            new SyntaxId("b9785960-524f-11df-8b6d-83dcded72085", 1, 0), GroupKeyDistribution.Interface);
        Assert.Equal(0, GroupKeyDistribution.GetKey.Opnum);
        Assert.Empty(GroupKeyDistribution.Operations.Reading);
        Assert.Equal([(ushort)0], GroupKeyDistribution.Operations.Acting);
    }

    [Fact]
    public void Requests()
    {
        // The length, its maximum count, the descriptor, the referent of the GUID.
        byte[] ndr64 =
        [
            4, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0,
            .. RootKeyBytes, .. Indices,
        ];
        byte[] ndr20 = [4, 0, 0, 0, 4, 0, 0, 0, 1, 2, 3, 4, 0, 0, 2, 0, .. RootKeyBytes, .. Indices];
        Check(NdrSyntax.Ndr64, ndr64);
        Check(NdrSyntax.Ndr20, ndr20);

        // The latest key of whichever root key: a null pointer, and -1 three times.
        var latest = new GetKeyRequest { TargetSecurityDescriptor = [9] };
        Assert.Equal(
            [1, 0, 0, 0, 1, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, .. Enumerable.Repeat((byte)0xFF, 12)],
            GroupKeyDistribution.GetKey.Request.Encode(NdrSyntax.Ndr20, latest));

        // A length that is not that of the descriptor.
        ndr20[0] = 3;
        Assert.Throws<WireFormatException>(
            () => GroupKeyDistribution.GetKey.Request.Decode(NdrSyntax.Ndr20, ndr20));

        static void Check(NdrSyntax syntax, byte[] expected)
        {
            var parameters = GroupKeyDistribution.GetKey.Request;
            var request = new GetKeyRequest
            {
                TargetSecurityDescriptor = [1, 2, 3, 4],
                RootKeyId = RootKey,
                L0 = -1,
                L1 = 1,
                L2 = 31,
            };
            Assert.Equal(expected, parameters.Encode(syntax, request));
            var decoded = parameters.Decode(syntax, expected);
            Assert.Equal([1, 2, 3, 4], decoded.TargetSecurityDescriptor);
            Assert.Equal((RootKey, -1, 1, 31), (decoded.RootKeyId, decoded.L0, decoded.L1, decoded.L2));
            CheckHostile(parameters, syntax, expected);
        }
    }

    [Fact]
    public void Responses()
    {
        var parameters = GroupKeyDistribution.GetKey.Response;
        var size = (byte)Envelope.Length;
        var response = new GetKeyResponse { Envelope = Envelope };

        // As the client of sspi-rs reads it: the length, padding, a referent, a count, the envelope and the HRESULT.
        byte[] ndr64 =
        [
            size, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, size, 0, 0, 0, 0, 0, 0, 0,
            .. Envelope, 0, 0, 0, 0, 0, 0, 0,
        ];
        byte[] ndr20 = [size, 0, 0, 0, 0, 0, 2, 0, size, 0, 0, 0, .. Envelope, 0, 0, 0, 0, 0, 0, 0];
        Assert.Equal(ndr64, parameters.Encode(NdrSyntax.Ndr64, response));
        Assert.Equal(ndr20, parameters.Encode(NdrSyntax.Ndr20, response));
        Assert.Equal(Envelope, parameters.Decode(NdrSyntax.Ndr64, ndr64).Envelope!);
        Assert.Equal(Envelope, parameters.Decode(NdrSyntax.Ndr20, ndr20).Envelope!);
        CheckHostile(parameters, NdrSyntax.Ndr64, ndr64);
        CheckHostile(parameters, NdrSyntax.Ndr20, ndr20);

        // A failure has no envelope.
        var failure = parameters.Encode(NdrSyntax.Ndr20, new GetKeyResponse { Status = NoKey });
        Assert.Equal([0, 0, 0, 0, 0, 0, 0, 0, 0x0D, 0, 9, 0x80], failure);
        var decoded = parameters.Decode(NdrSyntax.Ndr20, failure);
        Assert.Equal((null, NoKey), (decoded.Envelope, decoded.Status));

        // A length without an envelope, and an envelope of another length.
        failure[0] = 1;
        Assert.Throws<WireFormatException>(() => parameters.Decode(NdrSyntax.Ndr20, failure));
        ndr20[0]--;
        Assert.Throws<WireFormatException>(() => parameters.Decode(NdrSyntax.Ndr20, ndr20));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task AsksForKeys(NdrSyntax syntax)
    {
        await using var rpc = await ConnectAsync(AuthLevel.PacketPrivacy, syntax);

        // The latest key, then that of a time.
        Assert.Equal((361, 17, 8), await GetAsync(null, -1, -1, -1));
        Assert.Equal((360, 31, 0), await GetAsync(RootKey, 360, 31, 0));

        Assert.Equal(NoKey, await FailsAsync(Guid.Empty, -1, -1, -1));
        Assert.Equal(InvalidArgument, await FailsAsync(null, 360, -1, -1));
        Assert.Equal(InvalidArgument, await FailsAsync(null, 360, 32, 0));

        // Later than now.
        Assert.Equal(InvalidArgument, await FailsAsync(null, 361, 17, 9));

        async Task<(int L0, int L1, int L2)> GetAsync(Guid? rootKey, int l0, int l1, int l2)
        {
            var response = await CallAsync(rpc, rootKey, l0, l1, l2);
            Assert.Equal(0u, response.Status);
            var envelope = response.Envelope!;
            Assert.Equal(Envelope[..12], envelope[..12]);
            return (envelope[12] | envelope[13] << 8, envelope[16], envelope[20]);
        }

        async Task<uint> FailsAsync(Guid? rootKey, int l0, int l1, int l2)
        {
            var response = await CallAsync(rpc, rootKey, l0, l1, l2);
            Assert.Null(response.Envelope);
            return response.Status;
        }
    }

    [Fact]
    public async Task RefusesLessThanPrivacy()
    {
        await using var rpc = await ConnectAsync(AuthLevel.PacketIntegrity, NdrSyntax.Ndr64);
        var error = await Assert.ThrowsAsync<RpcException>(() => CallAsync(rpc, null, -1, -1, -1));
        Assert.Equal((RpcError.Fault, RpcStatus.ErrorAccessDenied), (error.Error, error.Status));
    }

    private static Task<GetKeyResponse> CallAsync(RpcClient rpc, Guid? rootKey, int l0, int l1, int l2) =>
        rpc.CallAsync(GroupKeyDistribution.GetKey, new GetKeyRequest
        {
            TargetSecurityDescriptor = [1, 2, 3, 4],
            RootKeyId = rootKey,
            L0 = l0,
            L1 = l1,
            L2 = l2,
        });

    private static async Task<RpcClient> ConnectAsync(AuthLevel level, NdrSyntax syntax)
    {
        var options = new RpcServerOptions
        {
            Accounts = [EchoService.Alice],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            MinimumAuthLevel = AuthLevel.PacketPrivacy,
        };
        var service = new RpcService(GroupKeyDistribution.Interface)
            .Serve(GroupKeyDistribution.GetKey, (_, r) => GetKey(r));
        var config = new BindConfig(service.Interface) { Ndr64 = syntax == NdrSyntax.Ndr64, AuthLevel = level };
        var rpc = await TestServer.ConnectAsync(new RpcServer([service], options), TestServer.Authenticated(config));
        Assert.Equal(syntax, rpc.Context(service.Interface).Syntax);
        return rpc;
    }

    /// <summary>A server with one root key, on which it is 361, 17, 8 (MS-GKDI 3.1.4.1).</summary>
    private static GetKeyResponse GetKey(GetKeyRequest request)
    {
        var now = (361, 17, 8);
        var asked = (request.L0, request.L1, request.L2);
        if (asked == (-1, -1, -1))
        {
            asked = now;
        }
        else if (request.L0 < 0 || request.L1 is < 0 or > 31 || request.L2 is < 0 or > 31 || asked.CompareTo(now) > 0)
        {
            return new GetKeyResponse { Status = InvalidArgument };
        }

        if (request.RootKeyId is { } id && id != RootKey)
        {
            return new GetKeyResponse { Status = NoKey };
        }

        byte[] envelope = [.. Envelope];
        BitConverter.TryWriteBytes(envelope.AsSpan(12), asked.Item1);
        BitConverter.TryWriteBytes(envelope.AsSpan(16), asked.Item2);
        BitConverter.TryWriteBytes(envelope.AsSpan(20), asked.Item3);
        return new GetKeyResponse { Envelope = envelope };
    }

    /// <summary>A stub cut short or with a wrong byte decodes to something, or fails as malformed.</summary>
    private static void CheckHostile<T>(NdrParameters<T> parameters, NdrSyntax syntax, byte[] stub)
    {
        for (var i = 0; i < stub.Length; i++)
        {
            Assert.ThrowsAny<WireFormatException>(() => parameters.Decode(syntax, stub.AsMemory(0, i)));
            foreach (var value in (byte[])[0, 1, 0x7F, 0x80, 0xFF])
            {
                var changed = (byte[])stub.Clone();
                changed[i] = value;
                try
                {
                    parameters.Decode(syntax, changed);
                }
                catch (WireFormatException)
                {
                }
            }
        }
    }
}
