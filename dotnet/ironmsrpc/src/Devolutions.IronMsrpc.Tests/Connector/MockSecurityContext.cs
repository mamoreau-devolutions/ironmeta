using System.Buffers.Binary;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronMsrpc.Tests.Connector;

/// <summary>A toy security provider: a sequence-numbered FNV MAC, and XOR "sealing".</summary>
internal sealed class MockSecurityContext((string Expected, string Token, bool IsComplete)[] legs) : ISecurityContext
{
    public const int TokenSize = 16;

    private int _leg;
    private ulong _sent;
    private ulong _received;

    public bool IsComplete { get; private set; }

    public string PackageName { get; init; } = "Mock";

    public string? ClientName => null;

    public bool? IsChannelBound => null;

    public SecuritySizes Sizes => new(TokenSize, TokenSize, 1);

    /// <summary>NTLM-like: negotiate, then authenticate after the challenge (auth3).</summary>
    public static MockSecurityContext ThreeLeg() => new([("", "NEGOTIATE", false), ("CHALLENGE", "AUTHENTICATE", true)]);

    /// <summary>GSS-like: two tokens each way, the last client token sent in an alter_context.</summary>
    public static MockSecurityContext FourLeg() =>
        new([("", "AP-REQ", false), ("AP-REP", "MIC", false), ("MIC-REPLY", "", true)]);

    public ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
    {
        var (expected, reply, isComplete) = legs[_leg++];
        Assert.Equal(System.Text.Encoding.ASCII.GetBytes(expected), token.ToArray());
        IsComplete = isComplete;
        return ValueTask.FromResult(new SecurityStep(System.Text.Encoding.ASCII.GetBytes(reply), isComplete));
    }

    public byte[] GetSessionKey() => new byte[16];

    public byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix)
    {
        var token = Mac(_sent++, [.. signedPrefix, .. data, .. signedSuffix]);
        Xor(data);
        return token;
    }

    public void Unseal(
        ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix, ReadOnlySpan<byte> token)
    {
        Xor(data);
        Check([.. signedPrefix, .. data, .. signedSuffix], token);
    }

    public byte[] Sign(ReadOnlySpan<byte> data) => Mac(_sent++, data);

    public void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token) => Check(data, token);

    public byte[] Wrap(ReadOnlySpan<byte> data) => throw new NotSupportedException();

    public byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted) => throw new NotSupportedException();

    public void Dispose()
    {
    }

    private static void Xor(Span<byte> data)
    {
        foreach (ref var b in data)
        {
            b ^= 0xA5;
        }
    }

    private static byte[] Mac(ulong sequence, ReadOnlySpan<byte> data)
    {
        var token = new byte[TokenSize];
        BinaryPrimitives.WriteUInt64LittleEndian(token, sequence);
        var hash = 0xCBF2_9CE4_8422_2325;
        foreach (var b in data)
        {
            hash = unchecked((hash ^ b) * 0x0100_0000_01B3);
        }

        BinaryPrimitives.WriteUInt64LittleEndian(token.AsSpan(8), hash);
        return token;
    }

    private void Check(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token)
    {
        if (!token.SequenceEqual(Mac(_received++, data)))
        {
            throw new SecurityContextException(SecurityError.MessageAltered, "bad signature");
        }
    }
}
