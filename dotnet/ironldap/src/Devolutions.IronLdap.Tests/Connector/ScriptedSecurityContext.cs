using System.Buffers.Binary;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Tests.Connector;

/// <summary>
/// A security context without security, for both ends: a three-leg exchange as NTLM (or two legs that end with a token
/// for the client, for "Kerberos"), then messages with a
/// sequence number, a key-dependent tag and a trivial cipher. It fails like a real one: on a wrong password, another
/// channel binding, or a message altered, replayed or out of order.
/// </summary>
internal sealed class ScriptedSecurityContext : ISecurityContext
{
    private const int TagLength = 16;

    private readonly bool _isClient;
    private readonly ClientSecurityOptions? _client;
    private readonly ServerSecurityOptions? _server;
    private byte[] _key = [];
    private byte[] _challenge = [];
    private int _step;
    private uint _sent;
    private uint _received;

    private ScriptedSecurityContext(ClientSecurityOptions? client, ServerSecurityOptions? server)
    {
        _isClient = client is not null;
        _client = client;
        _server = server;
        PackageName = (client?.Package ?? server!.Package) == SecurityPackage.Kerberos ? "Kerberos" : "NTLM";
    }

    public bool IsComplete { get; private set; }

    public bool IsDisposed { get; private set; }

    public string PackageName { get; }

    public string? ClientName { get; private set; }

    /// <summary>Whom the client's ticket names, at a server; null for the client's own name.</summary>
    public string? Principal { get; init; }

    public bool? IsChannelBound { get; private set; }

    public bool? IsSigningRequested { get; private set; }

    public bool? IsEncryptionRequested { get; private set; }

    public SecuritySizes Sizes => new(TagLength, TagLength, 1);

    public static ISecurityContext Client(ClientSecurityOptions options) => new ScriptedSecurityContext(options, null);

    public static ISecurityContext Server(ServerSecurityOptions options, string? principal = null) =>
        new ScriptedSecurityContext(null, options) { Principal = principal };

    public ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        if (IsComplete)
        {
            throw new InvalidOperationException("complete");
        }

        var isKerberos = PackageName == "Kerberos";
        var output = (_isClient, _step++) switch
        {
            (true, 0) when isKerberos => Request(),
            (true, 1) when isKerberos => Confirm(token.Span),
            (false, 0) when isKerberos => [.. Accept(token.Span), .. Confirmation],
            (true, 0) => Hello(),
            (true, 1) => Authenticate(token.Span),
            (false, 0) => Challenge(token.Span),
            (false, 1) => Accept(token.Span),
            _ => throw Invalid("unexpected step"),
        };
        return ValueTask.FromResult(new SecurityStep(output, IsComplete));
    }

    public byte[] GetSessionKey() => _key;

    public byte[] Wrap(ReadOnlySpan<byte> data)
    {
        var sealing = _client?.Encrypt ?? true;
        var body = data.ToArray();
        if (sealing)
        {
            Apply(body, _isClient, _sent);
        }

        byte[] flagged = [sealing ? (byte)1 : (byte)0, .. body];
        return [.. Tag(flagged, _isClient, _sent++), .. flagged];
    }

    public byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted)
    {
        if (token.Length <= TagLength
            || !Tag(token[TagLength..], !_isClient, _received).AsSpan().SequenceEqual(token[..TagLength]))
        {
            throw new SecurityContextException(SecurityError.MessageAltered, "message altered");
        }

        encrypted = token[TagLength] != 0;
        var body = token[(TagLength + 1)..].ToArray();
        if (encrypted)
        {
            Apply(body, !_isClient, _received);
        }

        _received++;
        return body;
    }

    public byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix) =>
        throw new NotSupportedException();

    public void Unseal(
        ReadOnlySpan<byte> signedPrefix,
        Span<byte> data,
        ReadOnlySpan<byte> signedSuffix,
        ReadOnlySpan<byte> token) => throw new NotSupportedException();

    public byte[] Sign(ReadOnlySpan<byte> data) => throw new NotSupportedException();

    public void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token) => throw new NotSupportedException();

    public void Dispose() => IsDisposed = true;

    private static ReadOnlySpan<byte> Confirmation => [0x6F, 0x00];

    private byte[] Request()
    {
        var request = Authenticate([.. "NTLMSSP\0\u0002\0\0\0"u8]);
        IsComplete = false;
        return request;
    }

    private byte[] Confirm(ReadOnlySpan<byte> token)
    {
        IsComplete = token.SequenceEqual(Confirmation);
        return IsComplete ? [] : throw Invalid("not a confirmation");
    }

    /// <summary>An AUTHENTICATE message, with the fields the acceptor reads and the user name behind it.</summary>
    private byte[] Authenticate(ReadOnlySpan<byte> challenge)
    {
        if (!challenge.StartsWith("NTLMSSP\0\u0002\0\0\0"u8))
        {
            throw Invalid("not a challenge");
        }

        var credential = _client!.Credential!;
        _key = Key(credential.Password, challenge[12..]);
        IsComplete = true;
        var message = new byte[64];
        "NTLMSSP\0\u0003\0\0\0"u8.CopyTo(message);
        var flags = (_client.Sign ? 0x10u : 0) | (_client.Encrypt ? 0x20u : 0);
        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(60), flags);
        var binding = _client.ChannelBinding is { } data ? MD5.HashData(data) : new byte[16];
        var name = credential.Domain.Length > 0 ? $@"{credential.Domain}\{credential.UserName}" : credential.UserName;
        return [.. message, .. SHA256.HashData(_key), .. binding, .. System.Text.Encoding.UTF8.GetBytes(name)];
    }

    private static byte[] Hello() => [.. "NTLMSSP\0\u0001\0\0\0"u8];

    private byte[] Challenge(ReadOnlySpan<byte> token)
    {
        if (!token.SequenceEqual(Hello()))
        {
            throw Invalid("not a negotiate message");
        }

        _challenge = RandomNumberGenerator.GetBytes(8);
        return [.. "NTLMSSP\0\u0002\0\0\0"u8, .. _challenge];
    }

    private byte[] Accept(ReadOnlySpan<byte> token)
    {
        if (token.Length < 112 || !token.StartsWith("NTLMSSP\0\u0003\0\0\0"u8))
        {
            throw Invalid("not an authenticate message");
        }

        var name = System.Text.Encoding.UTF8.GetString(token[112..]);
        var account = _server!.Accounts.FirstOrDefault(a => a.UserName == name[(name.IndexOf('\\') + 1)..]);
        _key = Key(account?.Password ?? "", _challenge);
        if (account is null || !token[64..96].SequenceEqual(SHA256.HashData(_key)))
        {
            throw new SecurityContextException(SecurityError.LogonDenied, "logon denied");
        }

        IsChannelBound = token[96..112].ContainsAnyExcept((byte)0);
        if (_server.ChannelBinding is { } expected
            && (IsChannelBound == true
                ? !token[96..112].SequenceEqual(MD5.HashData(expected))
                : _server.RequireChannelBinding))
        {
            throw new SecurityContextException(SecurityError.BadChannelBinding, "bad binding");
        }

        if (PackageName != "Kerberos")
        {
            var flags = BinaryPrimitives.ReadUInt32LittleEndian(token[60..]);
            IsSigningRequested = (flags & 0x10) != 0;
            IsEncryptionRequested = (flags & 0x20) != 0;
        }

        ClientName = PackageName == "Kerberos" ? Principal ?? string.Join('@', name.Split('\\').Reverse()) : name;
        IsComplete = true;
        return [];
    }

    private static byte[] Key(string password, ReadOnlySpan<byte> challenge) =>
        SHA256.HashData([.. System.Text.Encoding.UTF8.GetBytes(password), .. challenge]);

    private static SecurityContextException Invalid(string message) => new(SecurityError.InvalidToken, message);

    private byte[] Tag(ReadOnlySpan<byte> data, bool fromClient, uint sequence) =>
        HMACSHA256.HashData(Direction(fromClient, sequence), data)[..TagLength];

    private void Apply(Span<byte> data, bool fromClient, uint sequence)
    {
        var pad = SHA256.HashData(Direction(fromClient, sequence));
        for (var i = 0; i < data.Length; i++)
        {
            data[i] ^= pad[i % pad.Length];
        }
    }

    private byte[] Direction(bool fromClient, uint sequence) =>
        [.. _key, fromClient ? (byte)1 : (byte)0, .. BitConverter.GetBytes(sequence)];
}

/// <summary>Creates <see cref="ScriptedSecurityContext"/>s, or what <paramref name="client"/> does.</summary>
internal sealed class ScriptedFactory(Func<ClientSecurityOptions, ISecurityContext>? client = null)
    : ISecurityContextFactory
{
    public static ScriptedFactory Instance { get; } = new();

    public ISecurityContext CreateClient(ClientSecurityOptions options) =>
        (client ?? ScriptedSecurityContext.Client)(options);

    /// <summary>What the last server context was created with.</summary>
    public ServerSecurityOptions? Accepting { get; private set; }

    public ISecurityContext CreateServer(ServerSecurityOptions options)
    {
        Accepting = options;
        return ScriptedSecurityContext.Server(options);
    }
}
