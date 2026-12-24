namespace Devolutions.IronMsrpc.Tests.Client;

/// <summary>A connection over a stream that has a session key, as a named pipe does.</summary>
internal sealed class KeyedTransport(Stream stream, byte[]? sessionKey, bool isEncrypted = false) : IRpcTransport
{
    private readonly StreamTransport _inner = new(stream);

    public ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken = default) =>
        _inner.ReceiveAsync(cancellationToken);

    public ValueTask SendAsync(ReadOnlyMemory<byte> pdu, CancellationToken cancellationToken = default) =>
        _inner.SendAsync(pdu, cancellationToken);

    public byte[]? GetSessionKey() => sessionKey?.ToArray();

    public bool IsEncrypted => isEncrypted;

    public ValueTask DisposeAsync() => _inner.DisposeAsync();
}
