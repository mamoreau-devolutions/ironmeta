using System.Security.Cryptography;

namespace Devolutions.IronSmb.Crypto;

/// <summary>
/// Key bytes that <see cref="Clear"/> erases. A caller uses the bytes, then calls <see cref="ThrowIfCleared"/> before
/// letting anything computed with them out: a key erased at the same time by another thread is never used half erased.
/// </summary>
internal sealed class SecretKey(byte[] bytes)
{
    private volatile bool _cleared;

    public ReadOnlySpan<byte> Bytes => bytes;

    public void ThrowIfCleared(object owner) => ObjectDisposedException.ThrowIf(_cleared, owner);

    public void Clear()
    {
        _cleared = true;
        CryptographicOperations.ZeroMemory(bytes);
    }
}
