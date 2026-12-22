using System.Security.Cryptography;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Crypto;

/// <summary>The keys of an authenticated session ([MS-SMB2] 3.2.5.3.1, 3.3.5.5.3).</summary>
public sealed class SessionKeys : IDisposable
{
    private readonly SecretKey _applicationKey;

    private SessionKeys(
        Signer signer, EncryptionKey? clientToServer, EncryptionKey? serverToClient, byte[] applicationKey)
    {
        Signer = signer;
        ClientToServer = clientToServer;
        ServerToClient = serverToClient;
        _applicationKey = new SecretKey(applicationKey);
    }

    /// <summary>Signs messages in both directions.</summary>
    public Signer Signer { get; }

    /// <summary>
    /// Encrypts client-to-server messages (<c>Session.EncryptionKey</c> of the client, <c>DecryptionKey</c> of the
    /// server).
    /// </summary>
    public EncryptionKey? ClientToServer { get; }

    /// <summary>Encrypts server-to-client messages.</summary>
    public EncryptionKey? ServerToClient { get; }

    /// <summary>A copy of <c>Session.ApplicationKey</c> (3.x), or of the session key (2.x).</summary>
    public byte[] GetApplicationKey()
    {
        var key = _applicationKey.Bytes.ToArray();
        _applicationKey.ThrowIfCleared(this);
        return key;
    }

    /// <summary>Derives the keys of a session.</summary>
    /// <param name="dialect">The negotiated dialect.</param>
    /// <param name="gssKey">
    /// The key queried from the GSS mechanism (NTLM exported session key, Kerberos subkey).
    /// </param>
    /// <param name="preauth">The session's preauthentication integrity hash, for 3.1.1.</param>
    /// <param name="cipher">The cipher, when the connection supports encryption (3.x).</param>
    /// <param name="signing">The signing algorithm.</param>
    public static SessionKeys Derive(
        Dialect dialect, ReadOnlySpan<byte> gssKey, PreauthHash? preauth, Cipher? cipher, SigningAlgorithm signing)
    {
        Span<byte> sessionKey = stackalloc byte[16];
        sessionKey.Clear();
        gssKey[..Math.Min(gssKey.Length, sessionKey.Length)].CopyTo(sessionKey);
        try
        {
            if (!dialect.IsSmb3())
            {
                return new SessionKeys(
                    new Signer(SigningAlgorithm.HmacSha256, sessionKey), null, null, sessionKey.ToArray());
            }

            return dialect == Dialect.Smb311
                ? Derive311(gssKey, sessionKey, preauth is null ? [] : preauth.Value, cipher, signing)
                : new SessionKeys(
                    SignerFrom(signing, Kdf.Derive(sessionKey, "SMB2AESCMAC\0"u8, "SmbSign\0"u8, 16)),
                    KeyFrom(cipher, sessionKey, "SMB2AESCCM\0"u8, "ServerIn \0"u8),
                    KeyFrom(cipher, sessionKey, "SMB2AESCCM\0"u8, "ServerOut\0"u8),
                    Kdf.Derive(sessionKey, "SMB2APP\0"u8, "SmbRpc\0"u8, 16));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sessionKey);
        }
    }

    public void Dispose()
    {
        Signer.Dispose();
        ClientToServer?.Dispose();
        ServerToClient?.Dispose();
        _applicationKey.Clear();
    }

    private static SessionKeys Derive311(
        ReadOnlySpan<byte> gssKey,
        ReadOnlySpan<byte> sessionKey,
        ReadOnlySpan<byte> preauth,
        Cipher? cipher,
        SigningAlgorithm signing)
    {
        // AES-256 derives from the full GSS key.
        var cipherKey = cipher is { } value && value.Is256() ? gssKey : sessionKey;
        return new SessionKeys(
            SignerFrom(signing, Kdf.Derive(sessionKey, "SMBSigningKey\0"u8, preauth, 16)),
            KeyFrom(cipher, cipherKey, "SMBC2SCipherKey\0"u8, preauth),
            KeyFrom(cipher, cipherKey, "SMBS2CCipherKey\0"u8, preauth),
            Kdf.Derive(sessionKey, "SMBAppKey\0"u8, preauth, 16));
    }

    private static Signer SignerFrom(SigningAlgorithm algorithm, byte[] key)
    {
        var signer = new Signer(algorithm, key);
        CryptographicOperations.ZeroMemory(key);
        return signer;
    }

    private static EncryptionKey? KeyFrom(
        Cipher? cipher, ReadOnlySpan<byte> derivationKey, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context)
    {
        if (cipher is not { } value)
        {
            return null;
        }

        var bytes = Kdf.Derive(derivationKey, label, context, value.KeyLength());
        var key = new EncryptionKey(value, bytes);
        CryptographicOperations.ZeroMemory(bytes);
        return key;
    }
}
