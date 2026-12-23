using System.Globalization;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi.CredSsp;

/// <summary>
/// The proofs that both sides of the authentication see the same public key in the TLS session (MS-CSSP 3.1.5): nobody
/// in between has a session with each.
/// </summary>
internal sealed class TlsBinding(ISecurityContext security, byte[] publicKey)
{
    /// <summary>The proofs of the versions before have no nonce, and can be forged (CVE-2018-0886).</summary>
    private const uint MinVersion = 5;

    private static readonly byte[] s_clientMagic = "CredSSP Client-To-Server Binding Hash\0"u8.ToArray();
    private static readonly byte[] s_serverMagic = "CredSSP Server-To-Client Binding Hash\0"u8.ToArray();

    private uint? _peerVersion;

    internal ISecurityContext Security => security;

    internal void CheckVersion(uint version)
    {
        if (_peerVersion is { } former && former != version)
        {
            throw SspiError.MessageAltered("the peer changed its version of CredSSP");
        }

        _peerVersion = version;
        if (version < MinVersion)
        {
            throw SspiError.Unsupported(string.Create(
                CultureInfo.InvariantCulture,
                $"the peer has version {version} of CredSSP, which is not safe (CVE-2018-0886): it needs an update"));
        }
    }

    internal byte[] Prove(bool isClient, byte[] nonce) => security.Wrap(Hash(isClient, nonce));

    /// <summary>Checks the proof of the client or of the server.</summary>
    internal void Check(bool isClient, byte[] nonce, byte[]? proof)
    {
        if (proof is null)
        {
            throw SspiError.InvalidToken("the peer did not prove that it knows the public key of the TLS session");
        }

        if (!CryptographicOperations.FixedTimeEquals(Unwrap(proof), Hash(isClient, nonce)))
        {
            throw SspiError.BadBindings(
                "the peer that authenticated is not the one of the TLS session: someone may be in between");
        }
    }

    /// <summary>What the peer encrypted.</summary>
    internal byte[] Unwrap(byte[] token)
    {
        var data = security.Unwrap(token, out var isEncrypted);
        return isEncrypted ? data : throw SspiError.MessageAltered("a part of a CredSSP message is not encrypted");
    }

    private byte[] Hash(bool isClient, byte[] nonce)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(isClient ? s_clientMagic : s_serverMagic);
        hash.AppendData(nonce);
        hash.AppendData(publicKey);
        return hash.GetHashAndReset();
    }
}
