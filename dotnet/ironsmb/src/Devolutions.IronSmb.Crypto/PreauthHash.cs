using System.Security.Cryptography;

namespace Devolutions.IronSmb.Crypto;

/// <summary>
/// SHA-512 preauthentication integrity hash ([MS-SMB2] 3.2.5.2, 3.3.5.4). It is immutable: a session continues the hash
/// of its connection without changing it.
/// </summary>
public sealed class PreauthHash : IEquatable<PreauthHash>
{
    private readonly byte[] _value;

    /// <summary>The initial value: zeros.</summary>
    public PreauthHash()
        : this(new byte[SHA512.HashSizeInBytes])
    {
    }

    private PreauthHash(byte[] value) => _value = value;

    public ReadOnlySpan<byte> Value => _value;

    /// <summary><c>H(i) = SHA-512(H(i-1) || message)</c>.</summary>
    public PreauthHash Append(ReadOnlySpan<byte> message)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        hash.AppendData(_value);
        hash.AppendData(message);
        return new PreauthHash(hash.GetHashAndReset());
    }

    public bool Equals(PreauthHash? other) => other is not null && _value.AsSpan().SequenceEqual(other._value);

    public override bool Equals(object? obj) => Equals(obj as PreauthHash);

    public override int GetHashCode() => BitConverter.ToInt32(_value);

    public override string ToString() => $"PreauthHash({Convert.ToHexString(_value.AsSpan(0, 8))}...)";
}
