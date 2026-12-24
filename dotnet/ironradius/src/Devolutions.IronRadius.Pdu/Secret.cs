using System.Security.Cryptography;
using System.Text;

namespace Devolutions.IronRadius.Pdu;

/// <summary>A shared secret, a password or a key: cleared when nobody uses it any more, and never shown.</summary>
public sealed class Secret : IEquatable<Secret>
{
    private readonly byte[] _value;

    /// <summary>Copies the bytes.</summary>
    public Secret(ReadOnlySpan<byte> value)
    {
        // Pinned, so that the garbage collector leaves no copies behind.
        _value = GC.AllocateUninitializedArray<byte>(value.Length, pinned: true);
        value.CopyTo(_value);
    }

    /// <summary>The text in UTF-8.</summary>
    public Secret(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        _value = GC.AllocateUninitializedArray<byte>(Encoding.UTF8.GetByteCount(value), pinned: true);
        Encoding.UTF8.GetBytes(value, _value);
    }

    ~Secret() => CryptographicOperations.ZeroMemory(_value);

    /// <summary>Valid as long as this object is in use.</summary>
    public ReadOnlySpan<byte> Bytes => _value;

    public bool IsEmpty => _value.Length == 0;

    public static implicit operator Secret(string value) => new(value);

    /// <summary>In a time that does not depend on where they differ.</summary>
    public bool Equals(Secret? other)
    {
        if (other is null)
        {
            return false;
        }

        var isEqual = CryptographicOperations.FixedTimeEquals(_value, other._value);
        GC.KeepAlive(this);
        GC.KeepAlive(other);
        return isEqual;
    }

    public override bool Equals(object? obj) => Equals(obj as Secret);

    /// <summary>The same for all, so that it tells nothing.</summary>
    public override int GetHashCode() => 0;

    public override string ToString() => "***";

    internal byte[] Copy()
    {
        var copy = _value.ToArray();
        GC.KeepAlive(this);
        return copy;
    }
}
