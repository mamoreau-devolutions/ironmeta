using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace Devolutions.IronSspi.Crypto;

/// <summary>
/// MD4 (RFC 1320), which NTLM makes its key from the password with, and RC4-HMAC in Kerberos too. .NET has none. It is
/// broken as a hash function: nothing else may use it.
/// </summary>
internal static class Md4
{
    internal const int HashLength = 16;

    private const int BlockLength = 64;

    internal static byte[] HashData(ReadOnlySpan<byte> source)
    {
        var hash = new byte[HashLength];
        HashData(source, hash);
        return hash;
    }

    internal static void HashData(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        Span<uint> state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476];
        Span<uint> words = stackalloc uint[BlockLength / sizeof(uint)];
        Span<byte> last = stackalloc byte[2 * BlockLength];
        last.Clear();
        try
        {
            var rest = source;
            for (; rest.Length >= BlockLength; rest = rest[BlockLength..])
            {
                Transform(state, rest, words);
            }

            // The padding: a 1 bit, zeros, then the length in bits.
            rest.CopyTo(last);
            last[rest.Length] = 0x80;
            var length = rest.Length < BlockLength - sizeof(ulong) ? BlockLength : 2 * BlockLength;
            BinaryPrimitives.WriteUInt64LittleEndian(last[(length - sizeof(ulong))..], unchecked((ulong)source.Length * 8));
            for (var offset = 0; offset < length; offset += BlockLength)
            {
                Transform(state, last[offset..], words);
            }

            for (var i = 0; i < state.Length; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(destination[(i * sizeof(uint))..], state[i]);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(last);
            words.Clear();
            state.Clear();
        }
    }

    private static void Transform(Span<uint> state, ReadOnlySpan<byte> block, Span<uint> x)
    {
        for (var i = 0; i < x.Length; i++)
        {
            x[i] = BinaryPrimitives.ReadUInt32LittleEndian(block[(i * sizeof(uint))..]);
        }

        var (a, b, c, d) = (state[0], state[1], state[2], state[3]);
        unchecked
        {
            for (var i = 0; i < 16; i += 4)
            {
                a = BitOperations.RotateLeft(a + F(b, c, d) + x[i], 3);
                d = BitOperations.RotateLeft(d + F(a, b, c) + x[i + 1], 7);
                c = BitOperations.RotateLeft(c + F(d, a, b) + x[i + 2], 11);
                b = BitOperations.RotateLeft(b + F(c, d, a) + x[i + 3], 19);
            }

            for (var i = 0; i < 4; i++)
            {
                a = BitOperations.RotateLeft(a + G(b, c, d) + x[i] + 0x5A827999, 3);
                d = BitOperations.RotateLeft(d + G(a, b, c) + x[i + 4] + 0x5A827999, 5);
                c = BitOperations.RotateLeft(c + G(d, a, b) + x[i + 8] + 0x5A827999, 9);
                b = BitOperations.RotateLeft(b + G(c, d, a) + x[i + 12] + 0x5A827999, 13);
            }

            foreach (var i in (ReadOnlySpan<int>)[0, 2, 1, 3])
            {
                a = BitOperations.RotateLeft(a + H(b, c, d) + x[i] + 0x6ED9EBA1, 3);
                d = BitOperations.RotateLeft(d + H(a, b, c) + x[i + 8] + 0x6ED9EBA1, 9);
                c = BitOperations.RotateLeft(c + H(d, a, b) + x[i + 4] + 0x6ED9EBA1, 11);
                b = BitOperations.RotateLeft(b + H(c, d, a) + x[i + 12] + 0x6ED9EBA1, 15);
            }

            state[0] += a;
            state[1] += b;
            state[2] += c;
            state[3] += d;
        }

        static uint F(uint x, uint y, uint z) => (x & y) | (~x & z);
        static uint G(uint x, uint y, uint z) => (x & y) | (x & z) | (y & z);
        static uint H(uint x, uint y, uint z) => x ^ y ^ z;
    }
}

/// <summary>
/// RC4, with which NTLM encrypts messages, and RC4-HMAC in Kerberos. .NET has none. It is broken as a cipher: nothing
/// else may use it.
/// </summary>
internal sealed class Rc4 : IDisposable
{
    private readonly byte[] _state = new byte[256];
    private byte _i;
    private byte _j;

    internal Rc4(ReadOnlySpan<byte> key)
    {
        ArgumentOutOfRangeException.ThrowIfZero(key.Length);
        for (var i = 0; i < _state.Length; i++)
        {
            _state[i] = (byte)i;
        }

        byte j = 0;
        for (var i = 0; i < _state.Length; i++)
        {
            j = unchecked((byte)(j + _state[i] + key[i % key.Length]));
            (_state[i], _state[j]) = (_state[j], _state[i]);
        }
    }

    private Rc4(Rc4 other)
    {
        other._state.CopyTo(_state, 0);
        (_i, _j) = (other._i, other._j);
    }

    /// <summary>Another stream, at the same place as this one.</summary>
    internal Rc4 Clone() => new(this);

    /// <summary>Encrypts or decrypts in place, and goes on in the stream of the key.</summary>
    internal void Process(Span<byte> data)
    {
        var state = _state;
        var (i, j) = (_i, _j);
        unchecked
        {
            foreach (ref var value in data)
            {
                i++;
                var a = state[i];
                j += a;
                var b = state[j];
                state[i] = b;
                state[j] = a;
                value ^= state[(byte)(a + b)];
            }
        }

        (_i, _j) = (i, j);
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_state);
        (_i, _j) = (0, 0);
    }
}
