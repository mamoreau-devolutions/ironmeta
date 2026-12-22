using System.Text;

namespace Devolutions.IronSmb.Tests;

/// <summary>Deterministic data, the same as in the Rust tests.</summary>
internal static class TestData
{
    private static readonly string[] Vocabulary =
    [
        "server ", "share ", "the ", "lease ", "oplock ", "credit ", "SMB2 ", "of ", "and ", "\r\n",
        "compression ", "a ",
    ];

    public static byte[] Hex(string text) => Convert.FromHexString(text.Replace(" ", "", StringComparison.Ordinal));

    public static byte[] Noise(int length, ulong seed)
    {
        var state = seed | 1;
        var bytes = new byte[length];
        for (var i = 0; i < length; i++)
        {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            bytes[i] = (byte)(state >> 24);
        }

        return bytes;
    }

    public static byte[] Pattern(int length, byte seed)
    {
        var bytes = new byte[length];
        for (var i = 0; i < length; i++)
        {
            bytes[i] = (byte)((byte)(unchecked((uint)i * 2_654_435_761) >> 8) ^ seed);
        }

        return bytes;
    }

    /// <summary>Text-like data: words from a small vocabulary, so there are matches at every distance.</summary>
    public static byte[] Words(int length, ulong seed)
    {
        var choices = Noise(length, seed);
        var bytes = new List<byte>(length + 16);
        for (var i = 0; bytes.Count < length; i++)
        {
            bytes.AddRange(Encoding.ASCII.GetBytes(Vocabulary[choices[i % choices.Length] % Vocabulary.Length]));
        }

        return [.. bytes[..length]];
    }
}
