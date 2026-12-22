using System.IO.Compression;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Connector;

/// <summary>
/// The packet compression methods (RFC 4253 section 6.2). Each direction keeps one zlib stream for as long as its keys:
/// every payload ends with a sync flush, and the dictionary carries over to the next packet.
/// </summary>
public enum Compression
{
    None,

    /// <summary><c>zlib@openssh.com</c>: starts once the user is authenticated.</summary>
    ZlibOpenSsh,

    /// <summary><c>zlib</c>: starts with the keys, so before authentication. Not offered by default.</summary>
    Zlib,
}

public static class CompressionExtensions
{
    /// <summary>The methods offered by default: <c>none</c> first, so compression is used only when asked for.</summary>
    public static IReadOnlyList<Compression> Default { get; } = [Compression.None, Compression.ZlibOpenSsh];

    /// <summary>Compression first, as OpenSSH's <c>Compression yes</c>, for peers that support it.</summary>
    public static IReadOnlyList<Compression> Preferred { get; } = [Compression.ZlibOpenSsh, Compression.None];

    public static string GetName(this Compression compression) => compression switch
    {
        Compression.None => "none",
        Compression.Zlib => "zlib",
        Compression.ZlibOpenSsh => "zlib@openssh.com",
        _ => throw new ArgumentOutOfRangeException(nameof(compression)),
    };

    internal static Compression? Find(string name) => name switch
    {
        "none" => Compression.None,
        "zlib" => Compression.Zlib,
        "zlib@openssh.com" => Compression.ZlibOpenSsh,
        _ => null,
    };

    internal static bool IsActive(this Compression compression, bool authenticated) => compression switch
    {
        Compression.Zlib => true,
        Compression.ZlibOpenSsh => authenticated,
        _ => false,
    };
}

/// <summary>One direction's outgoing zlib stream.</summary>
internal sealed class Compressor : IDisposable
{
    private readonly MemoryStream _output = new();
    private readonly ZLibStream _zlib;

    public Compressor() => _zlib = new ZLibStream(_output, CompressionLevel.Optimal);

    /// <summary>Compresses one payload, which must not be empty, ending with a sync flush.</summary>
    public byte[] Compress(ReadOnlySpan<byte> payload)
    {
        _output.SetLength(0);
        _zlib.Write(payload);
        _zlib.Flush();
        return _output.ToArray();
    }

    public void Dispose() => _zlib.Dispose();
}

/// <summary>One direction's incoming zlib stream.</summary>
internal sealed class Decompressor : IDisposable
{
    /// <summary>A compressed packet must not expand past what an uncompressed one may carry.</summary>
    internal const int MaxPayload = Framing.MaxPacketLength;

    private readonly MemoryStream _input = new();
    private readonly ZLibStream _zlib;
    private readonly byte[] _buffer = new byte[16 * 1024];

    public Decompressor() => _zlib = new ZLibStream(_input, CompressionMode.Decompress);

    public byte[] Decompress(ReadOnlySpan<byte> payload)
    {
        _input.SetLength(0);
        _input.Write(payload);
        _input.Position = 0;
        using var output = new MemoryStream();
        try
        {
            while (_zlib.Read(_buffer) is > 0 and var count)
            {
                output.Write(_buffer, 0, count);
                if (output.Length > MaxPayload)
                {
                    throw SshConnectionException.Protocol($"compression: a payload expands past {MaxPayload} bytes");
                }
            }
        }
        catch (Exception e) when (e is InvalidDataException or IOException)
        {
            throw SshConnectionException.Protocol("compression: invalid data", e);
        }

        // Also what a stream gives once the peer ended it.
        return output.Length != 0 ? output.ToArray() : throw SshConnectionException.Protocol("compression: an empty payload");
    }

    public void Dispose() => _zlib.Dispose();
}
