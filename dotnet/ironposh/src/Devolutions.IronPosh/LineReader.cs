using System.Buffers;
using System.Text;
using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh;

/// <summary>Reads lines of UTF-8, of limited length.</summary>
internal sealed class LineReader(Stream stream)
{
    /// <summary>A line of PowerShell has 32 KB of data at most, in base64.</summary>
    private const int MaxLineLength = 4 << 20;

    private readonly byte[] _buffer = new byte[64 * 1024];
    private readonly ArrayBufferWriter<byte> _line = new();
    private int _start;
    private int _end;

    public async ValueTask<string?> ReadLineAsync(CancellationToken cancellationToken)
    {
        _line.ResetWrittenCount();
        while (true)
        {
            var available = _buffer.AsMemory(_start, _end - _start);
            var index = available.Span.IndexOf((byte)'\n');
            _line.Write((index < 0 ? available : available[..index]).Span);
            if (index >= 0)
            {
                _start += index + 1;
                return Text();
            }

            if (_line.WrittenCount > MaxLineLength)
            {
                throw new PsrpException("a line is too long to be a packet");
            }

            _start = 0;
            _end = await stream.ReadAsync(_buffer, cancellationToken).ConfigureAwait(false);
            if (_end == 0)
            {
                // A packet that was cut is only the end. Other text may tell why there are no more packets.
                return Text() is { Length: > 0 } text && !IsCutPacket(text) ? text : null;
            }
        }
    }

    private static bool IsCutPacket(string text) => text.StartsWith('<')
        && !text.EndsWith("/>", StringComparison.Ordinal)
        && !(text.EndsWith('>') && text.Contains("</", StringComparison.Ordinal));

    private string Text()
    {
        // Windows PowerShell may start with a byte order mark.
        var bytes = _line.WrittenSpan;
        return Encoding.UTF8.GetString(
            bytes.StartsWith(Encoding.UTF8.Preamble) ? bytes[Encoding.UTF8.Preamble.Length..] : bytes).TrimEnd('\r');
    }
}
