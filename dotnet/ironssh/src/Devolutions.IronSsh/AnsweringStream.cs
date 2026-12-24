using System.Text;

namespace Devolutions.IronSsh;

/// <summary>
/// A connection made by something that may write text of its own first, or instead: if it ends before the SSH server says
/// anything, reading fails with that text. The lines stay in the stream, where SSH allows them before the identification.
/// </summary>
/// <param name="inner">The connection.</param>
/// <param name="explain">Makes the error from the text.</param>
internal class AnsweringStream(Stream inner, Func<string, CancellationToken, ValueTask<string>> explain) : Stream
{
    private const int MaxText = 1024;

    private readonly StringBuilder _text = new();
    private bool _isLineStart = true;
    private int _matched;
    private bool _isServer;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        int count;
        try
        {
            count = await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        }
        catch (IOException e) when (!_isServer && e is not SshException)
        {
            // A reset ends it as well. The error of another proxy on the way says more.
            count = 0;
        }

        if (!_isServer)
        {
            if (count == 0 && buffer.Length > 0)
            {
                throw new SshException(
                    SshError.Unreachable, await explain(Printable(_text.ToString().Trim()), cancellationToken).ConfigureAwait(false));
            }

            Watch(buffer.Span[..count]);
        }

        return count;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
        inner.WriteAsync(buffer, cancellationToken);

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        inner.WriteAsync(buffer, offset, count, cancellationToken);

    public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);

    public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

    public override void Flush() => inner.Flush();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            inner.Dispose();
        }

        base.Dispose(disposing);
    }

    /// <summary>
    /// The text of a peer for an error, in one line: without what would steer a terminal or begin another line of a log.
    /// </summary>
    internal static string Printable(string text) => string.Create(text.Length, text, (result, text) =>
    {
        for (var i = 0; i < text.Length; i++)
        {
            result[i] = char.GetUnicodeCategory(text[i]) switch
            {
                _ when text[i] is '\r' or '\n' or '\t' => ' ',
                System.Globalization.UnicodeCategory.Control or System.Globalization.UnicodeCategory.Format
                    or System.Globalization.UnicodeCategory.LineSeparator
                    or System.Globalization.UnicodeCategory.ParagraphSeparator
                    or System.Globalization.UnicodeCategory.Surrogate => '?',
                _ => text[i],
            };
        }
    });

    /// <summary>Looks for a line that begins with <c>SSH-</c>, and keeps the text before it.</summary>
    private void Watch(ReadOnlySpan<byte> data)
    {
        foreach (var value in data)
        {
            if (_isLineStart && value == "SSH-"u8[_matched])
            {
                if (++_matched == 4)
                {
                    _isServer = true;
                    _text.Clear();
                    return;
                }
            }
            else
            {
                _matched = 0;
                _isLineStart = value == '\n';
            }

            if (_text.Length < MaxText)
            {
                _text.Append((char)value);
            }
        }
    }
}
