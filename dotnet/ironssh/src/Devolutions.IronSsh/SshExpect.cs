using System.Text;
using System.Text.RegularExpressions;

namespace Devolutions.IronSsh;

/// <summary>
/// Waits for texts, such as a prompt, in the output of a shell, and sends the answers. It keeps what the server sent and no one
/// asked for yet, so read the stream only through it.
/// </summary>
/// <param name="stream">The shell, from <see cref="SshChannel.AsStream"/>, or any stream. Not disposed of.</param>
/// <param name="encoding">The encoding of the server, UTF-8 by default.</param>
public sealed class SshExpect(Stream stream, Encoding? encoding = null)
{
    private readonly Encoding _encoding = encoding ?? new UTF8Encoding(false);
    private readonly Decoder _decoder = (encoding ?? new UTF8Encoding(false)).GetDecoder();
    private readonly byte[] _buffer = new byte[8192];
    private readonly StringBuilder _text = new();
    private Task<int>? _reading;

    /// <summary>Whether the output ended: nothing more comes than <see cref="PendingText"/>.</summary>
    public bool IsEnded { get; private set; }

    /// <summary>What was received after the last match.</summary>
    public string PendingText => _text.ToString();

    /// <summary>Waits for a text, as is.</summary>
    /// <returns>
    /// The output up to the end of the text. Null when it did not come in time, or when the output ended (see
    /// <see cref="IsEnded"/>): what came instead is in <see cref="PendingText"/>, and the next call looks at it again.
    /// </returns>
    /// <exception cref="IOException">The connection was lost.</exception>
    public Task<string?> ExpectAsync(string text, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(text);
        return WaitAsync(
            received => received.IndexOf(text, StringComparison.Ordinal) is >= 0 and var start ? start + text.Length : null,
            timeout,
            cancellationToken);
    }

    /// <summary>Waits for a match of a regular expression.</summary>
    /// <inheritdoc cref="ExpectAsync(string, TimeSpan, CancellationToken)"/>
    public Task<string?> ExpectAsync(Regex pattern, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        return WaitAsync(
            received => pattern.Match(received) is { Success: true } match ? match.Index + match.Length : null,
            timeout,
            cancellationToken);
    }

    /// <summary>Sends a text as is. A terminal takes <c>\r</c> for the Enter key.</summary>
    public async Task SendAsync(string text, CancellationToken cancellationToken = default)
    {
        await stream.WriteAsync(_encoding.GetBytes(text), cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task<string?> WaitAsync(Func<string, int?> find, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        source.CancelAfter(timeout);
        while (true)
        {
            var received = _text.ToString();
            if (find(received) is { } end)
            {
                _text.Remove(0, end);
                return received[..end];
            }

            if (IsEnded)
            {
                return null;
            }

            // A read that comes too late for this call is for the next one.
            _reading ??= stream.ReadAsync(_buffer, CancellationToken.None).AsTask();
            int count;
            try
            {
                count = await _reading.WaitAsync(source.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (source.IsCancellationRequested && !_reading.IsCanceled)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (_reading.IsCompleted)
                {
                    // It came at the last moment.
                    continue;
                }

                return null;
            }

            _reading = null;
            IsEnded = count == 0;
            var characters = new char[_encoding.GetMaxCharCount(count)];
            _text.Append(characters, 0, _decoder.GetChars(_buffer, 0, count, characters, 0, flush: IsEnded));
        }
    }
}
