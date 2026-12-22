using System.Diagnostics;
using System.Globalization;
using System.Text;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Proxy;

/// <summary>
/// Records a session in the asciicast format, version 2, which players such as asciinema show. Give it what a
/// <see cref="ProxyFilter"/> hears of one channel, and dispose of it in the end, which writes what is left and leaves the stream
/// open.
/// </summary>
/// <param name="output">Where to write.</param>
/// <param name="recordsInput">
/// Whether to record what the user types too, which includes the passwords given to prompts.
/// </param>
public sealed class AsciicastRecorder(Stream output, bool recordsInput = false) : IDisposable
{
    private readonly long _start = Stopwatch.GetTimestamp();
    private readonly long _timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

    /// <summary>
    /// Each stream has its decoder, which keeps the start of a character whose end is in the next piece of data.
    /// </summary>
    private readonly Decoder _outputText = Encoding.UTF8.GetDecoder();
    private readonly Decoder _errorText = Encoding.UTF8.GetDecoder();
    private readonly Decoder _inputText = Encoding.UTF8.GetDecoder();

    private (uint Columns, uint Rows) _size = (80, 24);
    private string? _term;
    private string? _command;
    private bool _hasHeader;
    private bool _isDisposed;

    /// <summary>
    /// A request on the channel: the terminal and the command go to the header, before any data, and each change of size is
    /// recorded.
    /// </summary>
    public void AddRequest(ChannelRequestKind request)
    {
        switch (request)
        {
            case ChannelRequestKind.Pty pty when !_hasHeader:
                _size = (pty.WidthChars, pty.HeightRows);
                _term = pty.Term;
                break;
            case ChannelRequestKind.Exec exec when !_hasHeader:
                _command = exec.Command;
                break;
            case ChannelRequestKind.WindowChange change:
                WriteEvent('r', $"{change.WidthChars}x{change.HeightRows}");
                break;
        }
    }

    /// <summary>Data on the channel.</summary>
    public void AddData(ProxyDirection direction, bool isStandardError, ReadOnlySpan<byte> data)
    {
        if (direction == ProxyDirection.ToClient)
        {
            WriteText('o', isStandardError ? _errorText : _outputText, data, isEnd: false);
        }
        else if (recordsInput)
        {
            WriteText('i', _inputText, data, isEnd: false);
        }
    }

    public void Dispose()
    {
        if (!_isDisposed)
        {
            _isDisposed = true;
            WriteHeader();

            // The characters whose end never came.
            WriteText('o', _outputText, [], isEnd: true);
            WriteText('i', _inputText, [], isEnd: true);
            WriteText('o', _errorText, [], isEnd: true);
            output.Flush();
        }
    }

    private void WriteText(char kind, Decoder decoder, ReadOnlySpan<byte> data, bool isEnd)
    {
        var text = new char[decoder.GetCharCount(data, isEnd)];
        var length = decoder.GetChars(data, text, isEnd);
        if (length != 0)
        {
            WriteEvent(kind, new string(text, 0, length));
        }
    }

    private void WriteEvent(char kind, string text)
    {
        WriteHeader();
        var time = Stopwatch.GetElapsedTime(_start).TotalSeconds;
        WriteLine(string.Create(CultureInfo.InvariantCulture, $"[{time:F6},\"{kind}\",{Quote(text)}]"));
    }

    private void WriteHeader()
    {
        if (_hasHeader)
        {
            return;
        }

        _hasHeader = true;
        var command = _command is null ? "" : $",\"command\":{Quote(_command)}";
        var environment = _term is null ? "" : $",\"env\":{{\"TERM\":{Quote(_term)}}}";
        WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"{{\"version\":2,\"width\":{_size.Columns},\"height\":{_size.Rows},\"timestamp\":{_timestamp}{command}{environment}}}"));
    }

    private void WriteLine(string line) => output.Write(Encoding.UTF8.GetBytes(line + "\n"));

    /// <summary>The text as JSON.</summary>
    private static string Quote(string text)
    {
        var quoted = new StringBuilder(text.Length + 2).Append('"');
        foreach (var c in text)
        {
            _ = c switch
            {
                '"' => quoted.Append("\\\""),
                '\\' => quoted.Append("\\\\"),
                '\n' => quoted.Append("\\n"),
                '\r' => quoted.Append("\\r"),
                '\t' => quoted.Append("\\t"),
                < ' ' or '\u007f' => quoted.Append(CultureInfo.InvariantCulture, $"\\u{(int)c:x4}"),
                _ => quoted.Append(c),
            };
        }

        return quoted.Append('"').ToString();
    }
}
