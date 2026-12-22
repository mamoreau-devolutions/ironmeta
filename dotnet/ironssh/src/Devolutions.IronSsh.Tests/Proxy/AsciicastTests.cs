using System.Text;
using Devolutions.IronSsh.Pdu;
using Devolutions.IronSsh.Proxy;
using Xunit;

namespace Devolutions.IronSsh.Tests.Proxy;

public class AsciicastTests
{
    /// <summary>The lines of a recording, and what they say after the time.</summary>
    private static (string Header, string[] Events) Record(Action<AsciicastRecorder> record, bool recordsInput = false)
    {
        var output = new MemoryStream();
        using (var recorder = new AsciicastRecorder(output, recordsInput))
        {
            record(recorder);
        }

        var lines = Encoding.UTF8.GetString(output.ToArray()).TrimEnd('\n').Split('\n');
        return (lines[0], [.. lines.Skip(1).Select(line => line[(line.IndexOf(',') + 1)..])]);
    }

    [Fact]
    public void HeaderResizeOutputAndEscapes()
    {
        var (header, events) = Record(recorder =>
        {
            recorder.AddRequest(new ChannelRequestKind.Pty("xterm-256color", 100, 30, 0, 0, TerminalModes.Empty));
            recorder.AddRequest(new ChannelRequestKind.Shell());
            recorder.AddData(ProxyDirection.ToClient, false, "$ \u001b[1m\"hi\"\\\r\n"u8);
            recorder.AddData(ProxyDirection.ToServer, false, "secret\n"u8);
            recorder.AddRequest(new ChannelRequestKind.WindowChange(120, 40));
            recorder.AddData(ProxyDirection.ToClient, true, "err"u8);
        });
        Assert.StartsWith("""{"version":2,"width":100,"height":30,"timestamp":""", header);
        Assert.EndsWith(""","env":{"TERM":"xterm-256color"}}""", header);
        Assert.Equal(
            ["\"o\",\"$ \\u001b[1m\\\"hi\\\"\\\\\\r\\n\"]", "\"r\",\"120x40\"]", "\"o\",\"err\"]"], events);
    }

    [Fact]
    public void CharactersSplitBetweenDataInputAndCommand()
    {
        var text = "é€"u8.ToArray();
        var (header, events) = Record(
            recorder =>
            {
                recorder.AddRequest(new ChannelRequestKind.Exec("top"));
                recorder.AddData(ProxyDirection.ToClient, false, text.AsSpan(0, 1));
                recorder.AddData(ProxyDirection.ToClient, false, text.AsSpan(1, 2));
                recorder.AddData(ProxyDirection.ToClient, false, text.AsSpan(3));
                recorder.AddData(ProxyDirection.ToServer, false, "q"u8);
                recorder.AddData(ProxyDirection.ToClient, false, [0xff, (byte)'!']);
            },
            recordsInput: true);
        Assert.Contains(",\"command\":\"top\"", header);
        Assert.DoesNotContain("env", header);
        Assert.Equal(["\"o\",\"é\"]", "\"o\",\"€\"]", "\"i\",\"q\"]", "\"o\",\"\ufffd!\"]"], events);
    }

    [Fact]
    public void ACharacterSplitAfterAnInvalidByteIsKept()
    {
        var (_, events) = Record(recorder =>
        {
            foreach (var data in new byte[][] { [0xff, 0xe2, 0x82], [0xac], [(byte)'x', 0xe2] })
            {
                recorder.AddData(ProxyDirection.ToClient, false, data);
            }
        });
        Assert.Equal(["\"o\",\"\ufffd\"]", "\"o\",\"€\"]", "\"o\",\"x\"]", "\"o\",\"\ufffd\"]"], events);
    }

    [Fact]
    public void AnEmptySessionStillHasAHeader()
    {
        var (header, events) = Record(_ => { });
        Assert.StartsWith("""{"version":2,"width":80,"height":24,""", header);
        Assert.Empty(events);
    }

    /// <summary>
    /// Rust, round 11: standard error arriving in the middle of a character of the standard output broke it.
    /// </summary>
    [Fact]
    public void ACharacterSplitAroundStandardError()
    {
        var (_, events) = Record(recorder =>
        {
            recorder.AddData(ProxyDirection.ToClient, false, [(byte)'f', 0xc3]);
            recorder.AddData(ProxyDirection.ToClient, true, "oops"u8);
            recorder.AddData(ProxyDirection.ToClient, false, [0xa9]);
        });
        Assert.Equal(["\"o\",\"f\"]", "\"o\",\"oops\"]", "\"o\",\"é\"]"], events);
    }
}
