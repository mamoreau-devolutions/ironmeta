using System.Text;
using Devolutions.IronWmi.WinRm.Server;
using Xunit;

namespace Devolutions.IronWmi.Tests.Server;

public class HttpMessageTests
{
    private static int Length(string fields)
    {
        var headers = fields.Split('|', StringSplitOptions.RemoveEmptyEntries).Select(f => f.Split(": ")).Select(f => (f[0], f[1]));
        return HttpMessage.BodyLength([.. headers], 1000);
    }

    [Theory]
    [InlineData("", 0)]
    [InlineData("content-length: 42", 42)]
    [InlineData("Content-Length: 7|content-length: 7", 7)]
    [InlineData("Content-Length: 1000", 1000)]
    public void TheBodyLengthComesFromContentLength(string fields, int expected) => Assert.Equal(expected, Length(fields));

    /// <summary>A proxy in front could read them otherwise, which would let a request smuggle another.</summary>
    [Theory]
    [InlineData("Transfer-Encoding: chunked")]
    [InlineData("Transfer-Encoding: chunked|Content-Length: 4")]
    [InlineData("Content-Length: 4|Content-Length: 5")]
    [InlineData("Content-Length: +4")]
    [InlineData("Content-Length: -4")]
    [InlineData("Content-Length: 4, 4")]
    [InlineData("Content-Length: ")]
    [InlineData("Content-Length: 1001")]
    [InlineData("Content-Length: 99999999999999999999999999")]
    public void AmbiguousFramingIsRefused(string fields) => Assert.Throws<BadRequestException>(() => Length(fields));

    [Theory]
    [InlineData("")]
    [InlineData("POST /wsman")]
    [InlineData("POST /wsman HTTP/2")]
    [InlineData("POST /wsman HTTP/1.1\r\nNo colon")]
    [InlineData("POST /wsman HTTP/1.1\r\n: no name")]
    [InlineData("POST /wsman HTTP/1.1\r\nContent-Length : 4")]
    [InlineData("POST /wsman HTTP/1.1\r\nA: b\r\n Content-Length: 4")]
    [InlineData("POST /wsman HTTP/1.1\r\nA: b\nContent-Length: 4")]
    public void MalformedHeadsAreRefused(string head) =>
        Assert.Throws<BadRequestException>(() => HttpMessage.ParseHead(head));

    [Fact]
    public void EnvelopesAreUtf8OrUtf16()
    {
        const string Envelope = "<\u00e9/>";
        foreach (var encoding in new Encoding[] { Encoding.UTF8, Encoding.Unicode, Encoding.BigEndianUnicode })
        {
            Assert.Equal(Envelope, HttpMessage.EnvelopeText([.. encoding.GetPreamble(), .. encoding.GetBytes(Envelope)]));
        }

        Assert.Equal(Envelope, HttpMessage.EnvelopeText(Encoding.UTF8.GetBytes(Envelope)));
        Assert.Equal("", HttpMessage.EnvelopeText([0xFF, 0xFE, 0x20]));
        Assert.Equal("", HttpMessage.EnvelopeText([]));
    }

    [Theory]
    [InlineData("", "")]
    [InlineData("YQ==", "a")]
    [InlineData("YQ", "a")]
    [InlineData("YWJj", "abc")]
    [InlineData("Y", null)]
    [InlineData("Y Q", null)]
    [InlineData("!!!!", null)]
    public void Base64(string text, string? expected) =>
        Assert.Equal(expected, HttpMessage.DecodeBase64(text) is { } bytes ? Encoding.ASCII.GetString(bytes) : null);
}
