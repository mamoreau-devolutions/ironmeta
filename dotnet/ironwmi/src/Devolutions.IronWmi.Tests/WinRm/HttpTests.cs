using System.Text;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronWmi.Tests.WinRm;

public class HttpTests
{
    private static async Task<HttpReply> ReadAsync(string text, int maxBody = Http.MaxBody) =>
        await Http.ReadReplyAsync(new ReadAhead(new MemoryStream(Encoding.Latin1.GetBytes(text))), maxBody, default);

    [Fact]
    public async Task Replies()
    {
        var reply = await ReadAsync("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabcdef");
        Assert.Equal((200, "abc", true), (reply.Status, Encoding.ASCII.GetString(reply.Body), reply.Closes));
        reply = await ReadAsync("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x\r\nde\r\n0\r\n\r\n");
        Assert.Equal("abcde"u8.ToArray(), reply.Body);
    }

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 999999999999\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999999\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 12x\r\n\r\n0123456789abcdef")]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\nabc")]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length:\r\n\r\nabc")]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffff\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffffffff\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nokay\r\n0\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\nContent-Length: 2\r\n\r\nok")]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 2\r\n\r\nok")]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 1\r\n\r\nok")]
    [InlineData("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"a\nX: y\"\r\nContent-Length: 0\r\n\r\n")]
    [InlineData("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"a\rX: y\"\r\nContent-Length: 0\r\n\r\n")]
    [InlineData("HTTP/1.1\r\n\r\n")]
    [InlineData("nonsense nonsense\r\n\r\n")]
    [InlineData("\r\n\r\n")]
    public async Task MalformedRepliesAreRefused(string reply)
    {
        var error = await Assert.ThrowsAsync<WinRmException>(() => ReadAsync(reply));
        Assert.Equal(WinRmError.Protocol, error.Error);
    }

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc")]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nab")]
    [InlineData("HTTP/1.1 200 OK\r\nContent")]
    public async Task TruncatedRepliesAreRefused(string reply) =>
        await Assert.ThrowsAsync<EndOfStreamException>(() => ReadAsync(reply));

    [Fact]
    public async Task AnEmptyConnectionIsClosedBeforeTheReply() =>
        await Assert.ThrowsAsync<ClosedBeforeReplyException>(() => ReadAsync(""));

    [Fact]
    public async Task HeadsAndBodiesHaveALimit()
    {
        await Assert.ThrowsAsync<WinRmException>(() => ReadAsync("HTTP/1.1 200 OK\r\nX: " + new string('x', 70_000)));
        await Assert.ThrowsAsync<WinRmException>(() => ReadAsync("HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n", 10));
        await Assert.ThrowsAsync<WinRmException>(() => ReadAsync("HTTP/1.1 200 OK\r\n\r\n" + new string('x', 20_000), 10));
    }

    /// <summary>A body without Content-Length runs to the end of the connection.</summary>
    [Fact]
    public async Task ACloseDelimitedBodyIsRead()
    {
        Assert.Equal("<s:Envelope/>"u8.ToArray(), (await ReadAsync("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n<s:Envelope/>")).Body);
        Assert.Empty((await ReadAsync("HTTP/1.1 204 No Content\r\n\r\nleft")).Body);
    }

    /// <summary><c>100 Continue</c> is not the reply.</summary>
    [Fact]
    public async Task InterimResponsesAreSkipped()
    {
        var reply = await ReadAsync("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        Assert.Equal((200, 2), (reply.Status, reply.Body.Length));
    }

    /// <summary>The client read them until its timeout.</summary>
    [Fact]
    public async Task EndlessInterimResponsesAreRefused()
    {
        var interim = string.Concat(Enumerable.Repeat("HTTP/1.1 100 Continue\r\n\r\n", 5000));
        var error = await Assert.ThrowsAsync<WinRmException>(
            () => ReadAsync(interim + "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
        Assert.Contains("too long", error.Message, StringComparison.Ordinal);
    }

    /// <summary>Trailer fields were left in the connection, for the next answer.</summary>
    [Fact]
    public async Task TrailersAreRead()
    {
        const string Chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n";
        var reply = await ReadAsync(Chunked + "X-Sum: 1\r\nX-Other: 2\r\n\r\n");
        Assert.Equal((2, false), (reply.Body.Length, reply.Closes));
        await Assert.ThrowsAsync<EndOfStreamException>(() => ReadAsync(Chunked + "X-Sum: 1\r\n"));
        await Assert.ThrowsAsync<WinRmException>(
            () => ReadAsync(Chunked + string.Concat(Enumerable.Repeat("X: y\r\n", 20_000)) + "\r\n"));
    }

    [Theory]
    [InlineData("HTTP/1.1 200 OK", false)]
    [InlineData("HTTP/1.1 200 OK\r\nConnection: Keep-Alive", false)]
    [InlineData("HTTP/1.1 200 OK\r\nConnection: x-other, Close", true)]
    [InlineData("HTTP/1.1 200 OK\r\nConnection: x-other\r\nConnection: close", true)]
    [InlineData("HTTP/1.0 200 OK", true)]
    [InlineData("HTTP/1.0 200 OK\r\nConnection: keep-alive", false)]
    public async Task ConnectionsThatAreNotUsedAgain(string head, bool closes)
    {
        var body = $"{head}\r\nContent-Length: 2\r\n\r\nok";
        Assert.Equal(closes, (await ReadAsync(body)).Closes);

        // Another answer that nothing asked for.
        Assert.True((await ReadAsync(body + "HTTP/1.1 200 OK\r\n")).Closes);
        Assert.True((await ReadAsync($"{head}\r\n\r\nok")).Closes);
    }

    [Fact]
    public async Task TokensComeFromAnyChallenge()
    {
        var reply = await ReadAsync(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Kerberos\r\nwww-authenticate: Basic realm=\"x\", Negotiate Zm9v\r\nContent-Length: 0\r\n\r\n");
        Assert.Equal("foo"u8.ToArray(), reply.AuthenticationToken("Negotiate"));
        Assert.Null(reply.AuthenticationToken("Kerberos"));
        Assert.True(reply.Offers("Kerberos"));
        Assert.True(reply.Offers("basic"));
        Assert.False(reply.Offers("CredSSP"));
        Assert.False(reply.Offers("Nego"));
    }

    [Theory]
    [InlineData("", "")]
    [InlineData("Zg==", "f")]
    [InlineData("Zg", "f")]
    [InlineData("Zm8", "fo")]
    [InlineData("Zm9v", "foo")]
    [InlineData("Zm9vYmE=", "fooba")]
    [InlineData("Zm9vY", null)]
    [InlineData("Zm 9v", null)]
    [InlineData("Zm9!", null)]
    public void Base64(string text, string? expected) =>
        Assert.Equal(expected is null ? null : Encoding.ASCII.GetBytes(expected), Http.DecodeBase64(text));

    [Fact]
    public void Requests() => Assert.Equal(
        "POST /wsman HTTP/1.1\r\nHost: server:5985\r\nUser-Agent: ironwmi\r\nConnection: Keep-Alive\r\nContent-Length: 2\r\nA: b\r\n\r\nxy",
        Encoding.ASCII.GetString(Http.Request("/wsman", "server:5985", "ironwmi", [("A", "b")], "xy"u8)));
}
