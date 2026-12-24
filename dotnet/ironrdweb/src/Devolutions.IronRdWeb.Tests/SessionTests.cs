using System.Text;
using Devolutions.IronRdWeb.Pdu;
using Xunit;

namespace Devolutions.IronRdWeb.Tests;

/// <summary>The requests for a feed and its files, answered by a script: the tests of the Rust side.</summary>
public class SessionTests
{
    private const string Login = "/RDWeb/FeedLogin/WebFeedLogin.aspx?ReturnUrl=x";

    private static readonly Uri s_feed = new("https://rds.example.com/RDWeb/Feed/webfeed.aspx");

    [Fact]
    public void LogsInOnce()
    {
        var session = new FeedSession(s_feed);
        var (requests, body, _) = Run(
            session.Feed(),
            Redirect(Login),
            Cookie("0123ABCD\r\n"),
            Answer(200, "feed", ("Set-Cookie", "affinity=a=1; path=/; HttpOnly")));
        Assert.Equal("feed", body);
        Assert.Equal(
            [s_feed.AbsoluteUri, $"https://rds.example.com{Login}", s_feed.AbsoluteUri],
            requests.Select(r => r.Url.AbsoluteUri));
        Assert.All(requests, r => Assert.Equal("application/x-msts-radc+xml; radc_schema_version=2.0", r.Accept));
        Assert.All(requests, r => Assert.True(r.AllowCredentials));
        Assert.Equal([null, null, ".ASPXAUTH=0123ABCD"], requests.Select(r => r.Cookie));
        Assert.Equal("0123ABCD", session.LoginCookie);

        // The files take the cookies along.
        (requests, _, _) = Run(session.File(s_feed, "../Pages/rdp/a.rdp", FeedFileKind.Rdp), Answer(200, "x"));
        Assert.Equal("/RDWeb/Pages/rdp/a.rdp", requests[0].Url.AbsolutePath);
        Assert.Equal(".ASPXAUTH=0123ABCD; affinity=a=1", requests[0].Cookie);
        Assert.Equal((null, RdpFile.MaxLength), (requests[0].Accept, requests[0].MaxLength));

        // When the cookie is too old, a new one takes its place.
        (_, body, _) = Run(session.Feed(), Redirect(Login), Cookie("NEW"), Answer(200, "feed"));
        Assert.Equal(("feed", "NEW"), (body, session.LoginCookie));

        // One that the server takes back.
        Run(session.Feed(), Answer(200, string.Empty, ("Set-Cookie", ".ASPXAUTH=; expires=x")));
        Assert.Null(session.LoginCookie);
    }

    [Fact]
    public void Endings()
    {
        Assert.Equal(FeedError.LoginLoop, End(Redirect(Login), Cookie("a"), Redirect(Login), Cookie("b")));
        Assert.Equal(
            FeedError.TooManyRedirects,
            End([.. Enumerable.Repeat(Redirect(s_feed.AbsoluteUri), 11)]));
        Assert.Equal(FeedError.Unauthorized, End(Answer(401)));
        Assert.Equal(FeedError.NotFound, End(Answer(404)));
        Assert.Equal(FeedError.Status, End(Answer(500)));
        Assert.Equal(FeedError.Malformed, End(Answer(302)));
        var page = Answer(200, "<html>", ("Content-Type", "text/html; charset=utf-8"));
        var (_, _, error) = Run(new FeedSession(s_feed).Feed(), Redirect("/login?token"), page);
        Assert.Equal((FeedError.WebPage, "/login"), (error!.Error, error.Url!.AbsolutePath));

        // The query can have a token.
        Assert.DoesNotContain("token", error.Message, StringComparison.Ordinal);
        foreach (var wrong in new[] { string.Empty, " \r\n", "a; b=c", "a\r\nX: y", "é", new string('a', 20_000) })
        {
            Assert.Equal(FeedError.Malformed, End(Cookie(wrong)));
        }

        (_, _, error) = Run(
            new FeedSession(s_feed).File(s_feed, "a.rdp", FeedFileKind.Rdp),
            Answer(200, new string('a', RdpFile.MaxLength + 1)));
        Assert.Equal(FeedError.TooLarge, error!.Error);

        static FeedError? End(params FeedResponse[] answers) =>
            Run(new FeedSession(s_feed).Feed(), answers).Error?.Error;
    }

    /// <summary>The cookies and the credentials stay with the host of the feed.</summary>
    [Theory]
    [InlineData("https://other.example.net/x")]
    [InlineData("//other.example.net/x")]
    [InlineData("\\\\other.example.net\\x")]
    [InlineData("http://rds.example.com/x")]
    [InlineData("https://rds.example.com:8443/x")]
    [InlineData("https://rds.example.com.evil.example/x")]
    [InlineData("file:///c:/x")]
    [InlineData("javascript:x")]
    [InlineData("data:,x")]
    [InlineData("https://a:b@rds.example.com/")]
    [InlineData("https://[/")]
    public void OtherHostsAreRefused(string link)
    {
        var (requests, _, error) = Run(new FeedSession(s_feed).Feed(), Redirect(link));
        Assert.Contains(error!.Error, new[] { FeedError.OtherHost, FeedError.InvalidUrl });
        Assert.Single(requests);
        Assert.Throws<FeedException>(() => new FeedSession(s_feed).File(s_feed, link, FeedFileKind.Icon));
    }

    [Fact]
    public void OtherHostsWithoutCredentials()
    {
        var session = new FeedSession(s_feed, new FeedOptions { OtherHosts = OtherHosts.WithoutCredentials });
        session.SetCookie("a", "secret");
        var (requests, body, _) = Run(
            session.File(s_feed, "/icon", FeedFileKind.Icon),
            Redirect("https://cdn.example.net/icon"),
            Answer(302, string.Empty, ("Location", "https://rds.example.com/2"), ("Set-Cookie", "a=stolen")),
            Answer(200, "icon"));
        Assert.Equal("icon", body);
        Assert.Equal(
            [(true, "a=secret"), (false, null), (true, "a=secret")],
            requests.Select(r => (r.AllowCredentials, r.Cookie)));

        // A login there gives nothing, a feed there is refused, and HTTP too.
        var icon = session.File(s_feed, "https://cdn.example.net/icon", FeedFileKind.Icon);
        Assert.Equal(FeedError.OtherHost, Run(icon, Cookie("x")).Error!.Error);
        Assert.Equal(
            FeedError.OtherHost,
            Run(session.Feed(), Redirect("https://cdn.example.net/feed")).Error!.Error);
        var plain = Assert.Throws<FeedException>(
            () => session.File(s_feed, "http://cdn.example.net/icon", FeedFileKind.Icon));
        Assert.Equal(FeedError.NotEncrypted, plain.Error);
    }

    [Fact]
    public void Sessions()
    {
        var plain = new Uri("http://rds.example.com/feed");
        Assert.Equal(FeedError.NotEncrypted, Assert.Throws<FeedException>(() => new FeedSession(plain)).Error);
        var session = new FeedSession(plain, new FeedOptions { AllowHttp = true, Version = SchemaVersion.V1_1 });
        Assert.EndsWith("=1.1", session.Feed().CreateRequest().Accept, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => session.SetCookie("a b", "c"));
        Assert.Throws<ArgumentException>(() => session.SetCookie("a", "c\r\n"));
        for (var i = 0; i < 60; i++)
        {
            session.SetCookie($"n{i}", "v");
        }

        var cookies = session.Feed().CreateRequest().Cookie!.Split("; ");
        Assert.Equal((50, "n10=v", "n59=v"), (cookies.Length, cookies[0], cookies[^1]));
    }

    private static FeedResponse Answer(int status, string body = "", params (string Name, string Value)[] headers) =>
        new() { Status = status, Headers = headers, Body = Encoding.UTF8.GetBytes(body) };

    private static FeedResponse Redirect(string to) =>
        Answer(302, string.Empty, ("Content-Type", "text/html"), ("location", to));

    private static FeedResponse Cookie(string value) =>
        Answer(200, value, ("content-type", "Application/X-Msts-Webfeed-Login; charset=utf-8"));

    /// <summary>Gives the answers one after the other; what was asked, and the end.</summary>
    private static (List<FeedRequest> Requests, string? Body, FeedException? Error) Run(
        FeedExchange exchange,
        params FeedResponse[] answers)
    {
        var requests = new List<FeedRequest>();
        foreach (var answer in answers)
        {
            requests.Add(exchange.CreateRequest());
            try
            {
                if (exchange.Answer(answer) is { } body)
                {
                    return (requests, Encoding.UTF8.GetString(body), null);
                }
            }
            catch (FeedException e)
            {
                return (requests, null, e);
            }
        }

        throw new InvalidOperationException("it asks for more");
    }
}
