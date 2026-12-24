using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronRdWeb.Pdu;
using Xunit;

namespace Devolutions.IronRdWeb.Tests;

/// <summary>Feeds, <c>.rdp</c> files, and how both are rewritten: the tests of the Rust side.</summary>
public class FeedTests
{
    private const string Document = """
        <?xml version="1.0" encoding="utf-8"?>
        <ResourceCollection PubDate="2024-05-06T07:08:09.1234567Z" SchemaVersion="2.1" xmlns="http://schemas.microsoft.com/ts/2007/05/tswf">
          <Publisher LastUpdated="2024-05-06T07:08:09Z" Name="Example &amp; Co" ID="rds.example.com" Description="" SupportsReconnect="true" DisplayFolder="/">
            <SubFolders><Folder Name="/Office" /></SubFolders>
            <Resources>
              <Resource ID="1" Alias="notes" Title="Notes" LastUpdated="2024-05-06T07:08:09Z" Type="RemoteApp" ExecutableName="notes.exe" ShowByDefault="false">
                <Icons>
                  <IconRaw FileType="Ico" FileURL="../img/notes.ico?hash=a%2Bb" />
                  <Icon32 Dimensions="32x32" FileType="Png" FileURL="https://rds.example.com/RDWeb/img/notes_32.png" />
                  <Icon64 FileType="Png" FileURL="/RDWeb/img/notes_64.png" />
                  <Icon Dimensions="128x128" FileType="Png" FileURL="/RDWeb/img/notes_128.png" />
                </Icons>
                <FileExtensions>
                  <FileExtension Name=".txt" PrimaryHandler="True">
                    <FileAssociationIcons><IconRaw FileType="Ico" FileURL="/RDWeb/img/txt.ico" /></FileAssociationIcons>
                  </FileExtension>
                </FileExtensions>
                <Folders><Folder Name="/Office" /></Folders>
                <HostingTerminalServers>
                  <HostingTerminalServer>
                    <ResourceFile FileExtension=".rdp" URL="/RDWeb/Pages/rdp/notes.rdp" />
                    <TerminalServerRef Ref="farm" />
                  </HostingTerminalServer>
                </HostingTerminalServers>
                <x:Hint xmlns:x="urn:other"><Icons><IconRaw FileURL="/not/ours.ico" /></Icons></x:Hint>
              </Resource>
              <Resource ID="2" Title="Desktop" Type="Desktop">
                <HostingTerminalServers>
                  <HostingTerminalServer>
                    <ResourceFile URL="https://other.example.net/desktop.rdp" />
                    <TerminalServerRef Ref="farm" />
                  </HostingTerminalServer>
                  <HostingTerminalServer>
                    <ResourceFile FileExtension=".exe" URL="/RDWeb/setup.exe" />
                    <TerminalServerRef Ref="farm" />
                  </HostingTerminalServer>
                </HostingTerminalServers>
              </Resource>
            </Resources>
            <TerminalServers><TerminalServer ID="farm" Name="rds.example.com" LastUpdated="0001-01-01" /></TerminalServers>
          </Publisher>
        </ResourceCollection>
        """;

    private const string Rdp =
        "full address:s:rds.example.com\r\nServer Port:i:3390\r\nremoteapplicationmode:i:1\r\n"
        + "remoteapplicationprogram:s:||notes\r\nremoteapplicationname:s:Notes: new\r\ngatewayhostname:s:\r\n"
        + "loadbalanceinfo:s:tsv://MS Terminal Services Plugin.1.Office\r\nsome future thing:x:1:2\r\naudiomode:i:loud\r\n"
        + "redirectclipboard:i:1\r\nredirectclipboard:i:0\r\nGatewayAccessToken:s:old token\r\n"
        + "signscope:s:Full Address, Server Port\r\nsignature:s:AQABAAEAAAA=\r\n";

    private static readonly Uri s_url = new("https://rds.example.com/RDWeb/Feed/webfeed.aspx");

    [Fact]
    public void ReadsAFeed()
    {
        var feed = Parse(Document);
        var time = new DateTimeOffset(2024, 5, 6, 7, 8, 9, TimeSpan.Zero);
        Assert.Equal(SchemaVersion.V2_1, feed.Version);
        Assert.Equal(time.AddTicks(1_234_567), feed.Published);
        var publisher = Assert.Single(feed.Publishers);
        Assert.Equal(("Example & Co", "rds.example.com"), (publisher.Name, publisher.Id));
        Assert.Equal((true, "/"), (publisher.SupportsReconnect, publisher.DisplayFolder));
        Assert.Equal(["/Office"], publisher.SubFolders);
        Assert.Equal([new FeedTerminalServer("farm", "rds.example.com")], publisher.TerminalServers);

        Assert.Equal(2, publisher.Resources.Count);
        var notes = publisher.Resources[0];
        Assert.Equal(("1", "Notes", "notes.exe"), (notes.Id, notes.Name, notes.Executable));
        Assert.Equal((FeedResource.RemoteApp, false, time), (notes.Kind, notes.ShowByDefault, notes.LastUpdated));
        Assert.Equal(["/Office"], notes.Folders);
        Assert.Equal(4, notes.Icons.Count);
        Assert.Null(notes.Icons[2].Dimensions);
        foreach (var (pixels, size) in new[] { (16, 32), (32, 32), (33, 64), (100, 128), (512, 128) })
        {
            Assert.Contains($"_{size}.", notes.Icon(pixels)!.Url, StringComparison.Ordinal);
        }

        var text = Assert.Single(notes.FileExtensions);
        Assert.Equal((".txt", true, 1), (text.Name, text.PrimaryHandler, text.Icons.Count));
        Assert.Equal(FeedFile.Rdp("/RDWeb/Pages/rdp/notes.rdp"), notes.RdpFile);

        var desktop = publisher.Resources[1];
        Assert.Equal((FeedResource.Desktop, true), (desktop.Kind, desktop.ShowByDefault));
        Assert.True(desktop.Hosts[0].File!.IsRdp);
        Assert.False(desktop.Hosts[1].File!.IsRdp);
        Assert.Null(desktop.Icon(32));
    }

    [Fact]
    public void WritesWhatItReads()
    {
        var feed = Parse(Document);
        var xml = feed.ToXml();
        Assert.Equal(xml, Parse(xml).ToXml());
        Assert.Contains("<Icon64 Dimensions=\"64x64\"", xml, StringComparison.Ordinal);

        // Version 1.1 has less.
        var old = feed with { Version = SchemaVersion.V1_1 };
        xml = old.ToXml();
        foreach (var name in new[] { "Folder", "PrimaryHandler", "ShowByDefault", "SupportsReconnect" })
        {
            Assert.DoesNotContain(name, xml, StringComparison.Ordinal);
        }

        Assert.Equal(2, Parse(xml).Resources.Count());

        // Whatever a name has in it.
        const string title = "\"<a>\" & 'b'\r\n\té\U0001F600";
        var resource = feed.Resources.First() with { Title = title };
        var publisher = feed.Publishers[0] with { Resources = [resource] };
        Assert.Equal(title, Parse((feed with { Publishers = [publisher] }).ToXml()).Resources.Single().Title);
    }

    [Theory]
    [InlineData("1.0", true)]
    [InlineData("1.1", true)]
    [InlineData("2.0", true)]
    [InlineData("2.7", true)]
    [InlineData("", false)]
    [InlineData("3.0", false)]
    [InlineData("0.9", false)]
    [InlineData("x", false)]
    [InlineData("1.", false)]
    [InlineData("1.1.1", false)]
    public void Versions(string version, bool isKnown)
    {
        var document = $"<ResourceCollection SchemaVersion='{version}' xmlns='{Feed.Namespace}'/>";
        if (isKnown)
        {
            Assert.Equal(version, Parse(document).Version.ToString());
        }
        else
        {
            Assert.Throws<FeedException>(() => Parse(document));
        }
    }

    [Fact]
    public void Encodings()
    {
        var expected = Parse(Document).ToXml();
        foreach (var encoding in new Encoding[] { new UTF8Encoding(true), Encoding.Unicode, Encoding.BigEndianUnicode })
        {
            byte[] file = [.. encoding.GetPreamble(), .. encoding.GetBytes(Document)];
            Assert.Equal(expected, Feed.Parse(file).ToXml());
        }

        Assert.Throws<FeedException>(() => Feed.Parse([0xFF, 0xFE, 0x3C]));
        Assert.Throws<FeedException>(() => Feed.Parse([0xE9]));
    }

    [Theory]
    [InlineData("2011-06-17T19:03:31.5149404Z", "2011-06-17T19:03:31.5149404Z")]
    [InlineData("2000-02-29T00:00:00", "2000-02-29T00:00:00.0000000Z")]
    [InlineData("2010-01-01T01:30:00+02:00", "2009-12-31T23:30:00.0000000Z")]
    [InlineData("2010-01-01T01:30:00.25-02:00", "2010-01-01T03:30:00.2500000Z")]
    [InlineData("", null)]
    [InlineData("2011-06-17", null)]
    [InlineData("2011-02-29T00:00:00Z", null)]
    [InlineData("2011-01-01T24:00:00Z", null)]
    [InlineData("0001-01-01T00:00:00", null)]
    [InlineData("0001-01-01T00:00:00+12:00", null)]
    public void Times(string text, string? expected) =>
        Assert.Equal(expected, FeedTime.Parse(text) is { } time ? FeedTime.Format(time) : null);

    [Fact]
    public void HostileXmlIsRefused()
    {
        var root = Document[Document.IndexOf("<Res", StringComparison.Ordinal)..];
        foreach (var document in new[]
        {
            $"<!DOCTYPE ResourceCollection [<!ENTITY a \"b\">]>{root}",
            $"<!DOCTYPE ResourceCollection SYSTEM \"https://attacker.example/x.dtd\">{root}",
            $"<!DOCTYPE ResourceCollection >{root}",
            Document.Replace("Title=\"Notes\"", "Title=\"&xxe;\"", StringComparison.Ordinal),
            Document.Replace("<Folders>", "<Folders>&xxe;", StringComparison.Ordinal),
            Document.Replace(Feed.Namespace, "urn:other", StringComparison.Ordinal),
            Document.Replace("ResourceCollection", "Collection", StringComparison.Ordinal),
            Document.Replace("</ResourceCollection>", string.Empty, StringComparison.Ordinal),
            Document.Replace("</Publisher>", "</Resources>", StringComparison.Ordinal),
            Document + root,
            string.Empty,
            "<html></html>",
        })
        {
            Assert.Throws<FeedException>(() => Parse(document));
        }

        Assert.Throws<FeedException>(() => With(Repeat("<Publisher>", 100_000)));
        With(Repeat("<a xmlns=''>", 31) + Repeat("</a>", 31));
        Assert.Throws<FeedException>(() => With(Repeat("<a xmlns=''>", 32) + Repeat("</a>", 32)));
        With($"<Publisher{Attributes(64)}/>");
        Assert.Throws<FeedException>(() => With($"<Publisher{Attributes(65)}/>"));
        Assert.Throws<FeedException>(() => With(Repeat("<a/>", 600_000)));
        var large = Assert.Throws<FeedException>(() => Feed.Parse(new byte[Feed.MaxLength + 1]));
        Assert.Equal(FeedError.TooLarge, large.Error);

        // A resource needs an ID; what else is missing or wrong is left out.
        Assert.Throws<FeedException>(() => With("<Publisher><Resources><Resource/></Resources></Publisher>"));
        var odd = With(
            "<Publisher LastUpdated='soon'><Resources><Resource ID='1' ShowByDefault='perhaps'>"
            + "<Icons><IconRaw/><IconHuge/><Icon32 Dimensions='-1x99999999999'/></Icons></Resource></Resources></Publisher>");
        var resource = odd.Resources.Single();
        Assert.True(resource.ShowByDefault);
        Assert.Equal(2, resource.Icons.Count);
        Assert.Null(resource.Icons[1].Dimensions);

        static string Repeat(string text, int count) => string.Concat(Enumerable.Repeat(text, count));
        static string Attributes(int count) => string.Concat(Enumerable.Range(0, count).Select(i => $" a{i}=''"));
    }

    /// <summary>
    /// Any part of a feed, and any feed with a byte changed, gives a value or the exception for hostile input.
    /// </summary>
    [Fact]
    public void DamagedFilesFailAsTheyShould()
    {
        var document = Encoding.UTF8.GetBytes(Document);
        var rdp = Encoding.UTF8.GetBytes(Rdp);
        for (var i = 0; i < document.Length; i++)
        {
            Try(() => Feed.Parse(document.AsSpan(0, i)));
            foreach (byte change in new byte[] { 0x01, 0x10, 0x80 })
            {
                document[i] ^= change;
                Try(() => Feed.Parse(document));
                document[i] ^= change;
            }
        }

        for (var i = 0; i < rdp.Length; i++)
        {
            foreach (byte change in new byte[] { 0x01, 0x10, 0x20, 0x80 })
            {
                rdp[i] ^= change;
                Try(() => _ = RdpFile.Parse(rdp).Settings);
                rdp[i] ^= change;
            }
        }

        static void Try(Action parse)
        {
            try
            {
                parse();
            }
            catch (WireFormatException)
            {
                // As it should.
            }
        }
    }

    [Fact]
    public void ReadsAnRdpFile()
    {
        var file = RdpFile.Parse(Encoding.UTF8.GetBytes(Rdp));
        Assert.Equal(Rdp, file.ToText());
        var settings = file.Settings;
        Assert.Equal(("rds.example.com", 3390), (settings.Host, settings.Port));
        Assert.Equal(new RdpRemoteApp("||notes", "Notes: new", null, null), settings.RemoteApp);
        Assert.Equal(new RdpGateway(null, null, null, null), settings.Gateway);

        // The last one counts, and what is no number is no value.
        Assert.False(settings.Redirection.Clipboard);
        Assert.Null(settings.Redirection.AudioMode);
        Assert.Contains(file.Lines, line => line.Text == "some future thing:x:1:2" && line.Kind == '\0');

        Assert.True(file.IsSigned);
        Assert.Equal(["Full Address", "Server Port"], file.Signature!.Scope);
        Assert.Equal("old token", file.GatewayAccessToken);
        Assert.DoesNotContain("old token", file.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("AQAB", file.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("a.example:1", "a.example", 1)]
    [InlineData("[::1]:3389", "::1", 3389)]
    [InlineData("[::1]", "::1", null)]
    [InlineData("fe80::1", "fe80::1", null)]
    [InlineData("a.example:99999", "a.example", null)]
    [InlineData(":1", null, 1)]
    public void Addresses(string address, string? host, int? port)
    {
        var file = new RdpFile();
        file.Set("full address", address);
        Assert.Equal((host, port), (file.Settings.Host, file.Settings.Port));
    }

    [Fact]
    public void ChangesAnRdpFile()
    {
        var file = RdpFile.Parse(Encoding.UTF8.GetBytes(Rdp));
        file.Set("redirectclipboard", true);
        file.Set("AudioMode", 2);
        file.Set("new", "a:b");
        Assert.True(file.Remove("Server port"));
        Assert.False(file.Remove("server port"));
        var text = file.ToText();
        Assert.Equal(2, text.Split("redirectclipboard").Length);
        Assert.Contains("\r\naudiomode:i:2\r\n", text, StringComparison.Ordinal);
        Assert.EndsWith("\r\nnew:s:a:b\r\n", text, StringComparison.Ordinal);

        // A value cannot bring a setting of its own.
        foreach (var value in new[] { "a\r\nfull address:s:evil", "a\nb", "a\0" })
        {
            Assert.Throws<ArgumentException>(() => file.Set("new", value));
        }

        foreach (var name in new[] { "a:s:b\r\nc", "a:b", " " })
        {
            Assert.Throws<ArgumentException>(() => file.Set(name, 1));
        }

        Assert.Equal(text, file.ToText());
        file.Set("title", "é\U0001F600");
        foreach (var encoding in Enum.GetValues<RdpEncoding>())
        {
            file.Encoding = encoding;
            var again = RdpFile.Parse(file.ToArray());
            Assert.Equal((encoding, file.ToText()), (again.Encoding, again.ToText()));
        }

        Assert.Throws<FeedException>(() => RdpFile.Parse("a:s:b\0c"u8));
        Assert.Throws<FeedException>(() => RdpFile.Parse(Enumerable.Repeat("a\n"u8.ToArray(), 10_001).SelectMany(l => l).ToArray()));
        Assert.Throws<FeedException>(() => RdpFile.Parse(new byte[RdpFile.MaxLength + 1]));
    }

    [Fact]
    public void AnRdpFileThroughAGateway()
    {
        var file = RdpFile.Parse(Encoding.UTF8.GetBytes(Rdp));
        new RdpGatewayRewrite { Host = "gw.example.com:8443" }.Apply(file);
        Assert.Equal(new RdpGateway("gw.example.com:8443", 1, 4, null), file.Settings.Gateway);

        // The token was for another gateway, and the signature for another file.
        Assert.Null(file.GatewayAccessToken);
        Assert.False(file.IsSigned);
        Assert.Null(file.Get("signscope"));

        new RdpGatewayRewrite
        {
            Host = "gw.example.com",
            Credentials = RdpGatewayCredentials.Token,
            AccessToken = "new token",
        }.Apply(file);
        Assert.Equal("new token", file.GatewayAccessToken);
        var evil = new RdpGatewayRewrite { Host = "gw.example.com", AccessToken = "a\r\nfull address:s:evil" };
        Assert.Throws<ArgumentException>(() => evil.Apply(file));
        Assert.Throws<ArgumentException>(() => new RdpGatewayRewrite { Host = " " }.Apply(file));
    }

    [Fact]
    public void AFeedThroughAProxy()
    {
        var rewriter = new FeedRewriter(new Uri("https://gw.example.com/feeds/1?x#y"));
        var (feed, links, removed) = rewriter.Rewrite(Parse(Document), s_url);
        var notes = feed.Resources.First();
        Assert.Equal("https://gw.example.com/feeds/1/RDWeb/Pages/rdp/notes.rdp", notes.RdpFile!.Url);
        Assert.Equal("https://gw.example.com/feeds/1/RDWeb/img/notes.ico?hash=a%2Bb", notes.Icons[0].Url);
        Assert.Equal(6, links.Count);
        var icon = links["/feeds/1/RDWeb/img/notes.ico?hash=a%2Bb"];
        Assert.Equal("https://rds.example.com/RDWeb/img/notes.ico?hash=a%2Bb", icon.Url.AbsoluteUri);
        Assert.Equal(FeedFileKind.Icon, icon.Kind);
        Assert.Equal(
            new FeedDestination(new Uri("https://rds.example.com/RDWeb/Pages/rdp/notes.rdp"), FeedFileKind.Rdp),
            links["/feeds/1/RDWeb/Pages/rdp/notes.rdp"]);

        // Nothing but what the feed names.
        foreach (var other in new[] { "/feeds/1/RDWeb/setup.exe", "/feeds/1/RDWeb/img/notes.ico", "/RDWeb/Pages/rdp/notes.rdp" })
        {
            Assert.DoesNotContain(other, links.Keys);
        }

        // Another host, and a program.
        Assert.All(feed.Resources.Last().Hosts, host => Assert.Null(host.File));
        Assert.Equal([FeedError.OtherHost, FeedError.UnsafeFile], removed.Select(link => link.Reason.Error));

        // Resources that the client is not to see, their links included.
        (feed, links, removed) = rewriter.Rewrite(Parse(Document), s_url, r => r.Kind == FeedResource.Desktop);
        Assert.Equal((1, 0, 2), (feed.Resources.Count(), links.Count, removed.Count));
    }

    [Fact]
    public void FindsAFeed()
    {
        Assert.Equal("_msradc.example.com", FeedDiscovery.TxtName(" alice@example.com "));
        Assert.Equal("_msradc.example.com", FeedDiscovery.TxtName("\"a@b\"@example.com"));
        foreach (var wrong in new[]
        {
            string.Empty, "example.com", "@example.com", "alice@", "alice@a..b", "alice@a b", "alice@example.com.",
        })
        {
            Assert.Throws<FeedException>(() => FeedDiscovery.TxtName(wrong));
        }

        Assert.Equal(s_url, FeedDiscovery.FeedUrl("rds.example.com"));
        Assert.Equal(8443, FeedDiscovery.FeedUrl("rds.example.com:8443").Port);
        foreach (var wrong in new[] { string.Empty, "a/b", "a@b", "a?b", "a b", "http://a" })
        {
            Assert.Throws<FeedException>(() => FeedDiscovery.FeedUrl(wrong));
        }

        Assert.Equal(s_url, FeedDiscovery.UrlFromTxt($" \"{s_url}\" "));
        var plain = Assert.Throws<FeedException>(() => FeedDiscovery.UrlFromTxt("http://rds.example.com/"));
        Assert.Equal(FeedError.NotEncrypted, plain.Error);
        foreach (var wrong in new[]
        {
            string.Empty, "rds.example.com", "/RDWeb/Feed", "file:///c:/x", "https://a:b@example.com/", "https://",
        })
        {
            Assert.Throws<FeedException>(() => FeedDiscovery.UrlFromTxt(wrong));
        }
    }

    private static Feed Parse(string document) => Feed.Parse(Encoding.UTF8.GetBytes(document));

    /// <summary>A feed with <paramref name="content"/> in its root.</summary>
    private static Feed With(string content) =>
        Parse($"<ResourceCollection SchemaVersion='2.0' xmlns='{Feed.Namespace}'>{content}</ResourceCollection>");
}
