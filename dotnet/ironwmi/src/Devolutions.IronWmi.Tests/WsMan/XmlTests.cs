using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.WsMan;

public class XmlTests
{
    [Fact]
    public void DeepNestingIsRefused()
    {
        var ok = string.Concat(Enumerable.Repeat("<a>", Xml.MaxDepth)) + string.Concat(Enumerable.Repeat("</a>", Xml.MaxDepth));
        Xml.Parse(ok);
        var deep = string.Concat(Enumerable.Repeat("<a>", 200_000)) + string.Concat(Enumerable.Repeat("</a>", 200_000));
        var e = Assert.Throws<WsManException>(() => Xml.Parse(deep));
        Assert.Equal(WsManErrorKind.Xml, e.Kind);

        // As in Rust, the limit counts open elements: an empty one at the bottom is a leaf, one more open is refused.
        var leaf = string.Concat(Enumerable.Repeat("<a>", Xml.MaxDepth)) + "<b/>"
            + string.Concat(Enumerable.Repeat("</a>", Xml.MaxDepth));
        Assert.Equal(Xml.MaxDepth, Depth(Xml.Parse(leaf)));
        var justOver = string.Concat(Enumerable.Repeat("<a>", Xml.MaxDepth + 1))
            + string.Concat(Enumerable.Repeat("</a>", Xml.MaxDepth + 1));
        Assert.Throws<WsManException>(() => Xml.Parse(justOver));
    }

    /// <summary>As little as 4 characters for each took some 200 bytes of memory.</summary>
    [Fact]
    public void TooManyNodesAreRefused()
    {
        static string Children(int count) => $"<a>{string.Concat(Enumerable.Repeat("<b/>", count))}</a>";
        static string Attributes(int count) => string.Concat(Enumerable.Range(0, count).Select(i => $" a{i}=''"));

        Assert.Equal(Xml.MaxNodes - 1, Xml.Parse(Children(Xml.MaxNodes - 1)).Children.Count);
        Assert.Throws<WsManException>(() => Xml.Parse(Children(Xml.MaxNodes)));
        Xml.Parse($"<a{Attributes(Xml.MaxAttributes)}/>");
        Assert.Throws<WsManException>(() => Xml.Parse($"<a{Attributes(Xml.MaxAttributes + 1)}/>"));

        // Those of elements that are closed do not count.
        var some = Attributes(Xml.MaxAttributes / 2);
        Xml.Parse($"<r>{string.Concat(Enumerable.Repeat($"<a{some}><b{some}/></a>", 3))}</r>");
        Assert.Throws<WsManException>(() => Xml.Parse($"<a{some}><b{some}><c x=''/></b></a>"));
    }

    private static int Depth(Element element)
    {
        var depth = 0;
        for (var e = element; e.Children.Count > 0; e = e.Children[0])
        {
            depth++;
        }

        return depth;
    }

    [Fact]
    public void ControlCharactersSurviveARoundTrip()
    {
        var text = "a\r\nb\tc\rd";

        // Windows reads no character reference.
        Assert.Equal(text, Xml.Escape(text));
        var element = Xml.Parse($"<e x=\"{Xml.Escape(text)}\">{Xml.Escape(text)}</e>");
        Assert.Equal(text, element.Text);
        Assert.Equal(text, element.Attribute("x"));
    }

    [Fact]
    public void ParsesTree()
    {
        var root = Xml.Parse(
            "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"x\"><s:Body><a b=\"1&amp;2\">x &lt; y&#65;</a><c xsi:nil=\"true\"/></s:Body></s:Envelope>");
        Assert.Equal("Envelope", root.Name);
        Assert.Equal("s", root.Prefix);
        var a = root.Path("Body", "a")!;
        Assert.Equal("x < yA", a.Text);
        Assert.Equal("1&2", a.Attribute("b"));
        Assert.True(root.Path("Body", "c")!.IsNil);
        Assert.Equal("&lt;a&amp;&apos;&quot;&gt;", Xml.Escape("<a&'\">"));
    }

    [Fact]
    public void NamespaceDeclarationsAreNotAttributes()
    {
        var root = Xml.Parse("<a xmlns=\"u\" xmlns:p=\"v\" p:x=\"1\" y=\"2\"/>");
        Assert.Equal([("x", "1"), ("y", "2")], root.Attributes);
    }

    [Fact]
    public void CdataAndCommentsAreRead()
    {
        var root = Xml.Parse("<a><!-- c --><![CDATA[<x>]]>y<?pi z?></a>");
        Assert.Equal("<x>y", root.Text);
    }

    [Fact]
    public void ADocumentTypeIsRefused()
    {
        Assert.Throws<WsManException>(() => Xml.Parse("<!DOCTYPE a><a/>"));
        Assert.Throws<WsManException>(() => Xml.Parse(
            "<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY e \"boom\">]><a>&e;</a>"));

        // The billion laughs never gets to expand.
        var laughs = "<?xml version=\"1.0\"?><!DOCTYPE lolz [<!ENTITY lol \"lol\">"
            + string.Concat(Enumerable.Range(1, 9).Select(i =>
                $"<!ENTITY lol{i} \"{string.Concat(Enumerable.Repeat(i == 1 ? "&lol;" : $"&lol{i - 1};", 10))}\">"))
            + "]><lolz>&lol9;</lolz>";
        Assert.Throws<WsManException>(() => Xml.Parse(laughs));

        // An external entity is never fetched.
        Assert.Throws<WsManException>(() => Xml.Parse(
            "<!DOCTYPE a [<!ENTITY x SYSTEM \"file:///c:/windows/win.ini\">]><a>&x;</a>"));
    }

    [Fact]
    public void AnUnknownEntityIsRefused()
    {
        Assert.Throws<WsManException>(() => Xml.Parse("<a>&nbsp;</a>"));
    }

    [Fact]
    public void AnOversizedDocumentIsRefused()
    {
        var big = "<a>" + new string('x', Xml.MaxCharacters) + "</a>";
        var e = Assert.Throws<WsManException>(() => Xml.Parse(big));
        Assert.Equal(WsManErrorKind.Xml, e.Kind);
    }

    [Theory]
    [InlineData("")]
    [InlineData("<")]
    [InlineData("<a>")]
    [InlineData("<a></b>")]
    [InlineData("</a>")]
    [InlineData("<a b='1' b='2'/>")]
    [InlineData("<a>&#0;</a>")]
    [InlineData("<a b='&#0;'/>")]
    [InlineData("<a>&#xFFFFFFFF;</a>")]
    [InlineData("<a b=\"<\"/>")]
    [InlineData("text")]
    [InlineData("<a><b></a></b>")]
    [InlineData("<1a/>")]
    public void MalformedDocumentsAreRefused(string document)
    {
        var e = Assert.ThrowsAny<WireFormatException>(() => Xml.Parse(document));
        Assert.IsType<WsManException>(e);
    }

    [Fact]
    public void RandomInputOnlyThrowsWireFormatException()
    {
        var random = new Random(1);
        const string alphabet = "<>/=\"'&;#x:ab !-?[]CDATA\r\n\t";
        var seed = "<s:Envelope xmlns:s=\"s\"><s:Body><a b=\"1\">t&amp;<![CDATA[x]]></a><!-- c --></s:Body></s:Envelope>";
        for (var i = 0; i < 5000; i++)
        {
            var chars = seed.ToCharArray();
            for (var j = random.Next(1, 6); j > 0; j--)
            {
                chars[random.Next(chars.Length)] = alphabet[random.Next(alphabet.Length)];
            }

            var document = new string(chars);
            try
            {
                Xml.Parse(document);
            }
            catch (WireFormatException)
            {
            }

            try
            {
                Response.Body(document);
            }
            catch (WireFormatException)
            {
            }

            try
            {
                RequestInfo.Parse(document);
            }
            catch (WireFormatException)
            {
            }

            Inspect.ReplaceText(document, ["Body", "a"], "z");
        }
    }
}
