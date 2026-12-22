using System.Diagnostics;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.WsCim;

/// <summary>Small responses that would take a client much time or memory.</summary>
public class HostileResponseTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(3);

    private static string Envelope(string body) =>
        $"<s:Envelope xmlns:s=\"{Ns.Soap}\" xmlns:xsi=\"{Ns.Xsi}\"><s:Body>{body}</s:Body></s:Envelope>";

    private static string Nested(int depth)
    {
        var selector = "\"";
        for (var i = 0; i < depth; i++)
        {
            selector = "<a:EndpointReference><a:ReferenceParameters><w:ResourceURI>x/A</w:ResourceURI><w:SelectorSet>"
                + $"<w:Selector Name=\"K\">{selector}</w:Selector></w:SelectorSet></a:ReferenceParameters></a:EndpointReference>";
        }

        return Envelope($"<p:A><p:R>{selector["<a:EndpointReference>".Length..^"</a:EndpointReference>".Length]}</p:R></p:A>");
    }

    /// <summary>Each level of a path within a path doubles the escapes of the one below.</summary>
    [Fact]
    public void NestedReferencesAreBounded()
    {
        var reference = Assert.IsType<Value.ReferenceValue>(WmiResponse.Instance(Nested(3)).Get("R")).Reference;
        Assert.Equal(
            """A.K="A.K=\"A.K=\\\"\\\\\\\"\\\"\"" """.TrimEnd(), reference.ToPath());
        var document = Nested(24);
        Assert.True(document.Length < 6000);
        Assert.ThrowsAny<WireFormatException>(() => WmiResponse.Instance(document));
    }

    [Fact]
    public void LongTypeNames()
    {
        var suffixes = string.Concat(Enumerable.Repeat("_Type", 200_000));
        var start = Stopwatch.StartNew();
        var instance = WmiResponse.Instance(Envelope($"<p:A><p:B xsi:type=\"p:C{suffixes}\"><p:D>1</p:D></p:B></p:A>"));
        Assert.True(start.Elapsed < Limit, $"{start.Elapsed}");
        Assert.Equal("C", Assert.IsType<Value.InstanceValue>(instance.Get("B")).Instance.ClassName);
    }

    [Fact]
    public void InstancesWithManyProperties()
    {
        const int count = 60_000;
        var instance = new StringBuilder("<p:A>");
        var definition = new StringBuilder("<CLASS NAME=\"A\">");
        for (var i = 0; i < count; i++)
        {
            instance.Append($"<p:P{i:D6}>1</p:P{i:D6}>");
            definition.Append($"<PROPERTY NAME=\"p{i:D6}\" TYPE=\"uint8\"/>");
        }

        var parsed = WmiResponse.Instance(Envelope(instance.Append("</p:A>").ToString()));
        var schema = Schema.DecodeClass(Envelope(definition.Append("</CLASS>").ToString()));
        var start = Stopwatch.StartNew();
        var typed = schema.TypeInstance(parsed);
        Assert.True(start.Elapsed < Limit, $"{start.Elapsed}");
        Assert.Equal(count, typed.Count);
        Assert.All(typed, p => Assert.NotNull(p.Value));
    }

    /// <summary>Whatever is damaged, the exception is that of a malformed message.</summary>
    [Fact]
    public void DamagedDocuments()
    {
        string[] documents =
        [
            Envelope("<n:PullResponse xmlns:n=\"n\"><n:EnumerationContext>c</n:EnumerationContext><n:Items>"
                + "<w:Item><p:A xmlns:p=\"p\" xml:lang=\"en\"><p:B xsi:nil=\"true\"/><p:C>1&amp;&#65;<![CDATA[x]]></p:C>"
                + "<p:D><cim:Datetime>2026-12-20T08:45:29.5-05:00</cim:Datetime></p:D><!-- c --><p:D>+1.5e3</p:D></p:A>"
                + "<a:EndpointReference><a:ReferenceParameters><w:ResourceURI>x/A</w:ResourceURI></a:ReferenceParameters>"
                + "</a:EndpointReference></w:Item></n:Items></n:PullResponse>"),
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>" + Envelope(
                "<s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code><s:Reason><s:Text xml:lang=\"en\">r</s:Text></s:Reason>"
                + "<s:Detail><f:WSManFault Code=\"2150858793\"><f:Message>m</f:Message></f:WSManFault></s:Detail></s:Fault>"),
            Envelope("<CLASS NAME=\"A\" SUPERCLASS=\"B\"><QUALIFIER NAME=\"x\" TYPE=\"string\"><VALUE>v</VALUE></QUALIFIER>"
                + "<PROPERTY NAME=\"C\" TYPE=\"uint8\"/><PROPERTY.ARRAY NAME=\"D\" TYPE=\"string\"/><METHOD NAME=\"M\" TYPE=\"uint32\">"
                + "<PARAMETER.REFERENCE NAME=\"R\" REFERENCECLASS=\"A\"/></METHOD></CLASS>"),
        ];
        var random = new Random(3);
        const string alphabet = "<>/&;:=\"' \0\t\r\nxsAz019#!-[]?+.\uD800\uDC00\uFFFE";
        foreach (var document in documents)
        {
            for (var i = 0; i < 10_000; i++)
            {
                var text = new StringBuilder(document);
                for (var n = random.Next(1, 4); n > 0; n--)
                {
                    var at = random.Next(text.Length);
                    switch (random.Next(3))
                    {
                        case 0:
                            text[at] = alphabet[random.Next(alphabet.Length)];
                            break;
                        case 1:
                            text.Remove(at, random.Next(1, Math.Min(20, text.Length - at) + 1));
                            break;
                        default:
                            text.Insert(at, alphabet[random.Next(alphabet.Length)]);
                            break;
                    }
                }

                Try(() =>
                {
                    foreach (var item in EnumerationPage.Decode(text.ToString()).Items)
                    {
                        foreach (var (_, value) in item.Properties)
                        {
                            foreach (var type in Enum.GetValues<Devolutions.IronWmi.Wmio.CimBaseType>())
                            {
                                _ = value.ToCim(type);
                            }
                        }
                    }
                });
                Try(() => Schema.DecodeClass(text.ToString()));
                Try(() => Subscription.Decode(text.ToString()));
                Try(() => WmiResponse.Created(text.ToString()));
            }
        }

        static void Try(Action action)
        {
            try
            {
                action();
            }
            catch (WireFormatException)
            {
            }
        }
    }
}
