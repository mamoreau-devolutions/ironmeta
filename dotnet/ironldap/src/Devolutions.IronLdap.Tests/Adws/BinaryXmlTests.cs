using System.Xml.Linq;
using Devolutions.IronLdap.Adws;
using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronLdap.Tests.Adws;

/// <summary>The binary XML format, with the examples of the specifications.</summary>
public class BinaryXmlTests
{
    private static readonly XNamespace Soap = SoapMessage.Soap;
    private static readonly XNamespace Addressing = SoapMessage.Addressing;

    /// <summary>
    /// The examples of MC-NBFX 3, where <c>strN</c> is a string that the document refers to. A comment and the arrays are put
    /// inside an element, because they are no document of their own.
    /// </summary>
    public static TheoryData<string, string> Examples { get; } = new()
    {
            { "40 03 64 6F 63 01", """<doc></doc>""" },
            { "40 01 72 02 07 63 6F 6D 6D 65 6E 74 01", """<r></r>""" },
            { "40 01 72 03 40 03 61 72 72 01 8B 03 33 33 88 88 DD DD 01", """<r><arr>13107</arr><arr>-30584</arr><arr>-8739</arr></r>""" },
            { "40 03 64 6F 63 04 04 61 74 74 72 84 01", """<doc attr="false"></doc>""" },
            { "40 03 64 6F 63 09 03 70 72 65 0A 68 74 74 70 3A 2F 2F 61 62 63 05 03 70 72 65 04 61 74 74 72 84 01", """<doc xmlns:pre="http://abc" pre:attr="false"></doc>""" },
            { "40 03 64 6F 63 06 08 86 01", """<doc Header="true"></doc>""" },
            { "40 03 64 6F 63 09 03 70 72 65 0A 68 74 74 70 3A 2F 2F 61 62 63 07 03 70 72 65 00 86 01", """<doc xmlns:pre="http://abc" pre:mustUnderstand="true"></doc>""" },
            { "40 03 64 6F 63 08 0A 68 74 74 70 3A 2F 2F 61 62 63 01", """<doc xmlns="http://abc"></doc>""" },
            { "40 03 64 6F 63 09 01 70 0A 68 74 74 70 3A 2F 2F 61 62 63 01", """<doc xmlns:p="http://abc"></doc>""" },
            { "40 03 64 6F 63 0A 04 01", """<doc xmlns="http://www.w3.org/2003/05/soap-envelope"></doc>""" },
            { "40 03 64 6F 63 0B 01 70 04 01", """<doc xmlns:p="http://www.w3.org/2003/05/soap-envelope"></doc>""" },
            { "40 03 64 6F 63 09 01 66 0A 68 74 74 70 3A 2F 2F 61 62 63 11 0B 98 05 68 65 6C 6C 6F 01", """<doc xmlns:f="http://abc" f:str11="hello"></doc>""" },
            { "40 03 64 6F 63 09 01 78 0A 68 74 74 70 3A 2F 2F 61 62 63 23 15 98 05 77 6F 72 6C 64 01", """<doc xmlns:x="http://abc" x:str21="world"></doc>""" },
            { "40 03 64 6F 63 09 01 6B 0A 68 74 74 70 3A 2F 2F 61 62 63 30 04 61 74 74 72 86 01", """<doc xmlns:k="http://abc" k:attr="true"></doc>""" },
            { "40 03 64 6F 63 09 01 7A 0A 68 74 74 70 3A 2F 2F 61 62 63 3F 03 61 62 63 98 03 78 79 7A 01", """<doc xmlns:z="http://abc" z:abc="xyz"></doc>""" },
            { "41 03 70 72 65 03 64 6F 63 09 03 70 72 65 0A 68 74 74 70 3A 2F 2F 61 62 63 01", """<pre:doc xmlns:pre="http://abc"></pre:doc>""" },
            { "42 0E 01", """<Body></Body>""" },
            { "43 03 70 72 65 0E 09 03 70 72 65 0A 68 74 74 70 3A 2F 2F 61 62 63 01", """<pre:Body xmlns:pre="http://abc"></pre:Body>""" },
            { "44 0A 09 01 61 0A 68 74 74 70 3A 2F 2F 61 62 63 01", """<a:Action xmlns:a="http://abc"></a:Action>""" },
            { "56 26 09 01 73 0A 68 74 74 70 3A 2F 2F 61 62 63 01", """<s:DigestMethod xmlns:s="http://abc"></s:DigestMethod>""" },
            { "5E 05 68 65 6C 6C 6F 09 01 61 0A 68 74 74 70 3A 2F 2F 61 62 63 01", """<a:hello xmlns:a="http://abc"></a:hello>""" },
            { "70 09 4D 79 4D 65 73 73 61 67 65 09 01 73 0A 68 74 74 70 3A 2F 2F 61 62 63 01", """<s:MyMessage xmlns:s="http://abc"></s:MyMessage>""" },
            { "40 03 64 6F 63 06 A0 03 80 01", """<doc RequestType="0"></doc>""" },
            { "40 03 61 62 63 81", """<abc>0</abc>""" },
            { "40 03 64 6F 63 06 00 82 01", """<doc mustUnderstand="1"></doc>""" },
            { "40 03 61 62 63 83", """<abc>1</abc>""" },
            { "40 03 64 6F 63 06 00 84 01", """<doc mustUnderstand="false"></doc>""" },
            { "40 03 61 62 63 85", """<abc>false</abc>""" },
            { "40 03 64 6F 63 06 00 86 01", """<doc mustUnderstand="true"></doc>""" },
            { "40 03 61 62 63 87", """<abc>true</abc>""" },
            { "40 03 64 6F 63 06 EC 01 88 DE 01", """<doc Offset="-34"></doc>""" },
            { "42 9A 01 89 7F", """<Value>127</Value>""" },
            { "40 03 64 6F 63 06 EC 01 8A 00 80 01", """<doc Offset="-32768"></doc>""" },
            { "42 9A 01 8B FF 7F", """<Value>32767</Value>""" },
            { "40 03 64 6F 63 06 EC 01 8C 15 CD 5B 07 01", """<doc Offset="123456789"></doc>""" },
            { "42 9A 01 8D FF FF FF 7F", """<Value>2147483647</Value>""" },
            { "40 03 64 6F 63 06 EC 01 8E 00 00 00 80 00 00 00 00 01", """<doc Offset="2147483648"></doc>""" },
            { "42 9A 01 8F 00 00 00 00 00 01 00 00", """<Value>1099511627776</Value>""" },
            { "40 03 64 6F 63 04 01 61 90 CD CC 8C 3F 01", """<doc a="1.1"></doc>""" },
            { "40 05 50 72 69 63 65 91 CD CC 01 42", """<Price>32.45</Price>""" },
            { "40 03 64 6F 63 04 01 61 92 74 57 14 8B 0A BF 05 40 01", """<doc a="2.71828182845905"></doc>""" },
            { "40 02 50 49 93 11 2D 44 54 FB 21 09 40", """<PI>3.14159265358979</PI>""" },
            { "40 03 64 6F 63 04 03 69 6E 74 94 00 00 06 00 00 00 00 00 80 2D 4E 00 00 00 00 00 01", """<doc int="5.123456"></doc>""" },
            { "40 08 4D 61 78 56 61 6C 75 65 95 00 00 00 00 FF FF FF FF FF FF FF FF FF FF FF FF", """<MaxValue>79228162514264337593543950335</MaxValue>""" },
            { "40 03 64 6F 63 06 6E 96 FF 3F 37 F4 75 28 CA 2B 01", """<doc Expires="9999-12-31T23:59:59.9999999"></doc>""" },
            { "42 6C 97 00 40 8E F9 5B 47 C8 08", """<Created>2006-05-17T00:00:00</Created>""" },
            { "40 03 64 6F 63 98 05 68 65 6C 6C 6F 01", """<doc>hello</doc>""" },
            { "40 01 61 99 05 68 65 6C 6C 6F", """<a>hello</a>""" },
            { "40 03 64 6F 63 9A 05 00 68 65 6C 6C 6F 01", """<doc>hello</doc>""" },
            { "40 01 61 9B 05 00 68 65 6C 6C 6F", """<a>hello</a>""" },
            { "40 03 64 6F 63 9C 05 00 00 00 68 65 6C 6C 6F 01", """<doc>hello</doc>""" },
            { "40 01 61 9D 05 00 00 00 68 65 6C 6C 6F", """<a>hello</a>""" },
            { "40 03 64 6F 63 9E 08 00 01 02 03 04 05 06 07 01", """<doc>AAECAwQFBgc=</doc>""" },
            { "40 06 42 61 73 65 36 34 9F 08 00 01 02 03 04 05 06 07", """<Base64>AAECAwQFBgc=</Base64>""" },
            { "40 03 64 6F 63 A0 08 00 00 01 02 03 04 05 06 07 01", """<doc>AAECAwQFBgc=</doc>""" },
            { "40 06 42 61 73 65 36 34 A1 08 00 00 01 02 03 04 05 06 07", """<Base64>AAECAwQFBgc=</Base64>""" },
            { "40 03 64 6F 63 A2 08 00 00 00 00 01 02 03 04 05 06 07 01", """<doc>AAECAwQFBgc=</doc>""" },
            { "40 06 42 61 73 65 36 34 A3 08 00 00 00 00 01 02 03 04 05 06 07", """<Base64>AAECAwQFBgc=</Base64>""" },
            { "40 03 64 6F 63 04 01 61 A4 88 7B 98 05 68 65 6C 6C 6F 86 A6 01", """<doc a="123 hello true"></doc>""" },
            { "40 03 64 6F 63 04 01 61 A8 01", """<doc a=""></doc>""" },
            { "40 03 64 6F 63 A9", """<doc></doc>""" },
            { "40 03 64 6F 63 04 02 6E 73 AA 38 01", """<doc ns="http://schemas.microsoft.com/ws/2006/05/rm"></doc>""" },
            { "40 04 54 79 70 65 AB C4 01", """<Type>X509v3Certificate</Type>""" },
            { "40 03 64 6F 63 AC 00 11 22 33 44 55 66 77 88 99 AA BB CC DD EE FF 01", """<doc>urn:uuid:33221100-5544-7766-8899-aabbccddeeff</doc>""" },
            { "42 1A AD 00 11 22 33 44 55 66 77 88 99 AA BB CC DD EE FF", """<MessageID>urn:uuid:33221100-5544-7766-8899-aabbccddeeff</MessageID>""" },
            { "40 03 64 6F 63 AE 00 C4 F5 32 FF FF FF FF 01", """<doc>-PT5M44S</doc>""" },
            { "42 94 07 AF 00 B0 8E F0 1B 00 00 00", """<dateTime>PT3H20M</dateTime>""" },
            { "40 03 64 6F 63 B0 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 01", """<doc>03020100-0504-0706-0809-0a0b0c0d0e0f</doc>""" },
            { "40 02 49 44 B1 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F", """<ID>03020100-0504-0706-0809-0a0b0c0d0e0f</ID>""" },
            { "40 03 64 6F 63 B2 FF FF FF FF FF FF FF FF 01", """<doc>18446744073709551615</doc>""" },
            { "42 9A 01 B3 FE FF FF FF FF FF FF FF", """<Value>18446744073709551614</Value>""" },
            { "40 03 64 6F 63 B4 01 01", """<doc>true</doc>""" },
            { "40 01 72 03 40 03 61 72 72 01 B5 05 01 00 01 00 01 01", """<r><arr>true</arr><arr>false</arr><arr>true</arr><arr>false</arr><arr>true</arr></r>""" },
            { "40 03 64 6F 63 04 01 75 B6 06 75 00 6E 00 69 00 01", """<doc u="uni"></doc>""" },
            { "40 01 55 B7 06 75 00 6E 00 69 00", """<U>uni</U>""" },
            { "40 03 64 6F 63 04 03 75 31 36 B8 08 00 75 00 6E 00 69 00 32 00 01", """<doc u16="uni2"></doc>""" },
            { "40 03 55 31 36 B9 08 00 75 00 6E 00 69 00 32 00", """<U16>uni2</U16>""" },
            { "40 03 64 6F 63 04 03 75 33 32 BA 04 00 00 00 33 00 32 00 01", """<doc u32="32"></doc>""" },
            { "40 03 55 33 32 BB 04 00 00 00 33 00 32 00", """<U32>32</U32>""" },
            { "40 03 64 6F 63 06 00 BC 08 8E 07 01", """<doc mustUnderstand="i:float"></doc>""" },
            { "40 04 54 79 70 65 BD 12 90 07", """<Type>s:double</Type>""" },
    };

    [Theory]
    [MemberData(nameof(Examples))]
    public void ReadsTheExamplesOfTheFormat(string bytes, string expected)
    {
        var strings = Enumerable.Range(0, 11).SelectMany(i => Prefixed($"str{(2 * i) + 1}")).ToArray();
        byte[] message = [(byte)strings.Length, .. strings, .. Hex(bytes)];
        var read = BinaryXml.DecodeMessage(message, new());
        Assert.Equal(Normal(XElement.Parse(expected)), Normal(read));

        // What is written reads as the same document.
        Assert.Equal(Normal(read), Normal(BinaryXml.DecodeMessage(BinaryXml.EncodeMessage(read), new())));
    }

    /// <summary>The two messages of MC-NMF 4.1. The second refers to the strings of the first.</summary>
    [Fact]
    public void ReadsTheMessagesOfASession()
    {
        var first = Hex(
            "74 2A 68 74 74 70 3A 2F 2F 74 65 6D 70 75 72 69 2E 6F 72 67 2F 49 4F 6E 65 57 61 79 43 6F 6E 74 72 61 63 "
            + "74 2F 45 78 65 63 75 74 65 21 6E 65 74 2E 74 63 70 3A 2F 2F 53 61 6D 70 6C 65 53 65 72 76 65 72 2F 53 61 "
            + "6D 70 6C 65 41 70 70 2F 07 45 78 65 63 75 74 65 13 68 74 74 70 3A 2F 2F 74 65 6D 70 75 72 69 2E 6F 72 67 "
            + "2F 0A 73 65 6E 64 53 74 72 69 6E 67 56 02 0B 01 73 04 0B 01 61 06 56 08 44 0A 1E 00 82 AB 01 44 0C 1E 00 "
            + "82 AB 03 01 56 0E 42 05 0A 07 42 09 99 0D 54 65 73 74 20 6D 65 73 73 61 67 65 31 01 01 01");
        var second = Hex(
            "00 56 02 0B 01 73 04 0B 01 61 06 56 08 44 0A 1E 00 82 AB 01 44 0C 1E 00 82 AB 03 01 56 0E 42 05 0A 07 42 "
            + "09 99 0D 54 65 73 74 20 6D 65 73 73 61 67 65 32 01 01 01");
        var strings = new BinaryXml.ReceivedStrings();
        foreach (var (bytes, text) in new[] { (first, "Test message1"), (second, "Test message2") })
        {
            var message = SoapMessage.FromElement(BinaryXml.DecodeMessage(bytes, strings));
            Assert.Equal("http://tempuri.org/IOneWayContract/Execute", message.Action);
            Assert.Equal("net.tcp://SampleServer/SampleApp/", message.To);
            XNamespace ns = "http://tempuri.org/";
            Assert.Equal(text, message.Result(ns + "Execute").Element(ns + "sendString")?.Value);
        }

        Assert.Throws<WireFormatException>(() => BinaryXml.DecodeMessage(second, new()));
    }

    [Fact]
    public void KeepsValues()
    {
        var bytes = new byte[70_000];
        new Random(1).NextBytes(bytes);
        string[] values =
            ["", "a", new('é', 40_000), new('a', 256), Convert.ToBase64String(bytes), "x:string", " a\r\nb\t", "<&>\"'"];
        foreach (var value in values)
        {
            var document = new XElement(Soap + "Body", new XAttribute(Addressing + "a", value), new XElement("e", value));
            var read = BinaryXml.DecodeMessage(BinaryXml.EncodeMessage(document), new());
            Assert.Equal(value, read.Attribute(Addressing + "a")?.Value);
            Assert.Equal(value, read.Element("e")?.Value);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("00")]
    [InlineData("05 01 61")] // A table cut short.
    [InlineData("80 80 80 80 80 01")] // Its size has more than five bytes.
    [InlineData("02 01 FF 40 01 61 01")] // A string that is not UTF-8.
    [InlineData("00 40 01 61")] // No end.
    [InlineData("00 40 01 61 01 40 01 62 01")] // Two documents.
    [InlineData("00 42 01 01")] // A string that nobody sent.
    [InlineData("00 42 D0 0F 01")] // One that SOAP does not have.
    [InlineData("00 40 01 61 9E 7F 00 01")] // Bytes cut short.
    [InlineData("00 40 01 61 A2 FF FF FF 7F 00 01")]
    [InlineData("00 41 01 70 01 65 01")] // A prefix that nothing declares.
    [InlineData("00 FF")]
    public void RefusesWhatIsNotValid(string bytes) =>
        Assert.Throws<WireFormatException>(() => BinaryXml.DecodeMessage(Hex(bytes), new()));

    [Fact]
    public void LimitsWhatItReads()
    {
        byte[] Nested(int depth) =>
            [0, .. Enumerable.Repeat<byte[]>([0x40, 1, 0x61], depth).SelectMany(e => e), .. Enumerable.Repeat((byte)1, depth)];
        BinaryXml.DecodeMessage(Nested(BinaryXml.MaxDepth), new());
        Assert.Throws<WireFormatException>(() => BinaryXml.DecodeMessage(Nested(BinaryXml.MaxDepth + 1), new()));

        // Strings that the messages of a session add up.
        var strings = new BinaryXml.ReceivedStrings();
        var name = new byte[100_000];
        Array.Fill(name, (byte)'a');
        byte[] message = [0xA3, 0x8D, 0x06, 0xA0, 0x8D, 0x06, .. name, 0x40, 1, 0x61, 1];
        for (var i = 0; i < 10; i++)
        {
            BinaryXml.DecodeMessage(message, strings);
        }

        Assert.Throws<WireFormatException>(() => BinaryXml.DecodeMessage(message, strings));

        // Many references to the same string.
        byte[] large =
        [
            0xA3, 0x8D, 0x06, 0xA0, 0x8D, 0x06, .. name,
            0x40, 1, 0x61, .. Enumerable.Repeat<byte[]>([0x40, 1, 0x62, 0xAB, 0x01], 300).SelectMany(e => e), 1,
        ];
        Assert.Throws<WireFormatException>(() => BinaryXml.DecodeMessage(large, new()));
    }

    /// <summary>What was changed in a message either reads or is refused.</summary>
    [Fact]
    public void ReadsNothingElseThanADocumentOrAnError()
    {
        var random = new Random(7);
        var requests = Examples.Select(e => (byte[])[0, .. Hex((string)e[0])]).ToArray();
        for (var i = 0; i < 20_000; i++)
        {
            var bytes = (byte[])requests[random.Next(requests.Length)].Clone();
            for (var changes = random.Next(1, 4); changes > 0; changes--)
            {
                bytes[random.Next(bytes.Length)] = (byte)random.Next(256);
            }

            try
            {
                BinaryXml.DecodeMessage(bytes, new());
            }
            catch (WireFormatException)
            {
            }
        }
    }

    private static byte[] Hex(string text) => Convert.FromHexString(text.Replace(" ", "", StringComparison.Ordinal));

    private static byte[] Prefixed(string text) => [(byte)text.Length, .. System.Text.Encoding.UTF8.GetBytes(text)];

    /// <summary>What a document says, whatever the order of its attributes and the pieces of its text.</summary>
    private static string Normal(XElement element)
    {
        var attributes = element.Attributes().Select(a => $"@{a.Name}={a.Value}").Order(StringComparer.Ordinal);
        var texts = string.Concat(element.Nodes().OfType<XText>().Select(t => t.Value));
        return $"[{element.Name} {string.Join(' ', attributes)}:{texts}{string.Concat(element.Elements().Select(Normal))}]";
    }
}
