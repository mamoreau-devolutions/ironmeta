using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.TerminalServices;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>Asking to shadow a session, and the invitation: the cases of the Rust crate <c>ironmsrpc-tsts</c>.</summary>
public class SessionInvitationTests
{
    /// <summary>The example of MS-RAI 2.2.2, without the line break that its page has in <c>ID</c>.</summary>
    private const string Example = """
        <E>
        <A KH="YiKwWUY8Ioq5NB3wAQHSbs5kwrM=" KH2="sha256:wKSAkAV3sBfa9WpuRFJcP9q1twJc6wOBuoJ9tsyXwpk=" ID="8rYm30RBW8/4dAWoUsWbFCF5jno/7jr5tNpHQc2goLbw4uuBBJvLsU02YYLlBMg5"/>
        <C>
        <T ID="1" SID="1440550163">
        <L P="49749" N="2001:4898:1a:5:79e2:3356:9b22:3470"/>
        <L P="49751" N="172.31.250.64"/>
        </T>
        </C>
        </E>
        """;

    private const string Kh = "KH=\"YiKwWUY8Ioq5NB3wAQHSbs5kwrM=\"";
    private const string A = $"<A {Kh} ID=\"i\"/>";
    private const string L = "<L P=\"1\" N=\"h\"/>";

    public static TheoryData<string, string> InvalidValues => new()
    {
        { "<X/>", "has no E" },
        { "<E/>", "has no A" },
        { With("", L), "has no A" },
        { With(A, ""), "has no L" },
        { With(A + A, L), "has an invalid A" },
        { WithA(Kh), "has no ID" },
        { WithA($"{Kh} ID=\"\""), "has no ID" },
        { WithA("ID=\"i\""), "has no KH" },
        { WithA("ID=\"i\" KH=\"YiKw\""), "has an invalid KH" },
        { WithA("ID=\"i\" KH=\"YiKwWUY8Ioq5NB3wAQHSbs5kwrM\""), "has an invalid KH" },
        { WithA("ID=\"i\" KH=\"YiKwWUY8Ioq5NB3wAQHSbs5kwrN=\""), "has an invalid KH" },
        { WithA("ID=\"i\" KH=\"YiKwWUY8Ioq5NB3wAQHSbs5k=rM=\""), "has an invalid KH" },
        { WithA("ID=\"i\" KH=\" YiKwWUY8Ioq5NB3wAQHSbs5kwrM=\""), "has an invalid KH" },
        { WithA($"ID=\"i\" {Kh} KH2=\"\""), "has an invalid KH2" },
        { WithA($"ID=\"i\" {Kh} KH2=\"sha256\""), "has an invalid KH2" },
        { WithA($"ID=\"i\" {Kh} KH2=\"md5:YiKw\""), "has an invalid KH2" },
        { WithA($"ID=\"i\" {Kh} KH2=\"sha256:YiKw\""), "has an invalid KH2" },
        { WithL("P=\"1\""), "has no N" },
        { WithL("N=\"h\""), "has no P" },
        { WithL("N=\"h\" P=\"0\""), "has an invalid P" },
        { WithL("N=\"h\" P=\"65536\""), "has an invalid P" },
        { WithL("N=\"h\" P=\"+1\""), "has an invalid P" },
        { WithL("N=\"h\" P=\"000001\""), "has an invalid P" },
        { WithL("N=\"h h\" P=\"1\""), "has an invalid N" },
        { WithL("N=\"user@h\" P=\"1\""), "has an invalid N" },
        { WithL("N=\"h/x\" P=\"1\""), "has an invalid N" },
        { WithL($"N=\"{new string('h', 256)}\" P=\"1\""), "has an invalid N" },
        { WithL("N=\"h\" U=\"\""), "has an invalid U" },
        { WithL("N=\"h\" U=\"wss://h /\""), "has an invalid U" },
        { With(A, string.Concat(Enumerable.Repeat(L, 65))), "has too many parts" },
        { "<E>" + string.Concat(Enumerable.Repeat("<X>", 8)), "has too many parts" },
        { With(A, new string(' ', 8192)), "is too long" },
    };

    [Fact]
    public void ExampleOfTheSpecification()
    {
        var invitation = SessionInvitation.Parse(Example);
        Assert.Equal(Example, invitation.Text);
        Assert.Equal("8rYm30RBW8/4dAWoUsWbFCF5jno/7jr5tNpHQc2goLbw4uuBBJvLsU02YYLlBMg5", invitation.Authentication);
        Assert.Equal(HashAlgorithmName.SHA256, invitation.KeyHash.Algorithm);
        Assert.Equal([0xC0, 0xA4, 0x80, 0x90], invitation.KeyHash.Digest[..4].ToArray());
        Assert.Equal("1440550163", invitation.Session);
        Assert.Equal(
            [new("2001:4898:1a:5:79e2:3356:9b22:3470", 49749, null), new("172.31.250.64", 49751, null)],
            invitation.Listeners);
        Assert.DoesNotContain("8rYm30", invitation.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void OtherForms()
    {
        var invitation = SessionInvitation.Parse(With(A, string.Concat(Enumerable.Repeat(L, 64))));
        Assert.Equal((HashAlgorithmName.SHA1, null), (invitation.KeyHash.Algorithm, invitation.Session));
        Assert.Equal(64, invitation.Listeners.Count);

        invitation = SessionInvitation.Parse(
            "\uFEFF<?xml version=\"1.0\"?> <E V='2'><X><A/></X><A ID='a&amp;&#x62;&#99;\r\nd' "
            + $"{Kh} ></A ><C><T SID='7'><L N='pc' P='0' U='wss://pc/x?a=1'/></T></C></E>\n");
        Assert.Equal("a&bc d", invitation.Authentication);
        Assert.Equal([new("pc", null, "wss://pc/x?a=1")], invitation.Listeners);
    }

    [Fact]
    public void KeyOfTheServer()
    {
        byte[] key = [1, 2, 3];
        var hash = Convert.ToBase64String(SHA384.HashData(key));
        var invitation = SessionInvitation.Parse(WithA($"ID=\"i\" {Kh} KH2=\"sha384:{hash}\""));
        Assert.True(invitation.KeyHash.Matches(key));
        Assert.False(invitation.KeyHash.Matches([1, 2]));

        var same = new SessionKeyHash(HashAlgorithmName.SHA384, SHA384.HashData(key));
        Assert.Equal(same, invitation.KeyHash);
        Assert.Equal(same.GetHashCode(), invitation.KeyHash.GetHashCode());
        Assert.NotEqual(same, same with { Digest = SHA384.HashData([1, 2]) });
        Assert.NotEqual(same, same with { Algorithm = HashAlgorithmName.SHA512 });
    }

    [Theory]
    [MemberData(nameof(InvalidValues))]
    public void RefusesInvalidValues(string text, string expected) => Assert.Equal(
        $"The invitation {expected}",
        Assert.Throws<WireFormatException>(() => SessionInvitation.Parse(text)).Message);

    [Theory]
    [InlineData("")]
    [InlineData("x")]
    [InlineData("<E>")]
    [InlineData("<E></X>")]
    [InlineData("<E/><E/>")]
    [InlineData("<E>x</E>")]
    [InlineData("<a:E/>")]
    [InlineData("<a:E xmlns:a='b'/>")]
    [InlineData("<E a/>")]
    [InlineData("<E a='1' a='2'/>")]
    [InlineData("<E a='&x;'/>")]
    [InlineData("<E a='&#0;'/>")]
    [InlineData("<!DOCTYPE E [<!ENTITY x 'y'>]><E/>")]
    [InlineData("<E><!-- x --></E>")]
    [InlineData("<E><![CDATA[x]]></E>")]
    [InlineData("<E><?x y?></E>")]
    public void RefusesMalformedDocuments(string text) => Assert.Equal(
        "The invitation is malformed",
        Assert.Throws<WireFormatException>(() => SessionInvitation.Parse(text)).Message);

    /// <summary>Nothing that a server sends gives another exception: cut short, or with another character.</summary>
    [Fact]
    public void HostileTexts()
    {
        for (var i = 0; i < Example.Length; i++)
        {
            Assert.Throws<WireFormatException>(() => SessionInvitation.Parse(Example[..i]));
            foreach (var other in (string[])["", "<", ">", "\"", "&", ";", "=", "\0", "\uD800"])
            {
                foreach (var text in (string[])[Example.Insert(i, other), Example.Remove(i, 1).Insert(i, other)])
                {
                    try
                    {
                        SessionInvitation.Parse(text);
                    }
                    catch (WireFormatException)
                    {
                        // The other answer that a caller expects.
                    }
                }
            }
        }
    }

    [Fact]
    public async Task AsksToShadow()
    {
        var answer = (Response: ShadowResponse.Allow, Text: With(A, L));
        (uint, ushort, ushort) asked = default;
        var service = new RpcService(SessionEnvironment.Interface).Serve(
            SessionEnvironment.Shadow2,
            (_, r) =>
            {
                asked = (r.SessionId, r.Control, r.Permission);
                return ((ushort)answer.Response, SessionEnvironment.ToInvitation(answer.Text, r.MaximumInvitation), 0u);
            });
        await using var rpc = await TestServer.ConnectAsync(service);
        var client = new SessionEnvironmentClient(rpc);
        Assert.Equal("i", (await client.RequestShadowAsync(3)).Authentication);
        Assert.Equal((3u, (ushort)0, (ushort)1), asked);
        await client.RequestShadowAsync(4, ShadowControl.TakeControl, ShadowPermission.Silent);
        Assert.Equal((4u, (ushort)1, (ushort)0), asked);

        var messages = new HashSet<string>();
        for (ushort i = 1; i <= 7; i++)
        {
            answer = ((ShadowResponse)i, "");
            var error = await Assert.ThrowsAsync<ShadowRefusedException>(() => client.RequestShadowAsync(3));
            Assert.Equal((ShadowResponse)i, error.Response);
            Assert.True(messages.Add(error.Message));
        }

        answer = (ShadowResponse.Allow, "<E/>");
        await Assert.ThrowsAsync<WireFormatException>(() => client.RequestShadowAsync(3));
    }

    private static string With(string authentication, string listeners) =>
        $"<E>{authentication}<C><T>{listeners}</T></C></E>";

    private static string WithA(string attributes) => With($"<A {attributes}/>", L);

    private static string WithL(string attributes) => With(A, $"<L {attributes}/>");
}
