using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronLdap.Tests.Connector;

public class RelayTests
{
    private sealed class Rule(Func<Direction, LdapMessage, Verdict> filter) : IMessageFilter
    {
        public Verdict Filter(Direction direction, LdapMessage message) => filter(direction, message);
    }

    private static Relay NewRelay(RelayOptions? options = null, Func<Direction, LdapMessage, Verdict>? filter = null) =>
        new(new Rule(filter ?? ((_, _) => Verdict.Forward)), options);

    private static Relay Forwarding() => NewRelay(new RelayOptions { StartTls = StartTlsMode.Forward });

    private static byte[] Message(int id, ProtocolOp operation) => new LdapMessage(id, operation).Encode();

    private static byte[] Search(int id, string baseObject) =>
        Message(id, new SearchRequest(baseObject, SearchScope.WholeSubtree, Filter.MatchAll));

    private static byte[] Done(int id) => Message(id, new SearchResultDone(LdapResult.Success));

    private static byte[] AskStartTls(int id) => Message(id, ExtendedRequest.StartTls());

    private static byte[] AnswerStartTls(int id, LdapResult? result = null) =>
        Message(id, new ExtendedResponse(result ?? LdapResult.Success, ExtendedOids.StartTls));

    private static byte[] SaslBind(int id) => Message(id, BindRequest.Sasl("GSS-SPNEGO", [1, 2, 3]));

    private static byte[] AnswerBind(int id, ResultCode code = default) =>
        Message(id, new BindResponse(new LdapResult(code), [4, 5]));

    private static string Show(IEnumerable<RelayOutput> outputs) => string.Join(" ", outputs.Select(o => o switch
    {
        RelayOutput.ToClient client => $"client:{Convert.ToHexString(client.Bytes)}",
        RelayOutput.ToServer server => $"server:{Convert.ToHexString(server.Bytes)}",
        RelayOutput.StartTls tls => tls.Upstream ? "tls:both" : "tls:client",
        RelayOutput.SaslLayer => "sasl",
        _ => "close",
    }));

    private static string ToClient(byte[] bytes) => $"client:{Convert.ToHexString(bytes)}";

    private static string ToServer(byte[] bytes) => $"server:{Convert.ToHexString(bytes)}";

    private static T Decode<T>(RelayOutput output)
        where T : ProtocolOp => Assert.IsType<T>(LdapMessage.Decode(output switch
        {
            RelayOutput.ToClient client => client.Bytes,
            RelayOutput.ToServer server => server.Bytes,
            _ => [],
        }).ProtocolOp);

    /// <summary>
    /// The server's last answers and its StartTLS response in one read: all go through, then TLS starts.
    /// </summary>
    [Fact]
    public void StartTlsResponseBehindOtherResponses()
    {
        var relay = Forwarding();
        relay.FromClient(Search(1, "DC=example,DC=com"));
        relay.FromClient(AskStartTls(2));
        var output = relay.FromServer([.. Done(1), .. AnswerStartTls(2)]);
        Assert.Equal($"{ToClient(Done(1))} {ToClient(AnswerStartTls(2))} tls:both", Show(output));
        relay.TlsStarted();
    }

    /// <summary>
    /// A response injected in clear behind the StartTLS response does not come out as if TLS had carried it.
    /// </summary>
    [Fact]
    public void ClearResponseBehindTheStartTlsResponse()
    {
        var relay = Forwarding();
        relay.FromClient(AskStartTls(2));
        relay.FromServer([.. AnswerStartTls(2), .. Done(3)]);
        Assert.Throws<LdapProtocolException>(relay.TlsStarted);
    }

    /// <summary>Only its final response answers StartTLS: until then, the client sends nothing.</summary>
    [Fact]
    public void IntermediateResponseToStartTls()
    {
        var relay = Forwarding();
        relay.FromClient(AskStartTls(1));
        relay.FromServer(Message(1, new IntermediateResponse("1.2.3", null)));
        Assert.Throws<LdapProtocolException>(() => relay.FromClient(Search(2, "")));
        Assert.Equal($"{ToClient(AnswerStartTls(1))} tls:both", Show(relay.FromServer(AnswerStartTls(1))));
        relay.TlsStarted();
    }

    /// <summary>StartTLS does not go out while a bind waits for its response, which tells what follows it.</summary>
    [Theory]
    [InlineData(StartTlsMode.Forward)]
    [InlineData(StartTlsMode.Local)]
    public void StartTlsBehindABind(StartTlsMode mode)
    {
        var relay = NewRelay(new RelayOptions { StartTls = mode });
        relay.FromClient(SaslBind(1));
        var refused = Decode<ExtendedResponse>(Assert.Single(relay.FromClient(AskStartTls(2))));
        Assert.Equal(ResultCode.OperationsError, refused.Result.ResultCode);
        Assert.Equal(ToClient(AnswerBind(1)), Show(relay.FromServer(AnswerBind(1))));
        byte[] wrapped = [0, 0, 0, 1, 9];
        Assert.Equal($"sasl {ToServer(wrapped)}", Show(relay.FromClient(wrapped)));
    }

    /// <summary>An abandoned request is forgotten, since no response will end it; a bind is not.</summary>
    [Fact]
    public void AbandonedRequestsAreForgotten()
    {
        var relay = NewRelay();
        relay.FromClient(Search(1, "DC=example,DC=com"));
        relay.FromClient(Message(2, new AbandonRequest(1)));
        Assert.Empty(relay.PendingRequests);
        relay.FromClient(SaslBind(3));
        relay.FromClient(Message(4, new AbandonRequest(3)));
        Assert.Equal([3], relay.PendingRequests);
    }

    [Fact]
    public void ForwardsTheSameBytesAcrossReads()
    {
        var relay = NewRelay();

        // Lengths as Active Directory writes them, which encoding again would change.
        byte[] first = [0x30, 0x84, 0, 0, 0, 6, 2, 1, 1, 0x4A, 1, (byte)'x'];
        var second = Search(2, "DC=example,DC=com");
        byte[] stream = [.. first, .. second];
        Assert.Equal(ToServer(first), Show(relay.FromClient(stream.AsSpan(0, first.Length + 3))));
        Assert.Equal(ToServer(second), Show(relay.FromClient(stream.AsSpan(first.Length + 3))));
        var entry = Message(1, new SearchResultEntry("CN=x", []));
        Assert.Equal(ToClient(entry), Show(relay.FromServer(entry)));
    }

    [Fact]
    public void DeniesRewritesAndDrops()
    {
        var relay = NewRelay(filter: (_, message) => message.ProtocolOp switch
        {
            DelRequest => new Verdict.Deny(new LdapResult(ResultCode.InsufficientAccessRights, "no deletes")),
            SearchRequest { BaseObject: "" } search =>
                new Verdict.Rewrite(message with { ProtocolOp = search with { BaseObject = "DC=example,DC=com" } }),
            SearchResultEntry entry when entry.ObjectName.Contains("secret", StringComparison.Ordinal) => Verdict.Drop,
            SearchResultDone => new Verdict.Deny(new LdapResult(ResultCode.SizeLimitExceeded, "trimmed")),
            _ => Verdict.Forward,
        });

        var denied = Assert.IsType<RelayOutput.ToClient>(
            Assert.Single(relay.FromClient(Message(5, new DelRequest("CN=x")))));
        Assert.Equal(5, LdapMessage.Decode(denied.Bytes).MessageId);
        Assert.Equal(ResultCode.InsufficientAccessRights, Decode<DelResponse>(denied).Result.ResultCode);
        Assert.Equal(ToServer(Search(6, "DC=example,DC=com")), Show(relay.FromClient(Search(6, ""))));
        Assert.Empty(relay.FromServer(Message(6, new SearchResultEntry("CN=secret", []))));
        Assert.Single(relay.FromServer(Message(6, new SearchResultEntry("CN=public", []))));
        var done = Decode<SearchResultDone>(Assert.Single(relay.FromServer(Done(6))));
        Assert.Equal(ResultCode.SizeLimitExceeded, done.Result.ResultCode);
    }

    [Fact]
    public void DisconnectsAndRejectsGarbage()
    {
        var closing = NewRelay(filter: (_, _) => Verdict.Disconnect);
        Assert.Equal("close", Show(closing.FromClient(Search(1, ""))));
        Assert.Throws<LdapFormatException>(() => NewRelay().FromClient([0x04, 0x00]));
        var small = NewRelay(new RelayOptions { MaxMessageLength = 16 });
        Assert.Throws<LdapProtocolException>(() => small.FromClient(Search(1, "DC=example,DC=com")));
    }

    [Fact]
    public void StartTlsForwarded()
    {
        var relay = Forwarding();
        Assert.Equal(ToServer(AskStartTls(1)), Show(relay.FromClient(AskStartTls(1))));

        // Nothing may come before TLS, with the request or after it.
        Assert.Throws<LdapProtocolException>(() => Forwarding().FromClient([.. AskStartTls(1), .. Search(2, "")]));
        Assert.Equal($"{ToClient(AnswerStartTls(1))} tls:both", Show(relay.FromServer(AnswerStartTls(1))));
        Assert.Throws<LdapProtocolException>(() => relay.FromClient(Search(2, "")));
        relay.TlsStarted();
        Assert.Single(relay.FromClient(Search(2, "")));

        // A refused StartTLS leaves the connection as it was.
        relay = Forwarding();
        relay.FromClient(AskStartTls(1));
        var refused = AnswerStartTls(1, new LdapResult(ResultCode.Unavailable, "no"));
        Assert.Equal(ToClient(refused), Show(relay.FromServer(refused)));
        Assert.Throws<InvalidOperationException>(relay.TlsStarted);
        Assert.Single(relay.FromClient(Search(2, "")));

        // The server runs TLS, but the client is told otherwise.
        relay = NewRelay(
            new RelayOptions { StartTls = StartTlsMode.Forward },
            (_, message) => message.ProtocolOp is ExtendedResponse ? Verdict.Drop : Verdict.Forward);
        relay.FromClient(AskStartTls(1));
        Assert.Equal("close", Show(relay.FromServer(AnswerStartTls(1))));
    }

    [Fact]
    public void StartTlsAnsweredByTheRelay()
    {
        var local = NewRelay(new RelayOptions { StartTls = StartTlsMode.Local });
        Assert.Equal($"{ToClient(AnswerStartTls(3))} tls:client", Show(local.FromClient(AskStartTls(3))));
        var denied = Decode<ExtendedResponse>(Assert.Single(NewRelay().FromClient(AskStartTls(4))));
        Assert.Equal(ResultCode.Unavailable, denied.Result.ResultCode);
    }

    [Fact]
    public void ASaslLayerTurnsTheRelayOpaque()
    {
        byte[] wrapped = [0, 0, 0, 5, .. "abcde"u8];
        var relay = NewRelay();
        relay.FromClient(SaslBind(1));
        relay.FromServer(AnswerBind(1, ResultCode.SaslBindInProgress));
        relay.FromClient(SaslBind(2));
        relay.FromServer(AnswerBind(2));
        Assert.Equal($"sasl {ToServer(wrapped)}", Show(relay.FromClient(wrapped)));
        Assert.True(relay.IsOpaque);
        Assert.Equal(ToClient(wrapped), Show(relay.FromServer(wrapped)));

        // Without a layer (on TLS), messages are still seen.
        relay = NewRelay();
        relay.FromClient(SaslBind(1));
        relay.FromServer(AnswerBind(1));
        Assert.Single(relay.FromClient(Search(2, "")));
        Assert.False(relay.IsOpaque);

        // Refused when the options say so.
        relay = NewRelay(new RelayOptions { AllowSaslLayer = false });
        relay.FromClient(SaslBind(1));
        relay.FromServer(AnswerBind(1));
        Assert.Throws<LdapProtocolException>(() => relay.FromClient(wrapped));
    }

    /// <summary>
    /// Random and mutated input from both sides, split at random points, through filters with every verdict: the relay
    /// fails cleanly, and emits only whole messages while it sees them.
    /// </summary>
    [Fact]
    public void SurvivesRandomInput()
    {
        var random = new Random(20261222);
        byte[][] seeds =
        [
            Search(1, "DC=example,DC=com"),
            SaslBind(2),
            AnswerBind(2),
            AskStartTls(3),
            AnswerStartTls(3),
            Message(4, new DelRequest("CN=x")),
        ];
        for (var i = 0; i < 20_000; i++)
        {
            var verdict = random.Next(5);
            var options = new RelayOptions
            {
                StartTls = (StartTlsMode)random.Next(3),
                AllowSaslLayer = random.Next(2) == 0,
                MaxMessageLength = 1 << random.Next(12),
            };
            var relay = NewRelay(options, (_, message) => verdict switch
            {
                0 => Verdict.Forward,
                1 => new Verdict.Rewrite(message),
                2 => new Verdict.Deny(new LdapResult(ResultCode.UnwillingToPerform, "no")),
                3 => Verdict.Drop,
                _ => Verdict.Disconnect,
            });
            for (var n = 0; n < 4; n++)
            {
                List<byte> data = [.. seeds[random.Next(seeds.Length)]];
                for (var mutations = random.Next(4); mutations > 0 && data.Count > 0; mutations--)
                {
                    var at = random.Next(data.Count);
                    switch (random.Next(3))
                    {
                        case 0:
                            data[at] = (byte)random.Next(256);
                            break;
                        case 1:
                            data.RemoveAt(at);
                            break;
                        default:
                            data.Insert(at, (byte)random.Next(256));
                            break;
                    }
                }

                var bytes = data.ToArray();
                var split = random.Next(bytes.Length + 1);
                var fromClient = random.Next(2) == 0;
                try
                {
                    foreach (var part in new[] { bytes[..split], bytes[split..] })
                    {
                        var outputs = fromClient ? relay.FromClient(part) : relay.FromServer(part);
                        foreach (var output in relay.IsOpaque ? [] : outputs)
                        {
                            if (output is RelayOutput.ToClient or RelayOutput.ToServer)
                            {
                                CheckIsMessage(output);
                            }
                        }

                        if (outputs.Any(o => o is RelayOutput.StartTls))
                        {
                            relay.TlsStarted();
                        }
                    }
                }
                catch (WireFormatException)
                {
                }
            }
        }
    }

    private static void CheckIsMessage(RelayOutput output)
    {
        var bytes = output is RelayOutput.ToClient client ? client.Bytes : ((RelayOutput.ToServer)output).Bytes;
        try
        {
            LdapMessage.Decode(bytes);
        }
        catch (LdapFormatException e)
        {
            throw new InvalidOperationException($"the relay sent {Convert.ToHexString(bytes)}", e);
        }
    }
}
