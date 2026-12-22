using System.Diagnostics;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Xunit;

namespace Devolutions.IronLdap.Tests.Connector;

/// <summary>Buffers, StartTLS and the rootDSE.</summary>
public class SequenceTests
{
    [Fact]
    public void ReceiveBuffers()
    {
        var buffer = new ReceiveBuffer();
        buffer.Append("onetwothree"u8);
        buffer.Consume(3);
        Assert.Equal("twothree"u8.ToArray(), buffer.Span.ToArray());
        buffer.Consume(3);
        buffer.Append("four"u8);
        Assert.Equal("threefour"u8.ToArray(), buffer.Span.ToArray());
        buffer.Consume(100);
        Assert.True(buffer.IsEmpty);
        buffer.GetMemory(1).Span[0] = 1;
        buffer.Advance(1);
        Assert.Equal([1], buffer.TakeAll());
        Assert.True(buffer.IsEmpty);
    }

    /// <summary>Consuming the messages of a large SASL buffer does not move the rest each time.</summary>
    [Fact]
    public void ConsumingIsNotQuadratic()
    {
        var buffer = new ReceiveBuffer();
        buffer.Append(new byte[SaslBuffer.DefaultMaxLength]);
        var clock = Stopwatch.StartNew();
        while (!buffer.IsEmpty)
        {
            buffer.Consume(7);
        }

        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), $"{clock.Elapsed}");
    }

    [Fact]
    public void SaslBufferLengths()
    {
        Assert.False(SaslBuffer.TryGetLength([0, 0, 1], 100, out _));
        Assert.True(SaslBuffer.TryGetLength([0, 0, 0, 5, 1], 100, out var length));
        Assert.Equal(9, length);
        Assert.Throws<LdapFormatException>(() => SaslBuffer.TryGetLength([0, 0, 0, 0], 100, out _));
        Assert.Throws<LdapFormatException>(() => SaslBuffer.TryGetLength([0, 0, 1, 0], 100, out _));
        Assert.Throws<LdapFormatException>(
            () => SaslBuffer.TryGetLength([0xFF, 0xFF, 0xFF, 0xFF], int.MaxValue, out _));
        Assert.True(SaslBuffer.TryGetLength([0, 0x9F, 0xFF, 0xFF], SaslBuffer.DefaultMaxLength, out length));
        Assert.Equal(4 + 0x9F_FFFF, length);
        Assert.Equal(0x1_0002, SaslBuffer.PeerMaximum([4, 0x01, 0x00, 0x02]));
        Assert.Equal(int.MaxValue, SaslBuffer.PeerMaximum([1, 0, 0, 0]));
    }

    [Fact]
    public void StartTlsResponses()
    {
        static ExtendedResponse Response(ResultCode code, string? name) => new(new LdapResult(code), name);
        StartTls.CheckResponse(Response(ResultCode.Success, ExtendedOids.StartTls));
        StartTls.CheckResponse(Response(ResultCode.Success, null));
        Assert.Throws<LdapProtocolException>(() => StartTls.CheckResponse(Response(ResultCode.Success, "1.2.3")));
        var error = Assert.Throws<LdapResultException>(
            () => StartTls.CheckResponse(Response(ResultCode.Unavailable, ExtendedOids.StartTls)));
        Assert.Equal(ResultCode.Unavailable, error.ResultCode);
    }

    [Fact]
    public void RootDseFromEntry()
    {
        var root = RootDse.FromEntry(new SearchResultEntry(
            "",
            [
                new PartialAttribute("defaultNamingContext", "DC=corp,DC=Example,DC=com"),
                new PartialAttribute("supportedSASLMechanisms", "GSSAPI", "GSS-SPNEGO", "EXTERNAL"),
                new PartialAttribute("dnsHostName", "dc1.corp.example.com"),
                new PartialAttribute("supportedCapabilities", "1.2.840.113556.1.4.800"),
                new PartialAttribute("domainFunctionality", "7"),
                new PartialAttribute("highestCommittedUSN", "123456789012"),
                new PartialAttribute("isGlobalCatalogReady", "TRUE"),
                new PartialAttribute("isSynchronized", "maybe"),
            ]));
        Assert.Equal("dc1.corp.example.com", root.DnsHostName);
        Assert.True(root.SupportsSaslMechanism("gss-spnego"));
        Assert.False(root.SupportsSaslMechanism("DIGEST-MD5"));
        Assert.True(root.HasCapability("1.2.840.113556.1.4.800"));
        Assert.Equal("corp.Example.com", root.DnsDomain);
        Assert.Equal((7u, null), (root.DomainFunctionality, root.ForestFunctionality));
        Assert.Equal(123_456_789_012ul, root.HighestCommittedUsn);
        Assert.True(root.IsGlobalCatalogReady);
        Assert.Null(root.IsSynchronized);
        Assert.Equal("CORP.EXAMPLE.COM", root.KerberosRealm);
        Assert.Equal("A.B", new RootDse { LdapServiceName = "corp.example.com:dc1$@A.B" }.KerberosRealm);
        Assert.Null(new RootDse().KerberosRealm);
        Assert.Equal(RootDse.AttributeNames, RootDse.Request().Attributes);
    }
}
