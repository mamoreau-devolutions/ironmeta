using System.Formats.Asn1;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Negotiate;
using Devolutions.IronSspi.Ntlm;
using Xunit;

namespace Devolutions.IronSspi.Tests.Negotiate;

public sealed class SpnegoTests
{
    private const string FirstOid = "1.2.840.48018.1.2.2";
    private const string SecondOid = "1.2.840.113554.1.2.2";

    /// <summary>
    /// What Windows ends an exchange with that protects no messages: accept-completed, without mechListMIC.
    /// </summary>
    private static readonly byte[] s_completed = [0xA1, 0x07, 0x30, 0x05, 0xA0, 0x03, 0x0A, 0x01, 0x00];

    [Fact]
    public void WritesAndReadsTheFirstToken()
    {
        var init = new SpnegoInit([SpnegoToken.NtlmOid], null);
        const string encoded = "601C06062B0601050502A0123010A00E300C060A2B06010401823702020A";
        Assert.Equal(encoded, Convert.ToHexString(init.Encode()));
        Assert.Equal("300C060A2B06010401823702020A", Convert.ToHexString(init.EncodeMechanisms()));

        var decoded = SpnegoInit.Decode(Convert.FromHexString(encoded));
        Assert.Equal([SpnegoToken.NtlmOid], decoded.Mechanisms);
        Assert.Null(decoded.MechToken);
        decoded = SpnegoInit.Decode(new SpnegoInit([FirstOid, SpnegoToken.NtlmOid], [1, 2]).Encode());
        Assert.Equal([FirstOid, SpnegoToken.NtlmOid], decoded.Mechanisms);
        Assert.Equal(new byte[] { 1, 2 }, decoded.MechToken);
    }

    [Fact]
    public void WritesAndReadsTheOtherTokens()
    {
        Assert.Equal(s_completed, new SpnegoResponse(SpnegoState.AcceptCompleted).Encode());
        var response = SpnegoResponse.Decode(new SpnegoResponse(SpnegoState.RequestMic, FirstOid, [], [3]).Encode());
        Assert.Equal(SpnegoState.RequestMic, response.State);
        Assert.Equal(FirstOid, response.Mechanism);

        // An empty token is not the same as none.
        Assert.Empty(response.ResponseToken!);
        Assert.Equal(new byte[] { 3 }, response.MechListMic);
        response = SpnegoResponse.Decode(new byte[] { 0xA1, 0x02, 0x30, 0x00 });
        Assert.Equal(new SpnegoResponse(), response);
    }

    [Theory]
    [InlineData("")]
    [InlineData("60")]
    [InlineData("6000")]
    [InlineData("60020500")]
    [InlineData("600306012A")]
    [InlineData("60800606")]
    [InlineData("6084FFFFFFFF06")]
    [InlineData("601C06062B0601050503A0123010A00E300C060A2B06010401823702020A")]
    [InlineData("601C06062B0601050502A0123010A00E300C060A2B06010401823702020A00")]
    [InlineData("600C06062B0601050502A0023000")]
    public async Task AServerRefusesAMalformedFirstToken(string token)
    {
        using var server = Peers.Server(SecurityPackage.Negotiate);
        var error = await Assert.ThrowsAsync<SecurityContextException>(
            async () => await server.StepAsync(Convert.FromHexString(token)));
        Assert.Equal(SecurityError.InvalidToken, error.Error);
    }

    [Theory]
    [InlineData("A10730050A03020103")]
    [InlineData("A1073005A0030A0104")]
    [InlineData("A1073005A0030A0100FF")]
    [InlineData("A1073005A2030A0100")]
    [InlineData("A1073005A7030A0100")]
    [InlineData("A184FFFFFFFF")]
    public void RefusesMalformedTokens(string token) =>
        Assert.True(Record.Exception(() => SpnegoResponse.Decode(Convert.FromHexString(token)))
            is AsnContentException or WireFormatException);

    [Fact]
    public void LimitsTheListOfMechanisms()
    {
        var most = Enumerable.Range(0, 32).Select(static index => $"1.2.{index}");
        Assert.Equal(32, SpnegoInit.Decode(new SpnegoInit([.. most], null).Encode()).Mechanisms.Count);
        Assert.Throws<WireFormatException>(() => SpnegoInit.Decode(new SpnegoInit([.. most, "1.3"], null).Encode()));

        // An identifier takes a time to read that grows with the square of its size.
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1)))
        using (writer.PushSequence())
        using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1)))
        {
            // One arc of 10,000 bytes, without computing it.
            writer.WriteEncodedValue([0x06, 0x82, 0x27, 0x11, 0x2A, .. Enumerable.Repeat((byte)0xFF, 9_999), 0x7F]);
        }

        Assert.Throws<WireFormatException>(() => SpnegoResponse.Decode(writer.Encode()));
    }

    /// <summary>
    /// The client prefers another mechanism, whose token goes ahead in vain: the server's choice of NTLM starts over,
    /// and holds only with both signatures of the list.
    /// </summary>
    [Fact]
    public async Task AServerCanChooseTheSecondMechanism()
    {
        using var client = Client(preferred: new OtherMechanism());
        using var server = Peers.Server(SecurityPackage.Negotiate);
        await Peers.AuthenticateAsync(client, server);
        Assert.Equal("NTLM", client.PackageName);
        Assert.Equal(@"EXAMPLE\alice", server.ClientName);
        Peers.ExchangeMessages(client, server);
    }

    [Fact]
    public async Task AClientWantsTheSignatureWhenItsFirstChoiceWasNotTaken()
    {
        using var client = Client(preferred: new OtherMechanism());
        using var server = Peers.Server(SecurityPackage.Negotiate);
        ReadOnlyMemory<byte> token = default;
        for (var leg = 0; leg < 2; leg++)
        {
            token = (await server.StepAsync((await client.StepAsync(token)).Token)).Token;
        }

        Assert.False((await client.StepAsync(token)).IsComplete);
        var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await client.StepAsync(s_completed));
        Assert.Equal(0x80090350, error.Status);
        Assert.False(client.IsComplete);
    }

    /// <summary>Whoever takes the best mechanism off the list on the way is found out.</summary>
    [Fact]
    public async Task AServerFindsAnAlteredListOfMechanisms()
    {
        using var client = Client(preferred: new OtherMechanism());
        using var server = Peers.Server(SecurityPackage.Negotiate);
        var init = SpnegoInit.Decode((await client.StepAsync(default)).Token);
        var altered = new SpnegoInit([SecondOid, .. init.Mechanisms.Skip(1)], init.MechToken);
        var token = (await server.StepAsync(altered.Encode())).Token;
        token = (await server.StepAsync((await client.StepAsync(token)).Token)).Token;
        var answer = await client.StepAsync(token);
        var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await server.StepAsync(answer.Token));
        Assert.Equal(SecurityError.MessageAltered, error.Error);
        Assert.False(server.IsComplete);
    }

    [Fact]
    public async Task AClientRefusesWhatItDidNotOffer()
    {
        await RefusesAsync(new SpnegoResponse(SpnegoState.AcceptIncomplete, SecondOid, []), SecurityError.InvalidToken);
        await RefusesAsync(new SpnegoResponse(SpnegoState.Reject), SecurityError.LogonDenied);
        await RefusesAsync(new SpnegoResponse(SpnegoState.AcceptIncomplete, SpnegoToken.NtlmOid), SecurityError.InvalidToken);

        static async Task RefusesAsync(SpnegoResponse response, SecurityError expected)
        {
            using var client = Peers.Client(SecurityPackage.Negotiate);
            _ = await client.StepAsync(default);
            var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await client.StepAsync(response.Encode()));
            Assert.Equal(expected, error.Error);
        }
    }

    [Fact]
    public async Task AClientRefusesAnAlteredSignatureOfTheList()
    {
        using var client = Peers.Client(SecurityPackage.Negotiate);
        using var server = Peers.Server(SecurityPackage.Negotiate);
        var challenge = await server.StepAsync((await client.StepAsync(default)).Token);
        var end = (await server.StepAsync((await client.StepAsync(challenge.Token)).Token)).Token.ToArray();
        end[^8] ^= 1;
        var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await client.StepAsync(end));
        Assert.Equal(SecurityError.MessageAltered, error.Error);
    }

    [Fact]
    public async Task AServerRefusesAListWithoutItsMechanisms()
    {
        using var server = Peers.Server(SecurityPackage.Negotiate);
        var error = await Assert.ThrowsAsync<SecurityContextException>(
            async () => await server.StepAsync(new SpnegoInit([FirstOid, SecondOid], [1]).Encode()));
        Assert.Equal(SecurityError.InvalidToken, error.Error);
    }

    private static SecurityExchangeContext Client(Mechanism preferred)
    {
        var ntlm = new NtlmClient(Peers.ClientOptions(SecurityPackage.Negotiate), AccountName.Of(Peers.Account));
        var client = new SpnegoClient([new(FirstOid, preferred), new(SecondOid, preferred), new(SpnegoToken.NtlmOid, ntlm)]);
        return new SecurityExchangeContext(client, isClient: true);
    }

    /// <summary>A mechanism that the server does not know.</summary>
    private sealed class OtherMechanism : Mechanism
    {
        internal override string PackageName => "Other";

        internal override SecuritySizes Sizes => default;

        internal override bool IsConfidential => false;

        internal override ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken) =>
            new(new SecurityStep(new byte[] { 1, 2, 3 }, false));

        internal override byte[] GetSessionKey() => throw new NotSupportedException();

        internal override byte[] Seal(ReadOnlySpan<byte> prefix, Span<byte> data, ReadOnlySpan<byte> suffix) =>
            throw new NotSupportedException();

        internal override void Unseal(
            ReadOnlySpan<byte> prefix, Span<byte> data, ReadOnlySpan<byte> suffix, ReadOnlySpan<byte> token) =>
            throw new NotSupportedException();

        internal override byte[] Sign(ReadOnlySpan<byte> data) => throw new NotSupportedException();

        internal override void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token) =>
            throw new NotSupportedException();

        internal override byte[] Wrap(ReadOnlySpan<byte> data) => throw new NotSupportedException();

        internal override byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted) => throw new NotSupportedException();

        internal override byte[] SignMechanismList(ReadOnlySpan<byte> list) => throw new NotSupportedException();

        internal override void VerifyMechanismList(ReadOnlySpan<byte> list, ReadOnlySpan<byte> signature) =>
            throw new NotSupportedException();

        public override void Dispose()
        {
        }
    }
}
