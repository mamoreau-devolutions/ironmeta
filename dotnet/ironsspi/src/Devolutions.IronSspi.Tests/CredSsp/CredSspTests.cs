using System.Net;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.CredSsp;
using Devolutions.IronSspi.Kerberos;
using Devolutions.IronSspi.Tests.Kerberos;
using Xunit;

namespace Devolutions.IronSspi.Tests.CredSsp;

/// <summary>The messages of CredSSP, one by one, with peers that cheat.</summary>
public sealed class CredSspTests
{
    private static readonly byte[] s_publicKey = Encoding.ASCII.GetBytes("the public key of the server");

    /// <summary>The hashes of MS-CSSP 3.1.5, under a protection that anybody can read.</summary>
    [Fact]
    public async Task ProvesThePublicKey()
    {
        var nonce = RandomNumberGenerator.GetBytes(TsRequest.NonceLength);
        var client = new CredSspClient(new OpenContext(), s_publicKey, Peers.Account) { Nonce = nonce };
        var request = TsRequest.Decode((await client.StepAsync(default)).Token);

        Assert.Equal(nonce, request.Nonce);
        Assert.Equal("token"u8.ToArray(), request.Token);
        Assert.Equal(Hash("CredSSP Client-To-Server Binding Hash\0"), request.PublicKeyProof);

        var proof = Hash("CredSSP Server-To-Client Binding Hash\0");
        var last = await client.StepAsync(new TsRequest { PublicKeyProof = proof }.Encode());

        Assert.True(last.IsComplete && client.IsComplete);
        var end = TsRequest.Decode(last.Token);
        Assert.Equal(TsCredentials.Encode(Peers.Account), end.AuthInfo);
        Assert.True(end is { Token: null, PublicKeyProof: null, Nonce: null, ErrorCode: null });
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await client.StepAsync(default));

        // What a server may still say.
        client.ThrowIfRefused(new TsRequest().Encode());
        Assert.Throws<SecurityContextException>(
            () => client.ThrowIfRefused(new TsRequest { ErrorCode = 0xC0000071 }.Encode()));

        byte[] Hash(string magic) => SHA256.HashData([.. Encoding.ASCII.GetBytes(magic), .. nonce, .. s_publicKey]);
    }

    [Fact]
    public async Task GivesASmartCardInstead()
    {
        var card = new SmartCardCredential { Pin = "1234", ReaderName = "reader" };
        var client = CredSspClient.ForSmartCard(new OpenContext(), s_publicKey, card);
        var nonce = TsRequest.Decode((await client.StepAsync(default)).Token).Nonce!;
        byte[] proof =
            SHA256.HashData([.. Encoding.ASCII.GetBytes("CredSSP Server-To-Client Binding Hash\0"), .. nonce, .. s_publicKey]);
        var last = await client.StepAsync(new TsRequest { PublicKeyProof = proof }.Encode());

        Assert.True(last.IsComplete);
        Assert.Equal(TsCredentials.EncodeSmartCard(card), TsRequest.Decode(last.Token).AuthInfo);
    }

    /// <summary>NTLM does not tell which server it is, and the errors of a KDC are not signed.</summary>
    [Theory]
    [InlineData(SecurityPackage.Ntlm, null)]
    [InlineData(SecurityPackage.Negotiate, KerberosErrorCode.ServiceUnknown)]
    [InlineData(SecurityPackage.Negotiate, KerberosErrorCode.TimeSkew)]
    public async Task GivesNoPasswordAfterNtlm(SecurityPackage package, int? refusal)
    {
        var kdc = new TestKdc { Refuse = type => type == KdcRequest.TicketGranting ? refusal : null };
        using var initiator = ManagedSecurityContext.CreateClient(
            new ClientSecurityOptions
            {
                Package = package,
                Credential = Peers.Account,
                TargetName = TestKdc.ServiceName,
                Sign = true,
                Encrypt = true,
            },
            () => kdc);
        using var acceptor = Peers.Server(package);
        var client = new CredSspClient(initiator, s_publicKey, Peers.Account);
        var server = new CredSspServer(acceptor, s_publicKey);

        var refused = await Assert.ThrowsAsync<SecurityContextException>(() => RunAsync(client, server));

        Assert.Equal((SecurityError.Other, 0x8009035F), (refused.Error, refused.Status));
        Assert.Equal("NTLM", initiator.PackageName);
        Assert.False(client.IsComplete || server.IsComplete);
        Assert.Null(server.Credential);
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await client.StepAsync(default));
    }

    /// <summary>Nor the PIN of a card. Without anything to give, NTLM is enough.</summary>
    [Fact]
    public async Task LooksAtThePackage()
    {
        var card = CredSspClient.ForSmartCard(
            new OpenContext { PackageName = "NTLM" }, s_publicKey, new SmartCardCredential { Pin = "1234" });
        var refused = await Assert.ThrowsAsync<SecurityContextException>(async () => await card.StepAsync(default));
        Assert.Equal(0x8009035F, refused.Status);

        var none = new CredSspClient(new OpenContext { PackageName = "NTLM" }, s_publicKey, null);
        Assert.NotNull(TsRequest.Decode((await none.StepAsync(default)).Token).PublicKeyProof);
    }

    /// <summary>Each side has a session of its own with someone in between, who passes everything on.</summary>
    [Theory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task FindsWhoIsInBetween(SecurityPackage package)
    {
        using var initiator = Peers.Client(package);
        using var acceptor = Peers.Server(package);
        var client = new CredSspClient(initiator, s_publicKey, Peers.Account) { AllowsNtlm = true };
        var server = new CredSspServer(acceptor, "another key"u8);

        var refused = await Assert.ThrowsAsync<SecurityContextException>(() => RunAsync(client, server));

        Assert.Equal(SecurityError.BadChannelBinding, refused.Error);
        Assert.Null(server.Credential);
        Assert.Equal(0xC000006D, TsRequest.Decode(server.Refusal).ErrorCode);
        await Assert.ThrowsAsync<SecurityContextException>(async () => await client.StepAsync(server.Refusal));
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await client.StepAsync(server.Refusal));
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await server.StepAsync(default));
    }

    /// <summary>The server gets nothing before it proved who it is.</summary>
    [Theory]
    [InlineData("no proof", SecurityError.InvalidToken)]
    [InlineData("proof of the client", SecurityError.BadChannelBinding)]
    [InlineData("other proof", SecurityError.BadChannelBinding)]
    [InlineData("short proof", SecurityError.BadChannelBinding)]
    [InlineData("signed proof", SecurityError.MessageAltered)]
    [InlineData("other version", SecurityError.MessageAltered)]
    [InlineData("old version", SecurityError.Other)]
    [InlineData("refusal", SecurityError.LogonDenied)]
    [InlineData("refusal of version 5", SecurityError.LogonDenied)]
    [InlineData("refusal of an old version", SecurityError.LogonDenied)]
    public async Task GivesNothingToAnotherServer(string what, SecurityError expected)
    {
        var security = new OpenContext { Steps = 2 };
        var client = new CredSspClient(security, s_publicKey, Peers.Account);
        _ = await client.StepAsync(default);
        var isOld = what == "old version";
        var second = new TsRequest { Version = isOld ? 4U : 6, Token = [1] }.Encode();
        if (isOld)
        {
            var old = await Assert.ThrowsAsync<SecurityContextException>(async () => await client.StepAsync(second));
            Assert.Equal((expected, 0x80090302), (old.Error, old.Status));
            Assert.Equal(1, security.Taken);
            return;
        }

        var request = TsRequest.Decode((await client.StepAsync(second)).Token);
        security.IsOpen = what == "signed proof";
        var proof = new TlsBinding(security, s_publicKey).Prove(isClient: false, client.Nonce);
        var answer = new TsRequest
        {
            Version = what switch { "other version" or "refusal of version 5" => 5, "refusal of an old version" => 3, _ => 6 },
            ErrorCode = what.StartsWith("refusal", StringComparison.Ordinal) ? 0xC0000234 : null,
            PublicKeyProof = what switch
            {
                "no proof" => null,
                "proof of the client" => request.PublicKeyProof,
                "other proof" => new byte[32],
                "short proof" => proof[..31],
                _ => proof,
            },
        };

        var refused = await Assert.ThrowsAsync<SecurityContextException>(async () => await client.StepAsync(answer.Encode()));

        Assert.Equal(expected, refused.Error);
        Assert.False(client.IsComplete);
        Assert.DoesNotContain(Peers.Password, refused.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("no token", SecurityError.InvalidToken)]
    [InlineData("no proof", SecurityError.InvalidToken)]
    [InlineData("proof too early", SecurityError.InvalidToken)]
    [InlineData("no nonce", SecurityError.InvalidToken)]
    [InlineData("short nonce", SecurityError.InvalidToken)]
    [InlineData("other nonce", SecurityError.BadChannelBinding)]
    [InlineData("proof of a server", SecurityError.BadChannelBinding)]
    [InlineData("signed proof", SecurityError.MessageAltered)]
    [InlineData("old version", SecurityError.Other)]
    [InlineData("malformed", SecurityError.InvalidToken)]
    public async Task RefusesOtherClients(string what, SecurityError expected)
    {
        var nonce = RandomNumberGenerator.GetBytes(TsRequest.NonceLength);
        var security = new OpenContext
        {
            Steps = what == "proof too early" ? 2 : 1,
            IsOpen = what == "signed proof",
            Token = what == "no proof" ? [] : [1],
        };
        var server = new CredSspServer(security, s_publicKey);
        var request = new TsRequest
        {
            Version = what == "old version" ? 4U : 6,
            Token = what == "no token" ? null : [1],
            PublicKeyProof = what == "no proof"
                ? null
                : new TlsBinding(security, s_publicKey).Prove(isClient: what != "proof of a server", nonce),
            Nonce = what switch { "no nonce" => null, "short nonce" => nonce[..31], "other nonce" => new byte[32], _ => nonce },
        };
        var message = what == "malformed" ? [0x30, 0] : request.Encode();

        var refused = await Assert.ThrowsAsync<SecurityContextException>(async () => await server.StepAsync(message));

        Assert.Equal(expected, refused.Error);
        Assert.Equal(what == "old version" ? 0xC00000BB : 0xC000006D, TsRequest.Decode(server.Refusal).ErrorCode);
        Assert.False(server.IsComplete);
    }

    /// <summary>The proof may come on its own, after the last token of the server.</summary>
    [Theory]
    [InlineData("good", null)]
    [InlineData("no proof", SecurityError.InvalidToken)]
    [InlineData("other version", SecurityError.MessageAltered)]
    [InlineData("no account", SecurityError.InvalidToken)]
    [InlineData("signed account", SecurityError.MessageAltered)]
    [InlineData("malformed account", SecurityError.InvalidToken)]
    public async Task TakesTheProofAndTheAccountInTurn(string what, SecurityError? expected)
    {
        var nonce = RandomNumberGenerator.GetBytes(TsRequest.NonceLength);
        var security = new OpenContext();
        var binding = new TlsBinding(security, s_publicKey);
        var server = new CredSspServer(security, s_publicKey);
        Assert.Equal(
            "token"u8.ToArray(),
            TsRequest.Decode((await server.StepAsync(new TsRequest { Token = [1] }.Encode())).Token).Token);

        var refusal = await Record.ExceptionAsync(async () =>
        {
            var proof = what == "no proof" ? null : binding.Prove(isClient: true, nonce);
            var answer = await server.StepAsync(new TsRequest { PublicKeyProof = proof, Nonce = nonce }.Encode());
            binding.Check(isClient: false, nonce, TsRequest.Decode(answer.Token).PublicKeyProof);
            security.IsOpen = what == "signed account";
            var end = await server.StepAsync(new TsRequest
            {
                Version = what == "other version" ? 7U : 6,
                AuthInfo = what switch
                {
                    "no account" => null,
                    "malformed account" => [0x30, 1],
                    _ => TsCredentials.Encode(Peers.Account),
                },
            }.Encode());
            Assert.True(end is { IsComplete: true, Token.IsEmpty: true });
        });

        Assert.Equal(expected, (refusal as SecurityContextException)?.Error);
        Assert.Equal(expected is null, server.IsComplete);
        Assert.Equal(expected is null ? Peers.Password : null, server.Credential?.Password);
        Assert.Equal(expected is null, server.Refusal.IsEmpty);
    }

    /// <summary>Whatever comes, there is no other error, and no account without a proof.</summary>
    [Theory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task SurvivesAlteredMessages(SecurityPackage package)
    {
        var random = new Random(5);
        for (var i = 0; i < 600; i++)
        {
            using var initiator = Peers.Client(package);
            using var acceptor = Peers.Server(package);
            var client = new CredSspClient(initiator, s_publicKey, Peers.Account) { AllowsNtlm = true };
            var server = new CredSspServer(acceptor, s_publicKey);
            var altered = random.Next(6);
            var error = await Record.ExceptionAsync(() => RunAsync(client, server, (index, message) =>
            {
                if (index == altered)
                {
                    message[random.Next(message.Length)] ^= (byte)random.Next(1, 256);
                }
            }));
            Assert.True(error is null or SecurityContextException, $"{i}: {error}");
        }
    }

    [Theory]
    [InlineData(0xC000006D, SecurityError.LogonDenied, "LogonFailure, 0xC000006D", 0xC000006D)]
    [InlineData(0xC0000224, SecurityError.LogonDenied, "PasswordMustChange, 0xC0000224", 0xC0000224)]
    [InlineData(0xC0000133, SecurityError.TimeSkew, "TimeDifferenceAtDc, 0xC0000133", 0xC0000133)]
    [InlineData(0xC000005E, SecurityError.NoAuthority, "NoLogonServers, 0xC000005E", 0xC000005E)]
    [InlineData(0xC00000BB, SecurityError.Other, "NotSupported, 0xC00000BB", 0xC00000BB)]
    [InlineData(0xC0070305, SecurityError.Other, "0xC0070305", 0x80090305)]
    [InlineData(0xC007030C, SecurityError.LogonDenied, "0xC007030C", 0x8009030C)]
    [InlineData(0x80090324, SecurityError.TimeSkew, "0x80090324", 0x80090324)]
    [InlineData(0xC0001234, SecurityError.Other, "0xC0001234", 0xC0001234)]
    public void TellsWhyTheServerRefuses(uint code, SecurityError error, string text, uint status)
    {
        var refusal = LogonStatuses.ToException(code);

        Assert.Equal((error, status), (refusal.Error, refusal.Status));
        Assert.Equal($"the server refused the logon: {text}", refusal.Message);
    }

    /// <summary>The same codes as those of sspi-rs.</summary>
    [Theory]
    [InlineData(SecurityError.NoAuthority, 0x80090311, 0xC000005E)]
    [InlineData(SecurityError.TimeSkew, 0x80090324, 0xC0000133)]
    [InlineData(SecurityError.Other, 0x80090302, 0xC00000BB)]
    [InlineData(SecurityError.LogonDenied, 0x8009030C, 0xC000006D)]
    [InlineData(SecurityError.MessageAltered, 0x8009030F, 0xC000006D)]
    [InlineData(SecurityError.Other, 0x80090304, 0xC000006D)]
    public async Task TellsTheClientWhy(SecurityError error, uint status, uint expected)
    {
        var server = new CredSspServer(
            new OpenContext { Failure = new SecurityContextException(error, "secret of the server", status) }, s_publicKey);

        await Assert.ThrowsAsync<SecurityContextException>(
            async () => await server.StepAsync(new TsRequest { Token = [1] }.Encode()));

        Assert.Equal(expected, TsRequest.Decode(server.Refusal).ErrorCode);
        Assert.Equal(new TsRequest { ErrorCode = expected }.Encode(), server.Refusal.ToArray());
    }

    [Fact]
    public void ReportsMisuse()
    {
        using var security = Peers.Client(SecurityPackage.Ntlm);
        Assert.Throws<ArgumentNullException>(() => new CredSspClient(null!, s_publicKey, null));
        Assert.Throws<ArgumentException>(() => new CredSspClient(security, [], null));
        Assert.Throws<ArgumentException>(() => new CredSspServer(security, []));
        Assert.Throws<ArgumentException>(() => new CredSspServer(new OpenContext { Steps = 0 }, s_publicKey));

        // The hash would be the text of a password to the server.
        const string hash = "$NTLM$:32ed87bdb5fdc5e9cba88547376818d4";
        var error = Assert.Throws<ArgumentException>(
            () => new CredSspClient(security, s_publicKey, new NetworkCredential("alice", hash)));
        Assert.DoesNotContain(hash[8..], error.ToString(), StringComparison.Ordinal);
    }

    /// <summary>Passes the messages on until both are done.</summary>
    private static async Task RunAsync(CredSspClient client, CredSspServer server, Action<int, byte[]>? alter = null)
    {
        byte[] message = [];
        for (var i = 0; !server.IsComplete; i += 2)
        {
            message = Alter(i, (await client.StepAsync(message)).Token);
            message = Alter(i + 1, (await server.StepAsync(message)).Token);
        }

        byte[] Alter(int index, ReadOnlyMemory<byte> sent)
        {
            var bytes = sent.ToArray();
            if (bytes.Length != 0)
            {
                alter?.Invoke(index, bytes);
            }

            return bytes;
        }
    }

    /// <summary>An authentication that proves nothing, with messages that are not protected.</summary>
    private sealed class OpenContext : ISecurityContext
    {
        internal int Steps { get; init; } = 1;

        internal int Taken { get; private set; }

        /// <summary>Whether the messages also say so.</summary>
        internal bool IsOpen { get; set; }

        internal byte[] Token { get; init; } = "token"u8.ToArray();

        /// <summary>What the first step ends with; null for none.</summary>
        internal SecurityContextException? Failure { get; init; }

        public bool IsComplete => Taken >= Steps;

        public string PackageName { get; init; } = "Kerberos";

        public string? ClientName => null;

        public bool? IsChannelBound => null;

        public SecuritySizes Sizes => default;

        public ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
        {
            Taken++;
            return Failure is null ? new(new SecurityStep(Token, IsComplete)) : throw Failure;
        }

        public byte[] Wrap(ReadOnlySpan<byte> data) => data.ToArray();

        public byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted)
        {
            encrypted = !IsOpen;
            return token.ToArray();
        }

        public byte[] GetSessionKey() => throw new NotSupportedException();

        public byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix) =>
            throw new NotSupportedException();

        public void Unseal(
            ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix, ReadOnlySpan<byte> token) =>
            throw new NotSupportedException();

        public byte[] Sign(ReadOnlySpan<byte> data) => throw new NotSupportedException();

        public void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token) => throw new NotSupportedException();

        public void Dispose()
        {
        }
    }
}
