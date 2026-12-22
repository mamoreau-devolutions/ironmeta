using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Crypto;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Compression;

namespace Devolutions.IronSmb.Tests;

public class ConnectorTests
{
    private static readonly byte[] SessionKey = [.. Enumerable.Repeat((byte)7, 16)];

    [Fact]
    public void Options()
    {
        var options = new SmbClientOptions().WithDialectRange(Dialect.Smb21, Dialect.Smb302);
        Assert.Equal([Dialect.Smb21, Dialect.Smb30, Dialect.Smb302], options.Dialects);
        options.Validate();
        foreach (var wrong in new[]
        {
            options.WithDialectRange(Dialect.Smb202, Dialect.Smb21) with { Encryption = EncryptionMode.Required },
            options with { Dialects = [] },
            options with { Dialects = [Dialect.Wildcard] },
            options with { Ciphers = [] },
            options with { Compression = [(CompressionAlgorithm)99] },
        })
        {
            Assert.Throws<ArgumentException>(wrong.Validate);
        }

        Assert.DoesNotContain("secret", new SmbCredential("u", "secret").ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void OpenOptions()
    {
        foreach (var (mode, disposition) in new[]
        {
            (FileMode.CreateNew, CreateDisposition.Create),
            (FileMode.Create, CreateDisposition.OverwriteIf),
            (FileMode.Open, CreateDisposition.Open),
            (FileMode.OpenOrCreate, CreateDisposition.OpenIf),
            (FileMode.Truncate, CreateDisposition.Overwrite),
            (FileMode.Append, CreateDisposition.OpenIf),
        })
        {
            Assert.Equal(disposition, SmbOpenOptions.Create(mode, FileAccess.Write).Disposition);
        }

        Assert.Equal(AccessMask.None, SmbOpenOptions.Read.Access & AccessMask.FileWriteData);
        Assert.Equal(
            ShareAccess.Read, SmbOpenOptions.Create(FileMode.Open, FileAccess.Read, FileShare.Read).Share);
    }

    [Fact]
    public void UncPaths()
    {
        var path = UncPath.Parse(@"\\fs1\data\a\b.txt");
        Assert.Equal(new UncPath("fs1", null, "data", @"a\b.txt"), path);
        Assert.Equal(@"\\fs1\data", path.SharePath);
        Assert.Equal(
            new UncPath("fs1", 4455, "data", @"a\b.txt"), UncPath.Parse("smb://bob@fs1:4455/data/a/./b.txt/"));
        Assert.Equal(new UncPath("::1", 445, "share", ""), UncPath.Parse("//[::1]:445/share"));
        foreach (var wrong in new[] { @"C:\x", @"\\s\share\..\x", @"\\", "//[::1", "//s:x/y", "//s:70000/y", null })
        {
            Assert.False(UncPath.TryParse(wrong, out _), wrong);
        }
    }

    [Fact]
    public void SignedRequestVerifies()
    {
        var crypto = MakeCrypto();
        var sealedRequest = Codec.SealRequest(MakeHeader(), new EchoRequest(), crypto);
        Assert.Null(sealedRequest.Encrypted);
        var header = Header.Decode(sealedRequest.Frame);
        Assert.True(header.IsSigned);
        Codec.VerifyResponse(sealedRequest.Frame, header, crypto, false);
        sealedRequest.Message[^1] ^= 1;
        Assert.Throws<SmbProtocolException>(
            () => Codec.VerifyResponse(sealedRequest.Message, header, crypto, false));
    }

    [Fact]
    public void EncryptedRequestOpens()
    {
        var crypto = MakeCrypto();
        var sealedRequest = Codec.SealRequest(MakeHeader(), new EchoRequest(), crypto, encrypt: true);
        var opened = Codec.OpenFrame(sealedRequest.Frame, id =>
        {
            Assert.Equal(0x1234u, id);
            return crypto.Encryption;
        });
        Assert.Equal(0x1234u, opened.EncryptedBy);
        Assert.Equal(sealedRequest.Message, opened.Plain.ToArray());
        Assert.False(Header.Decode(opened.Plain.Span).IsSigned);
        Assert.Throws<SmbProtocolException>(() => Codec.OpenFrame(sealedRequest.Frame, _ => null));
        Assert.Throws<SmbProtocolException>(
            () => Codec.SealRequest(MakeHeader(), new EchoRequest(), null, encrypt: true));
    }

    /// <summary>What is signed when nothing needs to be.</summary>
    [Fact]
    public void SomeRequestsAreAlwaysSigned()
    {
        var crypto = MakeCrypto() with { SignRequests = false, SigningRequired = false };
        bool IsSigned(RequestBody body) =>
            Header.Decode(Codec.SealRequest(MakeHeader(), body, crypto).Frame).IsSigned;
        Assert.False(IsSigned(new EchoRequest()));
        Assert.True(IsSigned(new TreeConnectRequest { Path = @"\\s\t" }));
        Assert.True(IsSigned(new IoctlRequest { ControlCode = ControlCode.ValidateNegotiateInfo }));
        Assert.False(IsSigned(new IoctlRequest { ControlCode = ControlCode.PipeTransceive }));
    }

    [Fact]
    public void UnsignedResponses()
    {
        var crypto = MakeCrypto();
        bool Accepts(
            NtStatus status, HeaderFlags flags, ResponseBody body, SessionCrypto? session, bool encrypted = false)
        {
            var header = MakeHeader() with { Status = status, Flags = HeaderFlags.ServerToRedir | flags };
            var message = new ResponseMessage(header, body).Encode();
            return Record.Exception(
                () => Codec.VerifyResponse(message, Header.Decode(message), session, encrypted)) is null;
        }

        Assert.False(Accepts(NtStatus.Success, 0, new EchoResponse(), crypto));
        Assert.True(Accepts(NtStatus.Success, 0, new EchoResponse(), null));
        Assert.True(Accepts(NtStatus.Success, 0, new EchoResponse(), crypto, encrypted: true));

        // An interim response is not signed, and says nothing but that.
        var error = new ErrorResponse();
        Assert.True(Accepts(NtStatus.Pending, HeaderFlags.AsyncCommand, error, crypto));
        Assert.True(Accepts(NtStatus.UserSessionDeleted, 0, error, crypto));
        Assert.False(Accepts(NtStatus.Pending, 0, error, crypto));
        Assert.False(Accepts(NtStatus.AccessDenied, 0, error, crypto));

        // Data under a status that is not signed.
        var data = new ReadResponse { Data = "forged"u8.ToArray() };
        foreach (var status in new[]
        {
            NtStatus.Pending, NtStatus.UserSessionDeleted, NtStatus.NetworkSessionExpired,
        })
        {
            Assert.False(Accepts(status, HeaderFlags.AsyncCommand, data, crypto));
        }
    }

    [Fact]
    public void NegotiationSelects()
    {
        var info = Negotiate(Answer311());
        Assert.Equal(Dialect.Smb311, info.Dialect);
        Assert.Equal(Cipher.Aes128Gcm, info.Cipher);
        Assert.Equal(SigningAlgorithm.AesGmac, info.SigningAlgorithm);
        Assert.NotNull(info.Compression);

        // No contexts but the one that must be there.
        info = Negotiate(Answer311() with { Contexts = [new PreauthIntegrityCapabilities()] });
        Assert.Null(info.Cipher);
        Assert.Equal(SigningAlgorithm.AesCmac, info.SigningAlgorithm);
        info = Negotiate(Answer(Dialect.Smb30) with { Capabilities = Capabilities.Encryption });
        Assert.Equal(Cipher.Aes128Ccm, info.Cipher);
        Assert.Equal(SigningAlgorithm.HmacSha256, Negotiate(Answer(Dialect.Smb21)).SigningAlgorithm);
        Assert.False(Negotiate(Answer(Dialect.Smb202) with { Capabilities = Capabilities.LargeMtu }).SupportsLargeMtu);
    }

    public static TheoryData<string> WrongSelections =>
    [
        "dialect", "no preauth", "two hashes", "two ciphers", "cipher", "disabled cipher", "two signings",
        "signing", "no algorithm", "algorithm", "algorithm twice", "no encryption", "no encryption 3.0",
    ];

    /// <summary>A server may only select what was offered.</summary>
    [Theory]
    [MemberData(nameof(WrongSelections))]
    public void WrongSelectionsAreRefused(string what)
    {
        var options = new SmbClientOptions();
        var answer = Answer311();
        NegotiateResponse With(NegotiateContext context) => answer with
        {
            Contexts = [.. answer.Contexts.Where(c => c.ContextType != context.ContextType), context],
        };
        var required = options with { Encryption = EncryptionMode.Required };
        (options, answer) = what switch
        {
            "dialect" => (options.WithDialectRange(Dialect.Smb202, Dialect.Smb302), answer),
            "no preauth" => (options, answer with { Contexts = [] }),
            "two hashes" => (options, With(new PreauthIntegrityCapabilities
            {
                HashAlgorithms = [HashAlgorithmId.Sha512, HashAlgorithmId.Sha512],
            })),
            "two ciphers" => (options, With(
                new EncryptionCapabilities { Ciphers = [CipherId.Aes128Gcm, CipherId.Aes128Ccm] })),
            "cipher" => (options with { Ciphers = [Cipher.Aes256Gcm] }, answer),
            "disabled cipher" => (options with { Encryption = EncryptionMode.Disabled }, answer),
            "two signings" => (options, With(
                new SigningCapabilities { Algorithms = [SigningAlgorithmId.AesGmac, SigningAlgorithmId.AesCmac] })),
            "signing" => (options with { SigningAlgorithms = [SigningAlgorithm.AesCmac] }, answer),
            "no algorithm" => (options, With(new CompressionCapabilities { Algorithms = [] })),
            "algorithm" => (options with { Compression = [CompressionAlgorithm.Lznt1] }, answer),
            "algorithm twice" => (options, With(new CompressionCapabilities
            {
                Algorithms = [CompressionAlgorithm.Lz77, CompressionAlgorithm.Lz77],
            })),
            "no encryption" => (required, With(new EncryptionCapabilities { Ciphers = [CipherId.None] })),
            _ => (required, Answer(Dialect.Smb30)),
        };
        Assert.ThrowsAny<WireFormatException>(() => Negotiate(answer, options));
    }

    [Fact]
    public async Task SessionIsEstablished()
    {
        foreach (var dialect in Dialects.All)
        {
            var result = await SetUpAsync(Answer(dialect), options: new());
            var session = Assert.IsType<SessionStep.Established>(result).Info;
            Assert.Equal(77u, session.SessionId);
            Assert.NotNull(session.Keys);
            Assert.Equal(dialect == Dialect.Smb311, session.SignTreeConnects);
            Assert.True(session.SignRequests);
            Assert.False(session.EncryptData);
        }
    }

    /// <summary>
    /// The final response must be signed on 3.1.1, and wherever signing is required: else its flags could be forged.
    /// </summary>
    [Fact]
    public async Task TheFinalResponseMustBeSigned()
    {
        var options = new SmbClientOptions();
        await RefusedAsync(Answer311(), options, sign: false);
        await RefusedAsync(Answer(Dialect.Smb30), options with { RequireSigning = true }, sign: false);
        await RefusedAsync(
            Answer(Dialect.Smb30) with { SecurityMode = SecurityMode.SigningRequired }, options, sign: false);
        await SetUpAsync(Answer(Dialect.Smb30), options, sign: false);
        await RefusedAsync(Answer(Dialect.Smb30), options, tamper: true);
    }

    /// <summary>Nothing protects the guest flag: a guest session is no way around what the client requires.</summary>
    [Fact]
    public async Task GuestSessions()
    {
        var options = new SmbClientOptions();
        foreach (var flag in new[] { SessionFlags.IsGuest, SessionFlags.IsNull })
        {
            var result = await SetUpAsync(Answer311(), options, flags: flag, sign: false);
            var session = Assert.IsType<SessionStep.Established>(result).Info;
            Assert.Null(session.Keys);
            Assert.False(session.SignRequests);
            await RefusedAsync(Answer311(), options with { RequireSigning = true }, flag, sign: false);
            await RefusedAsync(
                Answer311(), options with { Encryption = EncryptionMode.Required }, flag, sign: false);
        }
    }

    /// <summary>
    /// An anonymous session is one whatever the server says, for its key is known to all, and does without the signing
    /// that the server requires of the others. What the client requires still holds.
    /// </summary>
    [Fact]
    public async Task AnonymousSessions()
    {
        var options = new SmbClientOptions();
        var strict = Answer311() with { SecurityMode = SecurityMode.SigningEnabled | SecurityMode.SigningRequired };
        foreach (var flag in new[] { SessionFlags.None, SessionFlags.IsNull })
        {
            var result = await SetUpAsync(strict, options, flag, sign: false, credential: SmbCredential.Anonymous);
            var session = Assert.IsType<SessionStep.Established>(result).Info;
            Assert.True(session is { IsAnonymous: true, IsGuest: false, Keys: null, SignRequests: false });
        }

        foreach (var wants in new[]
        {
            options with { RequireSigning = true },
            options with { Encryption = EncryptionMode.Required },
        })
        {
            await Assert.ThrowsAsync<SmbProtocolException>(() => SetUpAsync(
                strict, wants, SessionFlags.IsNull, sign: false, credential: SmbCredential.Anonymous));
        }

        // Anybody else is not a guest of a server that requires signing.
        await RefusedAsync(strict, options, SessionFlags.IsGuest, sign: false);
    }

    /// <summary>What applications tell apart when a server refuses a user.</summary>
    [Theory]
    [InlineData(0xC0000022, "STATUS_ACCESS_DENIED")]
    [InlineData(0xC000006A, "STATUS_WRONG_PASSWORD")]
    [InlineData(0xC000006D, "STATUS_LOGON_FAILURE")]
    [InlineData(0xC000006E, "STATUS_ACCOUNT_RESTRICTION")]
    [InlineData(0xC000006F, "STATUS_INVALID_LOGON_HOURS")]
    [InlineData(0xC0000070, "STATUS_INVALID_WORKSTATION")]
    [InlineData(0xC0000071, "STATUS_PASSWORD_EXPIRED")]
    [InlineData(0xC0000072, "STATUS_ACCOUNT_DISABLED")]
    [InlineData(0xC000015B, "STATUS_LOGON_TYPE_NOT_GRANTED")]
    [InlineData(0xC0000193, "STATUS_ACCOUNT_EXPIRED")]
    [InlineData(0xC0000224, "STATUS_PASSWORD_MUST_CHANGE")]
    [InlineData(0xC0000234, "STATUS_ACCOUNT_LOCKED_OUT")]
    public async Task RefusedUsers(uint status, string name)
    {
        using var setup = MakeSetup(Negotiate(Answer311()));
        await setup.StartAsync();
        setup.RequestSent([1]);
        var error = await Assert.ThrowsAsync<SmbStatusException>(
            () => setup.ResponseReceivedAsync(MakeResponse(77, (NtStatus)status)).AsTask());
        Assert.True(error.IsLogonFailure);
        Assert.Equal(status, (uint)error.Status);
        Assert.True(Enum.IsDefined(error.Status));
        Assert.Contains(name, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SessionEncryption()
    {
        var options = new SmbClientOptions();
        async Task<bool> EncryptsAsync(NegotiateResponse answer, SmbClientOptions options, SessionFlags flags) =>
            Assert.IsType<SessionStep.Established>(await SetUpAsync(answer, options, flags)).Info.EncryptData;
        Assert.True(await EncryptsAsync(Answer311(), options, SessionFlags.EncryptData));
        Assert.True(await EncryptsAsync(
            Answer311(), options with { Encryption = EncryptionMode.Required }, SessionFlags.None));
        var none = Answer311() with { Contexts = [new PreauthIntegrityCapabilities()] };
        await RefusedAsync(none, options, SessionFlags.EncryptData);
        await RefusedAsync(
            none, options with { Encryption = EncryptionMode.Disabled }, SessionFlags.EncryptData);
    }

    [Fact]
    public async Task SessionSetupFollowsItsOrder()
    {
        var info = Negotiate(Answer311());
        using var setup = MakeSetup(info);
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => setup.ResponseReceivedAsync(ReadOnlyMemory<byte>.Empty).AsTask());
        await setup.StartAsync();
        await Assert.ThrowsAsync<InvalidOperationException>(() => setup.StartAsync().AsTask());
        setup.RequestSent([1]);
        await setup.ResponseReceivedAsync(MakeResponse(77, NtStatus.MoreProcessingRequired));

        // Another session, then an end before the authentication is complete.
        setup.RequestSent([2]);
        await Assert.ThrowsAsync<SmbProtocolException>(
            () => setup.ResponseReceivedAsync(MakeResponse(78, NtStatus.MoreProcessingRequired)).AsTask());

        using var refused = MakeSetup(info);
        await refused.StartAsync();
        refused.RequestSent([1]);
        var error = await Assert.ThrowsAsync<SmbStatusException>(
            () => refused.ResponseReceivedAsync(MakeResponse(77, NtStatus.LogonFailure)).AsTask());
        Assert.True(error.IsLogonFailure);

        using var early = MakeSetup(info);
        await early.StartAsync();
        early.RequestSent([1]);
        await Assert.ThrowsAsync<SmbProtocolException>(
            () => early.ResponseReceivedAsync(MakeResponse(77, NtStatus.Success, token: [])).AsTask());
    }

    private static Header MakeHeader() => new(Command.Echo) { SessionId = 0x1234, MessageId = 3 };

    /// <summary>The same key both ways is enough to check the signature path.</summary>
    private static SessionCrypto MakeCrypto()
    {
        var keys = SessionKeys.Derive(
            Dialect.Smb311, SessionKey, new PreauthHash(), Cipher.Aes128Gcm, SigningAlgorithm.AesGmac);
        return new SessionCrypto
        {
            Signer = keys.Signer,
            Encryption = keys.ClientToServer,
            Decryption = keys.ClientToServer,
            SigningRequired = true,
            SignRequests = true,
            SignTreeConnects = true,
        };
    }

    private static NegotiateResponse Answer(Dialect dialect) => dialect == Dialect.Smb311
        ? Answer311()
        : new NegotiateResponse { Dialect = dialect, SecurityMode = SecurityMode.SigningEnabled };

    private static NegotiateResponse Answer311() => new()
    {
        Dialect = Dialect.Smb311,
        SecurityMode = SecurityMode.SigningEnabled,
        Contexts =
        [
            new PreauthIntegrityCapabilities { Salt = new byte[32] },
            new EncryptionCapabilities { Ciphers = [CipherId.Aes128Gcm] },
            new SigningCapabilities { Algorithms = [SigningAlgorithmId.AesGmac] },
            new CompressionCapabilities { Algorithms = [CompressionAlgorithm.Lz77], Chained = true },
        ],
    };

    private static ConnectionInfo Negotiate(NegotiateResponse answer, SmbClientOptions? options = null)
    {
        var negotiator = new Negotiator(options ?? new SmbClientOptions(), "server");
        negotiator.RequestSent(negotiator.Request.EncodeRequest(new Header(Command.Negotiate)));
        var header = new Header(Command.Negotiate) { Flags = HeaderFlags.ServerToRedir };
        return negotiator.ResponseReceived(new ResponseMessage(header, answer).Encode());
    }

    private static SessionSetup MakeSetup(ConnectionInfo info) =>
        SessionSetup.Create(info, new SmbCredential("alice", "x"), new ScriptedFactory());

    private static byte[] MakeResponse(
        ulong sessionId, NtStatus status, SessionFlags flags = SessionFlags.None, byte[]? token = null) =>
        new ResponseMessage(
            new Header(Command.SessionSetup)
            {
                SessionId = sessionId,
                Status = status,
                Flags = HeaderFlags.ServerToRedir,
            },
            status.IsError() && status != NtStatus.MoreProcessingRequired
                ? new ErrorResponse()
                : new SessionSetupResponse { SessionFlags = flags, SecurityBuffer = token ?? [1] }).Encode();

    private static async Task RefusedAsync(
        NegotiateResponse answer,
        SmbClientOptions options,
        SessionFlags flags = SessionFlags.None,
        bool sign = true,
        bool tamper = false) =>
        await Assert.ThrowsAsync<SmbProtocolException>(() => SetUpAsync(answer, options, flags, sign, tamper));

    /// <summary>Runs an exchange of two round trips, in which the server knows the session key.</summary>
    private static async Task<SessionStep> SetUpAsync(
        NegotiateResponse answer,
        SmbClientOptions options,
        SessionFlags flags = SessionFlags.None,
        bool sign = true,
        bool tamper = false,
        SmbCredential? credential = null)
    {
        var info = Negotiate(answer, options);
        var hash = info.Preauth;
        using var setup = credential is null
            ? MakeSetup(info)
            : SessionSetup.Create(info, credential, new ScriptedFactory());
        byte[] Sent(SessionSetupRequest request)
        {
            var message = request.EncodeRequest(new Header(Command.SessionSetup) { SessionId = setup.SessionId });
            hash = hash.Append(message);
            setup.RequestSent(message);
            return message;
        }

        Sent(await setup.StartAsync());
        var middle = MakeResponse(77, NtStatus.MoreProcessingRequired);
        hash = hash.Append(middle);
        var next = Assert.IsType<SessionStep.Send>(await setup.ResponseReceivedAsync(middle));
        Sent(next.Request);
        var final = MakeResponse(77, NtStatus.Success, flags, []);
        if (sign)
        {
            using var keys = SessionKeys.Derive(info.Dialect, SessionKey, hash, info.Cipher, info.SigningAlgorithm);
            var header = Header.Decode(final);
            header.Flags |= HeaderFlags.Signed;
            final = new ResponseMessage(header, ResponseMessage.Decode(final).Body).Encode();
            keys.Signer.Sign(final);
        }

        if (tamper)
        {
            final[^1] ^= 1;
        }

        return await setup.ResponseReceivedAsync(final);
    }

    private sealed class ScriptedFactory : ISecurityContextFactory
    {
        public ISecurityContext CreateClient(ClientSecurityOptions options) => new ScriptedContext();

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }

    /// <summary>A mechanism of two client messages, whose session key is known.</summary>
    private sealed class ScriptedContext : ISecurityContext
    {
        private int _steps;

        public bool IsComplete => _steps == 2;

        public string PackageName => "NTLM";

        public string? ClientName => null;

        public bool? IsChannelBound => null;

        public SecuritySizes Sizes => default;

        public ValueTask<SecurityStep> StepAsync(
            ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
        {
            _steps++;
            return ValueTask.FromResult(new SecurityStep(new[] { (byte)_steps }, IsComplete));
        }

        public byte[] GetSessionKey() => [.. SessionKey];

        public byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix) =>
            throw new NotSupportedException();

        public void Unseal(
            ReadOnlySpan<byte> signedPrefix,
            Span<byte> data,
            ReadOnlySpan<byte> signedSuffix,
            ReadOnlySpan<byte> token) => throw new NotSupportedException();

        public byte[] Sign(ReadOnlySpan<byte> data) => throw new NotSupportedException();

        public void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token) =>
            throw new NotSupportedException();

        public byte[] Wrap(ReadOnlySpan<byte> data) => throw new NotSupportedException();

        public byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted) => throw new NotSupportedException();

        public void Dispose()
        {
        }
    }
}
