using System.Formats.Asn1;
using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.WinRm;

/// <summary>CredSSP against a server that may cheat: the password is only for the one that proved who it is.</summary>
public partial class CredSspTests
{
    private static readonly NetworkCredential Account = new("alice", "s3cret!", "TEST");

    [Theory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task GivesThePasswordAndSealsTheMessages(SecurityPackage package)
    {
        using var server = new CredSspServer(package);
        using var session = new CredSspSession();
        await server.AuthenticateAsync(session, package);
        Assert.Equal(["TEST", "alice", "s3cret!"], server.Delegated!);
        foreach (var length in new[] { 1, 16 * 1024, 16 * 1024 + 1, 100_000 })
        {
            var message = RandomNumberGenerator.GetBytes(length);
            var (type, body) = session.Encrypt(message);
            Assert.StartsWith(length > 16 * 1024 ? "multipart/x-multi-encrypted;" : "multipart/encrypted;", type, StringComparison.Ordinal);
            Assert.Equal(message, server.Decrypt(body));
            Assert.Equal(message, session.Decrypt(server.Encrypt(message)));
        }

        // Not every system has a record without data.
        Assert.Throws<ArgumentException>(() => session.Encrypt([]));
    }

    /// <summary>NTLM does not prove the name of the server: it gets nothing, not even the proof of the client.</summary>
    [Theory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task NtlmIsRefusedUnlessAllowed(SecurityPackage package)
    {
        using var server = new CredSspServer(package);
        using var session = new CredSspSession();
        await Assert.ThrowsAsync<AuthenticationException>(() => server.AuthenticateAsync(session, package, allowsNtlm: false));
        Assert.False(server.HasClientProof);
        Assert.Null(server.Delegated);
    }

    /// <summary>Only a certificate that the client itself verified proves the name of the server.</summary>
    [Fact]
    public void NtlmNeedsTheOptionOrAVerifiedCertificate()
    {
        var http = new WinRmOptions { ServerName = "server", Authentication = WinRmAuthentication.CredSsp };
        var https = http with { UseTls = true };
        Assert.False(Connection.AllowsNtlmDelegation(http, false));
        Assert.True(Connection.AllowsNtlmDelegation(http with { AllowNtlmDelegation = true }, false));
        Assert.True(Connection.AllowsNtlmDelegation(https, false));

        // Someone else does TLS, or nobody checks the certificate, or the application does in its own way.
        Assert.False(Connection.AllowsNtlmDelegation(https, true));
        Assert.False(Connection.AllowsNtlmDelegation(https with { TlsOptions = new() { TrustServerCertificate = true } }, false));
        Assert.False(Connection.AllowsNtlmDelegation(
            https with { TlsOptions = new() { CertificateValidationCallback = (_, _, _, _) => true } }, false));
    }

    /// <summary>What a server sends never gives another error, wherever it ends or is changed.</summary>
    [Fact]
    public async Task DamagedMessagesAreProtocolErrors()
    {
        var random = new Random(1);
        for (var i = 0; i < 60; i++)
        {
            using var server = new CredSspServer();
            using var session = new CredSspSession();
            await server.AuthenticateAsync(session);
            var body = server.Encrypt(new byte[40]);
            if (i < 30)
            {
                // The end has the records, then the last boundary.
                body = body[..^(1 + (i * 4))];
            }
            else
            {
                body[^random.Next(1, 120)] ^= (byte)random.Next(1, 256);
            }

            var error = Record.Exception(() => session.Decrypt(body));
            Assert.True(error is null or WinRmException or IronMeta.Core.WireFormatException, $"{i}: {error}");
        }
    }

    /// <summary>Someone in between has another certificate than the server that authenticates.</summary>
    [Fact]
    public async Task AnotherPublicKeyIsRefused()
    {
        using var server = new CredSspServer { ProofChange = proof => proof[0] ^= 1 };
        using var session = new CredSspSession();
        await Assert.ThrowsAsync<AuthenticationException>(() => server.AuthenticateAsync(session));
        Assert.Null(server.Delegated);
    }

    /// <summary>The proof of the client, sent back to it.</summary>
    [Fact]
    public async Task TheProofOfTheClientIsNotOneOfTheServer()
    {
        using var server = new CredSspServer { SendsProofBack = true };
        using var session = new CredSspSession();
        await Assert.ThrowsAnyAsync<Exception>(() => server.AuthenticateAsync(session));
        Assert.Null(server.Delegated);
    }

    [Theory]
    [InlineData(2, 0, WinRmError.AuthenticationNotOffered)]
    [InlineData(4, 0, WinRmError.AuthenticationNotOffered)]
    [InlineData(6, unchecked((int)0xC000006D), WinRmError.AuthenticationFailed)]
    [InlineData(3, unchecked((int)0xC000006D), WinRmError.AuthenticationFailed)]
    public async Task OldServersAndRefusals(int version, int errorCode, WinRmError expected)
    {
        using var server = new CredSspServer { Version = version, ErrorCode = errorCode };
        using var session = new CredSspSession();
        var error = await Assert.ThrowsAsync<WinRmException>(() => server.AuthenticateAsync(session));
        Assert.Equal(expected, error.Error);
        Assert.Null(server.Delegated);
    }

    [Fact]
    public async Task NoProofIsRefused()
    {
        using var server = new CredSspServer { LeavesProofOut = true };
        using var session = new CredSspSession();
        await Assert.ThrowsAsync<WinRmException>(() => server.AuthenticateAsync(session));
        Assert.Null(server.Delegated);
    }

    [Fact]
    public async Task AlteredMessagesAreRefused()
    {
        foreach (var isTruncated in new[] { false, true })
        {
            using var server = new CredSspServer();
            using var session = new CredSspSession();
            await server.AuthenticateAsync(session);
            var body = server.Encrypt(new byte[100]);
            var at = body.AsSpan().LastIndexOf("--Encrypted"u8) - 1;
            if (isTruncated)
            {
                body = [.. body[..(at - 10)], .. body[at..]];
            }
            else
            {
                body[at] ^= 1;
            }

            Assert.ThrowsAny<Exception>(() => session.Decrypt(body));
        }
    }

    [Fact]
    public async Task CancelsAndDisposesDuringTheHandshake()
    {
        using var session = new CredSspSession();
        using var security = SspiSecurityContextFactory.Instance.CreateClient(Client(SecurityPackage.Ntlm));
        using var stop = new CancellationTokenSource();
        var run = session.AuthenticateAsync(
            "server",
            security,
            Account,
            true,
            async (_, _, token) =>
            {
                await stop.CancelAsync();
                await Task.Delay(Timeout.Infinite, token);
                return null;
            },
            stop.Token).AsTask();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run.WaitAsync(TimeSpan.FromSeconds(30)));

        // The server ends it.
        using var other = new CredSspSession();
        await Assert.ThrowsAsync<WinRmException>(() => other.AuthenticateAsync(
            "server", security, Account, true, (_, _, _) => new((byte[]?)null), default).AsTask().WaitAsync(TimeSpan.FromSeconds(30)));
    }

    [Fact]
    public void Messages()
    {
        var request = new TsRequest
        {
            Token = [1, 2],
            AuthInfo = [3],
            PublicKeyProof = new byte[300],
            Nonce = [5],
            ErrorCode = unchecked((int)0xC000006D),
        };
        var encoded = request.Encode();
        Assert.Equal(encoded.Length, TsRequest.MessageLength(encoded));
        var decoded = TsRequest.Decode(encoded);
        Assert.Equal((6, request.ErrorCode), (decoded.Version, decoded.ErrorCode));
        Assert.Equal(request.Token, decoded.Token);
        Assert.Equal(request.AuthInfo, decoded.AuthInfo);
        Assert.Equal(request.PublicKeyProof, decoded.PublicKeyProof);
        Assert.Equal(request.Nonce, decoded.Nonce);

        // As a positive number.
        Assert.Equal(request.ErrorCode, TsRequest.Decode(Convert.FromHexString("300EA003020106A407020500C000006D")).ErrorCode);
        Assert.Null(TsRequest.MessageLength([0x30]));
        Assert.Null(TsRequest.MessageLength([0x30, 0x82, 1]));
        for (var i = 0; i < encoded.Length; i++)
        {
            Assert.Throws<WinRmException>(() => TsRequest.Decode(encoded.AsMemory(0, i)));
        }

        foreach (var invalid in new byte[][] { [0x31, 0], [0x30, 0x80], [0x30, 0x84, 0, 0, 0, 1] })
        {
            Assert.Throws<WinRmException>(() => TsRequest.MessageLength(invalid));
        }

        // Whatever comes, it is this exception.
        var random = new Random(1);
        for (var i = 0; i < 20_000; i++)
        {
            var altered = encoded.ToArray();
            for (var n = random.Next(1, 4); n > 0; n--)
            {
                altered[random.Next(Math.Min(40, altered.Length))] = (byte)random.Next(256);
            }

            try
            {
                TsRequest.Decode(altered);
            }
            catch (WinRmException)
            {
            }
        }
    }

    [Fact]
    public async Task NeedsAnAccount()
    {
        await using var transport = new WinRmTransport(new WinRmOptions
        {
            ServerName = "server",
            Connector = new MemoryConnector(),
            Authentication = WinRmAuthentication.CredSsp,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            UseCurrentUser = true,
        });
        await Assert.ThrowsAsync<InvalidOperationException>(() => transport.SendAsync("a"));
    }

    private static ClientSecurityOptions Client(SecurityPackage package) => new()
    {
        Package = package,
        Credential = Account,
        TargetName = "HTTP/server",
    };

    private sealed class MemoryConnector : IronMeta.Core.IStreamConnector
    {
        public ValueTask<IronMeta.Core.ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default) =>
            new(new IronMeta.Core.ConnectedStream(new MemoryStream()));
    }

    /// <summary>The server's side of CredSSP, by hand.</summary>
    private sealed class CredSspServer : IDisposable
    {
        private readonly Certificates _certificates = new();
        private readonly X509Certificate2 _certificate;
        private readonly RecordStream _records = new();
        private readonly SslStream _tls;
        private readonly Task _handshake;
        private readonly ISecurityContext _security;
        private bool _isProven;

        public CredSspServer(SecurityPackage package = SecurityPackage.Ntlm)
        {
            _certificate = _certificates.Issue("server");
            _tls = new SslStream(_records);
            _handshake = _tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificateContext = SslStreamCertificateContext.Create(_certificate, null, offline: true),
            });
            _security = SspiSecurityContextFactory.Instance.CreateServer(new ServerSecurityOptions
            {
                Package = package,
                Accounts = [Account],
            });
        }

        public int Version { get; init; } = TsRequest.CurrentVersion;

        public int ErrorCode { get; init; }

        public bool SendsProofBack { get; init; }

        public bool LeavesProofOut { get; init; }

        public Action<byte[]>? ProofChange { get; init; }

        /// <summary>What the client gave: the domain, the user and the password.</summary>
        public string[]? Delegated { get; private set; }

        /// <summary>Whether the client sent its proof, or the password.</summary>
        public bool HasClientProof => _isProven;

        public async Task AuthenticateAsync(
            CredSspSession session, SecurityPackage package = SecurityPackage.Ntlm, bool allowsNtlm = true)
        {
            using var client = SspiSecurityContextFactory.Instance.CreateClient(Client(package));
            await session.AuthenticateAsync("server", client, Account, allowsNtlm, ExchangeAsync, default)
                .AsTask().WaitAsync(TimeSpan.FromSeconds(30));
        }

        public byte[] Encrypt(byte[] message)
        {
            using var body = new MemoryStream();
            foreach (var part in message.Chunk(16 * 1024))
            {
                _tls.Write(part);
                var records = _records.TakeOutput();
                body.Write(Encryption.Encode(Encryption.Protocol.CredSsp, part.Length, records.AsSpan(0, 16), records.AsSpan(16)));
            }

            return body.ToArray();
        }

        public byte[] Decrypt(byte[] body)
        {
            using var message = new MemoryStream();
            foreach (var part in Encryption.DecodeAll(body))
            {
                Assert.Equal(16, part.Signature.Length);
                _records.Feed([.. part.Signature.Span, .. part.Sealed.Span]);
                var plain = new byte[part.PlainLength];
                _tls.ReadExactly(plain);
                message.Write(plain);
            }

            return message.ToArray();
        }

        public void Dispose()
        {
            _records.Dispose();
            _tls.Dispose();
            _security.Dispose();
            _certificate.Dispose();
            _certificates.Dispose();
        }

        private async ValueTask<byte[]?> ExchangeAsync(byte[] records, bool isLast, CancellationToken cancellationToken)
        {
            // Before the records: the handshake can end as soon as it has them, and its last ones are still to send.
            var isHandshake = !_handshake.IsCompleted;
            _records.Feed(records);
            if (isHandshake)
            {
                await Task.WhenAny(_handshake, _records.Starved);
                if (_handshake.IsCompleted)
                {
                    await _handshake;
                    _records.End();
                }

                return _records.TakeOutput();
            }

            var buffer = new byte[64 * 1024];
            var count = await _tls.ReadAsync(buffer, cancellationToken);
            var request = TsRequest.Decode(buffer.AsMemory(0, count));
            if (isLast)
            {
                Delegated = ReadAccount(_security.Unwrap(request.AuthInfo, out var isEncrypted));
                Assert.True(isEncrypted);
                return null;
            }

            Assert.Null(request.AuthInfo);
            var reply = new TsRequest { Version = Version, ErrorCode = ErrorCode };
            if (request.Token is not null)
            {
                var step = await _security.StepAsync(request.Token, cancellationToken);
                reply = reply with { Token = step.Token.IsEmpty ? null : step.Token.ToArray() };
            }

            if (request.PublicKeyProof is { } sent && !_isProven)
            {
                _isProven = true;
                Assert.Equal(Proof("Client-To-Server", request.Nonce!), _security.Unwrap(sent, out _));
                var proof = Proof("Server-To-Client", request.Nonce!);
                ProofChange?.Invoke(proof);
                reply = reply with
                {
                    PublicKeyProof = LeavesProofOut ? null : SendsProofBack ? sent : _security.Wrap(proof),
                };
            }

            await _tls.WriteAsync(reply.Encode(), cancellationToken);
            return _records.TakeOutput();
        }

        private byte[] Proof(string direction, byte[] nonce) => SHA256.HashData(
            [.. Encoding.ASCII.GetBytes($"CredSSP {direction} Binding Hash\0"), .. nonce, .. _certificate.GetPublicKey()]);

        private static string[] ReadAccount(byte[] credentials)
        {
            var sequence = new AsnReader(credentials, AsnEncodingRules.DER).ReadSequence();
            Assert.Equal(1, (int)sequence.ReadSequence(Field(0)).ReadInteger());
            var account = new AsnReader(sequence.ReadSequence(Field(1)).ReadOctetString(), AsnEncodingRules.DER).ReadSequence();
            return [Read(0), Read(1), Read(2)];

            string Read(int number) => Encoding.Unicode.GetString(account.ReadSequence(Field(number)).ReadOctetString());

            static Asn1Tag Field(int number) => new(TagClass.ContextSpecific, number, true);
        }
    }
}
