using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.WinRm;

/// <summary>
/// CredSSP for WinRM ([MS-CSSP], [MS-WSMV] 2.2.9.1.2): a TLS 1.2 session whose records travel in the <c>CredSSP</c>
/// authentication headers, the exchange inside it that ends with the password of the user, and then the encryption of the
/// messages with that session.
/// </summary>
/// <remarks>
/// The certificate of the server is not checked: servers use a self-signed one. Instead, the server that the user authenticated
/// to proves that it is the one at the other end of the TLS session, before the password is sent. Only Kerberos also proves the
/// name of that server.
/// </remarks>
internal sealed class CredSspSession : IDisposable
{
    /// <summary>The oldest version whose proof covers a nonce: earlier ones are open to CVE-2018-0886.</summary>
    private const int MinVersion = 5;

    private const int MaxRounds = 8;

    /// <summary>The largest message of the exchange that is read.</summary>
    private const int MaxMessage = 64 * 1024;

    /// <summary>The most data in a record, and in a part of a message.</summary>
    private const int MaxPart = 16 * 1024;

    /// <summary>
    /// What WinRM takes for the signature of a sealed part: as many bytes as the tag of an AEAD cipher suite, from the start.
    /// </summary>
    private const int SignatureLength = 16;

    private static readonly byte[] ClientProof = "CredSSP Client-To-Server Binding Hash\0"u8.ToArray();
    private static readonly byte[] ServerProof = "CredSSP Server-To-Client Binding Hash\0"u8.ToArray();
    private static readonly byte[] End = "--Encrypted Boundary--\r\n"u8.ToArray();

    private readonly RecordStream _records = new();
    private readonly SslStream _tls;

    /// <summary>What a record holds besides its data and header.</summary>
    private int _overhead;

    public CredSspSession() => _tls = new SslStream(_records, leaveInnerStreamOpen: false);

    /// <summary>Sends the records of a header and gives those of the reply; null when it has none.</summary>
    public delegate ValueTask<byte[]?> Exchange(byte[] records, bool isLast, CancellationToken cancellationToken);

    /// <summary>Runs the exchange, and gives the password to the server once it proved who it is.</summary>
    /// <param name="serverName">The name of the server, for TLS.</param>
    /// <param name="security">The authentication of the user, not started.</param>
    /// <param name="credential">The account that the server gets.</param>
    /// <param name="allowsNtlm">Whether a server that authenticated with NTLM gets it too.</param>
    /// <param name="exchange">Talks to the server.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    public async ValueTask AuthenticateAsync(
        string serverName,
        ISecurityContext security,
        NetworkCredential credential,
        bool allowsNtlm,
        Exchange exchange,
        CancellationToken cancellationToken)
    {
        await HandshakeAsync(serverName, exchange, cancellationToken).ConfigureAwait(false);
        var publicKey = _tls.RemoteCertificate?.GetPublicKey()
            ?? throw WinRmException.Protocol("CredSSP: the server has no certificate");
        var nonce = RandomNumberGenerator.GetBytes(32);
        ReadOnlyMemory<byte> token = default;
        for (var i = 0; i < MaxRounds; i++)
        {
            var isProven = false;
            var request = new TsRequest();
            if (!security.IsComplete)
            {
                var step = await security.StepAsync(token, cancellationToken).ConfigureAwait(false);
                request = request with { Token = step.Token.IsEmpty ? null : step.Token.ToArray() };
            }

            if (security.IsComplete)
            {
                if (!allowsNtlm && !security.PackageName.Equals("Kerberos", StringComparison.OrdinalIgnoreCase))
                {
                    throw new AuthenticationException(
                        "CredSSP: the server authenticated with NTLM, which does not prove its name, and NTLM is not allowed");
                }

                request = request with
                {
                    PublicKeyProof = security.Wrap(Proof(ClientProof, nonce, publicKey)),
                    Nonce = nonce,
                };
                isProven = true;
            }

            var reply = Read(await exchange(Seal(request.Encode()), false, cancellationToken).ConfigureAwait(false));
            if (!isProven)
            {
                token = reply.Token ?? throw WinRmException.Protocol("CredSSP: the server sent no token");
                continue;
            }

            Check(security, reply.PublicKeyProof, Proof(ServerProof, nonce, publicKey));
            await DelegateAsync(security, credential, exchange, cancellationToken).ConfigureAwait(false);
            return;
        }

        throw WinRmException.Protocol("CredSSP: the authentication did not complete");
    }

    /// <summary>Encrypts a message: the body of the request, and its type.</summary>
    /// <exception cref="ArgumentException">The message is empty: only some systems have a record without data.</exception>
    public (string ContentType, byte[] Body) Encrypt(ReadOnlySpan<byte> message)
    {
        if (message.IsEmpty)
        {
            throw new ArgumentException("an empty message cannot be encrypted", nameof(message));
        }

        var type = Encryption.ContentType(Encryption.Protocol.CredSsp);
        if (message.Length <= MaxPart)
        {
            return (type, Part(message));
        }

        using var body = new MemoryStream();
        while (!message.IsEmpty)
        {
            var length = Math.Min(message.Length, MaxPart);
            var part = Part(message[..length]);
            message = message[length..];

            // The closing boundary comes after the last one only.
            body.Write(part.AsSpan(0, message.IsEmpty ? part.Length : part.Length - End.Length));
        }

        return (type.Replace("multipart/encrypted", "multipart/x-multi-encrypted", StringComparison.Ordinal), body.ToArray());
    }

    /// <summary>Decrypts the body of a response.</summary>
    public byte[] Decrypt(ReadOnlyMemory<byte> body)
    {
        using var message = new MemoryStream();
        foreach (var part in Encryption.DecodeAll(body))
        {
            // The length is not protected, unlike the records: what a lower one leaves would start the next response.
            if (part.PlainLength != DataLength([.. part.Signature.Span, .. part.Sealed.Span]))
            {
                throw WinRmException.Protocol("CredSSP: a part does not have the length that it says");
            }

            _records.Feed(part.Signature.Span);
            _records.Feed(part.Sealed.Span);
            var plain = new byte[(int)part.PlainLength];
            ReadExactly(plain);
            message.Write(plain);
        }

        return message.ToArray();
    }

    public void Dispose()
    {
        // First: the handshake may be waiting for records.
        _records.Dispose();
        _tls.Dispose();
    }

    /// <summary>The length of the data in whole records; -1 when they are something else.</summary>
    private long DataLength(ReadOnlySpan<byte> records)
    {
        const int header = 5;
        const byte applicationData = 23;
        long length = 0;
        while (!records.IsEmpty)
        {
            if (records.Length < header || records[0] != applicationData)
            {
                return -1;
            }

            var size = BinaryPrimitives.ReadUInt16BigEndian(records[3..]);
            if (size < _overhead || records.Length < header + size)
            {
                return -1;
            }

            length += size - _overhead;
            records = records[(header + size)..];
        }

        return length;
    }

    private static byte[] Proof(byte[] magic, byte[] nonce, byte[] publicKey) =>
        SHA256.HashData([.. magic, .. nonce, .. publicKey]);

    private static void Check(ISecurityContext security, byte[]? proof, byte[] expected)
    {
        if (proof is null)
        {
            throw WinRmException.Protocol("CredSSP: the server did not prove its public key");
        }

        if (!CryptographicOperations.FixedTimeEquals(security.Unwrap(proof, out var isEncrypted), expected) || !isEncrypted)
        {
            throw new AuthenticationException(
                "CredSSP: the server that authenticated is not the one of the TLS session: someone may be in between");
        }
    }

    /// <summary>A message of the server, which must not be a refusal.</summary>
    private static TsRequest Accept(TsRequest reply)
    {
        if (reply.ErrorCode != 0)
        {
            throw new WinRmException(
                WinRmError.AuthenticationFailed,
                string.Create(CultureInfo.InvariantCulture, $"CredSSP: the server refused the credentials (0x{reply.ErrorCode:X8})"));
        }

        return reply.Version >= MinVersion ? reply : throw new WinRmException(
            WinRmError.AuthenticationNotOffered,
            string.Create(
                CultureInfo.InvariantCulture,
                $"CredSSP: the server has version {reply.Version}, which is not safe (CVE-2018-0886): update it"));
    }

    private async ValueTask HandshakeAsync(string serverName, Exchange exchange, CancellationToken cancellationToken)
    {
        var settings = new SslClientAuthenticationOptions
        {
            TargetHost = serverName,
#pragma warning disable CA5398 // CredSSP of Windows has no TLS 1.3, and the framing of messages counts on the records of TLS 1.2.
            EnabledSslProtocols = SslProtocols.Tls12,
#pragma warning restore CA5398
#pragma warning disable CA5359 // The exchange checks the public key: see the remarks of the class.
            RemoteCertificateValidationCallback = (_, _, _, _) => true,
#pragma warning restore CA5359
            AllowRenegotiation = false,
            AllowTlsResume = false,
        };

        // Not as a user whom the application impersonates, to whom Windows may refuse TLS.
        var handshake = ProcessUser.RunAsync(() => _tls.AuthenticateAsClientAsync(settings, cancellationToken));
        try
        {
            for (var i = 0; i < MaxRounds; i++)
            {
                await Task.WhenAny(handshake, _records.Starved).ConfigureAwait(false);
                if (handshake.IsCompleted)
                {
                    break;
                }

                _records.Feed(await exchange(_records.TakeOutput(), false, cancellationToken).ConfigureAwait(false)
                    ?? throw WinRmException.Protocol("CredSSP: the server ended the TLS handshake"));
            }
        }
        finally
        {
            // Every later read has its records.
            _records.End();
            await handshake.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }

        await handshake.ConfigureAwait(false);
        var suite = _tls.NegotiatedCipherSuite.ToString();

        // The tag, after a part of the nonce for GCM.
        _overhead = suite.Contains("_GCM_", StringComparison.Ordinal) ? 24
            : suite.Contains("POLY1305", StringComparison.Ordinal) ? 16
            : throw WinRmException.Protocol($"CredSSP: the server chose {suite}, which is not supported");
    }

    private async ValueTask DelegateAsync(
        ISecurityContext security, NetworkCredential credential, Exchange exchange, CancellationToken cancellationToken)
    {
        var account = TsRequest.Credentials(credential);
        byte[] records;
        try
        {
            records = Seal(new TsRequest { AuthInfo = security.Wrap(account) }.Encode());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(account);
        }

        if (await exchange(records, true, cancellationToken).ConfigureAwait(false) is { Length: > 0 } reply)
        {
            Read(reply);
        }
    }

    private byte[] Seal(ReadOnlySpan<byte> data)
    {
        _tls.Write(data);
        return _records.TakeOutput();
    }

    private byte[] Part(ReadOnlySpan<byte> data)
    {
        var records = Seal(data);
        return Encryption.Encode(
            Encryption.Protocol.CredSsp, data.Length, records.AsSpan(0, SignatureLength), records.AsSpan(SignatureLength));
    }

    private TsRequest Read(byte[]? records)
    {
        _records.Feed(records ?? throw WinRmException.Protocol("CredSSP: the server sent no message"));
        var message = new byte[2];
        ReadExactly(message);
        int? length;
        while ((length = TsRequest.MessageLength(message)) is null)
        {
            Extend(message.Length + 1);
        }

        if (length > MaxMessage)
        {
            throw WinRmException.Protocol("CredSSP: the message is too large");
        }

        Extend(length.Value);
        return Accept(TsRequest.Decode(message));

        void Extend(int size)
        {
            var start = message.Length;
            Array.Resize(ref message, size);
            ReadExactly(message.AsSpan(start));
        }
    }

    private void ReadExactly(Span<byte> buffer)
    {
        try
        {
            _tls.ReadExactly(buffer);
        }
        catch (IOException)
        {
            // There is no network here: the records are incomplete or altered.
            throw WinRmException.Protocol("CredSSP: the message cannot be decrypted");
        }
    }
}
