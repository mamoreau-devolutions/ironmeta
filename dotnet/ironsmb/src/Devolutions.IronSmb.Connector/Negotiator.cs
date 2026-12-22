using System.Security.Cryptography;
using Devolutions.IronSmb.Crypto;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Compression;

namespace Devolutions.IronSmb.Connector;

/// <summary>What the client and server agreed on.</summary>
public sealed record ConnectionInfo
{
    public required Dialect Dialect { get; init; }

    public required Guid ServerGuid { get; init; }

    public required Capabilities ServerCapabilities { get; init; }

    public required SecurityMode ServerSecurityMode { get; init; }

    public required uint MaxTransactSize { get; init; }

    public required uint MaxReadSize { get; init; }

    public required uint MaxWriteSize { get; init; }

    /// <summary>Server time at negotiation.</summary>
    public FileTime ServerSystemTime { get; init; }

    /// <summary>GSS hint of the server (usually SPNEGO <c>NegTokenInit2</c>).</summary>
    public ReadOnlyMemory<byte> ServerSecurityBuffer { get; init; }

    /// <summary>Encryption cipher, when the connection supports encryption.</summary>
    public Cipher? Cipher { get; init; }

    public required SigningAlgorithm SigningAlgorithm { get; init; }

    /// <summary>Connection preauthentication integrity hash (3.1.1).</summary>
    public required PreauthHash Preauth { get; init; }

    /// <summary>Signing is required by the client or the server.</summary>
    public bool RequireSigning { get; init; }

    /// <summary>
    /// The client signs requests even when signing is not required (<see cref="SmbClientOptions.AlwaysSign"/>).
    /// </summary>
    public bool AlwaysSign { get; init; }

    public EncryptionMode Encryption { get; init; }

    /// <summary>What the client sent, as the next three, for FSCTL_VALIDATE_NEGOTIATE_INFO.</summary>
    public Guid ClientGuid { get; init; }

    public SecurityMode ClientSecurityMode { get; init; }

    public Capabilities ClientCapabilities { get; init; }

    public IReadOnlyList<Dialect> OfferedDialects { get; init; } = [];

    /// <summary>Server name, used for the SPN and tree connect paths.</summary>
    public required string ServerName { get; init; }

    /// <summary>The compression algorithms both sides support, when compression was negotiated (3.1.1).</summary>
    public CompressionContext? Compression { get; init; }

    /// <summary><see cref="SmbClientOptions.CompressData"/>.</summary>
    public bool CompressData { get; init; }

    /// <summary>
    /// The server accepted the transport's security in place of SMB encryption (SMB over QUIC, [MS-SMB2] 3.2.5.2):
    /// sessions and shares are not encrypted.
    /// </summary>
    public bool AcceptTransportSecurity { get; init; }

    /// <summary>Whether the server supports multi-credit requests.</summary>
    public bool SupportsLargeMtu => Dialect != Dialect.Smb202 && Has(Capabilities.LargeMtu);

    /// <summary>Whether the server grants leases on files (SMB 2.1 and later).</summary>
    public bool SupportsLeasing => Dialect != Dialect.Smb202 && Has(Capabilities.Leasing);

    /// <summary>
    /// Whether the client must check with the server that nobody changed the negotiation, with
    /// <c>FSCTL_VALIDATE_NEGOTIATE_INFO</c> ([MS-SMB2] 3.2.5.5): it offered SMB 3.x, and got less than SMB 3.1.1, which
    /// protects the negotiation itself.
    /// </summary>
    public bool NeedsValidation => Dialect != Dialect.Smb311 && OfferedDialects.Any(dialect => dialect.IsSmb3());

    /// <summary>
    /// Whether the server grants persistent handles on its continuously available shares (SMB 3.x).
    /// </summary>
    public bool SupportsPersistentHandles => Dialect.IsSmb3() && Has(Capabilities.PersistentHandles);

    /// <summary>Whether the server grants leases on directories (SMB 3.x).</summary>
    public bool SupportsDirectoryLeasing => Dialect.IsSmb3() && Has(Capabilities.DirectoryLeasing);

    /// <summary>Whether more connections can be bound to a session (SMB 3.x multichannel).</summary>
    public bool SupportsMultichannel => Dialect.IsSmb3() && Has(Capabilities.MultiChannel);

    private bool Has(Capabilities capability) => (ServerCapabilities & capability) != 0;
}

/// <summary>Client side of the NEGOTIATE exchange ([MS-SMB2] 3.2.4.2.2.2, 3.2.5.2).</summary>
public sealed class Negotiator
{
    private readonly SmbClientOptions _options;
    private readonly string _serverName;
    private readonly bool _transportSecurity;
    private PreauthHash _preauth = new();
    private bool _sent;

    /// <param name="options">What to offer.</param>
    /// <param name="serverName">
    /// The name of the server the client connects to (sent in the 3.1.1 net name context).
    /// </param>
    /// <param name="transportSecurity">
    /// Offers to rely on the transport's security instead of SMB encryption: only over QUIC. Not offered without SMB
    /// 3.1.1, nor when encryption is <see cref="EncryptionMode.Required"/>.
    /// </param>
    public Negotiator(SmbClientOptions options, string serverName, bool transportSecurity = false)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(serverName);
        options.Validate();
        _options = options;
        _serverName = serverName;
        _transportSecurity = transportSecurity
            && options.Dialects.Contains(Dialect.Smb311)
            && options.Encryption != EncryptionMode.Required;

        var mode = SecurityMode.SigningEnabled;
        if (options.RequireSigning)
        {
            mode |= SecurityMode.SigningRequired;
        }

        var smb3 = options.Dialects.Any(d => d.IsSmb3());
        var capabilities = Capabilities.None;
        if (options.Dialects.Any(d => d >= Dialect.Smb21))
        {
            capabilities |= Capabilities.LargeMtu | Capabilities.Leasing;
        }

        if (smb3 && options.Encryption != EncryptionMode.Disabled)
        {
            capabilities |= Capabilities.Encryption;
        }

        if (smb3)
        {
            capabilities |= Capabilities.MultiChannel | Capabilities.DirectoryLeasing | Capabilities.PersistentHandles;
        }

        Request = new NegotiateRequest
        {
            SecurityMode = mode,
            Capabilities = capabilities,
            ClientGuid = options.ClientGuid,
            Dialects = options.Dialects,
            Contexts = options.Dialects.Contains(Dialect.Smb311) ? MakeContexts() : [],
        };
    }

    /// <summary>The request to send, with <c>MessageId</c> 0 and no session.</summary>
    public NegotiateRequest Request { get; }

    /// <summary>Records the request exactly as it was written (for the preauthentication hash).</summary>
    public void RequestSent(ReadOnlySpan<byte> message)
    {
        _preauth = _preauth.Append(message);
        _sent = true;
    }

    /// <summary>
    /// Validates the response (<paramref name="message"/> starts at the SMB2 header) and returns the connection
    /// parameters.
    /// </summary>
    public ConnectionInfo ResponseReceived(ReadOnlyMemory<byte> message)
    {
        if (!_sent)
        {
            throw new InvalidOperationException("NEGOTIATE response before the request was sent");
        }

        var response = ResponseMessage.Decode(message);
        if (response.Header.Command != Command.Negotiate)
        {
            throw new SmbProtocolException("expected a NEGOTIATE response");
        }

        if (response.Body is not NegotiateResponse body)
        {
            throw new SmbStatusException(Command.Negotiate, response.Header.Status);
        }

        var dialect = body.Dialect;
        if (!_options.Dialects.Contains(dialect))
        {
            throw new SmbProtocolException($"the server selected {dialect}, which was not offered");
        }

        var selected = default(Selection);
        if (dialect == Dialect.Smb311)
        {
            _preauth = _preauth.Append(message.Span);
            selected = CheckContexts(body.Contexts);
        }
        else if (dialect.IsSmb3()
            && (body.Capabilities & Capabilities.Encryption) != 0
            && _options.Encryption != EncryptionMode.Disabled)
        {
            selected.Cipher = Cipher.Aes128Ccm;
        }

        if (_options.Encryption == EncryptionMode.Required && selected.Cipher is null)
        {
            throw new SmbProtocolException("encryption is required but the server does not support it");
        }

        return new ConnectionInfo
        {
            Dialect = dialect,
            ServerGuid = body.ServerGuid,
            ServerCapabilities = body.Capabilities,
            ServerSecurityMode = body.SecurityMode,
            MaxTransactSize = body.MaxTransactSize,
            MaxReadSize = body.MaxReadSize,
            MaxWriteSize = body.MaxWriteSize,
            ServerSystemTime = body.SystemTime,
            ServerSecurityBuffer = body.SecurityBuffer,
            Cipher = selected.Cipher,
            SigningAlgorithm = Crypto.SigningAlgorithms.ForDialect(
                dialect, selected.Signing ?? SigningAlgorithmId.AesCmac),
            Preauth = _preauth,
            RequireSigning = _options.RequireSigning || (body.SecurityMode & SecurityMode.SigningRequired) != 0,
            AlwaysSign = _options.AlwaysSign,
            Encryption = _options.Encryption,
            ClientGuid = Request.ClientGuid,
            ClientSecurityMode = Request.SecurityMode,
            ClientCapabilities = Request.Capabilities,
            OfferedDialects = Request.Dialects,
            ServerName = _serverName,
            Compression = selected.Compression,
            CompressData = _options.CompressData,
            AcceptTransportSecurity = selected.TransportSecurity,
        };
    }

    private List<NegotiateContext> MakeContexts()
    {
        var contexts = new List<NegotiateContext>
        {
            new PreauthIntegrityCapabilities { Salt = RandomNumberGenerator.GetBytes(32) },
        };
        if (_options.Encryption != EncryptionMode.Disabled)
        {
            contexts.Add(new EncryptionCapabilities { Ciphers = [.. _options.Ciphers.Select(c => c.Id())] });
        }

        contexts.Add(new SigningCapabilities { Algorithms = [.. _options.SigningAlgorithms.Select(a => a.Id())] });
        if (_options.Compression.Count != 0)
        {
            contexts.Add(new CompressionCapabilities { Algorithms = _options.Compression, Chained = true });
        }

        if (_serverName.Length != 0)
        {
            contexts.Add(new NetNameContext { Name = _serverName });
        }

        if (_transportSecurity)
        {
            contexts.Add(OtherNegotiateContext.TransportCapabilities(
                OtherNegotiateContext.AcceptTransportLevelSecurity));
        }

        return contexts;
    }

    private Selection CheckContexts(IReadOnlyList<NegotiateContext> contexts)
    {
        var selected = default(Selection);
        var hasPreauth = false;
        var hasTransport = false;
        foreach (var context in contexts)
        {
            switch (context)
            {
                case PreauthIntegrityCapabilities preauth:
                    if (preauth.HashAlgorithms is not [HashAlgorithmId.Sha512])
                    {
                        throw new SmbProtocolException("the server selected an unknown preauthentication hash");
                    }

                    hasPreauth = true;
                    break;
                case EncryptionCapabilities encryption:
                    if (encryption.Ciphers is not [var cipherId])
                    {
                        throw new SmbProtocolException("the server must select exactly one cipher");
                    }

                    if (cipherId != CipherId.None)
                    {
                        selected.Cipher = Crypto.Ciphers.FromId(cipherId) is { } cipher
                            && _options.Encryption != EncryptionMode.Disabled
                            && _options.Ciphers.Contains(cipher)
                                ? cipher
                                : throw new SmbProtocolException("the server selected a cipher that was not offered");
                    }

                    break;
                case SigningCapabilities signing:
                    if (signing.Algorithms is not [var signingId])
                    {
                        throw new SmbProtocolException("the server must select one signing algorithm");
                    }

                    selected.Signing = Crypto.SigningAlgorithms.FromId(signingId) is { } algorithm
                        && _options.SigningAlgorithms.Contains(algorithm)
                            ? signingId
                            : throw new SmbProtocolException(
                                "the server selected a signing algorithm that was not offered");
                    break;
                case CompressionCapabilities compression:
                    selected.Compression = CheckCompression(compression);
                    break;
                case OtherNegotiateContext { ContextType: OtherNegotiateContext.TransportCapabilitiesType } transport:
                    if (hasTransport)
                    {
                        throw new SmbProtocolException("more than one SMB2_TRANSPORT_CAPABILITIES context");
                    }

                    hasTransport = true;
                    if (!transport.TryGetTransportFlags(out var flags))
                    {
                        throw new SmbProtocolException("short SMB2_TRANSPORT_CAPABILITIES context");
                    }

                    selected.TransportSecurity = _transportSecurity
                        && (flags & OtherNegotiateContext.AcceptTransportLevelSecurity) != 0;
                    break;
                default:
                    break;
            }
        }

        return hasPreauth
            ? selected
            : throw new SmbProtocolException("missing preauthentication integrity context");
    }

    /// <summary>Checks the server's SMB2_COMPRESSION_CAPABILITIES ([MS-SMB2] 3.2.5.2).</summary>
    private CompressionContext? CheckCompression(CompressionCapabilities selected)
    {
        if (_options.Compression.Count == 0)
        {
            throw new SmbProtocolException("the server selected compression, which was not offered");
        }

        var algorithms = selected.Algorithms;
        if (algorithms.Count == 0)
        {
            throw new SmbProtocolException("the server selected no compression algorithm");
        }

        if (algorithms is [CompressionAlgorithm.None])
        {
            return null;
        }

        var seen = new HashSet<CompressionAlgorithm>();
        foreach (var algorithm in algorithms)
        {
            if (!_options.Compression.Contains(algorithm))
            {
                throw new SmbProtocolException(
                    $"the server selected compression algorithm {(ushort)algorithm}, which was not offered");
            }

            if (!seen.Add(algorithm))
            {
                throw new SmbProtocolException("the server selected a compression algorithm twice");
            }
        }

        return new CompressionContext(algorithms, selected.Chained);
    }

    private struct Selection
    {
        public Cipher? Cipher;
        public SigningAlgorithmId? Signing;
        public CompressionContext? Compression;
        public bool TransportSecurity;
    }
}
