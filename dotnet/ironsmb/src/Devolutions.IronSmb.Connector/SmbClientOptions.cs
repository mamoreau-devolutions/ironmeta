using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Crypto;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Compression;

namespace Devolutions.IronSmb.Connector;

/// <summary>When the client encrypts messages (SMB 3.x).</summary>
public enum EncryptionMode
{
    /// <summary>Encrypt when the server requires it for the session or the share.</summary>
    Auto,

    /// <summary>Never encrypt; sessions and shares that require encryption fail.</summary>
    Disabled,

    /// <summary>
    /// Encrypt every message after authentication; fail when the server does not support encryption.
    /// </summary>
    Required,
}

/// <summary>Settings of an SMB client connection, and of those made from it (channels, reconnections).</summary>
public sealed record SmbClientOptions
{
    /// <summary>The port of SMB over TCP.</summary>
    public const int DefaultPort = 445;

    /// <summary>
    /// Opens the connections: directly over TCP by default. A client made over a stream opens more (to reconnect or to
    /// add channels) only when this is set. The credential and the KDC of a <see cref="ConnectedStream"/>, when it has
    /// them, replace those of every <see cref="SmbCredential"/> on that connection.
    /// </summary>
    public IStreamConnector? Connector { get; init; }

    /// <summary>
    /// Makes the security contexts of the authentications; sspi-rs (<c>SspiSecurityContextFactory</c>) when null.
    /// </summary>
    public ISecurityContextFactory? SecurityContextFactory { get; init; }

    /// <summary>Where to connect, when it is not the server's name.</summary>
    public string? Host { get; init; }

    public int Port { get; init; } = DefaultPort;

    /// <summary>Longest a connection may take, from opening it to the end of the negotiation.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// How long a request waits for the server, one minute by default (as Windows clients do): from its call, turn and
    /// credits included, to its final response. The time starts again whenever the server answers a request sent
    /// earlier, so that a slow link has the time to carry what is ahead. Null waits as long as the connection lives.
    /// </summary>
    /// <remarks>
    /// Requests that wait for something else than the server have no timeout, only their
    /// <see cref="CancellationToken"/>: a lock that waits for its range, change notifications, what is done with an
    /// open named pipe (except listing the shares), and the requests that a proxy passes on
    /// (<see cref="IRequestSession.RequestRawAsync"/>).
    /// </remarks>
    public TimeSpan? RequestTimeout { get; init; } = TimeSpan.FromMinutes(1);

    /// <summary>Dialects to offer. The server picks the highest one it supports.</summary>
    public IReadOnlyList<Dialect> Dialects { get; init; } = Pdu.Dialects.All;

    /// <summary>Identifies this client; random by default. Copies of these options keep it.</summary>
    public Guid ClientGuid { get; init; } = Guid.NewGuid();

    /// <summary>Require signed messages even when the server does not.</summary>
    public bool RequireSigning { get; init; }

    /// <summary>
    /// Sign every request of an authenticated session, even when neither side requires signing (the default). Off,
    /// requests are signed only when signing is required ([MS-SMB2] 3.2.4.1.1), as Windows clients do, and the requests
    /// that always are (the TREE_CONNECTs of SMB 3.1.1, FSCTL_VALIDATE_NEGOTIATE_INFO); responses that are signed are
    /// still verified.
    /// </summary>
    public bool AlwaysSign { get; init; } = true;

    public EncryptionMode Encryption { get; init; }

    /// <summary>Ciphers to offer (3.1.1), most preferred first.</summary>
    public IReadOnlyList<Cipher> Ciphers { get; init; } = Crypto.Ciphers.Preference;

    /// <summary>Signing algorithms to offer (3.1.1), most preferred first.</summary>
    public IReadOnlyList<SigningAlgorithm> SigningAlgorithms { get; init; } =
        [SigningAlgorithm.AesGmac, SigningAlgorithm.AesCmac, SigningAlgorithm.HmacSha256];

    /// <summary>
    /// Compression algorithms to offer (3.1.1), most preferred first; empty offers none. All by default: the server
    /// only compresses what the client asks it to.
    /// </summary>
    public IReadOnlyList<CompressionAlgorithm> Compression { get; init; } = CompressionAlgorithms.Supported;

    /// <summary>
    /// Compress WRITE requests and ask for compressed READ responses on every share, when compression was negotiated.
    /// Shares that ask for it get it anyway.
    /// </summary>
    public bool CompressData { get; init; }

    /// <summary>These options, offering only the dialects between two (inclusive).</summary>
    public SmbClientOptions WithDialectRange(Dialect minimum, Dialect maximum) => this with
    {
        Dialects = [.. Pdu.Dialects.All.Where(d => d >= minimum && d <= maximum)],
    };

    internal void Validate()
    {
        if (Dialects.Count == 0)
        {
            throw new ArgumentException("no dialect to offer");
        }

        foreach (var dialect in Dialects)
        {
            if (!dialect.IsKnown())
            {
                throw new ArgumentException($"unsupported dialect 0x{(ushort)dialect:X4}");
            }
        }

        if (Encryption == EncryptionMode.Required && !Dialects.Any(d => d.IsSmb3()))
        {
            throw new ArgumentException("encryption requires an SMB 3.x dialect");
        }

        foreach (var algorithm in Compression)
        {
            if (!CompressionAlgorithms.Supported.Contains(algorithm))
            {
                throw new ArgumentException($"unsupported compression algorithm {algorithm}");
            }
        }

        if (Encryption != EncryptionMode.Disabled && Ciphers.Count == 0)
        {
            throw new ArgumentException("no cipher to offer");
        }
    }
}
