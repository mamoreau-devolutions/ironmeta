using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos;
using Devolutions.IronSspi.Negotiate;
using Devolutions.IronSspi.Ntlm;

namespace Devolutions.IronSspi;

/// <summary>
/// Creates security contexts that are managed code only. They do no I/O themselves: what an exchange needs is in the
/// options, comes from the peer, or from an <see cref="IKdcClient"/>.
/// </summary>
public static class ManagedSecurityContext
{
    /// <summary>
    /// Creates the client side of an exchange. The first <see cref="ISecurityContext.StepAsync"/> takes an empty token.
    /// </summary>
    /// <param name="createKdcClient">
    /// Called at once when the exchange may use Kerberos. The context disposes the client, and stops what it is doing
    /// by cancelling it.
    /// </param>
    /// <param name="kerberos">What else to ask of Kerberos; null for nothing.</param>
    /// <exception cref="NotSupportedException">
    /// The options ask for <see cref="SecurityBackend.System"/>, or for what only that one can do.
    /// </exception>
    /// <exception cref="ArgumentException">A name, the credential or its NT hash cannot be used.</exception>
    public static ISecurityContext CreateClient(
        ClientSecurityOptions options, Func<IKdcClient> createKdcClient, KerberosClientOptions? kerberos = null)
    {
        kerberos ??= new KerberosClientOptions();
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(createKdcClient);
        CheckTargetName(options);
        if (options.ResolveBackend() != SecurityBackend.Portable)
        {
            throw new NotSupportedException("this is the portable library, not the SSPI of Windows");
        }

        var credential = options.Credential ?? throw new ArgumentException("there is no credential", nameof(options));
        if (kerberos.Certificate is not null)
        {
            return CreateClient(options, credential, kerberos, createKdcClient);
        }

        var account = AccountName.Of(credential);
        if (account.User.Length == 0)
        {
            throw new ArgumentException("the credential has no user name", nameof(options));
        }

        return new SecurityExchangeContext(
            options.Package switch
            {
                SecurityPackage.Ntlm => new NtlmClient(options, account),
                SecurityPackage.Negotiate => CreateNegotiate(options, account, kerberos, createKdcClient),
                SecurityPackage.Kerberos when NtlmComputations.IsHash(options.Credential.Password) =>
                    throw new ArgumentException("Kerberos needs the password, not its NT hash", nameof(options)),
                SecurityPackage.Kerberos => CreateKerberos(options, kerberos, createKdcClient),
                _ => throw new ArgumentOutOfRangeException(nameof(options), options.Package, "unknown security package"),
            },
            isClient: true);
    }

    /// <summary>With a certificate, there is only Kerberos.</summary>
    private static SecurityExchangeContext CreateClient(
        ClientSecurityOptions options,
        NetworkCredential credential,
        KerberosClientOptions kerberosOptions,
        Func<IKdcClient> createKdcClient)
    {
        _ = KerberosClient.GetAccount(credential, kerberosOptions.Certificate);
        if (options.Package is not (SecurityPackage.Kerberos or SecurityPackage.Negotiate))
        {
            throw new NotSupportedException("only Kerberos can log on with a certificate");
        }

        var kerberos = CreateKerberos(options, kerberosOptions, createKdcClient);
        return new SecurityExchangeContext(
            options.Package == SecurityPackage.Kerberos
                ? kerberos
                : new SpnegoClient([new(KerberosFraming.MicrosoftOid, kerberos), new(KerberosFraming.Oid, kerberos)]),
            isClient: true);
    }

    /// <summary>Creates the server side of an exchange.</summary>
    /// <param name="kerberos">What else to do with Kerberos; null for the defaults.</param>
    /// <param name="createKdcClient">
    /// Called at once when the server is to accept user-to-user authentication, for which it must not be null. The
    /// context disposes the client.
    /// </param>
    /// <exception cref="NotSupportedException">The options ask for Kerberos without a key for it.</exception>
    /// <exception cref="ArgumentException">
    /// A name, the NT hash of an account or the Kerberos key cannot be used, or a required channel binding is missing.
    /// </exception>
    public static ISecurityContext CreateServer(
        ServerSecurityOptions options, KerberosServerOptions? kerberos = null, Func<IKdcClient>? createKdcClient = null)
    {
        kerberos ??= new KerberosServerOptions();
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Accounts, nameof(options));
        if (options.Package == SecurityPackage.Kerberos && options.KerberosKey is null)
        {
            throw new NotSupportedException("a server without the key of its service cannot accept Kerberos");
        }

        if (options.RequireChannelBinding && options.ChannelBinding is null)
        {
            throw new ArgumentException("requiring a channel binding takes the channel's own", nameof(options));
        }

        if (kerberos.MaxClockSkew < TimeSpan.Zero || kerberos.MaxClockSkew > TimeSpan.FromDays(1))
        {
            throw new ArgumentException("the clocks may be off by a day at most", nameof(kerberos));
        }

        if (kerberos.AcceptUserToUser && createKdcClient is null)
        {
            throw new ArgumentException("user-to-user authentication takes a KDC", nameof(createKdcClient));
        }

        return new SecurityExchangeContext(
            options.Package switch
            {
                SecurityPackage.Ntlm => new NtlmServer(options),
                SecurityPackage.Kerberos => new KerberosServer(options, kerberos, createKdcClient),
                SecurityPackage.Negotiate => CreateNegotiate(options, kerberos, createKdcClient),
                _ => throw new ArgumentOutOfRangeException(nameof(options), options.Package, "unknown security package"),
            },
            isClient: false);
    }

    internal static void CheckTargetName(ClientSecurityOptions options)
    {
        ArgumentNullException.ThrowIfNull(options.TargetName, nameof(options));

        // Whatever the mechanism, it would be the name of another service for those who stop there.
        if (options.TargetName.Contains('\0', StringComparison.Ordinal))
        {
            throw new ArgumentException("the target name has a null character", nameof(options));
        }
    }

    /// <summary>
    /// Kerberos and NTLM, in this order. An address has no service principal name, and an NT hash is of no use to
    /// Kerberos.
    /// </summary>
    private static SpnegoClient CreateNegotiate(
        ClientSecurityOptions options,
        AccountName account,
        KerberosClientOptions kerberosOptions,
        Func<IKdcClient> createKdcClient)
    {
        var ntlm = new SpnegoMechanism(SpnegoToken.NtlmOid, new NtlmClient(options, account));
        if (IsAddress(options.TargetName) || NtlmComputations.IsHash(options.Credential!.Password))
        {
            return new SpnegoClient([ntlm]);
        }

        // Windows servers know Kerberos by both identifiers, and prefer the wrong one.
        var kerberos = CreateKerberos(options, kerberosOptions, createKdcClient);
        return new SpnegoClient([new(KerberosFraming.MicrosoftOid, kerberos), new(KerberosFraming.Oid, kerberos), ntlm]);
    }

    /// <summary>NTLM is there even without accounts, to refuse who tries it.</summary>
    private static SpnegoServer CreateNegotiate(
        ServerSecurityOptions options, KerberosServerOptions kerberosOptions, Func<IKdcClient>? createKdcClient)
    {
        var ntlm = new SpnegoMechanism(SpnegoToken.NtlmOid, new NtlmServer(options));
        if (options.KerberosKey is null)
        {
            return new SpnegoServer([ntlm]);
        }

        var kerberos = new KerberosServer(options, kerberosOptions, createKdcClient);
        var accepted = new List<SpnegoMechanism>
        {
            new(KerberosFraming.MicrosoftOid, kerberos),
            new(KerberosFraming.Oid, kerberos),
            ntlm,
        };
        if (kerberosOptions.AcceptUserToUser)
        {
            accepted.Add(new(KerberosFraming.UserToUserOid, kerberos));
        }

        return new SpnegoServer(accepted);
    }

    private static KerberosClient CreateKerberos(
        ClientSecurityOptions options, KerberosClientOptions kerberos, Func<IKdcClient> createKdcClient)
    {
        // Before there is something to dispose.
        _ = KerberosClient.ParseService(options.TargetName);
        return new KerberosClient(options, kerberos, createKdcClient());
    }

    private static bool IsAddress(string targetName)
    {
        // IPAddress also takes a plain number, which may be the name of a computer.
        var host = targetName[(targetName.LastIndexOf('/') + 1)..];
        return (host.Contains('.', StringComparison.Ordinal) || host.Contains(':', StringComparison.Ordinal))
            && (IPAddress.TryParse(host, out _) || IPEndPoint.TryParse(host, out _));
    }
}

/// <summary>A <see cref="SecurityExchange"/> with the rules of <see cref="ISecurityContext"/>.</summary>
internal sealed class SecurityExchangeContext(SecurityExchange exchange, bool isClient) : ISecurityContext
{
    /// <summary>Cancelled once this is disposed, for the steps that wait for others than the peer.</summary>
    private readonly CancellationTokenSource? _disposing = exchange.MayWait ? new() : null;

    private bool _started;
    private bool _failed;

    /// <summary>1 while a step runs, and for good after one that failed or once the exchange is disposed.</summary>
    private int _busy;

    private volatile bool _disposed;

    public bool IsComplete { get; private set; }

    public string PackageName => Usable.PackageName;

    public string? ClientName => Usable.ClientName;

    public bool? IsChannelBound => Usable.IsChannelBound;

    public bool? IsSigningRequested => Usable.IsSigningRequested;

    public bool? IsEncryptionRequested => Usable.IsEncryptionRequested;

    public bool IsDelegated => Usable.IsDelegated;

    public SecuritySizes Sizes => Usable.Sizes;

    /// <summary>The mechanism, once it can protect messages and as long as nothing has failed.</summary>
    private Mechanism Usable
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_failed || !IsComplete)
            {
                throw new InvalidOperationException(
                    IsComplete ? "the security context has failed" : "the authentication is not complete");
            }

            return exchange.Active;
        }
    }

    private Mechanism Confidential
    {
        get
        {
            var mechanism = Usable;
            return mechanism.IsConfidential
                ? mechanism
                : throw new InvalidOperationException("encryption was not asked for when the security context was created");
        }
    }

    public async ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (IsComplete)
        {
            throw new InvalidOperationException("the authentication is already complete");
        }

        if (Interlocked.Exchange(ref _busy, 1) != 0)
        {
            throw new InvalidOperationException("the security context has failed or is in use");
        }

        if (IsComplete)
        {
            // Another step has just ended.
            Release();
            throw new InvalidOperationException("the authentication is already complete");
        }

        SecurityStep step;
        try
        {
            step = await RunAsync(token, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            // Any failure is final, so the keys are of no more use.
            End();
            if (_disposed && !cancellationToken.IsCancellationRequested && e is not ObjectDisposedException)
            {
                // Such as that of an exchange with the KDC, which disposing ends.
                throw new ObjectDisposedException("the security context was disposed during the authentication", e);
            }

            throw;
        }

        IsComplete = step.IsComplete;
        Release();
        ObjectDisposedException.ThrowIf(_disposed, this);
        return step;
    }

    public byte[] GetSessionKey() => Usable.GetSessionKey();

    public byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix) =>
        Confidential.Seal(signedPrefix, data, signedSuffix);

    public void Unseal(
        ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix, ReadOnlySpan<byte> token)
    {
        var mechanism = Confidential;
        _failed = true;
        try
        {
            mechanism.Unseal(signedPrefix, data, signedSuffix, token);
            _failed = false;
        }
        finally
        {
            if (_failed)
            {
                CryptographicOperations.ZeroMemory(data);
            }
        }
    }

    public byte[] Sign(ReadOnlySpan<byte> data) => Usable.Sign(data);

    public void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token)
    {
        var mechanism = Usable;
        _failed = true;
        mechanism.VerifySignature(data, token);
        _failed = false;
    }

    public byte[] Wrap(ReadOnlySpan<byte> data) => Confidential.Wrap(data);

    public byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted)
    {
        var mechanism = Usable;
        _failed = true;
        var data = mechanism.Unwrap(token, out encrypted);
        _failed = false;
        return data;
    }

    public void Dispose()
    {
        _disposed = true;

        // A step that runs disposes the exchange itself, at its end.
        if (Interlocked.Exchange(ref _busy, 1) == 0)
        {
            End();
            return;
        }

        try
        {
            _disposing?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // It has ended already.
        }
    }

    private void End()
    {
        exchange.Dispose();
        _disposing?.Dispose();
    }

    private void Release()
    {
        Volatile.Write(ref _busy, 0);
        if (_disposed)
        {
            Dispose();
        }
    }

    private async ValueTask<SecurityStep> RunAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken)
    {
        if (isClient && _started == token.IsEmpty)
        {
            throw _started
                ? SspiError.InvalidToken("the server sent no token")
                : new ArgumentException("the client goes first: its first step takes an empty token", nameof(token));
        }

        _started = true;
        try
        {
            return await StartAsync(token, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is WireFormatException or AsnContentException)
        {
            throw SspiError.InvalidToken("the peer's token is malformed or unexpected", e);
        }
    }

    private ValueTask<SecurityStep> StartAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken)
    {
        if (exchange.MayWait)
        {
            return new(exchange.RunsAsProcess
                ? ProcessUser.RunAsync(() => WaitAsync(token, cancellationToken))
                : WaitAsync(token, cancellationToken));
        }

        using var process = exchange.RunsAsProcess ? ProcessUser.Enter() : default;
        return exchange.StepAsync(token, cancellationToken);
    }

    /// <summary>A step that disposing the context also ends.</summary>
    private async Task<SecurityStep> WaitAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken)
    {
        using var source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposing!.Token);
        return await exchange.StepAsync(token, source.Token).ConfigureAwait(false);
    }
}
