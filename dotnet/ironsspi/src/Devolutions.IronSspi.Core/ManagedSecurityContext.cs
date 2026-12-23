using System.Formats.Asn1;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Negotiate;
using Devolutions.IronSspi.Ntlm;

namespace Devolutions.IronSspi;

/// <summary>
/// Creates security contexts that are managed code only. They do no I/O: what an exchange needs is in the options, or
/// comes from the peer.
/// </summary>
/// <remarks>
/// NTLM only, for now, alone or chosen by SPNEGO: what asks for Kerberos is a <see cref="NotSupportedException"/>.
/// </remarks>
public static class ManagedSecurityContext
{
    /// <summary>
    /// Creates the client side of an exchange. The first <see cref="ISecurityContext.StepAsync"/> takes an empty token.
    /// </summary>
    /// <exception cref="NotSupportedException">
    /// The options ask for Kerberos, for a KDC, for the current user or for delegation.
    /// </exception>
    /// <exception cref="ArgumentException">A name, the credential or its NT hash cannot be used.</exception>
    public static ISecurityContext CreateClient(ClientSecurityOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.TargetName, nameof(options));

        // Whatever the mechanism, it would be the name of another service for those who stop there.
        if (options.TargetName.Contains('\0', StringComparison.Ordinal))
        {
            throw new ArgumentException("the target name has a null character", nameof(options));
        }

        if (options.UseCurrentUser)
        {
            if (options.Credential is not null)
            {
                throw new ArgumentException("the options have a credential and also ask for the current user", nameof(options));
            }

            throw OperatingSystem.IsWindows()
                ? new NotSupportedException("only the security packages of Windows can authenticate as its current user")
                : new PlatformNotSupportedException("only Windows can authenticate as its current user");
        }

        if (options.Delegate)
        {
            throw new NotSupportedException("only the current user can be delegated");
        }

        var account = AccountName.Of(
            options.Credential ?? throw new ArgumentException("there is no credential", nameof(options)));
        if (account.User.Length == 0)
        {
            throw new ArgumentException("the credential has no user name", nameof(options));
        }

        if (options.KdcUrl is not null && options.Package != SecurityPackage.Ntlm)
        {
            throw new NotSupportedException("Kerberos is not supported yet, and nothing else uses a KDC");
        }

        return new SecurityExchangeContext(
            options.Package switch
            {
                SecurityPackage.Ntlm => new NtlmClient(options, account),
                SecurityPackage.Negotiate => new SpnegoClient([new(SpnegoToken.NtlmOid, new NtlmClient(options, account))]),
                SecurityPackage.Kerberos => throw new NotSupportedException("Kerberos is not supported yet"),
                _ => throw new ArgumentOutOfRangeException(nameof(options), options.Package, "unknown security package"),
            },
            isClient: true);
    }

    /// <summary>Creates the server side of an exchange.</summary>
    /// <exception cref="NotSupportedException">The options ask for Kerberos, or have a key for it.</exception>
    /// <exception cref="ArgumentException">
    /// A name or the NT hash of an account cannot be used, or a required channel binding is missing.
    /// </exception>
    public static ISecurityContext CreateServer(ServerSecurityOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Accounts, nameof(options));
        if (options.Package == SecurityPackage.Kerberos
            || (options.Package == SecurityPackage.Negotiate && options.KerberosKey is not null))
        {
            throw new NotSupportedException("Kerberos is not supported yet");
        }

        if (options.RequireChannelBinding && options.ChannelBinding is null)
        {
            throw new ArgumentException("requiring a channel binding takes the channel's own", nameof(options));
        }

        return new SecurityExchangeContext(
            options.Package switch
            {
                SecurityPackage.Ntlm => new NtlmServer(options),
                SecurityPackage.Negotiate => new SpnegoServer([new(SpnegoToken.NtlmOid, new NtlmServer(options))]),
                _ => throw new ArgumentOutOfRangeException(nameof(options), options.Package, "unknown security package"),
            },
            isClient: false);
    }
}

/// <summary>A <see cref="SecurityExchange"/> with the rules of <see cref="ISecurityContext"/>.</summary>
internal sealed class SecurityExchangeContext(SecurityExchange exchange, bool isClient) : ISecurityContext
{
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
        catch
        {
            // Any failure is final, so the keys are of no more use.
            exchange.Dispose();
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
            exchange.Dispose();
        }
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

    /// <summary>
    /// Runs a step as the process when the caller impersonates another Windows user, whom Windows may refuse the files
    /// of its cryptography.
    /// </summary>
    private ValueTask<SecurityStep> StartAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken)
    {
        using var process = ProcessUser.Enter();
        return exchange.StepAsync(token, cancellationToken);
    }
}
