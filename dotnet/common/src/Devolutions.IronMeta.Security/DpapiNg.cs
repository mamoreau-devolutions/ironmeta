using System.Formats.Asn1;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security.Native;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// DPAPI-NG (<c>NCryptProtectSecret</c>) with the keys of a domain, on every platform: what protects the passwords of Windows
/// LAPS in Active Directory. The keys come from a domain controller (MS-GKDI).
/// </summary>
public static class DpapiNg
{
    private const string EnvelopedData = "1.2.840.113549.1.7.3";

    /// <summary>
    /// Decrypts a blob (<c>NCryptUnprotectSecret</c>): a CMS message, without what its application puts before it.
    /// </summary>
    /// <returns>The secret, for the caller to clear.</returns>
    /// <remarks>
    /// Cancelling returns at once, but the native library cannot stop: its call ends in the background, and its result is
    /// cleared.
    /// </remarks>
    /// <exception cref="DpapiNgException">See its <see cref="DpapiNgException.Error"/>.</exception>
    public static Task<byte[]> UnprotectAsync(
        ReadOnlyMemory<byte> blob, DpapiNgOptions options, CancellationToken cancellationToken = default)
    {
        Check(options);
        if (!IsBlob(blob.Span))
        {
            throw new DpapiNgException(DpapiNgError.InvalidBlob, "this is not a DPAPI-NG blob");
        }

        return RunAsync(blob, options, NativeDpapi.Unprotect, cancellationToken);
    }

    /// <summary>Encrypts a secret for a user or a group (<c>NCryptProtectSecret</c>).</summary>
    /// <param name="secret">The secret, not empty.</param>
    /// <param name="sid">Who may decrypt it, such as <c>S-1-5-21-...-512</c>.</param>
    /// <param name="options">The domain controller and the account that asks it for the key.</param>
    /// <param name="cancellationToken">As in <see cref="UnprotectAsync"/>.</param>
    /// <exception cref="DpapiNgException">See its <see cref="DpapiNgException.Error"/>.</exception>
    public static Task<byte[]> ProtectAsync(
        ReadOnlyMemory<byte> secret,
        string sid,
        DpapiNgOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(sid);
        Check(options);
        if (secret.IsEmpty)
        {
            throw new ArgumentException("the secret is empty", nameof(secret));
        }

        return RunAsync(
            secret, options, (input, parameters) => NativeDpapi.Protect(input, sid, parameters), cancellationToken);
    }

    private static void Check(DpapiNgOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrEmpty(options.Server, nameof(options));
        if (options.Credential is null || AccountName.Of(options.Credential).User.Length == 0)
        {
            throw new ArgumentException("the credential has no user name", nameof(options));
        }

        if (options.KdcUrl is { } kdc && !(kdc.IsAbsoluteUri && kdc.Scheme is ("tcp" or "https" or "http")))
        {
            throw new NotSupportedException("the URL of the KDC must be tcp://, or https:// for a KDC proxy");
        }

        if (options.Proxy is { Url: var proxy } && !(proxy.IsAbsoluteUri && proxy.Scheme is ("wss" or "ws")))
        {
            throw new NotSupportedException("the URL of the proxy must be wss://");
        }
    }

    /// <summary>
    /// Whether this starts as such a blob, a ContentInfo with EnvelopedData. The library checks the rest, but gives the same
    /// error for everything.
    /// </summary>
    private static bool IsBlob(ReadOnlySpan<byte> blob)
    {
        try
        {
            AsnDecoder.ReadSequence(blob, AsnEncodingRules.BER, out var offset, out var length, out _);
            return AsnDecoder.ReadObjectIdentifier(blob.Slice(offset, length), AsnEncodingRules.BER, out _)
                == EnvelopedData;
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    private static async Task<byte[]> RunAsync(
        ReadOnlyMemory<byte> input,
        DpapiNgOptions options,
        Func<byte[], NativeDpapi.Parameters, byte[]> call,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        // The call may outlive this method, so it has its own copy. Its own thread too: it blocks for as long as the network. It
        // needs nothing of a user whom the caller impersonates.
        var copy = input.ToArray();
        var native = ProcessUser.RunAsync(() => Task.Factory.StartNew(
            () =>
            {
                try
                {
                    using var parameters = new NativeDpapi.Parameters(options, cancellationToken);
                    return call(copy, parameters);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(copy);
                }
            },
            CancellationToken.None,
            TaskCreationOptions.LongRunning | TaskCreationOptions.DenyChildAttach,
            TaskScheduler.Default));
        try
        {
            return await native.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            _ = native.ContinueWith(
                static finished =>
                {
                    if (finished.IsCompletedSuccessfully)
                    {
                        CryptographicOperations.ZeroMemory(finished.Result);
                    }

                    // Observed, so that nothing reports it.
                    _ = finished.Exception;
                },
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
            throw;
        }
    }
}
